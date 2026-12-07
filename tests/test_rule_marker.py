"""A rule's detection text stays inside the matcher: a marker string written into a Sigma
rule's detection never reaches the match store, the triage record, the logs, the stage's
output, the status, the console API or the digest. Synthetic rules and events,
documentation addresses only."""

from __future__ import annotations

import json
import logging
import uuid
from pathlib import Path

import ui_fixture
from agent_fakes import trap_event, write_log
from test_triage_feeds import LATER

from agents import rulematch, sigmamatch
from agents.rulematch import MatchReader, RulesSettings
from agents.triage import digest, load_records, run_triage
from agents.ui.api import Api

MARKER = "WINNIE-MARKER-" + uuid.uuid4().hex


def _rules() -> sigmamatch.SigmaRules:
    """Two rules naming the marker in their detection: one matches (the marker sits in a
    filter the events never meet), one has a pattern RE2 refuses (so it is left out)."""
    docs = [
        {"title": "Redis dump directory changed", "id": str(uuid.uuid4()),
         "name": "redis-" + MARKER, "author": "Example Author",
         "logsource": {"product": "redis"},
         "detection": {"keywords": ["CONFIG SET dir"], "filter": {"command|contains": MARKER},
                       "condition": "keywords and not filter"}},
        # A correlation naming the rule by its marked name, counting the commands it saw.
        {"title": "Redis dump directory changed twice", "id": str(uuid.uuid4()),
         "name": "corr-" + MARKER, "level": "high",
         "correlation": {"type": "value_count", "rules": ["redis-" + MARKER],
                         "group-by": ["session"], "timespan": "1h", "generate": True,
                         "condition": {"gte": 2, "field": "command"}}},
        {"title": "Refused", "id": str(uuid.uuid4()), "logsource": {"product": "winnie"},
         "detection": {"sel": {"command|re": f"({MARKER})\\1"}, "condition": "sel"}},
        {"title": "Not here", "id": str(uuid.uuid4()),
         "logsource": {"category": "file_event", "product": "linux"},
         "detection": {"sel": {"TargetFilename": MARKER}, "condition": "sel"}},
    ]
    src = sigmamatch.compile_rules("marker-test", docs)
    assert src.loaded == 1 and src.not_applicable == 1 and sum(src.left_out.values()) == 1
    assert len(src.correlations) == 1
    rules = sigmamatch.SigmaRules([src])
    rules.status = [{"source_id": "marker-test", "stale": False, "fetched_at": None,
                     "last_error": False}]
    return rules


def _every_file(*roots: Path):
    for root in roots:
        for p in root.rglob("*"):
            if p.is_file():
                yield p


def test_a_marker_in_a_rule_never_leaves_the_matcher(tmp_path, caplog, capfd):
    caplog.set_level(logging.DEBUG)
    tree = ui_fixture.build_tree(tmp_path / "tree")
    events = [trap_event("redis", "auth_attempt", "198.51.100.34", "r1", minutes=0,
                         username="default", password="redis", success=True),
              trap_event("redis", "command", "198.51.100.34", "r1", minutes=0.1,
                         data={"input": "CONFIG SET dir /root/.ssh", "high_signal": True,
                               "signal": "redis_takeover"})]
    log = write_log(tmp_path / "events.jsonl", events)
    state = tmp_path / "state"
    rules = _rules()
    settings = RulesSettings(enabled=True)
    outputs = [rulematch.run(settings, state, log, rules=rules, now=LATER)]
    assert outputs[0]["stored"] == 1
    # A second run, with the correlation state carried over, meets the correlation.
    with open(log, "a", encoding="utf-8") as f:
        f.write(json.dumps(trap_event("redis", "command", "198.51.100.34", "r1", minutes=0.2,
                                      data={"input": "CONFIG SET dir /var/spool/cron"})) + "\n")
    outputs.append(rulematch.run(settings, state, log, rules=rules, now=LATER))
    assert outputs[-1]["stored"] == 2 and outputs[-1]["correlation_matches"] == 1
    status = rulematch.status(settings, state, log, rules=rules, now=LATER)
    outputs += [status, rulematch.status_text(status)]
    reader = MatchReader(rulematch.store_path(state))
    run_triage(log, tree.reports, None, now=LATER, state_dir=state, rule_matches=reader)
    (record,) = [r for r in load_records(tree.reports) if r.rule_matches]
    assert record.rule_matches[0].title == "Redis dump directory changed"
    outputs.append(digest(tree.reports, day=LATER.date().isoformat(), dry_run=True))
    api = Api(tree.api_paths(), cache_seconds=0)
    for path, query in (("/api/records", {"per": "200"}), (f"/api/records/{record.id}", {}),
                        ("/api/overview", {}), ("/api/digests", {})):
        code, body = api.get(path, query)
        assert code == 200, path
        outputs.append(body)
    text = json.dumps(outputs, default=str)
    assert "Redis dump directory changed" in text          # not vacuous
    assert MARKER not in text
    for p in _every_file(state, tree.root):
        assert MARKER.encode() not in p.read_bytes(), p
    assert MARKER not in caplog.text
    out, err = capfd.readouterr()
    assert MARKER not in out + err


def _stix_rules():
    """STIX indicators naming the marker in their patterns: one matching one event, one
    over two events (its state carried between runs), one RE2 refuses, one not applicable."""
    from agents import stixmatch

    def ind(n, pattern):
        return {"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.UUID(int=n)}",
                "created": "2026-01-01T00:00:00Z", "modified": "2026-01-01T00:00:00Z",
                "name": f"Redis indicator {n}", "pattern_type": "stix", "pattern": pattern,
                "valid_from": "2026-01-01T00:00:00Z", "confidence": 90}

    objects = [
        ind(1, f"[process:command_line LIKE 'CONFIG SET dir %' AND "
               f"process:command_line NOT LIKE '%{MARKER}%']"),
        ind(2, f"([process:command_line LIKE 'CONFIG SET dir /root%'] FOLLOWEDBY "
               f"[process:command_line MATCHES 'spool' AND process:command_line != '{MARKER}'])"
               f" WITHIN 600 SECONDS"),
        ind(3, f"[process:command_line MATCHES '({MARKER})\\\\1']"),
        ind(4, f"[email-addr:value = '{MARKER}']"),
    ]
    data = json.dumps({"type": "bundle", "id": "bundle--" + str(uuid.UUID(int=9)),
                       "objects": objects}).encode()
    limits = stixmatch.Limits()
    src = stixmatch.compile_source("marker-stix", [("m.json", data)], limits, LATER)
    assert (src.loaded, src.not_applicable, sum(src.left_out.values())) == (2, 1, 1)
    rules = stixmatch.StixRules([src], limits)
    rules.status = [{"source_id": "marker-stix", "stale": False, "fetched_at": None,
                     "expires_at": None, "last_error": False}]
    return rules


def test_a_marker_in_a_stix_pattern_never_leaves_the_matcher(tmp_path, caplog, capfd):
    from agents import stixmatch

    caplog.set_level(logging.DEBUG)
    tree = ui_fixture.build_tree(tmp_path / "tree")
    events = [trap_event("redis", "auth_attempt", "198.51.100.34", "r1", minutes=0,
                         username="default", password="redis", success=True),
              trap_event("redis", "command", "198.51.100.34", "r1", minutes=0.1,
                         data={"input": "CONFIG SET dir /root/.ssh", "high_signal": True,
                               "signal": "redis_takeover"})]
    log = write_log(tmp_path / "events.jsonl", events)
    state = tmp_path / "state"
    settings = RulesSettings(enabled=True)
    none = sigmamatch.SigmaRules([])
    outputs = [rulematch.run(settings, state, log, rules=none, stix_rules=_stix_rules(),
                             now=LATER)]
    assert outputs[0]["stored"] == 1
    with open(log, "a", encoding="utf-8") as f:
        f.write(json.dumps(trap_event("redis", "command", "198.51.100.34", "r1", minutes=0.2,
                                      data={"input": "CONFIG SET dir /var/spool/cron"})) + "\n")
    outputs.append(rulematch.run(settings, state, log, rules=none, stix_rules=_stix_rules(),
                                 now=LATER))
    assert outputs[-1]["stored"] == 2                      # the event and the two-event match
    assert (state / rulematch.STIX_STATE_FILE).is_file()
    status = rulematch.status(settings, state, log, rules=none, stix_rules=_stix_rules(),
                              now=LATER)
    outputs += [status, rulematch.status_text(status)]
    reader = MatchReader(rulematch.store_path(state))
    run_triage(log, tree.reports, None, now=LATER, state_dir=state, rule_matches=reader)
    (record,) = [r for r in load_records(tree.reports) if r.rule_matches]
    assert {m.format for m in record.rule_matches} == {stixmatch.FORMAT}
    assert {m.kind for m in record.rule_matches} == {"event", "correlation"}
    outputs.append(digest(tree.reports, day=LATER.date().isoformat(), dry_run=True))
    api = Api(tree.api_paths(), cache_seconds=0)
    for path, query in (("/api/records", {"per": "200"}), (f"/api/records/{record.id}", {}),
                        ("/api/overview", {}), ("/api/digests", {})):
        code, body = api.get(path, query)
        assert code == 200, path
        outputs.append(body)
    text = json.dumps(outputs, default=str)
    assert "Redis indicator 1" in text and "Redis indicator 2" in text     # not vacuous
    assert MARKER not in text
    for p in _every_file(state, tree.root):
        assert MARKER.encode() not in p.read_bytes(), p
    assert MARKER not in caplog.text
    out, err = capfd.readouterr()
    assert MARKER not in out + err


def _keys_holding(obj, text: str, key: str = "") -> set:
    """The keys of every string in ``obj`` (JSON-like) that contains ``text``; "" for a top
    level or list string."""
    if isinstance(obj, str):
        return {key} if text in obj else set()
    if isinstance(obj, dict):
        return set().union(*(_keys_holding(v, text, str(k)) for k, v in obj.items()), set())
    if isinstance(obj, (list, tuple)):
        return set().union(*(_keys_holding(v, text, key) for v in obj), set())
    return set()


def test_a_suricata_signature_shows_only_as_a_title_and_ignored_fields_go_nowhere(
        tmp_path, caplog, capfd, public_test_net):
    """An EVE alert whose signature text carries one marker and whose ignored fields (the rule
    text Suricata can log with the alert, the category, the payload, the HTTP request and
    unknown metadata) carry another: the signature shows only where a rule title shows; the
    other marker reaches no file, output, log or console answer."""
    import datetime
    import ipaddress

    from agents import matchloop, suricata
    from agents.playbooks import load_playbooks
    from agents.respond import RespondSettings, list_queue, run_respond

    caplog.set_level(logging.DEBUG)
    title = "ET POLICY Example signature " + uuid.uuid4().hex
    tree = ui_fixture.build_tree(tmp_path / "tree")
    log = write_log(tmp_path / "events.jsonl", [
        trap_event("redis", "auth_attempt", "198.51.100.34", "r1", minutes=0,
                   username="default", password="redis", success=True),
        trap_event("redis", "command", "198.51.100.34", "r1", minutes=0.1,
                   data={"input": "CONFIG SET dir /root/.ssh", "high_signal": True,
                         "signal": "redis_takeover"})])
    eve = tmp_path / "eve.json"
    when = (LATER - datetime.timedelta(days=1, minutes=-0.05)).strftime("%Y-%m-%dT%H:%M:%S.%f")
    eve.write_text(json.dumps({
        "timestamp": when + "+0000", "event_type": "alert", "src_ip": "198.51.100.34",
        "src_port": 40000, "dest_ip": "192.0.2.10", "dest_port": 6379, "proto": "TCP",
        "app_proto": "redis", "payload_printable": MARKER, "http": {"url": "/" + MARKER},
        "alert": {"gid": 1, "signature_id": 2000001, "rev": 1, "signature": title,
                  "severity": 1, "category": "Category " + MARKER,
                  "rule": f'alert tcp any any -> any any (msg:"{MARKER}"; sid:2000001;)',
                  "metadata": {"mitre_technique_id": ["T1046"], "note": [MARKER]}}}) + "\n")
    alerts = suricata.SuricataSettings(enabled=True, eve_file=eve, sensor_networks=(
        ipaddress.ip_network("192.0.2.10"),))
    settings = RulesSettings(enabled=True, suricata=alerts)
    state = tree.state
    books = tmp_path / "playbooks"
    books.mkdir()
    (books / "alert_block.toml").write_text(
        'name = "alert_block"\n[when]\nrule_sources = ["suricata"]\n'
        '[[steps]]\naction = "tarpit"\ndelay_ms = 1500\n'
        '[[steps]]\naction = "export_blocklist"\n[steps.only_if]\n'
        'signals = ["redis_takeover"]\n', encoding="utf-8")
    empty = sigmamatch.SigmaRules([])
    stage_now = LATER - datetime.timedelta(hours=23)
    loop = matchloop.MatchLoop(settings, matchloop.LoopSettings(), state, log,
                               source_state_file=tree.source_state, reports_dir=tree.reports,
                               playbooks_dir=books, respond_settings=RespondSettings(),
                               seed="c" * 64, load_rules=lambda _n: empty,
                               now=lambda: stage_now)
    loop.turn()
    outputs: list = [loop.hb, matchloop.read_notes(state)]
    assert outputs[1] and outputs[1][0]["playbook"] == "alert_block"   # not vacuous
    status = rulematch.status(settings, state, log, rules=empty, now=stage_now)
    outputs += [status, rulematch.status_text(status)]
    reader = MatchReader(rulematch.store_path(state))
    run_triage(log, tree.reports, None, now=LATER, state_dir=state, rule_matches=reader)
    (record,) = [r for r in load_records(tree.reports) if r.rule_matches]
    assert record.rule_matches[0].title == title
    outputs.append(record.model_dump(mode="json"))
    pbs, errors = load_playbooks(books)
    assert errors == []
    outputs.append(run_respond(tree.reports, state, tmp_path / "det", tree.source_state,
                               playbooks=pbs, seed="c" * 64, now=LATER, queue_enforce=True))
    outputs.append(list_queue(state, now=LATER))
    api = Api(tree.api_paths(), cache_seconds=0)
    for path, query in (("/api/records", {"per": "200"}), (f"/api/records/{record.id}", {}),
                        ("/api/overview", {}), ("/api/queue", {})):
        code, body = api.get(path, query)
        assert code == 200, path
        outputs.append(body)
    digest_text = digest(tree.reports, day=LATER.date().isoformat(), dry_run=True)
    # The signature text only where a rule title shows: a match's title, a signal's label and
    # the record's findings lines, each labelled as the rule source's text.
    assert _keys_holding(outputs, title) <= {"title", "label", "lines"}, \
        _keys_holding(outputs, title)
    assert "title" in _keys_holding(outputs, title)
    _code, detail = api.get(f"/api/records/{record.id}", {})
    lines = [line for line in detail["findings"]["lines"] if title in line]
    assert lines and all("rule source says: " + title in line for line in lines)
    text = json.dumps(outputs, default=str) + str(digest_text)
    assert MARKER not in text
    for p in _every_file(state, tree.root, tmp_path / "det"):
        assert MARKER.encode() not in p.read_bytes(), p
    assert MARKER not in caplog.text and title not in caplog.text
    out, err = capfd.readouterr()
    assert MARKER not in out + err and title not in out + err


def test_a_marker_never_reaches_the_loop_the_queue_or_the_console(tmp_path, caplog, capfd,
                                                                  public_test_net):
    """The match loop's per-source state, heartbeat, notes and ledger, the approval queue
    item with its rule evidence, the logs and the console's queue and health answers."""
    import datetime

    from agents import matchloop
    from agents.playbooks import load_playbooks
    from agents.respond import RespondSettings, list_queue, run_respond

    caplog.set_level(logging.DEBUG)
    tree = ui_fixture.build_tree(tmp_path / "tree")
    doc = {"title": "Redis dump directory changed", "id": str(uuid.uuid4()),
           "name": "loop-" + MARKER, "author": "Example Author", "level": "high",
           "logsource": {"product": "redis"},
           "detection": {"keywords": ["CONFIG SET dir"], "filter": {"command|contains": MARKER},
                         "condition": "keywords and not filter"}}
    rules = sigmamatch.SigmaRules([sigmamatch.compile_rules("marker-test", [doc])])
    rules.status = [{"source_id": "marker-test", "stale": False, "fetched_at": None,
                     "last_error": False}]
    books = tmp_path / "playbooks"
    books.mkdir()
    (books / "rule_block.toml").write_text(
        'name = "rule_block"\n[when]\nrule_level_at_least = "high"\n'
        '[[steps]]\naction = "tarpit"\ndelay_ms = 1500\n'
        '[[steps]]\naction = "export_blocklist"\n[steps.only_if]\n'
        'signals = ["redis_takeover"]\n', encoding="utf-8")
    log = write_log(tmp_path / "events.jsonl", [
        trap_event("redis", "auth_attempt", "198.51.100.34", "r1", minutes=0,
                   username="default", password="redis", success=True),
        trap_event("redis", "command", "198.51.100.34", "r1", minutes=0.1,
                   data={"input": "CONFIG SET dir /root/.ssh", "high_signal": True,
                         "signal": "redis_takeover"})])
    state = tree.state
    loop = matchloop.MatchLoop(RulesSettings(enabled=True), matchloop.LoopSettings(), state,
                               log, source_state_file=tree.source_state,
                               reports_dir=tree.reports, playbooks_dir=books,
                               respond_settings=RespondSettings(), seed="c" * 64,
                               load_rules=lambda _n: rules, now=lambda: LATER)
    loop.turn()
    outputs: list = [loop.hb, matchloop.read_heartbeat(state, LATER),
                     matchloop.read_notes(state)]
    assert outputs[2] and outputs[2][0]["playbook"] == "rule_block"     # not vacuous
    reader = MatchReader(rulematch.store_path(state))
    later = LATER + datetime.timedelta(minutes=30)
    run_triage(log, tree.reports, None, now=later, state_dir=state, rule_matches=reader)
    pbs, errors = load_playbooks(books)
    assert errors == []
    outputs.append(run_respond(tree.reports, state, tmp_path / "det", tree.source_state,
                               playbooks=pbs, seed="c" * 64, now=later, queue_enforce=True))
    queue = list_queue(state, now=later)
    item = next(i for i in queue if i["playbook"] == "rule_block")
    assert item["evidence"]["rule_matches"][0]["title"] == "Redis dump directory changed"
    outputs.append(queue)
    api = Api(tree.api_paths(), cache_seconds=0)
    for path, query in (("/api/queue", {}), ("/api/overview", {})):
        code, body = api.get(path, query)
        assert code == 200, path
        outputs.append(body)
    text = json.dumps(outputs, default=str)
    assert "Redis dump directory changed" in text
    assert MARKER not in text
    for p in _every_file(state, tree.root, tmp_path / "det"):
        assert MARKER.encode() not in p.read_bytes(), p
    assert MARKER not in caplog.text
    out, err = capfd.readouterr()
    assert MARKER not in out + err
