"""A rule's detection text stays inside the matcher: a marker string written into a Sigma
rule's detection never reaches the match store, the triage record, the logs, the stage's
output, the status, the console API or the digest. Synthetic rules and events,
documentation addresses only."""

from __future__ import annotations

import dataclasses
import datetime
import hashlib
import ipaddress
import json
import logging
import os
import uuid
from pathlib import Path
from typing import Optional

import pytest
import ui_fixture
from agent_fakes import trap_event, write_log
from test_triage_feeds import LATER

from agents import feeds, rulematch, sigmamatch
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


# ---- every output, every rule format ----------------------------------------------------------
#
# One run of everything the sensor writes, sends or shows, from rules that reach the matcher
# the real way (a rule source on disk, fetched into <state dir>/rules/ and loaded from there):
# the match loop and the match stage, triage (with a model whose prompts are kept), the digest,
# the response engine with every connector built on a fake transport, the approval queue and
# its approvals, the STIX bundle, the OTX candidates and submission, the S3 event export, the
# tracked export, the detect agent's drafts and blocklists, every console GET route, the feed
# and rule status, logs, stdout and stderr, and every file under the tree and the state
# directory outside <state dir>/rules/. The marker sits in each rule's text, patterns, strings
# and metadata other than the title and author; the rule's own spelling of the value it matched
# (RULE_SIDE) differs from the event's, so neither may appear.

REPO = Path(__file__).resolve().parents[1]
RULE_SIDE = "cOnFiG sEt DiR"          # the event says "CONFIG SET dir"
SRC_IP = "198.51.100.34"
STAGE_NOW = LATER - datetime.timedelta(hours=23)
SEED = "c" * 64
UPLOAD = b"#!/bin/sh\n# example-dropper-v1\necho hello\n"


@dataclasses.dataclass
class Scenario:
    kind: str                        # sigma, yara, stix or suricata
    source_id: str
    files: dict                      # rule file name -> bytes, for the source's folder
    titles: list                     # what each matched rule is titled
    rule_ids: list
    events: list
    later_events: list               # appended before the second stage run
    captures: list = dataclasses.field(default_factory=list)
    eve: list = dataclasses.field(default_factory=list)


def _redis_events() -> tuple[list, list]:
    first = [trap_event("redis", "auth_attempt", SRC_IP, "r1", minutes=0,
                        username="default", password="redis", success=True),
             trap_event("redis", "command", SRC_IP, "r1", minutes=0.1,
                        data={"input": "CONFIG SET dir /root/.ssh", "high_signal": True,
                              "signal": "redis_takeover"})]
    later = [trap_event("redis", "command", SRC_IP, "r1", minutes=0.2,
                        data={"input": "CONFIG SET dir /var/spool/cron"})]
    return first, later


def _sigma_scenario(marker: str, shown: str) -> Scenario:
    import yaml

    rid, cid = str(uuid.uuid4()), str(uuid.uuid4())
    titles = ["Redis dump directory changed" + shown, "Redis dump directory changed twice" + shown]
    docs = {
        "event.yml": {
            "title": titles[0], "id": rid, "name": "redis-" + marker, "status": "experimental",
            "description": "Watches " + marker, "references": ["https://example.com/" + marker],
            "author": "Example Author" + shown, "date": "2026-01-01",
            "tags": ["attack.persistence", "attack.t1505"], "falsepositives": [marker],
            "level": "high", "logsource": {"product": "redis"},
            "detection": {"keywords": [RULE_SIDE], "filter": {"command|contains": marker},
                          "condition": "keywords and not filter"}},
        "correlation.yml": {
            "title": titles[1], "id": cid, "name": "corr-" + marker, "level": "high",
            "description": "Counts " + marker, "author": "Example Author" + shown,
            "correlation": {"type": "value_count", "rules": ["redis-" + marker],
                            "group-by": ["session"], "timespan": "1h", "generate": True,
                            "condition": {"gte": 2, "field": "command"}}},
        "refused.yml": {"title": "Refused " + marker, "id": str(uuid.uuid4()),
                        "logsource": {"product": "winnie"},
                        "detection": {"sel": {"command|re": f"({marker})\\1"},
                                      "condition": "sel"}},
        "not-here.yml": {"title": "Not here " + marker, "id": str(uuid.uuid4()),
                         "logsource": {"category": "file_event", "product": "linux"},
                         "detection": {"sel": {"TargetFilename": marker}, "condition": "sel"}},
    }
    first, later = _redis_events()
    return Scenario("sigma", "marker-sigma",
                    {n: yaml.safe_dump(d, sort_keys=False).encode() for n, d in docs.items()},
                    titles, [rid, cid], first, later)


def _yara_scenario(marker: str, shown: str) -> Scenario:
    titles = ["Redis dump directory changed" + shown, "Example dropper upload" + shown]

    def one(name, title, string, level):
        return (f"rule {name} {{\n  meta:\n    title = \"{title}\"\n"
                f"    author = \"Example Author{shown}\"\n    reference = \"{marker}\"\n"
                f"    severity = \"{level}\"\n    mitre_attack = \"T1505\"\n"
                f"  strings:\n    $a = \"{string}\" nocase\n    $m = \"{marker}\"\n"
                f"  condition:\n    $a or $m\n}}\n")

    text = one("Marked_Command", titles[0], RULE_SIDE, "high") + \
        one("Marked_Upload", titles[1], "eXaMpLe-DrOpPeR", "medium")
    broken = f"rule Broken {{ strings: $x = \"{marker}\" condition: $y }}\n"
    first, later = _redis_events()
    sha = hashlib.sha256(UPLOAD).hexdigest()
    upload = [trap_event("ftp", "auth_attempt", SRC_IP, "ftp-1", minutes=0.1,
                         username="anonymous", password="x", success=True),
              trap_event("ftp", "command", SRC_IP, "ftp-1", minutes=0.15, dst_port=21,
                         data={"cmd": "STOR", "path": "/up/x.bin", "filename": "x.bin",
                               "size": len(UPLOAD), "stored": True, "sha256": sha,
                               "high_signal": True, "signal": "ftp_upload"})]
    return Scenario("yara", "marker-yara", {"marked.yar": text.encode(),
                                            "broken.yar": broken.encode()},
                    titles, ["Marked_Command", "Marked_Upload"], first + upload, later,
                    captures=[UPLOAD])


def _stix_scenario(marker: str, shown: str) -> Scenario:
    titles = ["Redis dump directory changed" + shown, "Redis dump then cron" + shown]
    author = "identity--" + str(uuid.UUID(int=99))

    def ind(n, name, pattern, **kw):
        return {"type": "indicator", "spec_version": "2.1",
                "id": f"indicator--{uuid.UUID(int=n)}", "created": "2026-01-01T00:00:00Z",
                "modified": "2026-01-01T00:00:00Z", "name": name, "pattern_type": "stix",
                "pattern": pattern, "valid_from": "2026-01-01T00:00:00Z", "confidence": 90,
                "description": "Watches " + marker, "created_by_ref": author,
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1505"},
                                        {"source_name": "notes",
                                         "url": "https://example.com/" + marker}], **kw}

    objects = [
        {"type": "identity", "spec_version": "2.1", "id": author, "name": "Example Author" + shown,
         "created": "2026-01-01T00:00:00Z", "modified": "2026-01-01T00:00:00Z"},
        ind(1, titles[0], f"[process:command_line MATCHES '(?i)^{RULE_SIDE}' AND "
                          f"process:command_line NOT LIKE '%{marker}%']"),
        ind(2, titles[1], f"([process:command_line MATCHES '(?i)^{RULE_SIDE} /root'] FOLLOWEDBY "
                          f"[process:command_line MATCHES 'spool' AND "
                          f"process:command_line != '{marker}']) WITHIN 600 SECONDS"),
        # A simple indicator goes to the feed store; its value is the one documented exception.
        ind(3, "Known address" + shown, f"[ipv4-addr:value = '{SRC_IP}']"),
        ind(4, "Refused " + marker, f"[process:command_line MATCHES '({marker})\\\\1']"),
        ind(5, "Not here " + marker, f"[email-addr:value = '{marker}']"),
    ]
    bundle = {"type": "bundle", "id": "bundle--" + str(uuid.UUID(int=9)), "objects": objects}
    first, later = _redis_events()
    return Scenario("stix", "marker-stix", {"bundle.json": json.dumps(bundle).encode()}, titles,
                    [f"indicator--{uuid.UUID(int=1)}", f"indicator--{uuid.UUID(int=2)}"],
                    first, later)


def _suricata_scenario(marker: str, shown: str) -> Scenario:
    title = "ET POLICY Example signature" + shown
    when = (LATER - datetime.timedelta(days=1, minutes=-0.05)).strftime("%Y-%m-%dT%H:%M:%S.%f")
    eve = {"timestamp": when + "+0000", "event_type": "alert", "src_ip": SRC_IP,
           "src_port": 40000, "dest_ip": "192.0.2.10", "dest_port": 6379, "proto": "TCP",
           "app_proto": "redis", "payload_printable": marker, "http": {"url": "/" + marker},
           "alert": {"gid": 1, "signature_id": 2000001, "rev": 1, "signature": title,
                     "severity": 1, "category": "Category " + marker,
                     "rule": f'alert tcp any any -> any any (msg:"{marker}"; sid:2000001;)',
                     "metadata": {"mitre_technique_id": ["T1046"], "note": [marker]}}}
    first, later = _redis_events()
    return Scenario("suricata", "suricata", {}, [title], ["1:2000001"], first, later, eve=[eve])


SCENARIOS = {"sigma": _sigma_scenario, "yara": _yara_scenario, "stix": _stix_scenario,
             "suricata": _suricata_scenario}


def _operator_text(scen: Scenario, folder: Path, show_titles: bool) -> str:
    return (f'[[custom]]\nid = "{scen.source_id}"\nname = "Marker rules"\nformat = "folder"\n'
            f'kind = "{scen.kind}"\npath = "{folder}"\ninterval_minutes = 60\n'
            f'needs_key = false\nexpires_hours = 2160\nenabled = true\n'
            + ("" if show_titles else "show_titles = false\n"))


def _playbook(scen: Scenario) -> str:
    return (f'name = "marker_rules"\n[when]\nrule_sources = ["{scen.source_id}"]\n'
            '[[steps]]\naction = "tarpit"\ndelay_ms = 1500\n'
            '[[steps]]\naction = "notify"\nconnectors = ["webhook", "siem_http", "email"]\n'
            'include = ["hashes", "urls", "credentials", "tags"]\n'
            '[[steps]]\naction = "enrich"\n'
            '[[steps]]\naction = "export_blocklist"\n[steps.only_if]\n'
            'signals = ["redis_takeover"]\n'
            '[[steps]]\naction = "open_ticket"\n[steps.only_if]\nsignals = ["redis_takeover"]\n'
            '[[steps]]\naction = "block_webhook"\n[steps.only_if]\n'
            'signals = ["redis_takeover"]\n')


def _connectors(state: Path):
    from test_connectors import FakeSMTP, FakeTransport, make_config, public_resolver

    from agents.connectors import Connectors

    url = "https://hooks.example.com/x"
    cfg = make_config({
        "connector.webhook": {"enabled": "true", "url": url},
        "connector.siem_http": {"enabled": "true", "url": url},
        "connector.ticket": {"enabled": "true", "url": url},
        "connector.block_webhook": {"enabled": "true", "url": url},
        "connector.enrich": {"enabled": "true", "url": "https://hooks.example.com/ip/{ip}"},
        "connector.email": {"enabled": "true", "host": "smtp.example.com", "port": "587",
                            "from": "winnie@example.com", "to": "soc@example.com"}})
    transport = FakeTransport()
    FakeSMTP.instances.clear()
    conn = Connectors(cfg, state, transport=transport, smtp_factory=FakeSMTP,
                      resolver=public_resolver)
    assert conn.errors == []
    return conn, transport, FakeSMTP


def _console_answers(api, record, day: str, source_gone: bool = False) -> list:
    """Every GET route of the console, each pattern filled with this record, its connection,
    the digest's day and a draft detection."""
    from agents.ui.api import NOT_FOUND

    fill = {"records/([^/]+)": f"records/{record.id}",
            "records/([^/]+)/transcript": f"records/{record.id}/transcript",
            "records/([^/]+)/replies": f"records/{record.id}/replies",
            "activity/session/([^/]+)": "activity/session/r1",
            "digests/([^/]+)": f"digests/{day}",
            "detections/([^/]+)/([^/]+)": f"detections/pending/{ui_fixture.DETECTION_PENDING}"}
    source = next(m.source_id for m in record.rule_matches if m.source_id)
    extra = {"records": [{}, {"per": "200"}],
             "rules": [{}, {"days": "30"}],
             "rules/covered": [{"source": source, "min_records": "1", "days": "30"}]}
    out = []
    for pattern, _handler in api._routes:
        path = fill.get(pattern.pattern, pattern.pattern)
        assert "(" not in path, f"a console route with no filled value: {pattern.pattern}"
        for query in extra.get(path, [{}]):
            code, body = api.get("/api/" + path, query)
            # A removed source is refused by the bulk preview; its answer is checked too.
            ok = (400,) if path == "rules/covered" and source_gone else (200, NOT_FOUND[0])
            assert code in ok, (path, code)
            out.append(body)
    return out


SHIPPED_BEHAVIOUR = "cross-service-chain"


def _shipped():
    from agents.behaviours import load_rules
    from agents.indicators import load_indicators
    return load_indicators(), load_rules(), {"indicators": True, "behaviours": True}


def _with_shipped_match(reports: Path, record):
    """The record again with a shipped behaviour rule's match beside its fetched ones, so the
    Rules screen lists the fetched rules under "Also covered by"."""
    from agents.behaviours import BehaviourMatch
    from agents.triage import write_record

    write_record(record.model_copy(update={"behaviours": [
        *record.behaviours,
        BehaviourMatch(id=SHIPPED_BEHAVIOUR, label="chain", confidence="low", count=1)]}),
        reports)
    (again,) = [r for r in load_records(reports) if r.id == record.id]
    return again


def _covered_by(outputs: list) -> list:
    """What the Rules screen answers listed under "Also covered by" for the shipped rule."""
    found = [c for body in outputs if isinstance(body, dict) and "sections" in body
             for r in body.get("rules", [])
             if (r.get("kind"), r.get("id")) == ("behaviour", SHIPPED_BEHAVIOUR)
             for c in r.get("covered_by", [])]
    assert found, "the Rules screen listed nothing as covering the shipped rule"
    return found


def _everything(tmp_path, scen: Scenario, *, show_titles: bool = True,
                keep: Optional[dict] = None, decide: bool = True) -> tuple[list, list]:
    """Run everything once over ``scen``; (outputs as JSON-like values, files written).
    ``keep`` is given the tree, the feed settings and the connectors; without ``decide``
    the queued actions are left pending (and nothing is tracked to export)."""
    from test_agents_ship import FakeS3
    from test_agents_ship import _settings as ship_settings
    from test_otx import Fake as OtxFake
    from test_otx import resolver as otx_resolver

    from agents import feeds, matchloop, otx, ruletitles, ship, stix, suricata, tracked
    from agents.addresses import public_for_tests
    from agents.detect import run_detect
    from agents.playbooks import load_playbooks
    from agents.respond import TRACKED_FILE, RespondSettings, approve, list_queue, run_respond
    from agents.ui.api import Api

    tree =ui_fixture.build_tree(tmp_path / "tree")
    state, reports, det = tree.state, tree.reports, tree.detections
    sources = tmp_path / "rule-sources"
    folder = sources / scen.source_id
    folder.mkdir(parents=True)
    for name, data in scen.files.items():
        (folder / name).write_bytes(data)
    fs = feeds.FeedsSettings(catalog=REPO / "detections" / "feeds" / "catalog.toml",
                             store=state / "feeds.sqlite", operator_file=state / "feeds.toml",
                             enabled=True, rules=state / "rules", rules_dir=sources)
    if keep is not None:
        keep.update(tree=tree, fs=fs, folder=folder)
    outputs: list = []
    if scen.kind != "suricata":
        fs.operator_file.write_text(_operator_text(scen, folder, show_titles), encoding="utf-8")
        fetched = feeds.run_fetch(fs, state, now=STAGE_NOW)
        assert fetched["feeds"][scen.source_id]["status"] == "read", fetched
        outputs.append(fetched)
    q = tmp_path / "quarantine"
    q.mkdir()
    for data in scen.captures:
        from test_yaramatch import put_capture

        put_capture(q, data, src=SRC_IP, stored="2026-11-01T12:00:09Z")
    alerts = None
    if scen.eve:
        eve = tmp_path / "eve.json"
        eve.write_text("".join(json.dumps(e) + "\n" for e in scen.eve), encoding="utf-8")
        alerts = suricata.SuricataSettings(enabled=True, eve_file=eve, sensor_networks=(
            ipaddress.ip_network("192.0.2.10"),), **({} if show_titles else
                                                      {"show_titles": False}))
    settings = RulesSettings(enabled=True, feeds=fs, quarantine_dir=q, suricata=alerts)
    titles = settings.titles()        # as the CLI passes it (ruletitles.from_config)
    assert titles.active is not show_titles
    log = write_log(tmp_path / "events.jsonl", scen.events)
    books = tmp_path / "playbooks"
    books.mkdir()
    (books / "marker_rules.toml").write_text(_playbook(scen), encoding="utf-8")
    pbs, errors = load_playbooks(books)
    assert errors == []

    # The match loop's turn, then the hourly stage over a later line.
    loop = matchloop.MatchLoop(settings, matchloop.LoopSettings(), state, log,
                               source_state_file=tree.source_state, reports_dir=reports,
                               playbooks_dir=books, respond_settings=RespondSettings(),
                               seed=SEED, now=lambda: STAGE_NOW)
    loop.turn()
    outputs += [loop.hb, matchloop.read_heartbeat(state, STAGE_NOW), matchloop.read_notes(state)]
    with open(log, "a", encoding="utf-8") as f:
        f.writelines(json.dumps(e) + "\n" for e in scen.later_events)
    outputs.append(rulematch.run(settings, state, log, now=STAGE_NOW))
    status = rulematch.status(settings, state, log, now=STAGE_NOW)
    outputs += [status, rulematch.status_text(status)]
    outputs.append(feeds.status(fs, now=STAGE_NOW))
    outputs.append(feeds.command(fs, "status", None, state)["text"])

    # Triage, with a model whose prompts are kept, and the digest.
    from agent_fakes import GOOD_TRIAGE, FakeJsonLLM

    llm = FakeJsonLLM(*[GOOD_TRIAGE] * 20)
    outputs.append(run_triage(log, reports, llm, now=LATER, state_dir=state,
                              rule_matches=MatchReader(rulematch.store_path(state),
                                                       titles=titles),
                              feeds=feeds.matcher(fs)))
    outputs.append([list(c[:2]) for c in llm.calls])
    day = LATER.date().isoformat()
    outputs.append(digest(reports, day=day, dry_run=True, titles=titles))
    digest(reports, day=day, titles=titles)

    # The response engine with every connector, and each queued action approved.
    conn, transport, smtp = _connectors(state)
    if keep is not None:
        keep.update(conn=conn, transport=transport, smtp=smtp, playbooks=pbs)
    outputs.append(run_respond(reports, state, det, tree.source_state, connectors=conn,
                               playbooks=pbs, seed=SEED, now=LATER, queue_enforce=True,
                               titles=titles))
    queue = [ruletitles.hide_approval(a, titles) for a in list_queue(state, now=LATER)]
    mine = [i for i in queue if i["playbook"] == "marker_rules"]
    assert mine, queue
    outputs.append(queue)
    for item in mine if decide else []:
        outputs.append(approve(item["id"], state, reports, det, connectors=conn, by="owner",
                               now=LATER + datetime.timedelta(minutes=5),
                               blocklist_format="plain", track_before_enforce=True))
    outputs.append([ruletitles.hide_approval(a, titles) for a in list_queue(state, now=LATER)])

    # Exports and exchanges.
    records = load_records(reports)
    outputs.append(stix.run_export(stix.StixSettings(enabled=True), records, reports, state, [],
                                   now=LATER))
    candidates = tmp_path / "otx" / otx.CANDIDATES_FILE
    outputs.append(otx.write_candidates(otx.OtxSettings(enabled=True), records, [], candidates,
                                        now=LATER))
    otx_fake = OtxFake()
    os.environ["WINNIE_OTX_KEY"] = "k" * 64
    try:
        with public_for_tests("198.51.100.0/24", "203.0.113.0/24"):
            outputs.append(otx.run_submit(otx.OtxSettings(enabled=True, dry_run=False,
                                                          secret_env="WINNIE_OTX_KEY"),
                                          candidates, state, [], transport=otx_fake,
                                          resolver=otx_resolver, now=LATER))
    finally:
        del os.environ["WINNIE_OTX_KEY"]
    s3 = FakeS3()
    outputs.append(ship.run_ship(ship_settings(), str(log), state, seed=SEED, sensor="sensor-a",
                                 client_factory=lambda _s: s3, now=LATER))
    tracked_s3 = FakeS3()
    from test_connectors import make_config

    exp = tracked.ExportSettings.from_config(make_config({"connector.tracked_export": {
        "enabled": "true", "kind": "s3", "bucket": "example-tracked", "key": "tracked.json"}}))
    if decide:
        outputs.append(tracked.run_export(exp, reports / "blocklist" / TRACKED_FILE,
                                          state, client_factory=lambda _s: tracked_s3,
                                          now=LATER))
    outputs.append(run_detect(reports, det, None, now=LATER))

    # Everything that left the host.
    mail = [m.as_string() for inst in smtp.instances for m, *_ in inst.messages]
    assert transport.calls and mail and s3.puts, "nothing was sent"
    outputs += [transport.calls, mail, otx_fake.calls, s3.puts + tracked_s3.puts]

    # The console: every GET route, rule titles where they show.
    api = Api(tree.api_paths(), cache_seconds=0, feed_settings=fs, now=lambda: LATER,
              suricata_show_titles=alerts.show_titles if alerts else True,
              suricata_on=bool(alerts and alerts.enabled), rules_on=True,
              shipped_rules=_shipped)
    (record,) = [r for r in load_records(reports)
                 if r.rule_matches and r.protocol == "redis"]
    record = _with_shipped_match(reports, record)
    outputs += _console_answers(api, record, day)
    covered = _covered_by(outputs)                                  # not vacuous
    assert {c["rule_id"] for c in covered} & set(scen.rule_ids)
    previews = [b for b in outputs if isinstance(b, dict) and "preview_hash" in b]
    assert [r["id"] for b in previews for r in b["rules"]] == [SHIPPED_BEHAVIOUR]
    files = [p for p in _every_file(state, tree.root, tmp_path / "otx", q)
             if (state / "rules") not in p.parents]
    return outputs, files


def _check_nowhere(secret: str, outputs: list, files: list, caplog, capfd) -> None:
    text = json.dumps(outputs, default=str)
    assert secret not in text
    for p in files:
        assert secret.encode() not in p.read_bytes(), p
    assert secret not in caplog.text
    out, err = capfd.readouterr()
    assert secret not in out + err


@pytest.mark.parametrize("kind", sorted(SCENARIOS))
def test_a_marker_in_any_rule_reaches_no_output(tmp_path, caplog, capfd, kind, public_test_net):
    caplog.set_level(logging.DEBUG)
    scen = SCENARIOS[kind](MARKER, "")
    outputs, files = _everything(tmp_path, scen)
    text = json.dumps(outputs, default=str)
    for title in scen.titles:                                      # not vacuous
        assert title in text, title
    assert {c["title"] for c in _covered_by(outputs)} & set(scen.titles)
    (record,) = [r for r in load_records(tmp_path / "tree" / "reports")
                 if r.rule_matches and r.protocol == "redis"]
    assert set(scen.rule_ids) & {m.rule_id for m in record.rule_matches}
    for secret in (MARKER, RULE_SIDE):
        _check_nowhere(secret, outputs, files, caplog, capfd)


TITLE_MARK = "WINNIE-TITLE-" + uuid.uuid4().hex


@pytest.mark.parametrize("kind", sorted(SCENARIOS))
def test_with_show_titles_off_a_marker_in_a_title_reaches_no_output(
        tmp_path, caplog, capfd, kind, public_test_net):
    caplog.set_level(logging.DEBUG)
    scen = SCENARIOS[kind](MARKER, " " + TITLE_MARK)
    outputs, files = _everything(tmp_path, scen, show_titles=False)
    (record,) = [r for r in load_records(tmp_path / "tree" / "reports")
                 if r.rule_matches and r.protocol == "redis"]
    shown = {m.rule_id for m in record.rule_matches}
    assert set(scen.rule_ids) & shown                               # not vacuous
    assert all(m.title == m.rule_id and m.author == "" for m in record.rule_matches)
    assert all(c["title"] == c["rule_id"] and c["author"] == "" for c in _covered_by(outputs))
    text = json.dumps(outputs, default=str)
    for rid in set(scen.rule_ids) & shown:
        assert rid in text, rid
    for secret in (TITLE_MARK, MARKER, RULE_SIDE):
        _check_nowhere(secret, outputs, files, caplog, capfd)


REMOVAL_CASES = {
    "hidden": (sorted(SCENARIOS)[:1], True),                    # stored shown, then hidden
    "hidden_then_removed": (["sigma", "stix", "yara"], True),   # ... then the source removed
    "removed_after_matching_hidden": (["sigma", "stix", "yara"], False),
}


@pytest.mark.parametrize("case,kind", [(c, k) for c, (kinds, _) in REMOVAL_CASES.items()
                                       for k in kinds])
def test_records_written_before_titles_were_hidden_follow_the_switch(
        tmp_path, caplog, capfd, public_test_net, case, kind):
    """Titles stored while shown are hidden by every reader once the source hides them, and
    stay hidden after the source is removed from the console; a source hidden from the
    start and then removed shows no title either."""
    from agents import ruletitles
    from agents.respond import list_queue
    from agents.ui.api import Api

    from agents.respond import approve, reject

    scen = SCENARIOS[kind](MARKER, " " + TITLE_MARK)
    shown_first = REMOVAL_CASES[case][1]
    keep: dict = {}
    _everything(tmp_path, scen, keep=keep, decide=False, show_titles=shown_first)
    tree, fs, conn = keep["tree"], keep["fs"], keep["conn"]
    reports, state = tree.reports, tree.state
    pending = [a for a in list_queue(state, now=LATER) if a["playbook"] == "marker_rules"]
    assert len(pending) >= 3
    if shown_first:                                                 # not vacuous
        assert TITLE_MARK in json.dumps([r.model_dump() for r in load_records(reports)])
        assert TITLE_MARK in json.dumps(pending)
    sent_before = len(keep["transport"].calls)
    mail_before = sum(len(i.messages) for i in keep["smtp"].instances)

    api = Api(tree.api_paths(), cache_seconds=0, feed_settings=fs, connectors=lambda: conn,
              now=lambda: LATER, rules_on=True, shipped_rules=_shipped)
    if case == "hidden":
        fs.operator_file.write_text(_operator_text(scen, keep["folder"], False),
                                    encoding="utf-8")
    else:
        if shown_first:
            assert api.post("/api/feeds/titles", {"id": scen.source_id,
                                                  "show_titles": False})[0] == 200
        assert api.post("/api/feeds/remove", {"id": scen.source_id})[0] == 200
        assert feeds.load_operator(fs.operator_file).custom == ()      # the source is gone
    answers_before = set((reports / "response").iterdir())
    titles = ruletitles.policy(fs)
    assert titles.hides(scen.source_id)
    (record,) = [r for r in load_records(reports) if r.rule_matches and r.protocol == "redis"]
    outputs: list = _console_answers(api, record, LATER.date().isoformat(),
                                     source_gone=case != "hidden")
    assert all(c["title"] == c["rule_id"] for c in _covered_by(outputs))
    later = LATER + datetime.timedelta(minutes=5)
    # Decided after the switch: from the console, and as the CLI does.
    card = next(c for c in api.get("/api/queue", {})[1]["items"]
                if c["id"] == pending[0]["id"])
    outputs.append(api.post(f"/api/queue/{card['id']}/reject",
                            {"view_hash": card["view_hash"]}))
    outputs.append(approve(pending[1]["id"], state, reports, tree.detections, connectors=conn,
                           by="owner", now=later, titles=titles))
    outputs.append(reject(pending[2]["id"], state, by="owner", now=later, reports_dir=reports,
                          titles=titles))
    outputs += [
        digest(reports, day=LATER.date().isoformat(), dry_run=True, titles=titles),
        MatchReader(rulematch.store_path(state), titles=titles).after_seq(0, 1000),
        [ruletitles.hide_approval(a, titles)
         for a in list_queue(state, now=LATER, include_closed=True)],
        keep["transport"].calls[sent_before:],
        [m.as_string() for i in keep["smtp"].instances for m, *_ in i.messages][mail_before:],
        [p.read_text() for p in set((reports / "response").iterdir()) - answers_before]]
    assert outputs[-1], "no decision was recorded"
    text = json.dumps(outputs, default=str)
    assert set(scen.rule_ids) & set(_strings(outputs))              # not vacuous
    assert TITLE_MARK not in text


def _strings(obj) -> list:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in _strings(v)]
    if isinstance(obj, (list, tuple)):
        return [s for v in obj for s in _strings(v)]
    return []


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
