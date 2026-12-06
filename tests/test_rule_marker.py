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
