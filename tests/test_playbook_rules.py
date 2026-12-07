"""Playbook triggers on rule matches (``agents.playbooks`` rule conditions) and the evidence an
approval request carries. Synthetic rules and records, documentation addresses only."""

from __future__ import annotations

import json
import uuid

import pytest
from pydantic import ValidationError
from test_respond import NOW, SEED, FakeConnectors, pb, rec, run, write

from agents import source_state as ss
from agents.playbooks import (
    Conditions,
    Playbook,
    load_playbook,
    load_playbooks,
    loop_decidable,
    matches,
    rule_match_meets,
    scope_and_rules_met,
)
from agents.respond import list_queue, rule_evidence
from agents.triage import FeedMatchInfo, RuleMatchInfo

pytestmark = pytest.mark.usefixtures("public_test_net")

RID = str(uuid.uuid5(uuid.NAMESPACE_URL, "winnie-test-rule-a"))
RID2 = str(uuid.uuid5(uuid.NAMESPACE_URL, "winnie-test-rule-b"))


def info(rule_id=RID, source_id="ops-sigma", level="high", kind="event",
         techniques=("T1059.004",), title="Shell download and run", author="Example Author",
         count=1) -> RuleMatchInfo:
    if kind == "incomplete":
        from agents import sigmamatch

        return RuleMatchInfo(source_id="", rule_id="", format="sigma", kind="incomplete",
                             title=sigmamatch.INCOMPLETE_TITLE)
    return RuleMatchInfo(source_id=source_id, rule_id=rule_id, format="sigma", kind=kind,
                         title=title, author=author, level=level,
                         techniques=list(techniques), count=count)


def with_matches(*matches, **kw):
    return rec(**kw).model_copy(update={"rule_matches": list(matches)})


def met(when: dict, *matches, **kw) -> bool:
    return matches_(Conditions.model_validate(when), with_matches(*matches, **kw))


def matches_(cond, record):
    return matches(cond, record, {})


# ---- each trigger field ----------------------------------------------------------------------

@pytest.mark.parametrize("when,good,bad", [
    ({"rule_ids": [RID]}, info(), info(rule_id=RID2)),
    ({"rule_sources": ["ops-sigma"]}, info(), info(source_id="other")),
    ({"rule_level_at_least": "medium"}, info(level="medium"), info(level="low")),
    ({"rule_level_at_least": "critical"}, info(level="critical"), info(level="high")),
    ({"rule_level_at_least": "informational"}, info(level="informational"), info(level="")),
    ({"rule_techniques": ["T1059"]}, info(techniques=["T1059.004"]),
     info(techniques=["T1105"])),
    ({"rule_techniques": ["T1059.004"]}, info(techniques=["T1059.004"]),
     info(techniques=["T1059"])),
    ({"rule_techniques": ["T1059"]}, info(techniques=["T1059"]),
     info(techniques=["T1105.059"])),
    ({"rule_kinds": ["correlation"]}, info(kind="correlation"), info(kind="event")),
    ({"rule_kinds": ["event"]}, info(kind="event"), info(kind="correlation")),
])
def test_each_rule_condition(when, good, bad):
    assert met(when, good)
    assert not met(when, bad)
    assert not met(when)                                     # no match at all


def test_all_rule_conditions_must_be_met_by_one_match():
    when = {"rule_sources": ["ops-sigma"], "rule_level_at_least": "high",
            "rule_techniques": ["T1059"]}
    assert met(when, info())
    # Each condition is met by some match, but by no single one.
    assert not met(when, info(level="low"), info(source_id="other"),
                   info(techniques=["T1105"]))
    assert met(when, info(level="low"), info())
    assert met({"rule_ids": [RID, RID2]}, info(rule_id=RID2))


def test_rule_conditions_combine_with_the_other_conditions():
    when = {"rule_level_at_least": "high", "judgement_at_least": "MALICIOUS",
            "protocols": ["redis"]}
    assert met(when, info())
    assert not met(when, info(), judgement="SUSPICIOUS")
    assert not met(when, info(), protocol="ssh")
    assert not met(when, info(level="medium"))
    # A playbook without rule conditions does not look at rule matches.
    assert met({"signals": ["redis_takeover"]})
    assert met({"signals": ["redis_takeover"]}, info(kind="incomplete"))


def test_an_incomplete_match_never_triggers():
    incomplete = info(kind="incomplete")
    for when in ({"rule_level_at_least": "informational"}, {"rule_kinds": ["event"]},
                 {"rule_kinds": ["event", "correlation"]}):
        assert not met(when, incomplete)
        assert not rule_match_meets(Conditions.model_validate(when), incomplete)
    # Not through a stored match dict either, nor any kind it does not know.
    cond = Conditions.model_validate({"rule_level_at_least": "informational"})
    assert not rule_match_meets(cond, {"kind": "incomplete", "level": "critical"})
    assert not rule_match_meets(cond, {"kind": "weird", "level": "critical"})
    assert rule_match_meets(cond, {"kind": "event", "level": "low", "source_id": "s",
                                   "rule_id": RID, "techniques": []})


def test_feed_matches_never_trigger_a_playbook():
    """List-feed matches are display only: no condition reads them, and a record that has
    them answers every playbook as the same record without them."""
    assert not any(name.startswith("feed") for name in Conditions.model_fields)
    with pytest.raises(ValidationError):
        Conditions.model_validate({"feed_ids": ["spamhaus-drop"]})
    feed = FeedMatchInfo(feed_id="example-list", feed_name="Example list", kind="address",
                         value="198.51.100.0/24")
    shipped, errors = load_playbooks()
    assert errors == []
    rule_pb = pb("rule_pb", when={"rule_level_at_least": "informational"})
    plain = rec()
    fed = plain.model_copy(update={"feed_matches": [feed]})
    for p in shipped + [rule_pb]:
        assert matches_(p.when, plain) == matches_(p.when, fed), p.name
    assert not matches_(rule_pb.when, fed)


# ---- validation ------------------------------------------------------------------------------

@pytest.mark.parametrize("when,why", [
    ({"rule_ids": ["not-a-uuid"]}, "lower-case UUID"),
    ({"rule_ids": [RID.upper()]}, "lower-case UUID"),
    ({"rule_sources": ["Bad Source"]}, "bad rule source id"),
    ({"rule_level_at_least": "severe"}, "rule_level_at_least"),
    ({"rule_level_at_least": "High"}, "rule_level_at_least"),
    ({"rule_techniques": ["t1059"]}, "ATT&CK technique"),
    ({"rule_techniques": ["T1059.4"]}, "ATT&CK technique"),
    ({"rule_kinds": ["incomplete"]}, "rule_kinds"),
    ({"rule_kinds": ["event", "correlation", "event"]}, "rule_kinds"),
    ({"rule_ids": [str(uuid.uuid4()) for _ in range(51)]}, "rule_ids"),
    ({"rule_match": True}, "rule_match"),
])
def test_bad_rule_conditions_are_refused(when, why):
    with pytest.raises(ValidationError) as exc:
        Playbook.model_validate({"name": "bad_pb", "when": when,
                                 "steps": [{"action": "tarpit"}]})
    assert why in str(exc.value)


def test_rule_ids_take_a_stix_indicator_id():
    sid = f"indicator--{uuid.UUID(int=7)}"
    stix = RuleMatchInfo(source_id="ops-stix", rule_id=sid, format="stix", kind="event",
                         title="Example indicator", level="high")
    assert met({"rule_ids": [sid]}, stix)
    assert not met({"rule_ids": [sid]}, info())
    for bad in ("indicator--not-a-uuid", f"indicator--{uuid.UUID(int=7)}".upper(),
                f"malware--{uuid.UUID(int=7)}", sid + "x"):
        with pytest.raises(ValidationError, match="lower-case UUID"):
            Conditions.model_validate({"rule_ids": [bad]})
    with pytest.raises(ValidationError, match="rule_ids"):
        Conditions.model_validate({"rule_ids": [f"indicator--{uuid.uuid4()}"
                                                for _ in range(51)]})


def test_an_enforce_step_needs_more_than_a_rule_match():
    with pytest.raises(ValidationError, match="add another condition"):
        Playbook.model_validate({"name": "bad_pb",
                                 "when": {"rule_level_at_least": "critical",
                                          "protocols": ["ssh"]},
                                 "steps": [{"action": "export_blocklist"}]})
    with pytest.raises(ValidationError, match="add another condition"):
        Playbook.model_validate({"name": "bad_pb", "when": {"rule_ids": [RID]},
                                 "steps": [{"action": "open_ticket", "only_if": {
                                     "behaviours_any": ["marker-reuse"]}}]})
    ok = Playbook.model_validate({"name": "ok_pb", "when": {"rule_ids": [RID]},
                                  "steps": [{"action": "tarpit"}, {
                                      "action": "export_blocklist",
                                      "only_if": {"judgement_at_least": "MALICIOUS"}}]})
    assert ok.when.rule_trigger() == {"rule_ids"}


def test_validate_reports_a_bad_rule_trigger_file(tmp_path):
    (tmp_path / "good_rules.toml").write_text(
        'name = "good_rules"\n[when]\nrule_techniques = ["T1110"]\n'
        '[[steps]]\naction = "tarpit"\n')
    (tmp_path / "bad_rules.toml").write_text(
        'name = "bad_rules"\n[when]\nrule_level_at_least = "urgent"\n'
        '[[steps]]\naction = "tarpit"\n')
    pbs, errors = load_playbooks(tmp_path)
    assert [p.name for p in pbs] == ["good_rules"]
    assert len(errors) == 1 and errors[0].startswith("bad_rules.toml")


def test_what_the_loop_can_decide():
    assert loop_decidable(Conditions.model_validate({"rule_ids": [RID], "protocols": ["ssh"]}))
    assert loop_decidable(None)
    assert not loop_decidable(Conditions.model_validate({"rule_ids": [RID],
                                                         "judgement_at_least": "MALICIOUS"}))
    assert not loop_decidable(Conditions.model_validate({"kinds": ["session"],
                                                         "rule_ids": [RID]}))
    cond = Conditions.model_validate({"rule_ids": [RID], "protocols": ["ssh"]})
    assert scope_and_rules_met(cond, "ssh", [info().model_dump()])
    assert not scope_and_rules_met(cond, "telnet", [info().model_dump()])
    assert not scope_and_rules_met(cond, "ssh", [info(rule_id=RID2).model_dump()])


# ---- response: evidence on the approval request ----------------------------------------------

def _rule_pb(**kw):
    return pb("rule_block", when={"rule_level_at_least": "high"},
              steps=[{"action": "tarpit", "delay_ms": 1000},
                     {"action": "export_blocklist",
                      "only_if": {"judgement_at_least": "MALICIOUS"}}], **kw)


def test_a_rule_match_selects_the_playbook_and_its_enforce_step_waits_for_approval(tmp_path):
    record = with_matches(info(level="low", rule_id=RID2), info())
    write(tmp_path / "reports", record)
    conn = FakeConnectors()
    out = run(tmp_path, [_rule_pb()], conn, queue_enforce=True)
    (r,) = out["runs"]
    steps = {s["action"]: s["status"] for s in r["steps"]}
    assert steps["tarpit"] == "applied"
    assert steps["export_blocklist"].startswith("queued for approval")
    assert r["trigger"]["rule_matches"] == [
        {"source_id": "ops-sigma", "rule_id": RID, "level": "high", "kind": "event"}]
    (item,) = list_queue(tmp_path / "state", now=NOW)
    assert item["status"] == "pending" and item["action"] == "export_blocklist"
    assert item["evidence"] == {"rule_matches": [{
        "source_id": "ops-sigma", "rule_id": RID, "title": "Shell download and run",
        "author": "Example Author", "level": "high", "techniques": ["T1059.004"],
        "kind": "event", "count": 1}]}
    assert item["params"] == {}                         # evidence is not what is acted on
    # Nothing outside the honeypot changed: no connector call, no blocklist file.
    assert conn.calls == []
    assert not (tmp_path / "reports" / "blocklist").exists()


def test_a_stix_indicator_match_selects_the_playbook(tmp_path):
    iid = f"indicator--{uuid.UUID(int=7)}"
    stix = RuleMatchInfo(source_id="intel-stix", rule_id=iid, format="stix", kind="correlation",
                         title="Download then run", level="high", techniques=["T1105"],
                         phases=["mitre-attack:execution"])
    write(tmp_path / "reports", with_matches(stix))
    playbook = pb("stix_tarpit", when={"rule_sources": ["intel-stix"],
                                       "rule_kinds": ["correlation"]},
                  steps=[{"action": "tarpit", "delay_ms": 1000}])
    out = run(tmp_path, [playbook], FakeConnectors())
    (r,) = out["runs"]
    assert [s["status"] for s in r["steps"]] == ["applied"]
    assert r["trigger"]["rule_matches"] == [
        {"source_id": "intel-stix", "rule_id": iid, "level": "high", "kind": "correlation"}]
    # A playbook names Sigma rules by id; a STIX indicator is selected by its source,
    # level, technique or kind.
    assert not met({"rule_sources": ["other-stix"]}, stix)
    assert met({"rule_techniques": ["T1105"], "rule_level_at_least": "high"}, stix)


def test_without_a_queue_the_enforce_step_stays_inert(tmp_path):
    write(tmp_path / "reports", with_matches(info()))
    out = run(tmp_path, [_rule_pb()], FakeConnectors())
    steps = {s["action"]: s["status"] for s in out["runs"][0]["steps"]}
    assert steps["export_blocklist"] == "inert: enforcement queue not enabled"
    assert list_queue(tmp_path / "state", now=NOW) == []


def test_evidence_is_cleaned_capped_and_only_from_a_rule_trigger():
    many = [info(rule_id=str(uuid.uuid4()), title=f"Rule {i} <b>x</b>") for i in range(15)]
    record = with_matches(*many)
    p = _rule_pb()
    ev = rule_evidence(p, p.steps[1], record)
    assert len(ev) == 10 and all("<" not in e["title"] for e in ev)
    plain = pb("plain_pb", steps=[{"action": "export_blocklist",
                                   "only_if": {"judgement_at_least": "MALICIOUS"}}])
    assert rule_evidence(plain, plain.steps[0], record) == []
    # A rule condition on the step's own guard narrows the evidence too.
    guarded = pb("guarded_pb", when={"rule_level_at_least": "low"}, steps=[
        {"action": "export_blocklist", "only_if": {"rule_ids": [RID2],
                                                   "judgement_at_least": "MALICIOUS"}}])
    record = with_matches(info(), info(rule_id=RID2, level="medium"))
    assert [e["rule_id"] for e in rule_evidence(guarded, guarded.steps[0], record)] == [RID2]


def test_one_daily_cap_over_the_hourly_run_and_the_match_loop(tmp_path):
    """The loop's runs count toward the hourly run's cap. A run the loop started for a
    source today was counted there and still finishes here, so its block request queues."""
    import datetime

    from agents import matchloop
    from agents.matchloop import _write

    state = tmp_path / "state"
    state.mkdir()
    loop_ip = "198.51.100.34"
    _write(state / matchloop.LEDGER_FILE, {
        "version": matchloop.LEDGER_VERSION, "checkpoint": {"seq": 1}, "day": NOW.date().isoformat(),
        "applied": {}, "counts": {"rule_cap": 1}, "by_source": {f"rule_cap|{loop_ip}": 1}})
    at = (NOW - datetime.timedelta(minutes=10)).isoformat()
    _write(state / matchloop.NOTES_FILE, {"version": matchloop.NOTES_VERSION, "notes": [
        {"at": at, "source": loop_ip, "playbook": "rule_cap", "rules": [], "steps": ["tarpit"]}]})
    write(tmp_path / "reports", *[with_matches(info(), rid=f"r{i}", ip=ip) for i, ip in
                                  enumerate((loop_ip, "198.51.100.35", "198.51.100.36"))])
    capped = pb("rule_cap", when={"rule_level_at_least": "high"}, max_runs_per_day=2,
                steps=[{"action": "tarpit", "delay_ms": 1000},
                       {"action": "export_blocklist",
                        "only_if": {"judgement_at_least": "MALICIOUS"}}])
    out = run(tmp_path, [capped], FakeConnectors(), queue_enforce=True)
    ran, skipped = out["runs"], out["skipped"]
    assert len(ran) == 2 and [r["skipped"] for r in skipped] == ["daily cap"]
    assert any(r["trigger"]["source"] == loop_ip and r.get("loop_applied_at") for r in ran)
    state_file = json.loads((state / "respond_state.json").read_text())
    assert state_file["counts"] == {"rule_cap": 1}        # the loop's run is not counted twice
    assert len(list_queue(state, now=NOW)) == 2


# ---- the shipped example ---------------------------------------------------------------------

def test_the_shipped_rule_playbook(tmp_path):
    from agents.playbooks import PLAYBOOKS_DIR

    example = load_playbook(PLAYBOOKS_DIR / "rule_match_high.toml")
    assert example.when.rule_trigger() == {"rule_level_at_least", "rule_kinds"}
    assert loop_decidable(example.when)
    # Ships off: a level is what each rule declares, so the operator turns it on after
    # naming the rule sources it trusts (the commented rule_sources line).
    assert example.enabled is False
    text = (PLAYBOOKS_DIR / "rule_match_high.toml").read_text()
    assert '# rule_sources = [' in text
    write(tmp_path / "off" / "reports", with_matches(info(level="critical")))
    assert run(tmp_path / "off", [example], FakeConnectors())["runs"] == []
    example = example.model_copy(update={"enabled": True})
    # Inert without rules: no record without rule matches selects it.
    assert not matches_(example.when, rec())
    assert not matches_(example.when, with_matches(info(level="medium")))
    assert not matches_(example.when, with_matches(info(kind="incomplete")))
    # A high match on a suspicious record: tarpit and tag, no block request.
    write(tmp_path / "a" / "reports", with_matches(info(), judgement="SUSPICIOUS"))
    out = run(tmp_path / "a", [example], FakeConnectors(), queue_enforce=True)
    steps = {s["action"]: s["status"] for s in out["runs"][0]["steps"]}
    assert steps == {"tarpit": "applied", "tag_source": "applied",
                     "export_blocklist": "skipped: condition"}
    entry = ss.load(tmp_path / "a" / "source_state.json").entries["198.51.100.34"]
    assert entry.tarpit_ms == 2000 and "rule_match" in entry.tags
    assert list_queue(tmp_path / "a" / "state", now=NOW) == []
    # Judged malicious: the block waits for a person, naming the rule and its author.
    write(tmp_path / "b" / "reports", with_matches(info(level="critical")))
    run(tmp_path / "b", [example], FakeConnectors(), queue_enforce=True, seed=SEED)
    (item,) = list_queue(tmp_path / "b" / "state", now=NOW)
    assert item["playbook"] == "rule_match_high" and item["status"] == "pending"
    (m,) = item["evidence"]["rule_matches"]
    assert (m["title"], m["author"], m["level"]) == ("Shell download and run",
                                                     "Example Author", "critical")


def test_the_console_serves_the_evidence(tmp_path):
    from agents.ui.api import project_approval, scrub

    raw = {"id": "a-000000000000", "status": "pending", "action": "export_blocklist",
           "evidence": {"rule_matches": [{"title": "Shell download and run",
                                          "author": "Example Author", "level": "high",
                                          "techniques": ["T1059.004"], "rule_id": RID,
                                          "source_id": "ops-sigma", "kind": "event",
                                          "count": 2}]}}
    served = scrub(project_approval(raw))
    assert served["evidence"] == raw["evidence"]
    assert json.loads(json.dumps(served))["evidence"]["rule_matches"][0]["author"] == \
        "Example Author"
