"""The console's Rules screen: the shipped rules with their switches and recent counts,
"Also covered by", and the bulk "turn off what a rule source covers" action."""

from __future__ import annotations

import datetime
import json
import stat

import pytest
from console_lab import lab_feed_settings
from test_ui_api_feeds_screen import OPERATOR, audit, serve, snapshot  # noqa: F401
from ui_fixture import _record, build_tree

from agents import rulechoices, triage
from agents.behaviours import BehaviourMatch, load_rules
from agents.indicators import IndicatorMatch, IndicatorSet, load_indicators
from agents.triage import RuleMatchInfo
from agents.ui import rulescreen
from agents.ui.api import Api

NOW = datetime.datetime(2026, 11, 20, 12, 0, tzinfo=datetime.timezone.utc)
SQLMAP = "scanner-ua-sqlmap"
SIPV = "sip-ua-sipvicious"
CHAIN = "cross-service-chain"
RULE_A = "5b2f1c1e-0d6a-4c39-9a70-1f2e3d4c5b6a"          # synthetic Sigma rule ids
RULE_B = "7c3e2d2f-1e7b-4d4a-8b81-2a3f4e5d6c7b"
TITLE_A = "Example scanner rule"


@pytest.fixture
def tree(tmp_path):
    return build_tree(tmp_path / "tree", now=NOW)


def _match(rule_id, title, techniques=(), source="lab-sigma"):
    fmt = "suricata" if source == "suricata" else "sigma"
    return RuleMatchInfo(source_id=source, format=fmt, kind="event", rule_id=rule_id,
                         title=title, author="Example Author", level="high",
                         techniques=list(techniques))


def _write(tree, n: int, name: str, *, ind=None, beh=None, rules=(), minutes=10):
    for i in range(n):
        ip = f"198.51.100.{100 + len(list((tree.reports / 'sessions').glob('*.json'))) + i}"
        r = _record(f"campaign-http-{ip.replace('.', '_')}-{name}{i}", "campaign", "http", ip,
                    NOW - datetime.timedelta(minutes=minutes + i), "SUSPICIOUS",
                    indicator_matches=[IndicatorMatch(id=ind, label="x", confidence="low",
                                                      count=1)] if ind else [],
                    behaviours=[BehaviourMatch(id=beh, label="x", confidence="low",
                                               count=1)] if beh else [],
                    rule_matches=list(rules))
        triage.write_record(r, tree.reports)


def scenario(tree):
    """sqlmap: five records, each with lab-sigma rule A. sipvicious: three records, two with
    rule B. The chain rule: two records with rule A. One sqlmap record 20 days old with no
    fetched match."""
    _write(tree, 5, "sq", ind=SQLMAP, rules=[_match(RULE_A, TITLE_A, ["T1190"])])
    _write(tree, 2, "sv", ind=SIPV, rules=[_match(RULE_B, "Example SIP rule")])
    _write(tree, 1, "sw", ind=SIPV)
    _write(tree, 2, "ch", beh=CHAIN, rules=[_match(RULE_A, TITLE_A, ["T1190"]),
                                            _match("1:2000001", "ET example",
                                                   source="suricata")])
    _write(tree, 1, "old", ind=SQLMAP, minutes=20 * 24 * 60)


def real_shipped():
    return load_indicators(), load_rules(), {"indicators": True, "behaviours": True}


def sources_on(tree, text="[catalog.lab-sigma]\nenabled = true\n"):
    """Feed settings with the operator file ``text`` (lab-sigma on by default)."""
    s = lab_feed_settings(tree, True)
    s.operator_file.parent.mkdir(parents=True, exist_ok=True)
    s.operator_file.write_text(text, encoding="utf-8")
    return s


def make_api(tree, *, shipped=real_shipped, **kw):
    if "feed_settings" not in kw:
        kw["feed_settings"] = sources_on(tree)
    kw.setdefault("suricata_on", True)
    kw.setdefault("rules_on", True)
    kw.setdefault("cache_seconds", 0)
    return Api(tree.api_paths(), operator=OPERATOR, now=lambda: NOW,
               shipped_rules=shipped, **kw)


def rules(api, **query) -> dict:
    status, body = api.get("/api/rules", {k: str(v) for k, v in query.items()})
    assert status == 200, body
    return body


def by_id(body) -> dict:
    return {(r["kind"], r["id"]): r for r in body["rules"]}


def choices_file(tree):
    return rulechoices.path(tree.state)


# ---- the list ----------------------------------------------------------------------------

def test_the_list_shows_every_shipped_rule_on_with_recent_counts(tree):
    scenario(tree)
    body = rules(make_api(tree))
    shipped = len(load_indicators().entries) + len(load_rules().rules) + \
        len(load_rules().inactive)
    assert len(body["rules"]) == shipped and body["writable"] is True
    sq = by_id(body)[("indicator", SQLMAP)]
    assert sq["name"] == "Scanner tooling: sqlmap" and sq["type"] == "user_agent"
    assert sq["class"] == "tool" and sq["confidence"] == "low"
    assert sq["on"] is True and sq["default_on"] is True and sq["chosen"] is None
    assert sq["records"] == 5                                 # the old one is outside 7 days
    assert sq["covered_by"] == [{"signal": f"rule.lab-sigma.{RULE_A}", "source": "lab-sigma",
                                 "rule_id": RULE_A, "title": TITLE_A,
                                 "author": "Example Author", "records": 5}]
    assert by_id(body)[("indicator", SIPV)]["records"] == 3
    chain = by_id(body)[("behaviour", CHAIN)]
    assert chain["records"] == 2 and chain["class"] is None
    assert {c["source"] for c in chain["covered_by"]} == {"lab-sigma", "suricata"}
    assert body["sources"] == ["lab-sigma", "suricata"]
    assert rules(make_api(tree), days=30)["records_read"] == body["records_read"] + 1


def test_titles_follow_show_titles(tree):
    scenario(tree)
    s = lab_feed_settings(tree, True)
    s.operator_file.parent.mkdir(parents=True, exist_ok=True)
    s.operator_file.write_text("[catalog.lab-sigma]\nshow_titles = false\n")
    body = rules(make_api(tree, feed_settings=s))
    (c,) = by_id(body)[("indicator", SQLMAP)]["covered_by"]
    assert (c["title"], c["author"]) == (RULE_A, "")
    assert TITLE_A not in json.dumps(body)


def test_technique_overlap_lists_sources_with_matches_for_the_same_technique(tree):
    scenario(tree)
    found = load_indicators()
    entries = [e.model_copy(update={"techniques": ["T1190"]}) if e.id == SIPV else e
               for e in found.entries]
    shipped = (IndicatorSet(entries), load_rules(), {"indicators": True, "behaviours": True})
    sv = by_id(rules(make_api(tree, shipped=lambda: shipped)))[("indicator", SIPV)]
    assert sv["techniques"] == ["T1190"]
    # Rule A carries T1190 on seven records, none of them sipvicious records.
    assert sv["technique_sources"] == [{"source": "lab-sigma", "technique": "T1190",
                                        "records": 7}]
    assert by_id(rules(make_api(tree)))[("indicator", SIPV)]["technique_sources"] == []


def test_reading_is_bounded_in_records_days_and_time(tree, monkeypatch):
    scenario(tree)
    monkeypatch.setattr(rulescreen, "MAX_RECORDS", 3)
    body = rules(make_api(tree))
    assert body["records_read"] == 3 and body["records_cut"] is True
    monkeypatch.setattr(rulescreen, "MAX_RECORDS", 5000)
    ticks = iter(range(0, 10 ** 6, 1))
    body = rules(make_api(tree, clock=lambda: float(next(ticks))))
    assert body["records_cut"] is True and body["records_read"] < 11
    api = make_api(tree)
    for days in ("0", "31", "x", "-1"):
        assert api.get("/api/rules", {"days": days})[0] == 400


def test_the_list_never_writes(tree):
    scenario(tree)
    api = make_api(tree)
    before = snapshot(tree.root)
    rules(api)
    api.get("/api/rules/covered", {"source": "lab-sigma"})
    assert snapshot(tree.root) == before


# ---- the switch --------------------------------------------------------------------------

def test_a_switch_writes_the_choices_file_and_audits(tree):
    api = make_api(tree)
    status, body = api.post("/api/rules/switch", {"kind": "indicator", "id": SQLMAP,
                                                  "on": False})
    assert (status, body) == (200, {"ok": True, "kind": "indicator", "id": SQLMAP,
                                    "on": False, "changed": True})
    path = choices_file(tree)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert dict(rulechoices.load(path).indicators) == {SQLMAP: False}
    sq = by_id(rules(api))[("indicator", SQLMAP)]
    assert (sq["on"], sq["chosen"], sq["default_on"]) == (False, False, True)
    (record,) = [a for a in _rule_audit(tree)]
    assert record["rule"] == {"action": "off", "kind": "indicator", "id": SQLMAP,
                              "default_on": True, "choice": "stored", "by": "ui:" + OPERATOR}
    assert api.post("/api/rules/switch", {"kind": "indicator", "id": SQLMAP, "on": False}
                    )[1]["changed"] is False
    assert len(_rule_audit(tree)) == 1
    # Back to the shipped default: the choice is removed, so a later change of the default
    # is followed. The audit record still records the action.
    assert api.post("/api/rules/switch", {"kind": "indicator", "id": SQLMAP, "on": True}
                    )[1]["changed"] is True
    assert dict(rulechoices.load(path).indicators) == {}
    assert [(a["rule"]["action"], a["rule"]["choice"]) for a in _rule_audit(tree)] == [
        ("off", "stored"), ("on", "removed")]
    sq = by_id(rules(api))[("indicator", SQLMAP)]
    assert (sq["on"], sq["chosen"]) == (True, None)
    assert api.post("/api/rules/switch", {"kind": "indicator", "id": SQLMAP, "on": True}
                    )[1]["changed"] is False
    assert len(_rule_audit(tree)) == 2


def test_a_stale_choice_equal_to_the_default_is_removed_by_the_switch(tree):
    rulechoices.write(choices_file(tree), rulechoices.Choices().with_choice(
        "indicators", SQLMAP, True))
    api = make_api(tree)
    assert api.post("/api/rules/switch", {"kind": "indicator", "id": SQLMAP, "on": True}
                    )[1]["changed"] is True
    assert dict(rulechoices.load(choices_file(tree)).indicators) == {}


def test_a_shipped_off_rule_turned_off_again_drops_its_choice(tree):
    shipped = load_rules()
    held = shipped.rules[0].model_copy(update={"enabled": False})
    rs = type(shipped)([held, *shipped.rules[1:]], shipped.errors, shipped.inactive)
    api = make_api(tree, shipped=lambda: (load_indicators(), rs,
                                          {"indicators": True, "behaviours": True}))
    api.post("/api/rules/switch", {"kind": "behaviour", "id": held.id, "on": True})
    assert dict(rulechoices.load(choices_file(tree)).behaviours) == {held.id: True}
    api.post("/api/rules/switch", {"kind": "behaviour", "id": held.id, "on": False})
    assert dict(rulechoices.load(choices_file(tree)).behaviours) == {}


def _rule_audit(tree) -> list:
    paths = sorted((tree.reports / "response").glob("*-rule-*.json"),
                   key=lambda p: p.stat().st_mtime_ns)
    return [json.loads(p.read_text()) for p in paths]


def test_a_behaviour_rule_off_in_its_file_can_be_turned_on(tree):
    shipped = load_rules()
    held = shipped.rules[0].model_copy(update={"enabled": False})
    rs = type(shipped)([held, *shipped.rules[1:]], shipped.errors, shipped.inactive)
    api = make_api(tree, shipped=lambda: (load_indicators(), rs,
                                          {"indicators": True, "behaviours": True}))
    row = by_id(rules(api))[("behaviour", held.id)]
    assert (row["on"], row["default_on"]) == (False, False)
    assert api.post("/api/rules/switch", {"kind": "behaviour", "id": held.id, "on": True}
                    )[0] == 200
    assert by_id(rules(api))[("behaviour", held.id)]["on"] is True
    assert rulechoices.apply_behaviours(rs, rulechoices.load(choices_file(tree))
                                        ).rules[0].enabled is True


@pytest.mark.parametrize("payload,expected", [
    ({"kind": "indicator", "id": "no-such-rule", "on": False}, 404),
    ({"kind": "indicator", "id": "../x", "on": False}, 404),
    ({"kind": "behaviour", "id": SQLMAP, "on": False}, 404),      # an indicator id
    ({"kind": "detector", "id": SQLMAP, "on": False}, 400),
    ({"kind": "indicator", "id": SQLMAP, "on": "no"}, 400),
    ({"kind": "indicator", "id": SQLMAP}, 400),
    ({"kind": "indicator", "id": SQLMAP, "on": False, "extra": 1}, 400),
])
def test_the_switch_refuses_bad_requests(tree, payload, expected):
    api = make_api(tree)
    assert api.post("/api/rules/switch", payload)[0] == expected
    assert not choices_file(tree).exists() and _rule_audit(tree) == []


def test_a_refused_choices_file_is_shown_and_changes_are_refused(tree):
    choices_file(tree).parent.mkdir(parents=True, exist_ok=True)
    choices_file(tree).write_text("[indicators]\nabc = 3\n")
    api = make_api(tree)
    body = rules(api)
    assert body["writable"] is False and "true or false" in body["error"]
    assert all(r["on"] == r["default_on"] for r in body["rules"])   # the shipped defaults
    status, _ = api.post("/api/rules/switch", {"kind": "indicator", "id": SQLMAP, "on": False})
    assert status == 409
    assert choices_file(tree).read_text() == "[indicators]\nabc = 3\n"
    assert _rule_audit(tree) == []


def test_a_link_in_place_of_the_choices_file_is_refused(tree, tmp_path):
    other = tmp_path / "elsewhere.toml"
    other.write_text("[indicators]\n")
    choices_file(tree).parent.mkdir(parents=True, exist_ok=True)
    choices_file(tree).symlink_to(other)
    api = make_api(tree)
    assert rules(api)["writable"] is False
    assert api.post("/api/rules/switch", {"kind": "indicator", "id": SQLMAP,
                                          "on": False})[0] == 409
    assert other.read_text() == "[indicators]\n"


# ---- the bulk action ---------------------------------------------------------------------

def preview(api, **query) -> dict:
    status, body = api.get("/api/rules/covered", {k: str(v) for k, v in query.items()})
    assert status == 200, body
    return body


def test_the_preview_lists_what_a_source_covers_with_the_minimum(tree):
    scenario(tree)
    api = make_api(tree)
    body = preview(api, source="lab-sigma")
    assert body["min_records"] == 5 and body["days"] == 7
    assert body["rules"] == [{"kind": "indicator", "id": SQLMAP,
                              "name": "Scanner tooling: sqlmap", "records": 5}]
    lower = preview(api, source="lab-sigma", min_records=2)
    assert [(r["kind"], r["id"]) for r in lower["rules"]] == [("indicator", SQLMAP),
                                                             ("behaviour", CHAIN)]
    assert lower["preview_hash"] != body["preview_hash"]
    # sipvicious has a record with no fetched match: not covered. Over 30 days the old
    # sqlmap record has none either.
    assert preview(api, source="lab-sigma", min_records=1, days=30)["rules"] == [
        {"kind": "behaviour", "id": CHAIN, "name": by_id(rules(api))[("behaviour", CHAIN)][
            "name"], "records": 2}]
    assert preview(api, source="suricata", min_records=2)["rules"][0]["id"] == CHAIN
    for bad in ({"source": "Bad Source"}, {"source": "lab-sigma", "min_records": "0"},
                {"source": "lab-sigma", "days": "99"}, {}):
        assert api.get("/api/rules/covered", bad)[0] == 400


def test_the_bulk_action_turns_off_exactly_the_preview_as_one_audited_batch(tree):
    scenario(tree)
    api = make_api(tree)
    body = preview(api, source="lab-sigma", min_records=2)
    status, out = api.post("/api/rules/bulk_off", {"source": "lab-sigma", "min_records": 2,
                                                   "preview_hash": body["preview_hash"]})
    assert status == 200 and out["turned_off"] == 2
    c = rulechoices.load(choices_file(tree))
    assert dict(c.indicators) == {SQLMAP: False} and dict(c.behaviours) == {CHAIN: False}
    (record,) = _rule_audit(tree)
    assert record["rule"]["action"] == "bulk off" and record["rule"]["source"] == "lab-sigma"
    assert record["rule"]["batch"] == out["batch"] and record["rule"]["min_records"] == 2
    assert [(r["kind"], r["id"]) for r in record["rule"]["rules"]] == [
        ("indicator", SQLMAP), ("behaviour", CHAIN)]
    # Nothing is left to turn off; each rule comes back with its own switch.
    assert preview(api, source="lab-sigma", min_records=2)["rules"] == []
    assert api.post("/api/rules/switch", {"kind": "behaviour", "id": CHAIN, "on": True}
                    )[0] == 200
    assert by_id(rules(api))[("behaviour", CHAIN)]["on"] is True
    assert by_id(rules(api))[("indicator", SQLMAP)]["on"] is False


def test_the_bulk_action_drops_the_choice_of_a_rule_that_ships_off(tree):
    scenario(tree)
    shipped = load_rules()
    rs = type(shipped)([r.model_copy(update={"enabled": False}) if r.id == CHAIN else r
                        for r in shipped.rules], shipped.errors, shipped.inactive)
    api = make_api(tree, shipped=lambda: (load_indicators(), rs,
                                          {"indicators": True, "behaviours": True}))
    api.post("/api/rules/switch", {"kind": "behaviour", "id": CHAIN, "on": True})
    assert dict(rulechoices.load(choices_file(tree)).behaviours) == {CHAIN: True}
    body = preview(api, source="lab-sigma", min_records=2)
    assert {r["id"] for r in body["rules"]} == {SQLMAP, CHAIN}
    assert api.post("/api/rules/bulk_off", {"source": "lab-sigma", "min_records": 2,
                                            "preview_hash": body["preview_hash"]})[0] == 200
    c = rulechoices.load(choices_file(tree))
    assert dict(c.behaviours) == {} and dict(c.indicators) == {SQLMAP: False}
    assert by_id(rules(api))[("behaviour", CHAIN)]["on"] is False


def test_the_bulk_action_refuses_a_list_that_changed_since_the_preview(tree):
    scenario(tree)
    api = make_api(tree)
    body = preview(api, source="lab-sigma", min_records=2)
    _write(tree, 1, "late", beh=CHAIN)              # a chain record no source covers
    status, out = api.post("/api/rules/bulk_off", {"source": "lab-sigma", "min_records": 2,
                                                   "preview_hash": body["preview_hash"]})
    assert (status, out) == rulescreen.CHANGED
    assert not choices_file(tree).exists() and _rule_audit(tree) == []
    for bad in ({"source": "lab-sigma"}, {"source": "lab-sigma", "preview_hash": "x" * 64},
                {"source": "lab-sigma", "preview_hash": body["preview_hash"], "ids": []}):
        assert api.post("/api/rules/bulk_off", bad)[0] in (400, 409)
    assert not choices_file(tree).exists()


def test_the_bulk_action_with_nothing_covered_changes_nothing(tree):
    scenario(tree)
    api = make_api(tree)
    body = preview(api, source="suricata")          # two chain records, under the minimum
    assert body["rules"] == []
    assert api.post("/api/rules/bulk_off", {"source": "suricata",
                                            "preview_hash": body["preview_hash"]}
                    ) == rulescreen.NOTHING
    assert not choices_file(tree).exists()


def _refused_source(api, source) -> None:
    status, body = api.get("/api/rules/covered", {"source": source, "min_records": "1"})
    assert (status, body) == (400, {"error": rulescreen.SOURCE_OFF, "field": "source"})
    status, body = api.post("/api/rules/bulk_off", {"source": source, "min_records": 1,
                                                    "preview_hash": "0" * 64})
    assert (status, body["error"]) == (400, rulescreen.SOURCE_OFF)


@pytest.mark.parametrize("operator", [
    "[catalog.lab-sigma]\nenabled = false\n",                       # switched off
    "",                                                             # never turned on
])
def test_a_source_that_is_off_is_neither_offered_nor_applied(tree, operator):
    scenario(tree)
    api = make_api(tree, feed_settings=sources_on(tree, operator))
    assert rules(api)["sources"] == ["suricata"]
    _refused_source(api, "lab-sigma")
    assert not choices_file(tree).exists() and _rule_audit(tree) == []


def test_suricata_counts_only_while_its_section_is_on(tree):
    scenario(tree)
    api = make_api(tree, suricata_on=False)
    assert rules(api)["sources"] == ["lab-sigma"]
    _refused_source(api, "suricata")


def test_no_source_counts_while_rule_matching_is_off(tree):
    scenario(tree)
    api = make_api(tree, rules_on=False)
    assert rules(api)["sources"] == []
    _refused_source(api, "lab-sigma")
    _refused_source(api, "suricata")
    assert not choices_file(tree).exists() and _rule_audit(tree) == []


def test_a_removed_or_unreadable_source_is_refused(tree):
    scenario(tree)
    _refused_source(make_api(tree), "example-gone")          # no such source configured
    broken = sources_on(tree, "[catalog.lab-sigma]\nenabled = maybe\n")
    api = make_api(tree, feed_settings=broken, suricata_on=False)
    assert rules(api)["sources"] == []
    _refused_source(api, "lab-sigma")


def test_a_cut_window_is_shown_by_the_preview_and_refused_by_the_apply(tree, monkeypatch):
    scenario(tree)
    api = make_api(tree)
    full = preview(api, source="lab-sigma", min_records=2)
    assert full["records_cut"] is False and full["records_read"] > 4
    monkeypatch.setattr(rulescreen, "MAX_RECORDS", 4)
    cut = preview(api, source="lab-sigma", min_records=2)
    assert (cut["records_cut"], cut["records_read"]) == (True, 4)
    assert api.post("/api/rules/bulk_off", {"source": "lab-sigma", "min_records": 2,
                                            "preview_hash": cut["preview_hash"]}
                    ) == rulescreen.WINDOW_CUT
    assert not choices_file(tree).exists() and _rule_audit(tree) == []


def test_the_time_bound_cuts_the_window_by_the_injected_clock(tree):
    scenario(tree)
    ticks = iter(range(0, 10 ** 6))
    api = make_api(tree, clock=lambda: float(next(ticks)))   # one second a read
    body = preview(api, source="lab-sigma", min_records=1)
    assert body["records_cut"] is True and body["records_read"] < 10
    assert api.post("/api/rules/bulk_off", {"source": "lab-sigma", "min_records": 1,
                                            "preview_hash": body["preview_hash"]}
                    ) == rulescreen.WINDOW_CUT


def test_the_apply_reads_the_records_again_not_the_cached_read(tree):
    scenario(tree)
    api = make_api(tree, cache_seconds=3600, clock=lambda: 0.0)
    body = preview(api, source="lab-sigma", min_records=2)
    _write(tree, 1, "late", beh=CHAIN)              # a chain record no source covers
    assert api.post("/api/rules/bulk_off", {"source": "lab-sigma", "min_records": 2,
                                            "preview_hash": body["preview_hash"]}
                    ) == rulescreen.CHANGED
    assert not choices_file(tree).exists()


INACTIVE = "example-waiting-rule"


def _with_inactive(enabled: bool):
    shipped = load_rules()
    waiting = {"id": INACTIVE, "kind": "paths", "file": "data/example.txt",
               "state": "missing", "reason": "the file is missing", "fix": "run x",
               "enabled": enabled}
    rs = type(shipped)(shipped.rules, shipped.errors, [*shipped.inactive, waiting])
    return lambda: (load_indicators(), rs, {"indicators": True, "behaviours": True})


def test_an_inactive_rule_shows_its_files_own_default(tree):
    off = by_id(rules(make_api(tree, shipped=_with_inactive(False))))[("behaviour", INACTIVE)]
    assert (off["on"], off["default_on"], off["inactive"]) == (False, False,
                                                               "the file is missing")
    on = by_id(rules(make_api(tree, shipped=_with_inactive(True))))[("behaviour", INACTIVE)]
    assert (on["on"], on["default_on"]) == (True, True)


def test_an_inactive_rule_is_left_out_of_the_bulk_action(tree):
    scenario(tree)
    _write(tree, 3, "wait", beh=INACTIVE, rules=[_match(RULE_A, TITLE_A)])
    api = make_api(tree, shipped=_with_inactive(True))
    assert by_id(rules(api))[("behaviour", INACTIVE)]["records"] == 3
    listed = preview(api, source="lab-sigma", min_records=1)["rules"]
    assert INACTIVE not in {r["id"] for r in listed} and listed


def test_fetched_rule_text_never_reaches_an_answer(tree):
    """Only the id, title and author of a fetched rule are shown, as on the record page."""
    scenario(tree)
    text = json.dumps([rules(make_api(tree)), preview(make_api(tree), source="lab-sigma")])
    assert "detection" not in text and "logsource" not in text


# ---- permissions -------------------------------------------------------------------------

WRITES = (("/api/rules/switch", {"kind": "indicator", "id": SQLMAP, "on": False}),
          ("/api/rules/bulk_off", {"source": "lab-sigma", "preview_hash": "0" * 64}))


def test_every_rules_write_is_refused_by_a_read_only_server(tree, serve):  # noqa: F811
    c = serve(make_api(tree), actions=False)
    before = snapshot(tree.root)
    for target, payload in WRITES:
        assert c.post(target, payload) == (403, {"error": "read-only"})
    assert snapshot(tree.root) == before


def test_every_rules_write_needs_the_cookie_and_the_csrf_header(tree, serve):  # noqa: F811
    c = serve(make_api(tree))
    before = snapshot(tree.root)
    for target, payload in WRITES:
        assert c.post(target, payload, cookie=False) == (401, {"error": "not signed in"})
        assert c.post(target, payload, csrf=False) == (403, {"error": "bad csrf token"})
    assert snapshot(tree.root) == before
    assert c.post(*WRITES[0])[0] == 200
