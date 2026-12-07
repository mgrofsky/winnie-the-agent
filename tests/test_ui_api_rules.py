"""Sigma rule matches in the operator console: each matched rule (``rule.<source>.<rule>``)
and each ATT&CK technique such a rule names (``attack.<id>``) is a signal in the Records
filters and facets, labelled with the rule's title and author, and the record page lists
the matches as text."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import ui_fixture
from agents.ui.api import SIGNAL_RE, Api, attack_signal_id, rule_label, rule_signal_id

HOSTILE_TITLE = "<img src=x onerror=\"window.__winnie_xss=1\"> rule"
SIG_A = f"rule.example-sigma.{ui_fixture.RULE_A}"
SIG_B = f"rule.example-sigma.{ui_fixture.RULE_B}"


@pytest.fixture
def tree(tmp_path):
    return ui_fixture.build_tree(tmp_path / "tree")


@pytest.fixture
def api(tree):
    return Api(tree.api_paths(), cache_seconds=0)


def ok(api, path, **query):
    status, body = api.get(path, {k: str(v) for k, v in query.items()})
    assert status == 200, (path, body)
    return body


def test_a_rule_match_is_a_signal_counted_in_the_facet_and_filterable(api, tree):
    ids = ui_fixture.add_rule_records(tree)
    facets = ok(api, "/api/records")["facets"]["signals"]
    rules = [f for f in facets if f["type"] == "rule"]
    assert {(f["id"], f["label"], f["records"]) for f in rules} == {
        (SIG_A, "Example download rule (by Example Author)", 2),
        (SIG_B, "Example persistence rule", 1),
        ("attack.t1105", "ATT&CK T1105", 2),
        ("attack.t1053.003", "ATT&CK T1053.003", 1)}
    body = ok(api, "/api/records", signal=SIG_B, per=200)
    assert [i["id"] for i in body["items"]] == [ids["rule_a"]]
    body = ok(api, "/api/records", signal="attack.t1105", per=200)
    assert {i["id"] for i in body["items"]} == set(ids.values())
    narrowed = ok(api, "/api/records", judgement="suspicious", per=200)["facets"]["signals"]
    assert [(f["id"], f["records"]) for f in narrowed if f["type"] == "rule"
            and f["id"].startswith("rule.")] == [(SIG_A, 1)]
    # The Rules filter's own value: the same lists as ``signal``.
    body = ok(api, "/api/records", rule=SIG_B, per=200)
    assert [i["id"] for i in body["items"]] == [ids["rule_a"]]
    body = ok(api, "/api/records", rule="attack.t1053.003", per=200)
    assert [i["id"] for i in body["items"]] == [ids["rule_a"]]
    assert ok(api, "/api/records", behaviour=SIG_B)["total"] == 0
    # A chosen rule leaves the rule counts as they were and narrows the other kinds.
    chosen = ok(api, "/api/records", rule=SIG_B)["facets"]["signals"]
    assert {(f["id"], f["records"]) for f in chosen if f["type"] == "rule"} == \
        {(f["id"], f["records"]) for f in rules}


def test_rule_and_attack_signal_ids_have_the_signal_form():
    assert SIGNAL_RE.fullmatch(rule_signal_id("a", ui_fixture.RULE_A))
    assert SIGNAL_RE.fullmatch(rule_signal_id("x" * 48, ui_fixture.RULE_A))
    assert not SIGNAL_RE.fullmatch(rule_signal_id("x" * 49, ui_fixture.RULE_A))
    for t in ("T1105", "T1059.004"):
        assert SIGNAL_RE.fullmatch(attack_signal_id(t))
    assert rule_label("T", "") == "T" and rule_label("T", "A") == "T (by A)"


def test_a_bad_rule_signal_filter_is_refused(api):
    for key in ("signal", "rule"):
        status, _ = api.get("/api/records", {key: "rule.example-sigma.<script>"})
        assert status == 400


def test_the_record_page_lists_the_rule_matches_with_their_authors(api, tree):
    ids = ui_fixture.add_rule_records(tree)
    body = ok(api, f"/api/records/{ids['rule_a']}")
    rules = body["findings"]["rules"]
    assert [(r["title"], r["author"], r["level"], r["techniques"], r["count"], r["signal"])
            for r in rules] == [
        ("Example download rule", "Example Author", "high", ["T1105"], 2, SIG_A),
        ("Example persistence rule", "", "high", ["T1053.003"], 1, SIG_B)]
    assert "rule Example download rule (by Example Author): high, 2 events" in \
        body["findings"]["lines"]
    assert body["record"]["rule_matches"][0]["rule_id"] == ui_fixture.RULE_A


def test_an_incomplete_match_is_its_own_signal_through_the_api(api, tree):
    ids = ui_fixture.add_rule_records(tree, incomplete=True)
    facets = {f["id"]: f for f in ok(api, "/api/records")["facets"]["signals"]}
    assert facets["rule.incomplete"]["records"] == 1
    body = ok(api, "/api/records", signal="rule.incomplete", per=200)
    assert [i["id"] for i in body["items"]] == [ids["rule_a"]]
    body = ok(api, f"/api/records/{ids['rule_a']}")
    assert "rule matching did not finish, 1 event" in body["findings"]["lines"]


def test_a_record_without_rule_matches_is_served_as_before(api, tree):
    ui_fixture.add_rule_records(tree)
    body = ok(api, f"/api/records/{tree.ids['session_a']}")
    assert "rule_matches" not in body["record"]
    assert "rules" not in body.get("findings", {})
    assert all("rule_matches" not in i for i in ok(api, "/api/records", per=200)["items"])


def test_a_hostile_rule_title_is_served_as_inert_text(api, tree):
    ids = ui_fixture.add_rule_records(tree, title=HOSTILE_TITLE, author="a <b>author</b>")
    label = {f["id"]: f["label"] for f in ok(api, "/api/records")["facets"]["signals"]}[SIG_A]
    assert label == HOSTILE_TITLE + " (by a <b>author</b>)"
    body = ok(api, f"/api/records/{ids['rule_a']}")
    assert body["findings"]["rules"][0]["title"] == HOSTILE_TITLE


def test_the_page_sets_rule_matches_as_text():
    js = (Path(__file__).resolve().parents[1] / "agents/ui/static/app.js").read_text()
    start = js.index("function findingsSection")
    body = js[start:js.index("\n  }\n", start)]
    assert "innerHTML" not in body and "insertAdjacentHTML" not in body
    assert "f.rules" in body and "m.title" in body and "m.author" in body
    facet = js[js.index("function drawSignals"):]
    facet = facet[:facet.index("\n  }\n")]
    assert '"Rules"' in facet


def test_the_stored_record_holds_only_the_rule_s_labels(tree):
    ids = ui_fixture.add_rule_records(tree)
    raw = json.loads((tree.reports / "campaigns" / f"{ids['rule_a']}.json").read_text())
    assert set(raw["rule_matches"][0]) == {"source_id", "format", "kind", "rule_id", "title",
                                           "author", "level", "techniques", "time",
                                           "session", "count"}
