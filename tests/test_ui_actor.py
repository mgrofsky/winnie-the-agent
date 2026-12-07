"""The console's actor assessment: the record page section, the Records filter and facet."""

from __future__ import annotations

import json

import pytest

from agents import actor, knownsources, ruletitles, triage
from agents.ui.api import Api
from tests import ui_fixture


@pytest.fixture
def tree(tmp_path):
    t = ui_fixture.build_tree(tmp_path)
    ui_fixture.add_signal_records(t)
    return t


def assessed(tree):
    out = actor.run_actors(tree.reports, actor.ActorSettings(), None)
    assert out["written"] >= 1
    return out


def test_answers_are_as_before_without_assessments_or_with_the_feature_off(tree):
    before = Api(tree.api_paths(), cache_seconds=0)
    _, page = before.get("/api/records", {})
    rid = page["items"][0]["id"]
    _, rec_before = before.get(f"/api/records/{rid}", {})
    assert "actors" not in page["facets"]
    assert all("actor" not in i for i in page["items"])
    assert "actor" not in rec_before
    assessed(tree)
    off = Api(tree.api_paths(), cache_seconds=0, actor_enabled=False)
    assert off.get("/api/records", {})[1] == page
    assert off.get(f"/api/records/{rid}", {})[1] == rec_before
    assert off.get("/api/records", {"actor": "automated"})[1]["total"] == page["total"]


def test_record_page_carries_the_standard_format(tree):
    assessed(tree)
    api = Api(tree.api_paths(), cache_seconds=0)
    _, page = api.get("/api/records", {"src": "198.51.100.77"})
    rid = page["items"][0]["id"]
    status, out = api.get(f"/api/records/{rid}", {})
    assert status == 200
    a = out["actor"]
    assert a["source"] == "198.51.100.77"
    assert a["key"] in actor.KEYS and a["label"] == actor.LABELS[a["key"]]
    assert a["confidence"] in ("low", "medium", "high") and a["basis"] == "rules"
    assert [c["key"] for c in a["categories"]] == list(actor.CATEGORIES)
    rows = [r for c in a["categories"] for r in c["rows"]]
    assert all(set(r) == {"text", "origin", "cited"} for r in rows)
    assert isinstance(a["against"], list)


def test_records_filter_and_facet_by_actor(tree):
    assessed(tree)
    api = Api(tree.api_paths(), cache_seconds=0)
    status, page = api.get("/api/records", {})
    assert status == 200
    facet = {f["key"]: f["records"] for f in page["facets"]["actors"]}
    assert facet and all(k in actor.KEYS for k in facet)
    assert all(f["label"] == actor.LABELS[f["key"]] for f in page["facets"]["actors"])
    labelled = [i for i in page["items"] if "actor" in i]
    assert labelled and all(set(i["actor"]) == {"key", "label", "confidence", "basis"}
                            for i in labelled)
    key = next(iter(facet))
    status, picked = api.get("/api/records", {"actor": key})
    assert status == 200 and picked["total"] == facet[key]
    assert all(i["actor"]["key"] == key for i in picked["items"])
    # The group is counted over the other filters only: every option stays listed.
    assert {f["key"] for f in picked["facets"]["actors"]} == set(facet)
    for bad in ("nation_state", "<b>", "Unknown", "x" * 300):
        assert api.get("/api/records", {"actor": bad})[0] == 400


def test_hidden_rule_titles_and_planted_values_stay_hidden(tree):
    rule = triage.RuleMatchInfo(source_id="example-rules", format="sigma", kind="event",
                                rule_id="0" * 8 + "-0000-0000-0000-" + "0" * 12,
                                title="Secret rule title")
    record = ui_fixture._record("campaign-http-198_51_100_90-rules", "campaign", "http",
                                "198.51.100.90", tree.now, "SUSPICIOUS", rule_matches=[rule],
                                clients=["client-PLANTEDVALUE123"])
    triage.write_record(record, tree.reports)
    tokens = {"tokens": [{"name": "t", "value": "PLANTEDVALUE123"}]}
    (tree.reports / "honeytokens.json").write_text(json.dumps(tokens))
    assessed(tree)
    api = Api(tree.api_paths(), cache_seconds=0)
    api._titles = lambda: ruletitles.TitlePolicy(hidden=frozenset({"example-rules"}))
    _, out = api.get(f"/api/records/{record.id}", {})
    texts = [r["text"] for c in out["actor"]["categories"] for r in c["rows"]]
    assert "Rule match: " + rule.rule_id in texts
    assert not any("Secret rule title" in t for t in texts)
    assert not any("PLANTEDVALUE123" in t for t in texts)


def test_a_masked_source_shows_no_assessment_anywhere(tree):
    assessed(tree)
    api = Api(tree.api_paths(), cache_seconds=0)
    _, page = api.get("/api/records", {})
    masked, plain = "198.51.100.77", next(
        i["src_ip"] for i in page["items"] if "actor" in i and i["src_ip"] != "198.51.100.77")
    key = actor.load_one(tree.reports, masked).assessment
    before = {f["key"]: f["records"] for f in page["facets"]["actors"]}
    shown_before = api.get("/api/records", {"actor": key})[1]["total"]
    tokens = {"tokens": [{"name": "t", "value": masked}]}
    (tree.reports / "honeytokens.json").write_text(json.dumps(tokens))
    _, page = api.get("/api/records", {})
    _, own = api.get("/api/records", {"src": masked})
    assert own["items"] and all("actor" not in i for i in own["items"])
    assert api.get(f"/api/records/{own['items'][0]['id']}", {})[1].get("actor") is None
    after = {f["key"]: f["records"] for f in page["facets"].get("actors", [])}
    assert after.get(key, 0) == before[key] - own["total"]
    assert api.get("/api/records", {"actor": key})[1]["total"] == shown_before - own["total"]
    # The control: an ordinary source keeps its label.
    _, other = api.get("/api/records", {"src": plain})
    assert all("actor" in i for i in other["items"])


def test_a_known_source_shows_no_assessment_and_is_counted_out(tree):
    assessed(tree)          # with no known sources: a stored file for 198.51.100.77 is left
    known_ip = "198.51.100.77"
    key = actor.load_one(tree.reports, known_ip).assessment
    plain = Api(tree.api_paths(), cache_seconds=0)
    _, before = plain.get("/api/records", {"per": "200"})
    control = next(i["src_ip"] for i in before["items"] if "actor" in i and i["src_ip"] != known_ip)
    own = sum(1 for i in before["items"] if i["src_ip"] == known_ip)
    counts = {f["key"]: f["records"] for f in before["facets"]["actors"]}
    api = Api(tree.api_paths(), cache_seconds=0,
              known_sources=knownsources.from_entries([("lab", known_ip)]))
    for show in ("0", "1"):
        _, page = api.get("/api/records", {"per": "200", "known": show})
        facet = {f["key"]: f["records"] for f in page["facets"].get("actors", [])}
        assert facet.get(key, 0) == counts[key] - own, show
        _, picked = api.get("/api/records", {"actor": key, "known": show})
        assert picked["total"] == counts[key] - own
        assert all(i["src_ip"] != known_ip for i in picked["items"])
        mine = [i for i in page["items"] if i["src_ip"] == known_ip]
        assert all("actor" not in i for i in mine)
        assert bool(mine) == (show == "1")
        # The control: an ordinary source keeps its label.
        assert all("actor" in i for i in page["items"] if i["src_ip"] == control)
    rid = next(i["id"] for i in before["items"] if i["src_ip"] == known_ip)
    assert api.get(f"/api/records/{rid}", {})[1].get("actor") is None
    cid = next(i["id"] for i in before["items"] if i["src_ip"] == control)
    assert api.get(f"/api/records/{cid}", {})[1]["actor"]["source"] == control


def test_a_bad_file_is_left_out(tree):
    assessed(tree)
    path = tree.reports / "actors" / "198.51.100.77.json"
    path.write_text('{"source": "198.51.100.77", "assessment": "nation_state"}')
    api = Api(tree.api_paths(), cache_seconds=0)
    _, page = api.get("/api/records", {"src": "198.51.100.77"})
    assert all("actor" not in i for i in page["items"])
