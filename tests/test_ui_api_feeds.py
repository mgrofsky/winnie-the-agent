"""Threat feed matches in the operator console: each feed is a signal in the Records
filters and facets, and the record page lists the matches as text."""

from __future__ import annotations

import ipaddress
import json

import pytest

import ui_fixture
from agents import feedstore
from agents.ui.api import Api, feed_signal_id

HOSTILE_NAME = ("<img src=x onerror=\"window.__winnie_xss=1\">\x00\x1b[31m‮\x07"
                + "drop " * 100)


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


def test_a_feed_match_is_a_signal_counted_in_the_facet_and_filterable(api, tree):
    ids = ui_fixture.add_feed_records(tree)
    facets = ok(api, "/api/records")["facets"]
    feeds = [f for f in facets["signals"] if f["type"] == "feed"]
    assert feeds == [
        {"id": "feed.example-drop", "label": "Example drop list", "type": "feed", "records": 2},
        {"id": "feed.example-extra", "label": "Example extra list", "type": "feed",
         "records": 1}]
    body = ok(api, "/api/records", signal="feed.example-extra", per=200)
    assert [i["id"] for i in body["items"]] == [ids["feed_a"]] and body["total"] == 1
    body = ok(api, "/api/records", signal="feed.example-drop", per=200)
    assert {i["id"] for i in body["items"]} == set(ids.values()) and body["total"] == 2
    # The facet is counted over the records every other filter selects.
    narrowed = ok(api, "/api/records", judgement="benign", per=200)["facets"]["signals"]
    assert [(f["id"], f["records"]) for f in narrowed if f["type"] == "feed"] == [
        ("feed.example-drop", 1)]
    # The Feeds filter's own value selects the same records.
    body = ok(api, "/api/records", feed="feed.example-extra", per=200)
    assert [i["id"] for i in body["items"]] == [ids["feed_a"]] and body["total"] == 1
    assert ok(api, "/api/records", indicator="feed.example-extra")["total"] == 0


def test_an_older_signal_link_leaves_its_own_group_counted_without_it(api, tree):
    ui_fixture.add_feed_records(tree)
    body = ok(api, "/api/records", signal="feed.example-extra", per=200)
    assert body["total"] == 1
    # Choosing another feed replaces the older filter, so the Feeds group counts each feed
    # as the list that choice gives; every other group is narrowed by the older filter.
    feeds = {f["id"]: f["records"] for f in body["facets"]["signals"] if f["type"] == "feed"}
    assert feeds == {"feed.example-drop": 2, "feed.example-extra": 1}
    for f in feeds:
        assert ok(api, "/api/records", feed=f)["total"] == feeds[f]
    assert sum(i["records"] for i in body["facets"]["identities"]) == 1


def test_feed_signal_ids_have_the_signal_form_for_every_feed_id():
    from agents.ui.api import SIGNAL_RE

    for fid in ("a", "x" * 48, "0-feed_1"):
        assert feedstore.FEED_ID_RE.fullmatch(fid)
        assert SIGNAL_RE.fullmatch(feed_signal_id(fid))


def test_the_record_page_lists_the_feed_matches(api, tree):
    ids = ui_fixture.add_feed_records(tree)
    body = ok(api, f"/api/records/{ids['feed_a']}")
    assert body["record"]["feed_matches"][0]["feed_id"] == "example-extra"
    assert body["findings"]["feeds"] == [
        {"feed_id": "example-extra", "feed_name": "Example extra list", "kind": "address",
         "value": "198.51.100.81/32", "feed_date": "2026-12-02T06:00:00Z",
         "signal": "feed.example-extra"},
        {"feed_id": "example-drop", "feed_name": "Example drop list", "kind": "address",
         "value": "198.51.100.0/24", "feed_date": "2026-12-01T06:00:00Z",
         "signal": "feed.example-drop"}]
    assert "feed Example drop list: 198.51.100.0/24, feed of 2026-12-01" in \
        body["findings"]["lines"]
    assert body["findings"]["behaviours"] == [] and body["findings"]["indicators"] == []


def test_a_record_without_feed_matches_is_served_as_before(api, tree):
    ui_fixture.add_feed_records(tree)
    body = ok(api, f"/api/records/{tree.ids['session_a']}")
    assert "feed_matches" not in body["record"]
    assert "feeds" not in body.get("findings", {})
    items = ok(api, "/api/records", per=200)["items"]
    assert all("feed_matches" not in i for i in items)


def test_a_hostile_feed_name_is_stored_bounded_and_served_as_inert_text(api, tree):
    ids = ui_fixture.add_feed_records(tree, name=HOSTILE_NAME)
    raw = (tree.reports / "campaigns" / f"{ids['feed_b']}.json").read_text()
    stored = json.loads(raw)["feed_matches"][0]["feed_name"]
    assert len(stored) <= feedstore.MAX_NAME_LEN
    assert all(c.isprintable() for c in stored)
    assert stored.startswith("<img src=x onerror=")
    label = {f["id"]: f["label"] for f in ok(api, "/api/records")["facets"]["signals"]}[
        "feed.example-drop"]
    assert label == stored
    body = ok(api, f"/api/records/{ids['feed_b']}")
    assert body["findings"]["feeds"][0]["feed_name"] == stored
    for text in (label, body["findings"]["feeds"][0]["feed_name"]):
        assert not any(ord(c) < 0x20 or c in "‮\x7f" for c in text)


def test_a_feed_match_never_enters_the_queue_summary_or_its_view_hash(api, tree):
    from agents import triage
    from agents.feedstore import FeedMatch

    before = [c for c in ok(api, "/api/queue", all="1")["items"] if c["record"]]
    assert before
    rid = before[0]["record"]["id"]
    path = next(p for sub in ("sessions", "campaigns")
                for p in [tree.reports / sub / f"{rid}.json"] if p.exists())
    record = triage.TriageRecord.model_validate_json(path.read_text())
    match = FeedMatch("example-drop", "Example drop list", "address",
                      str(ipaddress.ip_network(record.src_ip)),
                      "2026-12-01T06:00:00Z")
    triage.write_record(triage.with_feeds(record, lambda src: [match]), tree.reports)
    assert triage.load_records(tree.reports) and "feed_matches" in path.read_text()
    after = [c for c in ok(api, "/api/queue", all="1")["items"] if c["record"]]
    assert [c["view_hash"] for c in before] == [c["view_hash"] for c in after]
    assert [c["record"] for c in before] == [c["record"] for c in after]


def test_a_file_hash_match_is_a_feed_signal_and_listed_on_its_file(api, tree):
    ids = ui_fixture.add_file_feed_records(tree)
    facets = ok(api, "/api/records")["facets"]["signals"]
    assert {"id": "feed.example-hashes", "label": "Example hash list", "type": "feed",
            "records": 1} in facets
    body = ok(api, "/api/records", signal="feed.example-hashes", per=200)
    assert [i["id"] for i in body["items"]] == [ids["file_a"]]
    record = ok(api, f"/api/records/{ids['file_a']}")["record"]
    first, second, gone = record["files"]
    assert first["feed_matches"] == [
        {"feed_id": "example-hashes", "feed_name": "Example hash list", "kind": "hash",
         "value": ui_fixture.FILE_SHA, "feed_date": "2026-12-03T06:00:00Z"}]
    # Entries without a match are served exactly as before.
    assert "feed_matches" not in second and "feed_matches" not in gone
    assert "feed_matches" not in record


def test_a_hostile_hash_feed_name_is_inert_text(api, tree):
    ids = ui_fixture.add_file_feed_records(tree, name=HOSTILE_NAME)
    record = ok(api, f"/api/records/{ids['file_a']}")["record"]
    name = record["files"][0]["feed_matches"][0]["feed_name"]
    assert len(name) <= feedstore.MAX_NAME_LEN and name.startswith("<img src=x onerror=")
    assert not any(ord(c) < 0x20 or c in "‮\x7f" for c in name)
    label = {f["id"]: f["label"] for f in ok(api, "/api/records")["facets"]["signals"]}[
        "feed.example-hashes"]
    assert label == name


def test_a_malwarebazaar_family_is_a_feed_signal_and_listed_on_its_file(api, tree):
    ids = ui_fixture.add_file_feed_records(tree, family="Examplebot (Mirai-like) v2.1")
    facets = ok(api, "/api/records")["facets"]["signals"]
    assert {"id": "malware.examplebot-mirai-like-v2-1", "label": "Examplebot (Mirai-like) v2.1",
            "type": "feed", "records": 1} in facets
    for key in ("signal", "feed"):
        body = ok(api, "/api/records", **{key: "malware.examplebot-mirai-like-v2-1"}, per=200)
        assert [i["id"] for i in body["items"]] == [ids["file_a"]]
    first, second, gone = ok(api, f"/api/records/{ids['file_a']}")["record"]["files"]
    assert (first["family"], first["first_seen"], first["file_type"]) == (
        "Examplebot (Mirai-like) v2.1", "2026-11-30", "elf")
    for entry in (second, gone):
        assert not {"family", "first_seen", "file_type"} & set(entry)


def test_a_record_without_a_family_has_no_malware_signal(api, tree):
    ui_fixture.add_file_feed_records(tree)
    facets = ok(api, "/api/records")["facets"]["signals"]
    assert not [f for f in facets if f["id"].startswith("malware.")]


def test_malware_signal_ids_have_the_signal_form():
    from agents.ui.api import SIGNAL_RE, malware_signal_id

    for family in ("A", "x" * 64, "Mirai", "Example.Bot/2 (b)", "9-lives_x"):
        sid = malware_signal_id(family)
        assert sid.startswith("malware.") and SIGNAL_RE.fullmatch(sid), sid
    assert malware_signal_id("") is None and malware_signal_id("()") is None


def test_the_files_table_sets_feed_names_as_text():
    from pathlib import Path

    js = (Path(__file__).resolve().parents[1] / "agents/ui/static/app.js").read_text()
    start = js.index("function fileOps")
    body = js[start:js.index("\n  }\n", start)]
    assert "innerHTML" not in body and "insertAdjacentHTML" not in body
    assert "f.feed_matches" in body and "m.feed_name" in body
    assert "text: family" in body and "str(f.family)" in body


def test_the_page_sets_feed_matches_as_text():
    from pathlib import Path

    js = (Path(__file__).resolve().parents[1] / "agents/ui/static/app.js").read_text()
    start = js.index("function findingsSection")
    body = js[start:js.index("\n  }\n", start)]
    assert "innerHTML" not in body and "insertAdjacentHTML" not in body
    assert "f.feeds" in body and "m.feed_name" in body and "Feed matches" in body
    facet = js[js.index("function drawSignals"):]
    facet = facet[:facet.index("\n  }\n")]
    assert '"Feeds"' in facet
