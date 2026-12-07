"""The console and [known_sources]: hidden by default from records, the overview, activity
and the map, counted out of totals, shown and labelled with ``known=1``."""

from __future__ import annotations

import datetime
import json

import pytest
from ui_fixture import FakeGeo, build_tree, map_lines

from agents import knownsources
from agents.ui.api import Api

KNOWN_IP = "198.51.100.7"          # session A's source in the fixture tree
KNOWN = knownsources.from_entries([("scanner", KNOWN_IP)])


@pytest.fixture
def tree(tmp_path):
    return build_tree(tmp_path / "tree")


def _api(tree, known=KNOWN, lines=True):
    if lines:
        with open(tree.log, "a", encoding="utf-8") as f:
            for line in map_lines(tree.now - datetime.timedelta(seconds=40), 40,
                                  sources=[KNOWN_IP, "203.0.113.10", "203.0.113.11"]):
                f.write(json.dumps(line) + "\n")
    return Api(tree.api_paths(), cache_seconds=0, now=lambda: tree.now, geo=FakeGeo(),
               known_sources=known)


def ok(api, path, **query):
    status, body = api.get(path, {k: str(v) for k, v in query.items()})
    assert status == 200, (path, body)
    return body


def _srcs(items, key="src_ip"):
    return {i.get(key) for i in items}


def test_records_hide_known_sources_by_default_and_show_them_labelled(tree):
    api = _api(tree)
    hidden = ok(api, "/api/records", per=200)
    assert KNOWN_IP not in _srcs(hidden["items"]) and hidden["total"] == 4
    assert hidden["known_sources"] == {"entries": ["scanner"], "shown": False}
    shown = ok(api, "/api/records", per=200, known=1)
    assert shown["total"] == 5 and shown["known_sources"]["shown"] is True
    labelled = [i for i in shown["items"] if i["src_ip"] == KNOWN_IP]
    assert labelled and all(i["known_source"] == "scanner" for i in labelled)
    assert all(not i.get("known_source") for i in shown["items"] if i["src_ip"] != KNOWN_IP)
    # The record itself still opens, labelled.
    record = ok(api, f"/api/records/{tree.ids['session_a']}")
    assert record["known_source"] == "scanner"


def test_overview_totals_count_known_sources_out(tree):
    api = _api(tree)
    day = ok(api, "/api/overview")
    assert day["totals"]["records"] == 3 and day["totals"]["sessions"] == 1
    assert KNOWN_IP not in _srcs(day["top_sources"])
    assert tree.ids["session_a"] not in json.dumps(day["honeytoken_hits"])
    shown = ok(api, "/api/overview", known=1)
    assert shown["totals"]["records"] == 4 and shown["totals"]["sessions"] == 2
    top = {s["src_ip"]: s for s in shown["top_sources"]}
    assert top[KNOWN_IP]["known_source"] == "scanner"


def test_activity_hides_known_sources(tree):
    api = _api(tree, lines=False)
    hidden = ok(api, "/api/activity", window="7d")
    assert hidden["items"] and KNOWN_IP not in _srcs(hidden["items"], "src")
    shown = ok(api, "/api/activity", window="7d", known=1)
    mine = [i for i in shown["items"] if i["src"] == KNOWN_IP]
    assert mine and all(i["known_source"] == "scanner" for i in mine)
    assert len(shown["items"]) == len(hidden["items"]) + len(mine)


def test_map_hides_known_sources_and_counts_them_out(tree):
    api = _api(tree)
    hidden = ok(api, "/api/map")
    shown = ok(api, "/api/map", known=1)
    assert KNOWN_IP not in _srcs(hidden["items"], "src")
    assert KNOWN_IP not in _srcs(hidden["sources"], "src")
    mine = [i for i in shown["items"] if i["src"] == KNOWN_IP]
    assert mine and all(i["known_source"] == "scanner" for i in mine)
    assert hidden["totals"]["events"] == shown["totals"]["events"] - len(mine)
    def per_minute(body):
        return sum(m["events"] for m in body["totals"]["per_minute"])

    assert per_minute(hidden) == per_minute(shown) - len(mine)
    assert sum(s["events"] for s in hidden["sources"]) == hidden["totals"]["events"]


@pytest.mark.parametrize("path", ["/api/records", "/api/overview", "/api/activity", "/api/map",
                                  "/api/queue", "/api/blocklist", "/api/decoy",
                                  "/api/honeytokens"])
@pytest.mark.parametrize("value", ["2", "yes", "1 ", "-1", "x" * 200])
def test_a_malformed_control_value_is_refused(tree, path, value):
    api = _api(tree, lines=False)
    status, body = api.get(path, {"known": value})
    assert status == 400 and body == {"error": "bad query"}


# The redis campaign's source, the subject of the fixture's one pending approval.
QUEUED_IP = "198.51.100.21"
BOTH = knownsources.from_entries([("scanner", f"{KNOWN_IP}, {QUEUED_IP}")])


def test_the_queue_and_the_overview_count_leave_out_items_queued_before_the_entry(tree):
    api = _api(tree, known=BOTH, lines=False)
    hidden = ok(api, "/api/queue")
    assert hidden["total"] == 0 and hidden["known_sources"]["shown"] is False
    assert ok(api, "/api/overview")["approvals"]["pending"] == 0
    shown = ok(api, "/api/queue", known=1)
    assert [(i["approval"]["subject"], i["known_source"]) for i in shown["items"]] == \
        [(QUEUED_IP, "scanner")]
    assert ok(api, "/api/overview", known=1)["approvals"]["pending"] == 1
    # Closed items follow the control as well: the two approved blocks, one of them known.
    closed = ok(api, "/api/queue", all=1, per=200)
    assert all(i["approval"]["subject"] not in (KNOWN_IP, QUEUED_IP) for i in closed["items"])


def test_the_blocklist_hides_a_known_target_unless_shown(tree):
    api = _api(tree, lines=False)
    hidden = ok(api, "/api/blocklist")
    assert [i["target"] for i in hidden["items"]] == ["198.51.100.8"] and hidden["total"] == 1
    shown = ok(api, "/api/blocklist", known=1)
    assert {i["target"]: i.get("known_source") for i in shown["items"]} == \
        {KNOWN_IP: "scanner", "198.51.100.8": None}


def test_the_decoy_screen_hides_a_known_source_and_its_last_seen_time(tree):
    api = _api(tree, lines=False)
    assert ok(api, "/api/decoy")["source_state"]["items"] == []
    shown = ok(api, "/api/decoy", known=1)
    [entry] = shown["source_state"]["items"]
    assert entry["key"] == KNOWN_IP and entry["known_source"] == "scanner"
    assert entry["last_seen"] is not None and shown["known_sources"]["shown"] is True


def test_honeytoken_hits_count_known_sources_out(tree):
    api = _api(tree, lines=False)
    def hits(body):
        return {t["name"]: t["hits"] for t in body["tokens"]["items"]}

    assert hits(ok(api, "/api/honeytokens"))["aws_backup_key"] == 0
    assert hits(ok(api, "/api/honeytokens", known=1))["aws_backup_key"] == 1


def test_with_no_known_sources_nothing_changes(tree):
    plain = _api(tree, known=knownsources.NONE)
    body = ok(plain, "/api/records", per=200)
    assert body["total"] == 5 and "known_sources" not in body
    assert all("known_source" not in i or not i["known_source"] for i in body["items"])
    assert ok(plain, "/api/records", per=200, known=1)["total"] == 5


class _Counted:
    """KnownSources that counts its lookups."""

    def __init__(self, known):
        self.known, self.filtered = known, 0

    def __bool__(self):
        return bool(self.known)

    def __getattr__(self, name):                # entries, networks and the rest
        return getattr(self.known, name)

    def entry_for(self, address):               # labelling the items shown
        return self.known.entry_for(address)

    def holds(self, address):                   # filtering events
        self.filtered += 1
        return self.known.holds(address)


def test_filtered_events_are_kept_until_the_index_changes(tree):
    counted = _Counted(KNOWN)
    api = _api(tree, known=counted)
    ok(api, "/api/activity", window="7d")
    first = counted.filtered
    assert first >= len(api.events.snapshot()[0])
    for _ in range(5):
        ok(api, "/api/activity", window="7d")
        ok(api, "/api/map")
    assert counted.filtered == first             # the same index: nothing filtered again
    with open(tree.log, "a", encoding="utf-8") as f:
        for line in map_lines(tree.now - datetime.timedelta(seconds=5), 3, seed=3,
                              sources=[KNOWN_IP]):
            f.write(json.dumps(line) + "\n")
    body = ok(api, "/api/map")
    assert counted.filtered > first             # the index grew: filtered once more
    assert KNOWN_IP not in _srcs(body["items"], "src")
    again = counted.filtered
    ok(api, "/api/activity", window="7d")
    assert counted.filtered == again


def test_only_the_settings_routes_change_the_list(tree):
    api = _api(tree, lines=False)
    for path in ("/api/known", "/api/known_sources", "/api/records"):
        status, _ = api.post(path, {"scanner": "192.0.2.1"})
        assert status in (403, 404, 405)
    assert ok(api, "/api/records", per=200)["known_sources"]["entries"] == ["scanner"]
