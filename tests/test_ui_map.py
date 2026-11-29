"""Map screen API (``/api/map``): the window and its delta by cursor, the cursor's log id, the
item and source caps with ``skipped``, positions only for unmasked sources, the destination
port, judgements from triage records, the sensor's place, and the counts."""

import dataclasses
import datetime
import json
import math

import pytest

import ui_fixture
from ui_fixture import HONEYTOKEN_VALUE, MAP_PLACES, FakeGeo, build_tree, map_lines

from agents.ui import api as api_mod
from agents.ui.api import Api, parse_map_home

UTC = datetime.timezone.utc


def write_log(path, lines, mode="a"):
    with open(path, mode, encoding="utf-8") as f:
        for line in lines:
            f.write(json.dumps(line) + "\n")


@pytest.fixture
def tree(tmp_path):
    return build_tree(tmp_path / "tree")


def make(tree, lines=None, **kw):
    """An Api over ``tree`` whose clock is the tree's ``now``, with ``lines`` (default: 40 map
    lines over the last 40 seconds) appended to the log."""
    if lines is None:
        lines = map_lines(tree.now - datetime.timedelta(seconds=40), 40)
    write_log(tree.log, lines)
    kw.setdefault("geo", FakeGeo())
    return Api(tree.api_paths(), cache_seconds=0, now=lambda: tree.now, **kw)


def get(api, **query):
    if "after" in query and "log_id" not in query:
        query["log_id"] = api.events.snapshot()[1]["log_id"]
    status, body = api.get("/api/map", {k: str(v) for k, v in query.items()})
    assert status == 200, body
    return body


def test_window_load_is_the_window_oldest_first(tree):
    body = get(make(tree))
    items = body["items"]
    # 40 map lines; the fixture's own events are two hours old and outside every window.
    assert len(items) == 40 and body["skipped"] == 0 and body["window"] == "15m"
    assert [i["offset"] for i in items] == sorted(i["offset"] for i in items)
    assert body["newest"] == items[-1]["offset"] and body["log_id"]
    assert body["totals"]["events"] == 40
    first = items[0]
    assert set(first) >= {"offset", "time", "src", "service", "kind", "outcome", "username",
                          "summary", "place", "point", "dst_port"}
    assert body["located"] is True


@pytest.mark.parametrize("win,seconds", [("5m", 300), ("15m", 900), ("1h", 3600)])
def test_each_window_holds_only_its_own_events(tree, win, seconds):
    old = map_lines(tree.now - datetime.timedelta(seconds=seconds + 30), 5, seed=1)
    recent = map_lines(tree.now - datetime.timedelta(seconds=seconds - 60), 5, seed=2)
    body = get(make(tree, old + recent), window=win)
    assert len(body["items"]) == 5
    assert all(i["time"] >= (tree.now - datetime.timedelta(seconds=seconds)).isoformat()[:19]
               for i in body["items"])


@pytest.mark.parametrize("win,days", [("1d", 1), ("7d", 7), ("30d", 30)])
def test_day_week_and_month_windows(tree, win, days):
    span = datetime.timedelta(days=days)
    old = map_lines(tree.now - span - datetime.timedelta(minutes=10), 5, seed=1)
    inside = map_lines(tree.now - span + datetime.timedelta(minutes=10), 5, seed=2)
    api = make(tree, old + inside)
    base = get(api, window="1h")["totals"]["events"]
    body = get(api, window=win)
    assert body["window"] == win and body["since"] == (tree.now - span).isoformat()[:19] + "+00:00"
    times = [i["time"] for i in body["items"]]
    assert times == sorted(times) and all(t >= body["since"][:19] for t in times)
    # The five events just inside the window count; the five just outside it do not.
    older = [t for t in times if t < (tree.now - span + datetime.timedelta(minutes=11)).isoformat()[:19]]
    assert len(older) == 5 and body["totals"]["events"] >= base + 5
    assert sum(s["events"] for s in body["sources"]) == body["totals"]["events"]
    # The per-minute counts stay one hour long. The index holds the whole log, so the
    # counts cover the whole window, the first partial hour included.
    assert len(body["totals"]["per_minute"]) == api_mod.MAP_MINUTES
    assert body["history"] == {"covered_since": body["since"], "record_start": False,
                               "loading": False}


def test_delta_by_cursor_returns_only_newer_events(tree):
    api = make(tree)
    first = get(api)
    write_log(tree.log, map_lines(tree.now - datetime.timedelta(seconds=5), 3, seed=9))
    delta = get(api, after=first["newest"], log_id=first["log_id"])
    assert len(delta["items"]) == 3 and delta["skipped"] == 0
    assert all(i["offset"] > first["newest"] for i in delta["items"])
    assert delta["totals"]["events"] == 43
    assert get(api, after=delta["newest"])["items"] == []


def test_a_cursor_from_another_log_is_refused(tree):
    api = make(tree)
    status, body = api.get("/api/map", {"after": "0", "log_id": "elsewhere.0"})
    assert status == 409 and body["log_id"] == api.events.snapshot()[1]["log_id"]
    status, _ = api.get("/api/map", {"after": "0"})
    assert status == 409


@pytest.mark.parametrize("query", [{"window": "2d"}, {"window": "<b>"}, {"after": "x"},
                                   {"after": "-1"}])
def test_bad_queries_are_400(tree, query):
    status, body = make(tree).get("/api/map", query)
    assert status == 400 and "<b>" not in json.dumps(body)


def test_caps_and_skipped(tree, monkeypatch):
    monkeypatch.setattr(api_mod, "MAP_ITEMS", 10)
    monkeypatch.setattr(api_mod, "MAP_SOURCES", 3)
    api = make(tree)
    body = get(api)
    assert len(body["items"]) == 10 and body["skipped"] == 30
    # The newest ten, and the window totals still count every event.
    assert body["totals"]["events"] == 40 and len(body["sources"]) == 3
    assert sum(s["events"] for s in body["sources"]) <= 40
    first = get(api, window="15m")
    write_log(tree.log, map_lines(tree.now - datetime.timedelta(seconds=2), 25, step=0.05,
                                  seed=4))
    delta = get(api, after=first["newest"], log_id=first["log_id"])
    assert len(delta["items"]) == 10 and delta["skipped"] == 15
    # The cursor is the log's newest offset, so the skipped events are not handed out again.
    assert get(api, after=delta["newest"])["items"] == []


def test_a_class_filter_looks_up_the_busiest_sources_for_every_cursor(tree, monkeypatch):
    from agents.triage import NetClass

    monkeypatch.setattr(api_mod, "MAP_LOOKUPS", 3)
    # Three quiet sources come first in time, then three busy ones.
    quiet = ["203.0.113.13", "203.0.113.14", "203.0.113.15"]
    busy = {"198.51.100.7": 6, "198.51.100.8": 5, "198.51.100.20": 4}
    order = quiet + [src for src, n in busy.items() for _ in range(n)]
    start = tree.now - datetime.timedelta(seconds=60)
    lines = [{"timestamp": (start + datetime.timedelta(seconds=i)).isoformat(),
              "src_ip": src, "dst_port": 23, "sensor_protocol": "telnet",
              "event": "connection", "message": "connection", "task_name": f"telnet-{i}"}
             for i, src in enumerate(order)]
    hosting = NetClass(klass="hosting", provider="Example Hosting")
    nets = {src: hosting for src in [*quiet, *busy]}
    api = make(tree, lines, geo=FakeGeo(nets=nets))
    first = get(api, net="hosting")
    assert [s["src"] for s in first["sources"]] == list(busy)
    assert first["sources_complete"] is False
    assert {n["class"]: n["sources"] for n in first["networks"]} == {"hosting": 3}
    # A cursor past the quiet sources' events: the same sources, counts and facet.
    after = first["items"][0]["offset"]
    later = get(api, net="hosting", after=after)
    assert later["sources"] == first["sources"]
    assert later["sources_complete"] is False
    assert later["networks"] == first["networks"]
    assert later["totals"]["countries"] == first["totals"]["countries"]
    # Without the filter the list does not depend on lookups, so it is complete.
    assert get(api)["sources_complete"] is True


def test_sources_are_placed_and_judged(tree):
    body = get(make(tree))
    by_src = {s["src"]: s for s in body["sources"]}
    for src, s in by_src.items():
        if src in MAP_PLACES:
            cc, country, city, point = MAP_PLACES[src]
            assert s["point"] == list(point) and s["country"] == cc
            assert s["place"] == f"{city}, {country}"
        else:
            assert s["point"] is None and s["country"] is None
    # The fixture's records judge these sources (the redis campaign MALICIOUS).
    if "198.51.100.21" in by_src:
        assert by_src["198.51.100.21"]["judgement"] == "MALICIOUS"
    countries = body["totals"]["countries"]
    assert len(countries) <= 10 and sum(countries.values()) <= 40
    assert list(countries.values()) == sorted(countries.values(), reverse=True)


def test_item_judgement_is_by_source_and_service(tree):
    t = tree.now - datetime.timedelta(seconds=10)
    lines = [
        {"timestamp": t.isoformat(), "task_name": "redis-9", "src_ip": "198.51.100.21",
         "dst_port": 6379, "sensor_protocol": "redis", "event": "command",
         "message": "command", "data": {"command": "INFO"}},
        {"timestamp": t.isoformat(), "task_name": "ftp-9", "src_ip": "198.51.100.21",
         "dst_port": 21, "sensor_protocol": "ftp", "event": "connection",
         "message": "connection"},
    ]
    items = get(make(tree, lines))["items"]
    assert items[0]["judgement"] == "MALICIOUS" and items[0]["dst_port"] == 6379
    assert "judgement" not in items[1]        # no ftp record for this source


@pytest.mark.parametrize("port,expected", [(22, 22), ("-", None), (0, None), (True, None),
                                           (70000, None), ("22", None)])
def test_destination_port_is_a_real_port_or_none(tree, port, expected):
    line = {"timestamp": (tree.now - datetime.timedelta(seconds=3)).isoformat(),
            "src_ip": "203.0.113.10", "dst_port": port, "sensor_protocol": "telnet",
            "event": "connection", "message": "connection", "task_name": "telnet-1"}
    [item] = get(make(tree, [line]))["items"]
    assert item["dst_port"] == expected


def test_a_masked_source_is_not_placed(tree):
    places = dict(MAP_PLACES)
    places[HONEYTOKEN_VALUE] = ("DE", "Germany", "Berlin", (52.5, 13.4))
    line = {"timestamp": (tree.now - datetime.timedelta(seconds=3)).isoformat(),
            "src_ip": HONEYTOKEN_VALUE, "dst_port": 23, "sensor_protocol": "telnet",
            "event": "connection", "message": "connection", "task_name": "telnet-1"}
    body = get(make(tree, [line], geo=FakeGeo(places)))
    [item] = body["items"]
    assert HONEYTOKEN_VALUE not in json.dumps(body)
    assert item["point"] is None and item["place"] is None
    assert body["sources"][0]["point"] is None and body["totals"]["countries"] == {"unknown": 1}


def test_summary_and_username_are_masked_and_cleaned(tree):
    t = (tree.now - datetime.timedelta(seconds=3)).isoformat()
    lines = [{"timestamp": t, "task_name": "telnet-1", "src_ip": "203.0.113.11",
              "dst_port": 23, "sensor_protocol": "telnet", "event": "command",
              "message": "command", "username": "root\x1b[31m",
              "data": {"input": f"echo {HONEYTOKEN_VALUE} ‮{ui_fixture.SCRIPT}"}}]
    [item] = get(make(tree, lines))["items"]
    assert HONEYTOKEN_VALUE not in item["summary"] and "‮" not in item["summary"]
    assert ui_fixture.SCRIPT in item["summary"] and "\x1b" not in item["username"]


def test_sensor_point_from_config_and_without_it(tree):
    body = get(make(tree, [], sensor="lab-1"))
    assert body["sensor"] == {"name": "lab-1", "label": "lab-1",
                              "point": list(api_mod.MAP_HOME_DEFAULT), "placed": False}
    body = get(make(tree, [], sensor="lab-1", map_home=(51.5, -0.1), map_label="London lab"))
    assert body["sensor"] == {"name": "lab-1", "label": "London lab", "point": [51.5, -0.1],
                              "placed": True}


def test_without_a_lookup_nothing_is_placed(tree):
    api = Api(tree.api_paths(), cache_seconds=0, now=lambda: tree.now)
    write_log(tree.log, map_lines(tree.now - datetime.timedelta(seconds=40), 40))
    body = get(api)
    assert body["located"] is False and len(body["items"]) == 40
    assert all(i["point"] is None and i["place"] is None for i in body["items"])
    assert body["totals"]["countries"] == {"unknown": 40}


def test_a_lookup_that_raises_places_nothing(tree):
    class Broken(FakeGeo):
        def point(self, address):
            raise RuntimeError("boom")

        def lookup(self, address):
            raise RuntimeError("boom")

    body = get(make(tree, geo=Broken()))
    assert len(body["items"]) == 40 and all(i["point"] is None for i in body["items"])


def test_per_minute_counts_cover_the_window(tree):
    body = get(make(tree), window="5m")
    minutes = body["totals"]["per_minute"]
    assert 5 <= len(minutes) <= 6 and sum(m["events"] for m in minutes) == 40
    assert minutes == sorted(minutes, key=lambda m: m["minute"])


def test_without_a_log_the_map_is_empty(tree):
    paths = dataclasses.replace(tree.api_paths(), log=None)
    body = get(Api(paths, cache_seconds=0, now=lambda: tree.now))
    assert body["items"] == [] and body["sources"] == [] and body["newest"] is None


def test_the_map_is_read_only(tree):
    api = make(tree)
    before = {p: p.stat().st_mtime_ns for p in tree.root.rglob("*") if p.is_file()}
    get(api)
    get(api, after=0)
    after = {p: p.stat().st_mtime_ns for p in tree.root.rglob("*") if p.is_file()}
    assert before == after


@pytest.mark.parametrize("text,expected", [("", None), ("  ", None), (None, None),
                                           ("51.5,-0.1", (51.5, -0.1)),
                                           (" -33.9 , 151.2 ", (-33.9, 151.2)),
                                           ("90,180", (90.0, 180.0))])
def test_map_home_parses(text, expected):
    assert parse_map_home(text) == expected


@pytest.mark.parametrize("text", ["51.5", "91,0", "0,-181", "nan,0", "inf,0", "1,2,3", "x,y",
                                  "1e1,0", "51.1234567,0"])
def test_bad_map_home_is_refused_without_echo(text):
    with pytest.raises(ValueError) as err:
        parse_map_home(text)
    assert text not in str(err.value)


def _framework_record(tree, src, minutes, framework="ARTEX"):
    from agents.indicators import IndicatorMatch

    rec = ui_fixture._record(
        f"campaign-http-{src.replace('.', '_')}-{minutes:03d}", "campaign", "http", src,
        tree.now - datetime.timedelta(minutes=minutes), "SUSPICIOUS",
        indicator_matches=[IndicatorMatch(id="artex-ua-norma", framework=framework,
                                          label="ARTEX default user agent", confidence="medium",
                                          count=1)] if framework else [])
    ui_fixture.triage.write_record(rec, tree.reports)
    return rec


def test_a_source_whose_newest_record_matched_a_framework_carries_it(tree):
    _framework_record(tree, "198.51.100.7", 1)
    lines = map_lines(tree.now - datetime.timedelta(seconds=40), 20,
                      sources=["198.51.100.7", "198.51.100.20"])
    api = make(tree, lines)
    body = get(api)
    sources = {s["src"]: s for s in body["sources"]}
    assert sources["198.51.100.7"]["frameworks"] == ["ARTEX"]
    assert "frameworks" not in sources["198.51.100.20"]
    assert all(i.get("frameworks") == (["ARTEX"] if i["src"] == "198.51.100.7" else None)
               for i in body["items"])
    # A newer record without a framework match is the one the map follows.
    _framework_record(tree, "198.51.100.7", 0, framework="")
    sources = {s["src"]: s for s in get(api)["sources"]}
    assert "frameworks" not in sources["198.51.100.7"]


# ---- day, week and month from the hourly rollup --------------------------------------------

def month_lines(tree, days: int = 31, per_hour: int = 3) -> list[dict]:
    """Map lines through every hour of the last ``days`` days, in time order, none after
    the tree's ``now``."""
    start = tree.now - datetime.timedelta(days=days)
    out = []
    for h in range(days * 24):
        out += map_lines(start + datetime.timedelta(hours=h), per_hour,
                         step=3600 / per_hour, seed=h)
    return out


def long_api(tree, lines, tail_share: int = 10, **kw):
    """An Api whose event index starts at the last ``1/tail_share`` of the log and whose
    rollup walks back in twentieths of it. ``lines`` replace the fixture's log, whose own
    lines are newer than these and would be out of order by days."""
    write_log(tree.log, lines, mode="w")
    kw.setdefault("geo", FakeGeo())
    api = Api(tree.api_paths(), cache_seconds=0, now=lambda: tree.now, **kw)
    size = tree.log.stat().st_size
    api.events.tail_bytes = size // tail_share
    api.events.history.slice_bytes = size // 20
    return api


def log_counts(tree, since: float):
    """Events and events per source in the whole log from ``since`` to now."""
    from collections import Counter

    from agents.ui.activity import classify
    from agents.ui.logindex import iter_lines

    total, per_src, now = 0, Counter(), tree.now.timestamp()
    for _, _, rec in iter_lines(tree.log):
        if not rec:
            continue
        ts, src = classify(rec)[:2]
        if ts is not None and since <= ts <= now:
            total += 1
            if src:
                per_src[src] += 1
    return total, per_src


def loaded(api, win):
    for _ in range(200):
        body = get(api, window=win)
        if not body["history"]["loading"]:
            return body
    raise AssertionError("history never finished loading")


def ts(text: str) -> float:
    return datetime.datetime.fromisoformat(text).timestamp()


@pytest.mark.parametrize("win", ["7d", "30d"])
def test_week_and_month_count_events_older_than_the_index_holds(tree, win):
    api = long_api(tree, month_lines(tree))
    first = get(api, window=win)
    since = ts(first["since"])
    # The index holds about three days: the rest is still loading.
    assert first["history"]["loading"] is True
    covered = ts(first["history"]["covered_since"])
    assert since < covered < tree.now.timestamp() and covered % 3600 == 0
    assert first["totals"]["events"] == log_counts(tree, covered)[0]
    index_events = len(api.events.snapshot()[0])
    body = loaded(api, win)
    # Whole hours from the first one inside the window; the partial hour before it is not
    # in the index, so it is left out and the counts say so.
    whole = math.ceil(since / 3600) * 3600
    assert body["history"] == {"covered_since": api_mod._iso_ts(whole), "record_start": False,
                               "loading": False}
    total, per_src = log_counts(tree, whole)
    assert body["totals"]["events"] == total > index_events
    assert {s["src"]: s["events"] for s in body["sources"]} == dict(per_src)
    assert sum(body["totals"]["countries"].values()) <= total   # the ten busiest
    assert sum(body["totals"]["services"].values()) == total


def test_a_day_inside_the_index_counts_its_first_partial_hour(tree):
    api = long_api(tree, month_lines(tree))
    body = get(api, window="1d")
    since = ts(body["since"])
    # The index reaches back past the day's start, so the count is exact to the event.
    assert body["history"] == {"covered_since": body["since"], "record_start": False,
                               "loading": False}
    total, per_src = log_counts(tree, since)
    assert body["totals"]["events"] == total
    assert {s["src"]: s["events"] for s in body["sources"]} == dict(per_src)


def test_a_month_with_the_whole_log_indexed_is_exact(tree):
    api = long_api(tree, month_lines(tree, days=31, per_hour=1), tail_share=1)
    api.events.tail_bytes = None
    body = get(api, window="30d")
    assert body["history"] == {"covered_since": body["since"], "record_start": False,
                               "loading": False}
    assert body["totals"]["events"] == log_counts(tree, ts(body["since"]))[0]


def test_rollup_sources_are_masked_placed_and_judged_as_index_sources(tree):
    places = dict(MAP_PLACES)
    places[HONEYTOKEN_VALUE] = ("DE", "Germany", "Berlin", (52.5, 13.4))
    old = tree.now - datetime.timedelta(days=12)
    lines = month_lines(tree, per_hour=1)
    lines.insert(len(lines) // 3, {
        "timestamp": old.isoformat(), "src_ip": HONEYTOKEN_VALUE, "dst_port": 23,
        "sensor_protocol": "telnet", "event": "connection", "message": "connection",
        "task_name": "telnet-1"})
    api = long_api(tree, lines, geo=FakeGeo(places))
    body = loaded(api, "30d")
    assert HONEYTOKEN_VALUE not in json.dumps(body)
    masked = [s for s in body["sources"] if s["src"] not in MAP_PLACES
              and s["src"] != "192.0.2.99"]
    assert len(masked) == 1 and masked[0]["point"] is None and masked[0]["country"] is None
    assert masked[0]["events"] == 1 and masked[0]["last"] == api_mod._iso_ts(old.timestamp())
    by_src = {s["src"]: s for s in body["sources"]}
    cc, country, city, point = MAP_PLACES["198.51.100.21"]
    assert by_src["198.51.100.21"]["point"] == list(point)
    assert by_src["198.51.100.21"]["judgement"] == "MALICIOUS"


def test_short_windows_name_where_the_index_starts(tree):
    # The index holds under an hour: the hour's counts start at its first event.
    api = long_api(tree, month_lines(tree, days=2, per_hour=30), tail_share=64)
    body = get(api, window="1h")
    first = next(e[2] for e in api.events.snapshot()[0] if e[2] is not None)
    assert first > ts(body["since"])
    assert body["history"] == {"covered_since": api_mod._iso_ts(first), "record_start": True,
                               "loading": False}
    assert body["totals"]["events"] == log_counts(tree, first)[0]


def test_a_month_over_lines_without_times_answers_with_nothing_counted(tree):
    lines = [{"src_ip": "198.51.100.7", "sensor_protocol": "telnet", "event": "connection",
              "pad": "x" * 200} for _ in range(400)]
    api = long_api(tree, lines)
    body = get(api, window="30d")
    assert body["totals"]["events"] == 0 and body["sources"] == []
    assert body["history"]["covered_since"] is not None


@pytest.mark.parametrize("tail_share", [10, 1])
def test_a_log_younger_than_the_window_counts_from_its_first_event(tree, tail_share):
    # The log starts 36 hours back: the week's counts, and its rate, run from there.
    lines = month_lines(tree, days=2, per_hour=6)[12 * 6:]
    api = long_api(tree, lines, tail_share=tail_share)
    if tail_share == 1:
        api.events.tail_bytes = None
    body = loaded(api, "7d")
    start = ts(lines[0]["timestamp"])
    assert body["history"] == {"covered_since": api_mod._iso_ts(start), "record_start": True,
                               "loading": False}
    assert body["totals"]["events"] == len(lines) == log_counts(tree, start)[0]


def test_an_hour_over_a_ten_minute_old_log_counts_from_its_first_event(tree):
    lines = map_lines(tree.now - datetime.timedelta(minutes=10), 20, step=25)
    api = long_api(tree, lines, tail_share=1)
    api.events.tail_bytes = None
    body = get(api, window="1h")
    assert body["history"] == {"covered_since": api_mod._iso_ts(ts(lines[0]["timestamp"])),
                               "record_start": True, "loading": False}


def test_a_month_past_its_loading_names_no_record_start(tree):
    # A log longer than the window: the counts start at the first whole hour, which is not
    # where the record starts, so the screen has no start to name.
    api = long_api(tree, month_lines(tree, days=33, per_hour=1))
    body = loaded(api, "30d")
    assert body["history"]["record_start"] is False and body["history"]["loading"] is False
    assert ts(body["history"]["covered_since"]) - ts(body["since"]) < 3600


# ---- identity -------------------------------------------------------------------------------

def test_each_source_carries_its_newest_records_identity_and_the_map_filters_by_it(tree):
    _framework_record(tree, "198.51.100.7", 1)
    lines = map_lines(tree.now - datetime.timedelta(seconds=40), 20,
                      sources=["198.51.100.7", "198.51.100.20", "198.51.100.30"])
    api = make(tree, lines)
    body = get(api)
    sources = {s["src"]: s for s in body["sources"]}
    assert sources["198.51.100.7"]["identity"] == {"class": "framework", "label": "ARTEX-like"}
    assert "identity" not in sources["198.51.100.30"]       # no record: no identity
    assert body["identities"][0] == {"class": "framework", "sources": 1}
    assert body["identity"] is None

    only = get(api, identity="framework")
    assert {s["src"] for s in only["sources"]} == {"198.51.100.7"}
    assert only["items"] and all(i["src"] == "198.51.100.7" for i in only["items"])
    assert only["identity"] == "framework"
    assert only["identities"] == body["identities"]          # facet counts every source
    assert only["totals"] == body["totals"]                  # counters count every event
    none = get(api, identity="research")
    assert none["sources"] == [] and none["items"] == []


def test_the_map_says_when_its_source_list_may_be_cut_at_the_cap(tree, monkeypatch):
    lines = map_lines(tree.now - datetime.timedelta(seconds=40), 20,
                      sources=["198.51.100.7", "198.51.100.20", "198.51.100.30"])
    assert get(make(tree, lines))["sources_complete"] is True
    monkeypatch.setattr(api_mod, "MAP_SOURCES", 2)
    cut = get(make(tree, lines))
    assert len(cut["sources"]) == 2 and cut["sources_complete"] is False


@pytest.mark.parametrize("value", ["Framework", "nope", "<b>", "x" * 40])
def test_a_bad_identity_is_400(tree, value):
    status, body = make(tree).get("/api/map", {"identity": value})
    assert status == 400 and "<b>" not in json.dumps(body)


def test_a_masked_source_carries_no_identity(tree, monkeypatch):
    _framework_record(tree, "198.51.100.7", 1)
    lines = map_lines(tree.now - datetime.timedelta(seconds=40), 5, sources=["198.51.100.7"])
    api = make(tree, lines)
    monkeypatch.setattr(api, "_masker", lambda: (lambda v: "masked" if v else v))
    body = get(api)
    assert all("identity" not in s for s in body["sources"])
    assert all("identity" not in i for i in body["items"])
