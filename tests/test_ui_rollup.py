"""Hourly rollup beside the event index (``agents.ui.rollup``): forward fill from the
index's reads, the backward walk in slices to the 30-day edge and to the start of the file,
lines out of time order, the pair cap and the events it leaves to the hour's total,
rotation, truncation and an index left behind, hostile lines, and the worst-case memory."""

import datetime
import json
import math
import os
import random
import sys
from collections import Counter

import pytest

from agents.ui import logindex, rollup
from agents.ui.activity import EventIndex
from agents.ui.rollup import HOUR, HourlyRollup

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 11, 18, 12, 30, tzinfo=UTC).timestamp()
SOURCES = ["198.51.100.7", "198.51.100.8", "203.0.113.10", "203.0.113.11", "192.0.2.99"]
SERVICES = ["telnet", "ssh", "http", "redis"]
DEEP = "[" * 100_000 + "]" * 100_000
DEEP_OBJECT = '{"a":' * 50_000 + "1" + "}" * 50_000


def iso(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts, UTC).isoformat(timespec="milliseconds")


def ev(ts: float, src="198.51.100.7", service="telnet") -> dict:
    line = {"timestamp": iso(ts), "task_name": f"{service}-1", "dst_port": 23,
            "sensor_protocol": service, "event": "connection", "message": "connection",
            "dst_ip": "10.0.0.5", "pad": "p" * 60}
    if src is not None:
        line["src_ip"] = src
    return line


def spread(hours: float, per_hour: int, seed: int = 3, end: float = NOW) -> list[dict]:
    """``per_hour`` events an hour for ``hours`` hours up to ``end``, in time order."""
    rng = random.Random(seed)
    n = int(hours * per_hour)
    step = HOUR / per_hour
    start = end - n * step
    return [ev(start + i * step, rng.choice(SOURCES), rng.choice(SERVICES)) for i in range(n)]


def write(path, lines, mode="a"):
    with open(path, mode, encoding="utf-8") as f:
        for line in lines:
            f.write((line if isinstance(line, str) else json.dumps(line)) + "\n")


def ts_of(line: dict) -> float:
    return datetime.datetime.fromisoformat(line["timestamp"]).timestamp()


def index(log, tail=None, slice_bytes=4096, **kw):
    r = HourlyRollup(now=lambda: NOW, slice_bytes=slice_bytes, **kw)
    return EventIndex(log, min_interval=0, tail_bytes=tail, history=r), r


def drain(idx, r, limit=10_000) -> int:
    """Refresh until the backward walk is over; the number of refreshes taken."""
    for n in range(1, limit):
        idx.snapshot()
        if r.done:
            return n
    raise AssertionError("the backward walk did not finish")


def direct(lines, first_hour: int) -> tuple[int, Counter]:
    """Events and events per source in the hours from ``first_hour`` to now."""
    total, per_src = 0, Counter()
    for line in lines:
        if not isinstance(line, dict):
            continue
        h = int(ts_of(line) // HOUR)
        if first_hour <= h <= int(NOW // HOUR):
            total += 1
            if line.get("src_ip"):
                per_src[line["src_ip"]] += 1
    return total, per_src


def counted(r, first_hour):
    c = r.counts(first_hour)
    return c.total, Counter({s: a[0] for s, a in c.sources.items()})


def test_forward_fill_counts_every_hour_from_the_index_reads(tmp_path):
    log = tmp_path / "log"
    lines = spread(5, 40)
    write(log, lines)
    idx, r = index(log)
    idx.snapshot()
    assert r.done and r.frontier == 0 and r.complete_since() == -math.inf
    first = int(NOW // HOUR) - 10
    assert counted(r, first) == direct(lines, first)
    more = [ev(NOW - 30, "203.0.113.12", "ftp"), ev(NOW - 20, None, "ftp")]
    write(log, more)
    idx.snapshot()
    total, per_src = counted(r, first)
    assert total == len(lines) + 2 and per_src["203.0.113.12"] == 1
    c = r.counts(first)
    assert c.services["ftp"] == 2 and c.unattributed == 1
    assert c.sources["203.0.113.12"][1:] == [NOW - 30, "ftp"]
    # Forward lines are read once, by the index; nothing was walked back.
    assert r.backfilled_bytes == 0


def test_the_backward_walk_reads_one_slice_per_refresh_to_the_start(tmp_path):
    log = tmp_path / "log"
    lines = spread(72, 20)
    write(log, lines)
    size = log.stat().st_size
    idx, r = index(log, tail=size // 10, slice_bytes=size // 25)
    idx.snapshot()
    assert 0 < r.frontier and not r.done
    walked = r.backfilled_bytes
    assert 0 < walked <= size // 25 + 200
    refreshes = drain(idx, r)
    assert refreshes > 10 and r.frontier == 0 and r.complete_since() == -math.inf
    first = int(NOW // HOUR) - 100
    assert counted(r, first) == direct(lines, first)
    assert r.backfilled_bytes == idx.start_offset


def test_the_backward_walk_stops_past_the_thirty_day_edge(tmp_path):
    log = tmp_path / "log"
    lines = spread(40 * 24, 2)
    write(log, lines)
    size = log.stat().st_size
    idx, r = index(log, tail=size // 20, slice_bytes=size // 40)
    drain(idx, r)
    assert r.done and r.frontier > 0
    edge = NOW - 30 * 86_400
    # It stopped soon after the edge, not at the start of the file.
    oldest_read = min(ts_of(json.loads(raw)) for raw in
                      log.read_bytes()[r.frontier:].splitlines()[:5])
    assert edge - 3 * 86_400 < oldest_read < edge
    assert r.complete_since() < edge
    first = math.ceil(edge / HOUR)
    assert counted(r, first) == direct(lines, first)
    # Hours older than the kept range are not held.
    assert min(r._hours) >= int(NOW // HOUR) - rollup.KEEP_HOURS + 1


def test_lines_out_of_time_order_are_counted_once_and_coverage_is_conservative(tmp_path):
    log = tmp_path / "log"
    rng = random.Random(11)
    lines = spread(48, 30)
    for line in lines:
        line["timestamp"] = iso(ts_of(line) + rng.uniform(-200, 200))
    write(log, lines)
    size = log.stat().st_size
    idx, r = index(log, tail=size // 4, slice_bytes=size // 16)
    idx.snapshot()
    # Before the walk is done, every hour it says is complete holds every event.
    while not r.done:
        complete = r.complete_since()
        first = math.ceil(complete / HOUR)
        assert counted(r, first) == direct(lines, first)
        idx.snapshot()
    first = int(NOW // HOUR) - 60
    assert counted(r, first) == direct(lines, first)


def test_the_source_cap_leaves_the_rest_to_the_hour_total(tmp_path):
    log = tmp_path / "log"
    t = NOW - 600
    lines = [ev(t + i, src) for i, src in enumerate(SOURCES)] + [ev(t + 9, None)]
    write(log, lines)
    idx, r = index(log, sources=3)
    idx.snapshot()
    c = r.counts(int(NOW // HOUR))
    assert c.total == 6 and len(c.sources) == 3 and c.unattributed == 3
    assert sum(a[0] for a in c.sources.values()) == 3 and c.services == {"telnet": 6}
    # A source already held keeps counting, on any service, and names its last one.
    write(log, [ev(t + 20, SOURCES[0], "ftp"), ev(t + 15, SOURCES[0], "ssh")])
    idx.snapshot()
    c = r.counts(int(NOW // HOUR))
    assert c.sources[SOURCES[0]] == [3, t + 20, "ftp"] and c.services["ftp"] == 1


def test_an_hour_holds_a_bounded_number_of_services(tmp_path):
    log = tmp_path / "log"
    write(log, [ev(NOW - 100, "198.51.100.7", f"svc{i}") for i in range(rollup.HOUR_SERVICES + 20)])
    idx, r = index(log)
    idx.snapshot()
    c = r.counts(int(NOW // HOUR))
    assert len(c.services) == rollup.HOUR_SERVICES and c.total == rollup.HOUR_SERVICES + 20


def test_rotation_and_truncation_reset_it(tmp_path):
    log = tmp_path / "log"
    write(log, spread(10, 30))
    idx, r = index(log)
    idx.snapshot()
    os.replace(log, tmp_path / "log.1")
    fresh = spread(2, 5, seed=8)
    write(log, fresh)
    idx.snapshot()
    first = int(NOW // HOUR) - 20
    assert r.resets == 1 and counted(r, first) == direct(fresh, first)
    with open(log, "w", encoding="utf-8") as f:
        f.write(json.dumps(ev(NOW - 5)) + "\n")
    idx.snapshot()
    assert r.resets == 2 and r.counts(first).total == 1


def test_an_index_left_behind_starts_over_without_counting_twice(tmp_path):
    log = tmp_path / "log"
    lines = spread(30, 20)
    write(log, lines)
    size = log.stat().st_size
    idx, r = index(log, tail=size // 3, slice_bytes=size // 5)
    idx.max_bytes_per_refresh = size // 3
    drain(idx, r)
    more = spread(30, 20, seed=5, end=NOW)
    write(log, more)                       # more than the tail arrives between refreshes
    idx.snapshot()
    assert r.resets == 1
    drain(idx, r)
    first = int(NOW // HOUR) - 80
    assert counted(r, first) == direct(lines + more, first)


def test_a_line_longer_than_a_slice_does_not_stall_the_walk(tmp_path):
    log = tmp_path / "log"
    lines = spread(6, 10)
    long_line = ev(NOW - 3 * HOUR, "203.0.113.12")
    long_line["pad"] = "L" * 20_000
    lines.insert(len(lines) // 2, long_line)
    write(log, lines)
    size = log.stat().st_size
    idx, r = index(log, tail=size // 5, slice_bytes=500)
    drain(idx, r)
    first = int(NOW // HOUR) - 10
    assert counted(r, first) == direct(lines, first)


@pytest.mark.parametrize("where", ["forward", "backfill"])
def test_hostile_lines_are_passed_over(tmp_path, monkeypatch, where):
    monkeypatch.setattr(logindex, "MAX_LINE_BYTES", 4096)
    log = tmp_path / "log"
    bad = [DEEP, DEEP_OBJECT, "[1, 2]", '"text"', "{corrupt", "",
           json.dumps({"timestamp": [1], "task_name": {"a": 1}, "sensor_protocol": ["ssh"],
                       "src_ip": {}, "message": 7}),
           json.dumps({"timestamp": "not a time", "src_ip": "198.51.100.7"}),
           json.dumps(dict(ev(NOW - 50), pad="x" * 10_000)),         # over the line cap
           json.dumps(ev(NOW + 5 * HOUR)),                           # far ahead
           json.dumps(ev(NOW - 40 * 86_400)),                        # older than kept
           json.dumps({"timestamp": "9999-12-31T23:59:59+00:00", "src_ip": "a"}),
           json.dumps(dict(ev(NOW - 70), src_ip="9" * 500, sensor_protocol="<B>"))]
    good = spread(4, 10)
    if where == "forward":
        write(log, good + bad)
    else:
        write(log, bad + good)
    size = log.stat().st_size
    idx, r = index(log, tail=None if where == "forward" else size // 10, slice_bytes=2048)
    drain(idx, r)
    first = int(NOW // HOUR) - 10
    c = r.counts(first)
    # The good lines, and the one with a long source (cut) and an unknown service.
    assert c.total == len(good) + 1
    assert "9" * 46 in c.sources and c.services["unknown"] == 1


def test_counts_skip_hours_before_the_first_and_cache_until_a_change(tmp_path):
    log = tmp_path / "log"
    lines = spread(80, 6)
    write(log, lines)
    idx, r = index(log)
    idx.snapshot()
    for first in (int(NOW // HOUR) - 3, int(NOW // HOUR) - 30, int(NOW // HOUR) - 79):
        assert counted(r, first) == direct(lines, first)
    a = r.counts(int(NOW // HOUR) - 30)
    assert r._closed[1] is not None
    key = r._closed[0]
    r.counts(int(NOW // HOUR) - 30)
    assert r._closed[0] == key
    write(log, [ev(NOW - 5 * HOUR)])          # a late line for a closed hour
    idx.snapshot()
    b = r.counts(int(NOW // HOUR) - 30)
    assert r._closed[0] != key and b.total == a.total + 1


def test_worst_case_size_matches_the_documented_figure():
    r = HourlyRollup(now=lambda: NOW)
    hours = 24
    base = int(NOW // HOUR) - hours - 2
    per_source = rollup.HOUR_PAIRS // rollup.HOUR_SOURCES
    for h in range(hours):
        for i in range(rollup.HOUR_SOURCES):
            src = f"{h:x}.{i:x}".ljust(46, "-")
            for k in range(per_source):
                r.add((base + h) * HOUR + i % HOUR, src, f"svc{k}")
    r.pack()
    assert r.stats()["pairs"] == hours * rollup.HOUR_PAIRS
    seen = set()

    def size(x) -> int:
        if id(x) in seen:
            return 0
        seen.add(id(x))
        return sys.getsizeof(x)

    total = size(r._hours) + size(r._strings)
    for hour in r._hours.values():
        assert hour.packed is not None
        total += size(hour) + size(hour.services) + size(hour.packed)
        srcs, svcs, counts, lasts = hour.packed
        total += size(srcs) + size(svcs) + size(counts) + size(lasts)
        total += sum(size(s) for s in srcs) + sum(size(s) for s in svcs)
    full = total / hours * rollup.KEEP_HOURS / 2**20
    # Every kept hour full: the figure documented in ``rollup.WORST_CASE_MIB``.
    assert rollup.WORST_CASE_MIB * 0.8 < full < rollup.WORST_CASE_MIB * 1.1, full


def test_cached_sums_keep_a_bounded_number_of_sources():
    r = HourlyRollup(now=lambda: NOW)
    cur = int(NOW // HOUR)
    hours = 3 * rollup.BLOCK_HOURS
    for h in range(cur - hours, cur):
        r.add(h * HOUR + 5, "198.51.100.7", "ssh")
        r.add(h * HOUR + 6, "198.51.100.7", "ssh")
        for i in range(rollup.HOUR_SOURCES - 1):
            r.add(h * HOUR + i % HOUR, f"{h:x}.{i:x}".ljust(46, "-"), "ssh")
    r.pack()
    c = r.counts(cur - hours)
    # Every source changes each hour but one: the busiest are kept, the total holds.
    assert len(c.sources) == rollup.SUM_SOURCES and c.sources["198.51.100.7"][0] == 2 * hours
    assert sum(a[0] for a in c.sources.values()) + c.unattributed == c.total
    assert c.total == hours * (rollup.HOUR_SOURCES + 1) and c.unattributed > 0
    kept = [r._closed[1]] + list(r._blocks.values())
    assert kept and all(len(k.sources) <= rollup.SUM_SOURCES for k in kept)
    # One full sum, sized as held (its source strings are the hours' own): the documented
    # figure covers every block and the window.
    full = kept[0]
    size = sys.getsizeof(full.sources) + sum(
        sys.getsizeof(a) + sys.getsizeof(a[0]) + sys.getsizeof(a[1])
        for a in full.sources.values())
    blocks = rollup.KEEP_HOURS // rollup.BLOCK_HOURS + 2
    assert size * blocks / 2**20 < rollup.SUMS_WORST_CASE_MIB * 1.4


def test_the_pair_cap_leaves_the_rest_to_the_hour_total(tmp_path):
    log = tmp_path / "log"
    t = NOW - 600
    lines = [ev(t + i, SOURCES[0], service) for i, service in enumerate(SERVICES)]
    write(log, lines)
    idx, r = index(log, pairs=2)
    idx.snapshot()
    c = r.counts(int(NOW // HOUR))
    assert c.total == 4 and c.sources[SOURCES[0]][0] == 2 and c.unattributed == 2
    assert sum(c.services.values()) == 4
