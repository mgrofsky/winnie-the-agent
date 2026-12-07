"""Hourly event counts for the Map's Day, Week and Month windows.

The console's event index (``activity.EventIndex``) holds the newest lines of the event
log, about a day or two on a busy sensor. ``HourlyRollup`` sits beside it and keeps, for
each hour of the last ``KEEP_HOURS``, the hour's event count, its count per service, and
for each (source, service) pair the events and the last event time in that hour (a
source's last service is that of its latest pair). It is filled two ways, each line once:

- forward, from the lines the index reads as it follows the log (``add``, called from the
  index's ``_consume``);
- backward, from the older part of the log in slices of at most ``BACKFILL_BYTES``, one
  slice per index refresh (``backfill``), from where the index started until a slice lies
  wholly before the ``DAYS`` edge or the walk reaches the start of the file.

Lines are parsed and classified as the index does (``logindex.iter_lines``,
``activity.classify``), so both agree on what an event is and on its time, source and
service. The index's lock guards every call. Lines are not strictly in time order: as on
the map's own scan, a line is taken to be at most ``SLACK_SECONDS`` newer than every line
before it, so the counts are complete from the oldest event time read plus that slack
(``complete_since``), or from the first line when the walk reached the start of the file.

Rotation or truncation of the log, or the index falling behind and restarting near the
end of the log, clears the rollup with the index; the backward walk then starts again
from the index's new start. Only the current log file is read. Nothing is written: after
a restart the rollup is rebuilt.

Bounds: hours outside the last ``KEEP_HOURS`` (and more than ``FUTURE_HOURS`` ahead) are
not kept; an hour holds at most ``HOUR_SOURCES`` sources, ``HOUR_PAIRS`` (source,
service) pairs and ``HOUR_SERVICES`` services, and events past a cap still count in the
hour's total (events past a source or pair cap count as unattributed, like events with
no source). Source strings are cut at ``activity.SRC_CAP`` by ``classify``. Closed hours
are packed into arrays and share one copy of each string. Measured on a synthetic month
of a busy sensor, a few hundred sources an hour on two services each: under 20 MiB. The
worst case, every kept hour full at ``HOUR_SOURCES`` sources and ``HOUR_PAIRS`` pairs, each
source string unique and at its cap, is in ``WORST_CASE_MIB``
(``tests/test_ui_rollup.py`` checks it). The cached sums a window answer uses keep
``SUM_SOURCES`` sources each (``SUMS_WORST_CASE_MIB`` for all of them).
"""

from __future__ import annotations

import math
import os
import time
from array import array
from typing import Callable, Optional

from agents.ui import logindex
from agents.ui.activity import classify

HOUR = 3600
DAYS = 30
# Thirty days and one of slack, so the oldest partial hour of a month window is kept.
KEEP_HOURS = (DAYS + 1) * 24
FUTURE_HOURS = 1
HOUR_SOURCES = 800
HOUR_PAIRS = 1_600
# Every kept hour full (``HOUR_SOURCES`` unique sources at ``activity.SRC_CAP``, each on two
# services, ``HOUR_PAIRS`` pairs): measured by ``tests/test_ui_rollup.py``.
WORST_CASE_MIB = 90
# Every cached sum full (one per block of hours and one for a window's closed hours), on top
# of the hours: measured about 20 MiB.
SUMS_WORST_CASE_MIB = 25
HOUR_SERVICES = 64
SLACK_SECONDS = 300
# About 40 ms of reading and counting on a current machine, so a request that triggers a
# slice still answers well within a tenth of a second.
BACKFILL_BYTES = 8 * 1024 * 1024
# Hours summed into one cached block for the window sums.
BLOCK_HOURS = 24
# Sources a cached sum keeps (a block of hours, or the closed hours of a window): the busiest
# stay, and the events of the rest are counted as unattributed, so totals hold.
SUM_SOURCES = 5_000
INTERN_CAP = 200_000


class _Hour:
    """One hour's counts. ``cells`` maps (source, service) to [events, last time] and
    ``sources`` holds the hour's distinct sources while the hour can still change; a
    closed hour is ``packed`` into parallel arrays (sources, services, counts, seconds
    into the hour of each pair's last event)."""

    __slots__ = ("total", "services", "cells", "sources", "packed")

    def __init__(self) -> None:
        self.total = 0
        self.services: dict[str, int] = {}
        self.cells: Optional[dict[tuple, list]] = {}
        self.sources: Optional[set] = set()
        self.packed: Optional[tuple] = None

    def unpack(self, base: int) -> None:
        if self.packed is None:
            return
        srcs, svcs, counts, lasts = self.packed
        self.cells = {(s, v): [n, base + t] for s, v, n, t in zip(srcs, svcs, counts, lasts)}
        self.sources = set(srcs)
        self.packed = None

    def pack(self, base: int) -> None:
        if self.cells is None:
            return
        keys = list(self.cells)
        values = list(self.cells.values())
        self.packed = (tuple(k[0] for k in keys), tuple(k[1] for k in keys),
                       array("I", (v[0] for v in values)),
                       array("H", (min(HOUR - 1, max(0, int(v[1] - base))) for v in values)))
        self.cells = self.sources = None

    def pairs(self, base: int):
        """(source, service, events, last time) of each pair."""
        if self.packed is not None:
            srcs, svcs, counts, lasts = self.packed
            for s, v, n, t in zip(srcs, svcs, counts, lasts):
                yield s, v, n, base + t
        else:
            for (s, v), (n, t) in self.cells.items():
                yield s, v, n, t


class Counts:
    """Sums over a run of hours: ``sources`` maps a source to [events, last time, service
    of its last event], ``services`` a service to events, ``total`` every event and
    ``unattributed`` the events with no source or past an hour's source or pair cap."""

    __slots__ = ("sources", "services", "total", "unattributed")

    def __init__(self) -> None:
        self.sources: dict[str, list] = {}
        self.services: dict[str, int] = {}
        self.total = 0
        self.unattributed = 0

    def trim(self, cap: int) -> None:
        """Keep the ``cap`` busiest sources; the events of the rest become unattributed."""
        if len(self.sources) <= cap:
            return
        ranked = sorted(self.sources.items(), key=lambda kv: (-kv[1][0], kv[0]))
        self.unattributed += sum(a[0] for _, a in ranked[cap:])
        self.sources = dict(ranked[:cap])

    def copy(self) -> "Counts":
        out = Counts()
        out.sources = {s: list(a) for s, a in self.sources.items()}
        out.services = dict(self.services)
        out.total, out.unattributed = self.total, self.unattributed
        return out

    def add_hour(self, hour: _Hour, base: int) -> None:
        self.merge_pairs(hour.pairs(base), hour.total, hour.services)

    def merge(self, other: "Counts") -> None:
        sources = self.sources
        for s, (n, last, v) in other.sources.items():
            a = sources.get(s)
            if a is None:
                sources[s] = [n, last, v]
            else:
                a[0] += n
                if last >= a[1]:
                    a[1], a[2] = last, v
        for v, n in other.services.items():
            self.services[v] = self.services.get(v, 0) + n
        self.total += other.total
        self.unattributed += other.unattributed

    def merge_pairs(self, pairs, total: int, services: dict) -> None:
        sources = self.sources
        attributed = 0
        for s, v, n, last in pairs:
            attributed += n
            a = sources.get(s)
            if a is None:
                sources[s] = [n, last, v]
            else:
                a[0] += n
                if last >= a[1]:
                    a[1], a[2] = last, v
        for v, n in services.items():
            self.services[v] = self.services.get(v, 0) + n
        self.total += total
        self.unattributed += total - attributed

    def add_event(self, ts: float, src: Optional[str], service: str) -> None:
        self.total += 1
        self.services[service] = self.services.get(service, 0) + 1
        if src is None:
            self.unattributed += 1
            return
        a = self.sources.get(src)
        if a is None:
            self.sources[src] = [1, ts, service]
        else:
            a[0] += 1
            if ts >= a[1]:
                a[1], a[2] = ts, service


class HourlyRollup:
    """Hourly counts of the event log beside the event index. Not locked itself: the
    index calls every method with its own lock held.

    With ``known`` (``agents.knownsources.KnownSources``), the events of a known source are
    counted apart, in ``aside`` (a rollup of its own), so ``counts`` leaves them out and
    ``counts(..., with_known=True)`` adds them back. A live view (``LiveKnown``) keeps
    ``aside`` even while it holds no entry, so entries added later are counted apart once
    the index is rebuilt."""

    def __init__(self, now: Callable[[], float] = time.time, days: int = DAYS,
                 keep_hours: int = KEEP_HOURS, sources: int = HOUR_SOURCES,
                 pairs: int = HOUR_PAIRS,
                 slice_bytes: int = BACKFILL_BYTES, known=None) -> None:
        self.known = known if known or getattr(known, "live", False) else None
        self.aside: Optional["HourlyRollup"] = HourlyRollup(
            now, days, keep_hours, sources, pairs, slice_bytes) if self.known is not None else None
        self.now = now
        self.days = days
        self.keep_hours = max(1, int(keep_hours))
        self.sources = max(1, int(sources))
        self.pairs = max(1, int(pairs))
        self.slice_bytes = max(1, int(slice_bytes))
        self.revision = 0
        self.resets = 0
        self.backfilled_bytes = 0
        self._clear()
        self.tick()

    def _clear(self) -> None:
        self._hours: dict[int, _Hour] = {}
        self._loose: set[int] = set()
        self._strings: dict[str, str] = {}
        self._blocks: dict[int, Counts] = {}
        self._closed: tuple = (None, None)
        # Byte offset the backward walk continues down from (None until the index has
        # placed its start), and whether the walk is over.
        self.frontier: Optional[int] = None
        self.done = False
        self.low: Optional[float] = None
        self.revision += 1

    def reset(self) -> None:
        """Forget everything (the index was cleared)."""
        self._clear()
        self.resets += 1
        self.backfilled_bytes = 0
        if self.aside is not None:
            self.aside.reset()

    def start(self, offset: int) -> None:
        """The index's first line is at ``offset``: walk back from there."""
        self.frontier = max(0, int(offset))
        self.done = self.frontier == 0

    def tick(self) -> None:
        """Take the time and drop hours that left the kept range. Called at the start of
        every index refresh, so ``add`` reads no clock."""
        if self.aside is not None:
            self.aside.tick()
        cur = int(self.now() // HOUR)
        self._cur = cur
        self._floor = cur - self.keep_hours + 1
        self._ceil = cur + FUTURE_HOURS
        for h in [h for h in self._hours if h < self._floor]:
            del self._hours[h]
            self._loose.discard(h)
            self._blocks.pop(h // BLOCK_HOURS, None)
            self.revision += 1
        # Sum the newest finished block once, so window sums find every whole day ready.
        done = (cur - 1) // BLOCK_HOURS - 1
        if done not in self._blocks and done * BLOCK_HOURS >= self._floor:
            self._block(done)

    def _intern(self, value: str) -> str:
        if len(self._strings) > INTERN_CAP:
            self._strings = {}
        return self._strings.setdefault(value, value)

    def add(self, ts: Optional[float], src: Optional[str], service: str) -> None:
        if ts is None:
            return
        if self.aside is not None and src is not None and self.known.holds(src):
            self.aside.add(ts, src, service)
            return
        if self.low is None or ts < self.low:
            self.low = ts
        try:
            h = int(ts // HOUR)
        except (OverflowError, ValueError):
            return
        if h < self._floor or h > self._ceil:
            return
        hour = self._hours.get(h)
        if hour is None:
            hour = self._hours[h] = _Hour()
            self._loose.add(h)
        elif hour.cells is None:
            hour.unpack(h * HOUR)
            self._loose.add(h)
        if h < self._cur:
            self.revision += 1
            self._blocks.pop(h // BLOCK_HOURS, None)
        hour.total += 1
        services = hour.services
        n = services.get(service)
        if n is not None:
            services[service] = n + 1
        elif len(services) < HOUR_SERVICES:
            services[self._intern(service)] = 1
        if src is None:
            return
        cells = hour.cells
        cell = cells.get((src, service))
        if cell is not None:
            cell[0] += 1
            if ts >= cell[1]:
                cell[1] = ts
        elif len(cells) < self.pairs:
            known = hour.sources
            if src in known:
                cells[(self._intern(src), self._intern(service))] = [1, ts]
            elif len(known) < self.sources:
                src = self._intern(src)
                known.add(src)
                cells[(src, self._intern(service))] = [1, ts]

    def pack(self) -> None:
        """Pack every hour before the previous one (those take only stray late lines)."""
        if self.aside is not None:
            self.aside.pack()
        for h in [h for h in self._loose if h < self._cur - 1]:
            hour = self._hours.get(h)
            if hour is not None:
                hour.pack(h * HOUR)
            self._loose.discard(h)

    def backfill(self, path: os.PathLike | str) -> int:
        """Read one slice of the log below ``frontier`` (the lines that start in it) and
        move the frontier to the slice's first line. Returns the bytes walked back."""
        if self.done or self.frontier is None:
            return 0
        b = self.frontier
        with open(path, "rb") as f:
            step = self.slice_bytes
            while True:
                lo = max(0, b - step)
                s = logindex._line_start(f, lo)
                if s < b or lo == 0:
                    break
                step *= 2   # one line spans the whole step: widen until a line starts
        s = min(s, b)
        newest = oldest = None
        for start, _end, rec in logindex.iter_lines(path, s):
            if start >= b:
                break
            if not rec:
                continue
            ts, src, service = classify(rec)[:3]
            self.add(ts, src, service)
            if ts is not None:
                if newest is None or ts > newest:
                    newest = ts
                if oldest is None or ts < oldest:
                    oldest = ts
        self.frontier = s
        edge = self.now() - self.days * 86_400 - SLACK_SECONDS
        if s == 0 or (newest is not None and newest < edge):
            self.done = True
        self.backfilled_bytes += b - s
        self.pack()
        if newest is not None:
            # Sum the closed blocks this slice finished now, so the first month answer
            # after the walk finds them ready. The oldest one waits for the next slice.
            low = int(oldest // HOUR) // BLOCK_HOURS + (0 if self.done else 1)
            high = min(int(newest // HOUR), self._cur) // BLOCK_HOURS
            for blk in range(max(low, self._floor // BLOCK_HOURS), high):
                self._block(blk)
        return b - s

    # -- queries --

    def complete_since(self) -> float:
        """The time from which every event of the log is counted: -inf once the walk
        reached the start of the file, inf before any event was read."""
        if self.frontier == 0:
            return -math.inf
        if self.low is None:
            return math.inf
        return self.low + SLACK_SECONDS

    def first_event(self) -> Optional[float]:
        """The oldest event time in the log once the walk reached its start, else None."""
        return self.low if self.frontier == 0 else None

    def loading(self) -> bool:
        return not self.done

    def _block(self, b: int) -> Counts:
        c = self._blocks.get(b)
        if c is None:
            c = Counts()
            for h in range(b * BLOCK_HOURS, (b + 1) * BLOCK_HOURS):
                hour = self._hours.get(h)
                if hour is not None:
                    c.add_hour(hour, h * HOUR)
            c.trim(SUM_SOURCES)
            self._blocks[b] = c
        return c

    def counts(self, first_hour: int, with_known: bool = False) -> Counts:
        """Sums over the hours from ``first_hour`` to the current one (a fresh copy). The
        closed hours' sum is cached until one of them changes; whole blocks of
        ``BLOCK_HOURS`` are cached on their own. Known sources' events are left out unless
        ``with_known``."""
        out = self._counts(first_hour)
        if with_known and self.aside is not None:
            out.merge(self.aside._counts(first_hour))
        return out

    def _counts(self, first_hour: int) -> Counts:
        cur = int(self.now() // HOUR)
        first = max(first_hour, self._floor)
        key = (first, cur, self.revision)
        cached_key, closed = self._closed
        if cached_key != key:
            closed = Counts()
            h = first
            while h < cur:
                if h % BLOCK_HOURS == 0 and h + BLOCK_HOURS <= cur:
                    closed.merge(self._block(h // BLOCK_HOURS))
                    h += BLOCK_HOURS
                else:
                    hour = self._hours.get(h)
                    if hour is not None:
                        closed.add_hour(hour, h * HOUR)
                    h += 1
                if len(closed.sources) > 2 * SUM_SOURCES:
                    closed.trim(SUM_SOURCES)
            closed.trim(SUM_SOURCES)
            self._closed = (key, closed)
        out = closed.copy()
        hour = self._hours.get(cur)
        if hour is not None and cur >= first:
            out.add_hour(hour, cur * HOUR)
        return out

    def stats(self) -> dict:
        pairs = sum(len(h.packed[0]) if h.packed is not None else len(h.cells)
                    for h in self._hours.values())
        return {"hours": len(self._hours), "pairs": pairs, "frontier": self.frontier,
                "done": self.done, "resets": self.resets,
                "backfilled_bytes": self.backfilled_bytes}
