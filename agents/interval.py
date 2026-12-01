"""Authentication attempt times of one campaign, for the ``regular_interval`` behaviour rule.

A campaign is one source (an IPv4 address or an IPv6 /64) on one service inside one window
(an hour by default). Parsing the log adds the time of each authentication attempt it holds:
an ``auth_attempt`` event of a trap, or an SSH "Authentication success" or "Authentication
failed" line of a connection folded into the campaign. Times are kept in milliseconds, the
resolution every trap and the SSH honeypot write.

``AttemptTimes`` keeps the earliest ``TIMES_KEPT`` times (exact, whatever order they arrive
in) and the exact first and last time. It holds at most ``2 * TIMES_KEPT`` integers of eight
bytes (64 KB) before it trims, and eight bytes per attempt below that, so a parse holds at
most eight bytes per authentication line it read.

``measure`` sorts the kept times and takes the gaps between consecutive attempts: their
median, and how many of them, and how much of the time from first to last kept attempt,
lie within a tolerance of the median. The median ignores a few long pauses; the share of
time catches a source that sends quick bursts separated by long pauses, whose short gaps are
many but cover little of the span.
"""

from __future__ import annotations

import datetime
from array import array
from typing import Optional

TIMES_KEPT = 4096             # earliest attempt times kept per campaign


def _ms(ts: datetime.datetime) -> int:
    return int(round(ts.timestamp() * 1000))


class AttemptTimes:
    """The earliest ``TIMES_KEPT`` attempt times of a campaign in epoch milliseconds, the
    exact first and last, and how many were added."""

    __slots__ = ("_times", "first", "last", "added")

    def __init__(self) -> None:
        self._times = array("q")
        self.first: Optional[int] = None
        self.last: Optional[int] = None
        self.added = 0

    def add(self, ts: Optional[datetime.datetime]) -> None:
        if ts is None:
            return
        self.add_ms(_ms(ts))

    def add_ms(self, ms: int) -> None:
        self.added += 1
        self.first = ms if self.first is None else min(self.first, ms)
        self.last = ms if self.last is None else max(self.last, ms)
        self._times.append(ms)
        if len(self._times) >= 2 * TIMES_KEPT:
            self._trim()

    def merge(self, other: "AttemptTimes") -> None:
        for ms in other._times:
            self.add_ms(ms)
        self.added += other.added - len(other._times)
        for ms in (other.first, other.last):
            if ms is not None:
                self.first = ms if self.first is None else min(self.first, ms)
                self.last = ms if self.last is None else max(self.last, ms)

    def _trim(self) -> None:
        self._times = array("q", sorted(self._times)[:TIMES_KEPT])

    def kept(self) -> list[int]:
        """The kept times, sorted."""
        return sorted(self._times)[:TIMES_KEPT]

    def __len__(self) -> int:
        return min(len(self._times), TIMES_KEPT)


def _median(values: list[int]) -> float:
    n = len(values)
    mid = n // 2
    return float(values[mid]) if n % 2 else (values[mid - 1] + values[mid]) / 2


def measure(times: list[int], tolerance_ms: float, tolerance_ratio: float) -> Optional[dict]:
    """The gap statistics of sorted times in milliseconds: ``median_ms``, ``tolerance_ms``
    (the larger of ``tolerance_ms`` and ``tolerance_ratio`` times the median), the share of
    gaps within it of the median (``gap_share``) and the share of the time from the first to
    the last time those gaps cover (``time_share``). None with fewer than two times."""
    if len(times) < 2:
        return None
    gaps = sorted(b - a for a, b in zip(times, times[1:]))
    median = _median(gaps)
    tol = max(float(tolerance_ms), tolerance_ratio * median)
    near = [g for g in gaps if abs(g - median) <= tol]
    span = times[-1] - times[0]
    return {"median_ms": median, "tolerance_ms": tol,
            "gap_share": len(near) / len(gaps),
            "time_share": (sum(near) / span) if span > 0 else 0.0}
