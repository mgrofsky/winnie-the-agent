"""How a shell trap's first command line arrived: keys one at a time with a person's gaps,
or the whole line at once.

The trap calls ``chunk`` (or ``feed_text``) for each piece of input as it arrives, before any
line editing, and the first line that ends with something on it is measured: how many
pieces carried it, how many keys, the gaps between pieces, and the backspaces. Nothing of
the keys themselves is kept. ``judgment`` then says:

- ``sent``: no terminal (an exec request, a client that never negotiated a terminal), the
  line arrived ahead of the prompt or together with more input, in one piece (unless the
  client may send whole lines itself, ``line_mode``), or in pieces at paste speed (every gap
  under ``BURST_GAP_MS``).
- ``typed``: a backspace, or pieces whose median gap is at least ``TYPED_GAP_MS``.
- ``unknown``: no line seen, one piece from a client that may be in line mode (a Telnet
  client echoing locally sends each line whole, typed or not), or gaps in between.

Every count is bounded; at most ``MAX_STAMPS`` arrival times are kept.
"""

from __future__ import annotations

import statistics
import time
from typing import Callable

TYPED_GAP_MS = 25.0
BURST_GAP_MS = 10.0
MAX_STAMPS = 256
MAX_COUNT = 100_000
TERMINATORS = "\r\n"
BACKSPACES = "\x7f\x08"


class KeyTiming:
    """Arrival of the first non-empty input line of one connection."""

    def __init__(self, terminal: bool = True, line_mode: bool = False,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.terminal = terminal
        self.line_mode = line_mode
        self.clock = clock
        self.done = False           # the first line has ended: nothing more is measured
        self.ahead = False          # the line was already waiting when measuring began
        self.followed = False       # more input arrived in the same piece as the line's end
        self.chunks = 0
        self.keys = 0
        self.backspaces = 0
        self.stamps: list[float] = []

    def _reset(self) -> None:
        self.chunks = self.keys = self.backspaces = 0
        self.stamps.clear()

    def chunk(self, keys: int, backspaces: int = 0, ended: bool = False,
              followed: bool = False, empty_line: bool = False) -> None:
        """One piece of input: ``keys`` characters of the line in it (backspaces included),
        whether it ``ended`` the line, and whether more input came after that end in the
        same piece. ``empty_line``: the piece ended a line with nothing on it, which starts
        the measure again."""
        if self.done:
            return
        if empty_line and not keys:
            self._reset()
            return
        if keys <= 0 and not ended:
            return
        self.chunks = min(self.chunks + 1, MAX_COUNT)
        self.keys = min(self.keys + max(0, keys), MAX_COUNT)
        self.backspaces = min(self.backspaces + max(0, backspaces), MAX_COUNT)
        if len(self.stamps) < MAX_STAMPS:
            self.stamps.append(self.clock())
        if ended:
            self.done = True
            self.followed = bool(followed)

    def feed_text(self, text: str) -> None:
        """One piece of SSH channel input as text."""
        if self.done or not text:
            return
        start = 0
        n = len(text)
        while start < n and not self.done:
            end = start
            while end < n and text[end] not in TERMINATORS:
                end += 1
            part = text[start:end]
            keys = len(part)
            backspaces = sum(1 for c in part if c in BACKSPACES)
            if end >= n:
                self.chunk(keys, backspaces)
                return
            rest = text[end + 1:].lstrip(TERMINATORS)
            if not keys and not self.chunks:
                self.chunk(0, empty_line=True)
            else:
                self.chunk(keys, backspaces, ended=True, followed=bool(rest))
            start = end + 1

    def mark_ahead(self) -> None:
        """The first line was already complete before measuring began."""
        if not self.done:
            self.ahead = True
            self.done = True

    def gaps_ms(self) -> list[float]:
        return [(b - a) * 1000.0 for a, b in zip(self.stamps, self.stamps[1:])]

    def judgment(self) -> str:
        if not self.terminal:
            return "sent"
        if not self.done:
            return "unknown"
        if self.ahead or self.followed:
            return "sent"
        if self.backspaces:
            return "typed"
        if self.chunks <= 1:
            return "unknown" if self.line_mode else "sent"
        gaps = self.gaps_ms()
        if not gaps:
            return "unknown"
        if statistics.median(gaps) >= TYPED_GAP_MS:
            return "typed"
        if max(gaps) < BURST_GAP_MS:
            return "sent"
        return "unknown"

    def stats(self) -> dict:
        """The numbers behind the judgment, for its log event (no key contents). Every value
        is a bool or an int (gaps in whole milliseconds), the types a listener event keeps."""
        gaps = self.gaps_ms()
        out: dict = {"ack_terminal": self.terminal, "ack_chunks": self.chunks,
                     "ack_keys": self.keys, "ack_backspaces": self.backspaces}
        if gaps:
            out["ack_gap_min_ms"] = int(round(min(gaps)))
            out["ack_gap_median_ms"] = int(round(statistics.median(gaps)))
        if self.ahead:
            out["ack_ahead"] = True
        if self.followed:
            out["ack_followed"] = True
        return out


def no_terminal() -> KeyTiming:
    """The measure of a connection without a terminal (an exec request)."""
    return KeyTiming(terminal=False)
