"""What the operator's TOML files in the state folder share: the indicators
(``agents.indicators``, ``indicators.toml``) and the behaviour rules (``agents.behaviours``,
``behaviours.toml``).

- ``parse`` reads a text as the save check does: size cap, no control or invisible
  character, valid TOML (the parser's own limits count as invalid TOML).
- ``where``, ``field_name``, ``hidden_field`` and ``cap_problems`` word the problems: an
  entry by position and valid id, a field by name, never a value from the file.
- ``OperatorCheck`` is what a text holds; ``OperatorState`` the file as read
  (``read``).
- ``LiveFile`` is the console's view of one such file, read again when its signature
  changes; a file that cannot be read is read again at the next refresh.
"""

from __future__ import annotations

import re
import threading
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from agents import statefile

MAX_PROBLEMS = 50
PROBLEM_CHARS = 200
KEY_SHOWN = re.compile(r"[A-Za-z0-9_.-]{1,40}")
_ID_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{1,63}")
HIDDEN = "a control or invisible character (only newline and tab are allowed)"


@dataclass(frozen=True)
class OperatorCheck:
    """What a text holds: the entries that pass, the problems that refuse the whole text,
    and the entries left out (an id used by a shipped entry or earlier in the text, or a
    field an operator entry may not use)."""
    entries: tuple = ()
    problems: tuple = ()
    left_out: tuple = ()


@dataclass(frozen=True)
class OperatorState:
    """The operator file as read. ``status``: ``none`` (no file), ``loaded``, ``unreadable``
    (there, but cannot be read: ``reason`` names the error) or ``refused`` (read, content
    refused: ``problems`` says why). A loaded file's ``problems`` name the entries left out.
    ``text`` is the file's text for display (characters a stored file never holds replaced,
    cut at the cap: ``cut``), None for ``none`` and ``unreadable``; ``sha256`` is of the
    bytes read."""
    status: str = "none"
    entries: tuple = ()
    problems: tuple = ()
    text: Optional[str] = None
    sha256: Optional[str] = None
    cut: bool = False
    reason: str = ""


def parse(text: object, max_bytes: int) -> tuple[Optional[dict], tuple]:
    """(document, ()) for a text that passes the size, character and TOML checks, else
    (None, (problem,))."""
    if not isinstance(text, str):
        return None, ("the text is not a string",)
    if len(text) > max_bytes or len(text.encode("utf-8")) > max_bytes:
        return None, (f"the text is larger than {max_bytes} bytes",)
    hidden = statefile.hidden_character(text)
    if hidden is not None:
        return None, (f"line {hidden[0]}, column {hidden[1]}: {HIDDEN}",)
    try:
        return tomllib.loads(text), ()
    except tomllib.TOMLDecodeError as exc:
        return None, (f"not valid TOML: {str(exc)[:PROBLEM_CHARS]}",)
    except ValueError:
        # The parser's own limits, such as a number of thousands of digits.
        return None, ("not valid TOML: a value the parser refuses",)
    except RecursionError:
        return None, ("not valid TOML: nested too deeply",)


def other_keys(doc: dict, table: str) -> list[str]:
    """A problem for each top-level key of ``doc`` other than ``table``."""
    out = []
    for key in doc:
        if key != table:
            shown = f" ({key})" if KEY_SHOWN.fullmatch(key) else ""
            out.append(f"a key or table other than [[{table}]]{shown}; the file holds only "
                       f"[[{table}]] entries")
    return out


def where(index: int, raw: object, word: str = "entry") -> str:
    rid = raw.get("id") if isinstance(raw, dict) else None
    if isinstance(rid, str) and _ID_RE.fullmatch(rid):
        return f"{word} {index} (id {rid})"
    return f"{word} {index}"


def field_name(loc: tuple, word: str = "entry") -> str:
    head = loc[0] if loc else None
    if isinstance(head, str) and KEY_SHOWN.fullmatch(head):
        return f"field {head}"
    return f"the {word}" if not loc else "a field"


def hidden_in(value: object, depth: int = 0) -> bool:
    """Whether a parsed value, or any string inside it (list items, table keys and values),
    holds a character a stored file never holds. TOML escapes (``"\\u202e"``) reach the
    parsed strings without appearing in the raw text."""
    if isinstance(value, str):
        return statefile.hidden_character(value) is not None
    if depth > 32:
        return True
    if isinstance(value, dict):
        return any(hidden_in(k, depth + 1) or hidden_in(v, depth + 1)
                   for k, v in value.items())
    if isinstance(value, list):
        return any(hidden_in(v, depth + 1) for v in value)
    return False


def hidden_field(raw: dict) -> Optional[str]:
    """The name of the first field of a parsed entry with a hidden character, or None."""
    for key, value in raw.items():
        if hidden_in(key):
            return "a field name"
        if hidden_in(value):
            return field_name((key,))
    return None


def cap_problems(problems: list) -> tuple:
    if len(problems) <= MAX_PROBLEMS:
        return tuple(problems)
    return tuple(problems[:MAX_PROBLEMS]) + (f"and {len(problems) - MAX_PROBLEMS} more "
                                             "problems",)


def read(path: Path, max_bytes: int, check: Callable[[str], OperatorCheck]) -> OperatorState:
    """The operator file at ``path``, checked with ``check``. Never raises."""
    try:
        found = statefile.read(path, max_bytes)
    except statefile.Unreadable as exc:
        return OperatorState("unreadable", reason=str(exc)[:60])
    if found is None:
        return OperatorState()
    shown = statefile.shown(found.raw[:max_bytes].decode("utf-8", "replace"))
    base = {"text": shown, "sha256": found.sha256, "cut": found.over}
    if found.over:
        return OperatorState("refused", problems=(
            f"the file is larger than {max_bytes} bytes",), **base)
    if found.text is None:
        return OperatorState("refused", problems=("the file is not UTF-8 text",), **base)
    checked = check(found.text)
    if checked.problems:
        return OperatorState("refused", problems=checked.problems, **base)
    return OperatorState("loaded", entries=checked.entries, problems=checked.left_out, **base)


_UNSET = object()


class LiveFile:
    """The console's view of one operator file, read again when its signature changes (or
    on ``refresh(force=True)``). A file that cannot be read is read again at the next
    ``refresh``. Thread-safe. A subclass gives the file (``path``), reads it (``_read``,
    with the lock held), logs a change of state (``_log``) and takes the new state
    (``_take``, with the lock held). Test a view with ``is not None``, never by its truth."""

    live = True

    def __init__(self, state_dir) -> None:
        self.state_dir = Path(state_dir) if state_dir is not None else None
        self.generation = 0
        self._operator = OperatorState()
        self._sig: object = _UNSET
        self._lock = threading.Lock()

    def path(self) -> Path:
        raise NotImplementedError

    def _read(self) -> OperatorState:
        raise NotImplementedError

    def _log(self, state: OperatorState) -> None:
        raise NotImplementedError

    def _take(self, state: OperatorState) -> None:
        raise NotImplementedError

    def refresh(self, force: bool = False) -> bool:
        """Read the operator file again when it changed (or ``force``). True when the
        entries in force changed."""
        if self.state_dir is None:
            return False
        with self._lock:
            sig = statefile.signature(self.path())
            if not force and self._sig is not _UNSET and sig == self._sig:
                return False
            state = OperatorState() if sig is None else self._read()
            # A file that cannot be read is tried again at the next refresh.
            self._sig = _UNSET if state.status == "unreadable" else sig
            old = self._operator
            if (state.status, state.problems, state.reason) != \
                    (old.status, old.problems, old.reason):
                self._log(state)
            changed = [e.model_dump() for e in state.entries] != \
                [e.model_dump() for e in old.entries]
            self._operator = state
            self._take(state)
            if changed:
                self.generation += 1
            return changed

    @property
    def operator(self) -> OperatorState:
        return self._operator
