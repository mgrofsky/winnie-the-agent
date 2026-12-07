"""The operator's on/off choice for each shipped indicator and behaviour rule.

The shipped rules stay in the repository (``detections/indicators/*.toml`` and
``detections/behaviours/*.toml``). Which of them run is the shipped default (a behaviour
rule's own ``enabled``; an indicator is on) unless the operator chose otherwise in one file
in the state directory, ``rule_choices.toml``, which the console's Rules screen writes and
which may be edited by hand::

    [indicators]
    "example-indicator" = false

    [behaviours]
    "example-behaviour" = true

A choice wins over the shipped default in both directions. A choice for an id that is not
shipped is kept and does nothing.

The file is written as the feed file is (owner-only, 0600, atomically, read back before the
swap) and read with bounds: at most ``MAX_BYTES`` bytes and ``MAX_CHOICES`` choices, ids in
the shape the rule files allow, values true or false, nothing else, never through a link.
A file that is refused is reported and the shipped defaults apply: a broken choices file
never turns a rule off.
"""

from __future__ import annotations

import contextlib
import logging
import os
import re
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Mapping, Optional

from agents.localfile import read_regular

log = logging.getLogger("agents.rulechoices")

FILE_NAME = "rule_choices.toml"
MAX_BYTES = 64 * 1024
MAX_CHOICES = 2_000
KINDS = ("indicators", "behaviours")
# The id shapes of agents.indicators and agents.behaviours, whichever is wider.
ID_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{1,63}")


class ChoicesError(ValueError):
    """The choices file is refused; the shipped defaults apply."""


def _frozen(d: Optional[Mapping] = None) -> Mapping[str, bool]:
    return MappingProxyType(dict(sorted((d or {}).items())))


@dataclass(frozen=True)
class Choices:
    indicators: Mapping[str, bool] = field(default_factory=_frozen)
    behaviours: Mapping[str, bool] = field(default_factory=_frozen)

    def of(self, kind: str) -> Mapping[str, bool]:
        return self.indicators if kind == "indicators" else self.behaviours

    def with_choice(self, kind: str, rid: str, on: bool) -> "Choices":
        return self.with_choices(kind, {rid: on})

    def without_choice(self, kind: str, rid: str) -> "Choices":
        """The choices with none for ``rid``: the rule follows its shipped default."""
        if kind not in KINDS:
            raise ChoicesError(f"kind must be one of {', '.join(KINDS)}")
        kept = {k: v for k, v in self.of(kind).items() if k != rid}
        other = {k: dict(self.of(k)) for k in KINDS if k != kind}
        return _checked({kind: kept, **other})

    def with_choices(self, kind: str, changes: Mapping[str, bool]) -> "Choices":
        if kind not in KINDS:
            raise ChoicesError(f"kind must be one of {', '.join(KINDS)}")
        merged = {**self.of(kind), **changes}
        other = {k: dict(self.of(k)) for k in KINDS if k != kind}
        return _checked({kind: merged, **other})

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Choices) and all(
            dict(self.of(k)) == dict(other.of(k)) for k in KINDS)

    def __hash__(self) -> int:
        return hash(tuple(tuple(self.of(k).items()) for k in KINDS))


def path(state_dir) -> Path:
    return Path(state_dir) / FILE_NAME


def _checked(doc: object) -> Choices:
    if not isinstance(doc, dict):
        raise ChoicesError("the rule choices file must hold [indicators] and [behaviours]")
    unknown = set(doc) - set(KINDS)
    if unknown:
        raise ChoicesError("the rule choices file holds only [indicators] and [behaviours]")
    out: dict = {}
    total = 0
    for kind in KINDS:
        table = doc.get(kind, {})
        if not isinstance(table, dict):
            raise ChoicesError(f"[{kind}] must be a table of id = true or false")
        for rid, on in table.items():
            if not isinstance(rid, str) or not ID_RE.fullmatch(rid):
                raise ChoicesError(f"[{kind}] has an id that is not a rule id")
            if not isinstance(on, bool):
                raise ChoicesError(f"[{kind}] {rid}: the choice must be true or false")
        total += len(table)
        if total > MAX_CHOICES:
            raise ChoicesError(f"more than {MAX_CHOICES} choices")
        out[kind] = _frozen(table)
    return Choices(**out)


def parse(text: str) -> Choices:
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise ChoicesError(f"the rule choices file is larger than {MAX_BYTES} bytes")
    try:
        doc = tomllib.loads(text)
    # ValueError covers TOMLDecodeError and the parser's own limits.
    except (ValueError, RecursionError) as exc:
        raise ChoicesError(f"the rule choices file is not valid TOML ({type(exc).__name__})") \
            from None
    return _checked(doc)


def load(file) -> Choices:
    """The choices in ``file``; a missing file holds none. Raises ``ChoicesError`` for a
    file that is refused (too large, not TOML, wrong shape, a link or not a regular file)."""
    try:
        raw = read_regular(file, MAX_BYTES)
    except FileNotFoundError:
        return Choices()
    except OSError as exc:
        raise ChoicesError(f"the rule choices file cannot be read ({type(exc).__name__})") \
            from None
    if len(raw) > MAX_BYTES:
        raise ChoicesError(f"the rule choices file is larger than {MAX_BYTES} bytes")
    try:
        return parse(raw.decode("utf-8"))
    except UnicodeDecodeError:
        raise ChoicesError("the rule choices file is not UTF-8") from None


def load_or_default(state_dir) -> tuple[Choices, str]:
    """(choices, error): the choices file in ``state_dir``, or none with the reason when it
    is refused (logged), so the shipped defaults apply. Never raises."""
    if state_dir is None:
        return Choices(), ""
    try:
        return load(path(state_dir)), ""
    except ChoicesError as exc:
        log.warning("%s; the shipped rule defaults apply", str(exc)[:200])
        return Choices(), str(exc)[:200]
    except Exception as exc:  # noqa: BLE001 - a broken file never stops triage
        log.warning("the rule choices file cannot be read (%s); the shipped rule defaults "
                    "apply", type(exc).__name__)
        return Choices(), "the rule choices file cannot be read"


def text(choices: Choices) -> str:
    lines = ["# Shipped indicator and behaviour rules turned on or off by the operator.",
             "# Hand editable; the console's Rules screen writes the same shape."]
    for kind in KINDS:
        lines += ["", f"[{kind}]"]
        lines += [f'"{rid}" = {"true" if on else "false"}'
                  for rid, on in sorted(choices.of(kind).items())]
    return "\n".join(lines) + "\n"


def write(file, choices: Choices) -> None:
    """Replace the choices file atomically (owner-only, 0600). The text is read back before
    the swap, so a file that would be refused is never written."""
    body = text(choices)
    if parse(body) != choices:
        raise ChoicesError("the rule choices do not survive being written")
    file = Path(file)
    file.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=file.parent, prefix=f".{file.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(body)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, file)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


# ---- applying the choices -----------------------------------------------------------------

def indicator_on(ind, choices: Choices) -> bool:
    return choices.indicators.get(ind.id, True)


def behaviour_on(rule, choices: Choices) -> bool:
    return choices.behaviours.get(rule.id, bool(rule.enabled))


def apply_indicators(found, choices: Choices):
    """``found`` (``indicators.IndicatorSet``) with the entries turned off left out of
    matching; every entry stays in ``by_id`` for the provenance of matches already
    recorded. None stays None."""
    if found is None or not choices.indicators:
        return found
    from agents.indicators import IndicatorSet

    out = IndicatorSet([e for e in found.entries if indicator_on(e, choices)], found.errors)
    out.by_id = dict(found.by_id)
    return out


def apply_behaviours(found, choices: Choices):
    """``found`` (``behaviours.RuleSet``) with each rule's ``enabled`` as chosen. None stays
    None."""
    if found is None or not choices.behaviours:
        return found
    from agents.behaviours import RuleSet

    rules = [r if behaviour_on(r, choices) == r.enabled
             else r.model_copy(update={"enabled": behaviour_on(r, choices)})
             for r in found.rules]
    return RuleSet(rules, found.errors, found.inactive)
