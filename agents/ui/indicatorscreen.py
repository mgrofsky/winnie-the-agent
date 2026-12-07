"""The Indicators part of the console's Settings screen: the operator's own indicators in
``<state dir>/indicators.toml`` (``agents.indicators``), edited as TOML text in the format
of the shipped files, which are never changed here.

The save rules are stricter than loading: a text is refused when it is not TOML of the
shipped shape, holds a key or table the models do not know, has an entry that fails the
model, repeats an id or uses a shipped id, is over the size or entry caps, or holds a
control character other than newline and tab. A change that adds an entry or changes an
entry's type, match, value, protocol, class, confidence, framework, tool or techniques
waits for the operator's confirmation (``agents.ui.textfilescreen``).
"""

from __future__ import annotations

from typing import Callable, Optional

from agents import indicators
from agents.ui.textfilescreen import FileSpec

# The fields whose change alters what an entry matches, how much a match weighs, or what a
# match names: the framework and tool name the record's identity and the client family of
# the chain and client-mix rules (``agents.chain``, ``agents.identity``).
SIGNIFICANT = ("type", "match", "value", "protocol", "class", "confidence", "framework",
               "tool", "techniques")
CONFIRM = ("New records are labelled by these indicators from the next triage run; "
           "existing records keep their matches. A research class indicator can label a "
           "quiet source \"Research scanner\" in the actor assessment. A playbook that uses "
           "indicator_confidence_at_least can be triggered by them. An entry's framework or "
           "tool name joins it to the family of that name in the chain and client-mix "
           "rules.")
FORMAT_DOC = "detections/README.md"
EFFECT = ("A change takes effect at the next pipeline run, for the records it writes; "
          "existing records keep their matches.")


def _fields(ind: indicators.Indicator) -> dict:
    return {**ind.model_dump(mode="json", by_alias=True), "class": ind.cls}


def spec(live: indicators.LiveIndicators,
         on_change: Optional[Callable[[], None]] = None) -> FileSpec:
    """The operator indicator file's ``FileSpec`` over the console's live view."""

    def shipped_ids() -> set:
        ids = set(live.listing().by_id)
        if live.configured is not None:
            ids |= set(live.configured.by_id)
        return ids

    def problems(text: str) -> list:
        return indicators.save_problems(text, shipped_ids())

    def parse(text: str) -> Optional[dict]:
        found = indicators.check_operator_text(text, shipped_ids())
        if found.problems:
            return None
        return {e.id: _fields(e) for e in found.entries}

    def significant(old: dict, new: dict) -> bool:
        return any(old.get(k) != new.get(k) for k in SIGNIFICANT)

    def state():
        live.refresh()
        return live.operator

    def extra() -> dict:
        configured = live.configured
        return {"enabled": configured is not None,
                "shipped": len((configured if configured is not None
                                else live.listing()).entries),
                "operator": len(live.operator.entries),
                "example": indicators.OPERATOR_EXAMPLE, "format": FORMAT_DOC,
                "effect": EFFECT}

    def changed() -> None:
        live.refresh(force=True)
        if on_change is not None:
            on_change()

    return FileSpec(kind="indicators", file_name=indicators.OPERATOR_FILE,
                    max_bytes=indicators.OPERATOR_MAX_BYTES,
                    max_entries=indicators.OPERATOR_MAX_ENTRIES,
                    path=indicators.operator_path, problems=problems, parse=parse,
                    significant=significant, confirm_text=CONFIRM, state=state, extra=extra,
                    on_change=changed)
