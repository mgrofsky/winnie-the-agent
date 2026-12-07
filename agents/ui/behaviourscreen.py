"""The Behaviour rules part of the console's Settings screen: the operator's own behaviour
rules in ``<state dir>/behaviours.toml`` (``agents.behaviours``), edited as TOML text in
the format of the shipped files, which are never changed here.

The save rules are stricter than loading: a text is refused when it is not TOML of the
shipped shape, holds a key, table or rule kind the models do not know, has a rule that
fails its kind's model, names a ``paths_file``, repeats an id or uses a shipped id, is over
the size or rule caps, or holds a control or invisible character. A change that adds a rule
or changes anything of a rule but its ``label``, ``description``, ``notes`` and ``sources``
waits for the operator's confirmation (``agents.ui.textfilescreen``).
"""

from __future__ import annotations

from typing import Callable, Optional

from agents import behaviours
from agents.ui.textfilescreen import FileSpec

# The fields whose change leaves what a rule matches, and what its match sets off, as it
# was: the words shown for it and where its facts come from.
WORDING = ("label", "description", "notes", "sources")
CONFIRM = ("New records are matched by these rules from the next pipeline run; existing "
           "records keep their matches. A rule of a narrative kind (discovery_then_use, "
           "adaptive_retries, object_enumeration, recovery_probing, marker_reuse) can ask the "
           "analyst model about a campaign it matches, within the existing call caps. A "
           "playbook that names the rule in behaviours_any is triggered by it.")
FORMAT_DOC = "detections/README.md"
EFFECT = ("A change takes effect at the next pipeline run, for the records it writes; "
          "existing records keep their matches.")


def _fields(rule) -> dict:
    return rule.model_dump(mode="json")


def spec(live: behaviours.LiveBehaviours,
         on_change: Optional[Callable[[], None]] = None) -> FileSpec:
    """The operator behaviour rule file's ``FileSpec`` over the console's live view."""

    def shipped_ids() -> set:
        return behaviours.shipped_ids(live.listing()) | behaviours.shipped_ids(live.configured)

    def problems(text: str) -> list:
        return behaviours.save_problems(text, shipped_ids())

    def parse(text: str) -> Optional[dict]:
        found = behaviours.check_operator_text(text, shipped_ids())
        if found.problems:
            return None
        return {r.id: _fields(r) for r in found.entries}

    def significant(old: dict, new: dict) -> bool:
        keys = (set(old) | set(new)) - set(WORDING)
        return any(old.get(k) != new.get(k) for k in keys)

    def state():
        live.refresh()
        return live.operator

    def extra() -> dict:
        shipped = live.configured if live.configured is not None else live.listing()
        over = behaviours.over_cap(shipped, live.operator)
        return {"enabled": live.configured is not None,
                "shipped": len(shipped.rules) + len(shipped.inactive),
                "operator": len(live.operator.entries),
                "over_cap": over or None, "max_rules": behaviours.MAX_RULES,
                "example": behaviours.OPERATOR_EXAMPLE, "format": FORMAT_DOC,
                "effect": EFFECT}

    def changed() -> None:
        live.refresh(force=True)
        if on_change is not None:
            on_change()

    return FileSpec(kind="behaviours", file_name=behaviours.OPERATOR_FILE,
                    max_bytes=behaviours.OPERATOR_MAX_BYTES,
                    max_entries=behaviours.OPERATOR_MAX_RULES,
                    path=behaviours.operator_path, problems=problems, parse=parse,
                    significant=significant, confirm_text=CONFIRM, state=state, extra=extra,
                    on_change=changed)
