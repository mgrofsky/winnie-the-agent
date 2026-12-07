"""The Feature switches part of the console's Settings screen: the keys of
``agents.switches.SWITCHES``, each shown with its ``config.ini`` value, the override in
``<state dir>/settings.toml``, the effective value and where it comes from, and set on, off
or back to ``config.ini`` here.

A save names the switches it changes (``values``: switch id -> ``on``, ``off`` or
``config``); the others keep what the file holds. The order of a save:

1. The request's fields: a fixed set, only listed switch ids and the three words. A refused
   request is answered 400 and nothing is written.
2. The lock beside the file, then the file as it is on disk. A file that cannot be read
   refuses the save (503). A file whose content is refused counts as holding no values.
3. A request that changes nothing in a file that loaded (or no file) answers 200 at once.
4. Any change waits for the operator's confirmation (409 ``needs_confirmation``): each key
   whose effective value or override changes, with its old and new effective value, the
   sentence for what turning it on or off makes possible, and which processes pick it up;
   what a hand-edited file holds that the save drops; and whether it replaces a refused
   file. The confirmed save carries ``confirm_hash``, the SHA-256 of the file text it will
   write, and ``file_sha256``, of the file it was shown against (``none``: no file). A file
   changed since is answered with a new confirmation.
5. The audit record (``*-switches-*.json``: who, when, a change id, each key's override and
   effective value before and after, the SHA-256 of the file before and after), synced;
   then the file, written atomically and read back, or removed when no override is left
   (``agents.ui.textfilescreen.commit``).

The console's own views keep the values it started with (``running``); a pipeline run reads
the file at its start.
"""

from __future__ import annotations

import datetime
import re
import secrets
import threading
from pathlib import Path
from typing import Callable, Optional

from agents import statefile, switches
from agents.ui.feedscreen import UNKNOWN_FIELD, Refused
from agents.ui.textfilescreen import NO_FILE, FileSpec, commit

SAVE_FIELDS = frozenset({"values", "confirmed", "confirm_hash", "file_sha256"})
CHOICES = ("on", "off", "config")
VALUE_CAP = 40
_HASH_RE = re.compile(r"[0-9a-f]{64}")
CONFIRM = ("Feature switches change what the next pipeline run matches, labels and shows. "
           "Check each key below.")
REPLACES = ("settings.toml in the state folder is refused as it is on disk, so config.ini "
            "alone is in force; this save replaces it.")
DROPS = "The file holds entries that are not feature switches; this save leaves them out."


def _shown_value(raw: Optional[str]) -> Optional[str]:
    if raw is None:
        return None
    text = raw.strip()[:VALUE_CAP]
    return "".join(c if c.isprintable() else "?" for c in text)


def _word(on: Optional[bool]) -> Optional[str]:
    return None if on is None else ("on" if on else "off")


class SwitchScreen:
    """The view and the save route. ``config`` maps a switch id to its raw ``config.ini``
    value (None when absent), read at start; ``running`` to the value this console runs
    on. Thread-safe; one per console."""

    def __init__(self, *, state: Path, reports: Path, config: dict, running: dict,
                 by: Callable[[], str], now: Callable[[], datetime.datetime],
                 actions: bool = False) -> None:
        self.state = Path(state)
        self.reports = Path(reports)
        self.config = dict(config)
        self.running = dict(running)
        self.by = by
        self.now = now
        self.actions = actions
        self._write_lock = threading.Lock()
        self.spec = FileSpec(kind="switches", file_name=switches.FILE_NAME,
                             max_bytes=switches.MAX_BYTES, max_entries=len(switches.SWITCHES),
                             path=switches.path, problems=switches.problems,
                             parse=lambda text: None, significant=lambda a, b: True,
                             confirm_text=CONFIRM, state=lambda: None)

    @property
    def path(self) -> Path:
        return switches.path(self.state)

    def _ini(self, switch: switches.Switch) -> Optional[bool]:
        return switches.config_on(self.config.get(switch.id), switch)

    def _effective(self, switch: switches.Switch, values: dict) -> tuple[Optional[bool], str]:
        """(value, origin) as a run started now with ``values`` in force would read it."""
        if switch.id in values:
            return values[switch.id], "settings.toml"
        raw = self.config.get(switch.id)
        return self._ini(switch), "config.ini" if (raw or "").strip() else "default"

    # ---- reading ---------------------------------------------------------------------------

    def read(self) -> switches.Override:
        return switches.read(self.state)

    def view(self, override: Optional[switches.Override] = None) -> dict:
        """The Feature switches part of ``GET /api/settings``."""
        override = override or self.read()
        values = override.in_force
        rows = []
        for s in switches.SWITCHES:
            effective, origin = self._effective(s, values)
            listed = override.values.get(s.id) if override.status == "loaded" else None
            running = self.running.get(s.id)
            rows.append({"id": s.id, "section": s.section, "key": s.key, "label": s.label,
                         "effect": s.effect, "default": _word(s.default),
                         "config": _shown_value(self.config.get(s.id)),
                         "config_effective": _word(self._ini(s)),
                         "override": _word(listed), "effective": _word(effective),
                         "origin": origin, "running": _word(running),
                         "pickup": list(s.readers)})
        return {"file": override.status, "problem": override.problem or None,
                "reason": override.reason or None, "ignored": list(override.ignored),
                "sha256": override.sha256,
                "writable": self.actions and override.status != "unreadable",
                "switches": rows}

    # ---- the save --------------------------------------------------------------------------

    def save(self, body: object) -> tuple[int, object]:
        try:
            return self._save(body)
        except Refused as exc:
            return exc.answer()

    def _fields(self, body: object) -> tuple[dict, bool, Optional[str], Optional[str]]:
        if not isinstance(body, dict) or set(body) - SAVE_FIELDS:
            raise Refused(UNKNOWN_FIELD[1]["error"])
        values = body.get("values")
        if not isinstance(values, dict) or not values or \
                len(values) > len(switches.SWITCHES):
            raise Refused("values must name at least one feature switch", "values")
        for sid, choice in values.items():
            if sid not in switches.BY_ID:
                raise Refused("values names a key that is not a feature switch", "values")
            if choice not in CHOICES:
                raise Refused("each value must be on, off or config", "values")
        confirmed = body.get("confirmed", False)
        if not isinstance(confirmed, bool):
            raise Refused("confirmed must be true or false", "confirmed")
        given = body.get("confirm_hash")
        if given is not None and (not isinstance(given, str) or not _HASH_RE.fullmatch(given)):
            raise Refused("confirm_hash must be the 64-character hex value from the "
                          "confirmation", "confirm_hash")
        on_disk = body.get("file_sha256")
        if on_disk is not None and (not isinstance(on_disk, str) or not (
                on_disk == NO_FILE or _HASH_RE.fullmatch(on_disk))):
            raise Refused("file_sha256 must be the value from the confirmation",
                          "file_sha256")
        return values, confirmed, given, on_disk

    def _save(self, body: object) -> tuple[int, object]:
        requested, confirmed, given, on_disk = self._fields(body)
        try:
            with self._write_lock, statefile.lock(self.path):
                return self._locked_save(requested, confirmed, given, on_disk)
        except OSError:
            return 503, {"error": f"the lock beside {switches.FILE_NAME} cannot be opened (a "
                                  "link or a read error); nothing was changed"}

    def _locked_save(self, requested: dict, confirmed: bool, given: Optional[str],
                     on_disk: Optional[str]) -> tuple[int, object]:
        current = self.read()
        if current.status == "unreadable":
            return self.spec.unreadable
        old = current.in_force
        new = dict(old)
        for sid, choice in requested.items():
            if choice == "config":
                new.pop(sid, None)
            else:
                new[sid] = choice == "on"
        refused_on_disk = current.status == "refused"
        if new == old and not refused_on_disk:
            return 200, {"ok": True, "changed": False}
        text = switches.render(new)
        removal = not new
        digest = statefile.text_sha256(text)
        file_digest = current.sha256 if current.sha256 is not None else NO_FILE
        keys = self._changes(old, new)
        if not (confirmed and given is not None and on_disk is not None
                and secrets.compare_digest(given, digest)
                and secrets.compare_digest(on_disk, file_digest)):
            return 409, {"error": CONFIRM, "needs_confirmation": True,
                         "confirm_hash": digest, "file_sha256": file_digest,
                         "switches": keys, "dropped": list(current.ignored),
                         "replaces_refused_file": refused_on_disk}
        change = {"change": "c-" + secrets.token_hex(6),
                  "action": "remove" if removal else "save",
                  "keys": [{k: row[k] for k in ("key", "before", "after", "override_before",
                                                "override_after")} for row in keys],
                  "added": [i for i in new if i not in old],
                  "changed": [i for i in new if i in old and new[i] != old[i]],
                  "removed": [i for i in old if i not in new],
                  "sha256_before": current.sha256,
                  "sha256_after": None if removal else digest,
                  **({"replaced_refused_file": True} if refused_on_disk else {}),
                  **({"dropped": list(current.ignored)} if current.ignored else {}),
                  "by": self.by()}
        commit(self.spec, path=self.path, reports=self.reports, now=self.now, change=change,
               text=text, removal=removal)
        return 200, {"ok": True, "changed": True, "removed": removal,
                     "keys": [row["key"] for row in keys]}

    def _changes(self, old: dict, new: dict) -> list:
        """Each switch whose override or effective value changes, as the confirmation and
        the audit record list it."""
        out = []
        for s in switches.SWITCHES:
            if old.get(s.id) == new.get(s.id) and (s.id in old) == (s.id in new):
                continue
            before, before_from = self._effective(s, old)
            after, after_from = self._effective(s, new)
            note = (s.on_note if after else s.off_note) if after != before else ""
            out.append({"id": s.id, "key": s.name, "label": s.label,
                        "before": _word(before), "after": _word(after),
                        "before_from": before_from, "after_from": after_from,
                        "override_before": _word(old.get(s.id)),
                        "override_after": _word(new.get(s.id)),
                        "note": note, "pickup": list(s.readers)})
        return out
