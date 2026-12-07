"""An operator's TOML file in the state folder, edited as whole text from the console's
Settings screen. The operator indicators (``agents.ui.indicatorscreen``) are one such file;
any other file of the same shape takes a ``FileSpec`` of its own.

A save sends the whole text. The order of a save:

1. The request's fields, then the text's own check (``FileSpec.problems``): a refused text
   is answered 400 with every problem, and nothing is written, not even an audit record.
2. The lock beside the file (opened without following a link), then the file as it is on
   disk. A file that cannot be read (a link, not a regular file, a read error) refuses the
   save (503). A file whose content is refused counts as holding no entries, so a save
   replaces it.
3. A text identical to the file changes nothing (200). An empty text removes the file.
4. A change that adds an entry or changes what an entry matches, and any save over a file
   whose content is refused (also an empty or comment-only text), waits for the operator's
   confirmation (409 ``needs_confirmation``, with the ids added, changed and removed). The
   confirmed save carries ``confirm_hash``, the SHA-256 of the text that was confirmed, and
   ``file_sha256``, the SHA-256 of the file the confirmation was shown against (``none``
   for no file). A different text is never saved under that confirmation, and a file
   changed since is answered with a new confirmation listing the changes as they now are.
5. The audit record under ``<reports>/response`` (who, when, a change id, the ids added,
   changed and removed, the SHA-256 of the text before and after), synced with its folder;
   then the file, written atomically and read back before the swap. A write that fails
   after the record adds a second record with the same change id marked failed (500).
"""

from __future__ import annotations

import datetime
import logging
import re
import secrets
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from agents import statefile
from agents.ui.feedscreen import UNKNOWN_FIELD, Refused

log = logging.getLogger("agents.ui.textfilescreen")

SAVE_FIELDS = frozenset({"text", "confirmed", "confirm_hash", "file_sha256"})
CONFIRM_SHOWN = 20             # ids listed per group in a confirmation answer
NO_FILE = "none"               # ``file_sha256`` of a confirmation shown with no file on disk
_HASH_RE = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class FileSpec:
    """One kind of operator file.

    ``kind`` names the audit records (``*-<kind>-*.json``) and their key. ``path`` gives
    the file in a state folder. ``problems`` returns why a save of a text is refused (empty
    when it is accepted). ``parse`` returns a text's entries by id as comparable dicts, or
    None when its content is refused. ``significant`` says whether a change of one entry
    (old dict, new dict) needs the confirmation. ``state`` returns the file as the live
    view last read it (``agents.indicators.OperatorState`` or the like). ``extra`` adds
    the kind's own part of the view; ``on_change`` runs after a write."""
    kind: str
    file_name: str
    max_bytes: int
    max_entries: int
    path: Callable[[Path], Path]
    problems: Callable[[str], list]
    parse: Callable[[str], Optional[dict]]
    significant: Callable[[dict, dict], bool]
    confirm_text: str
    state: Callable[[], object]
    extra: Callable[[], dict] = dict
    on_change: Optional[Callable[[], None]] = None

    @property
    def unreadable(self) -> tuple[int, dict]:
        return 503, {"error": f"{self.file_name} in the state folder cannot be read (a link, "
                              "not a regular file, or a read error); nothing was changed. Fix "
                              "it by hand, then try again"}

    @property
    def write_failed(self) -> tuple[int, dict]:
        return 500, {"error": f"{self.file_name} could not be written; nothing was changed"}


def _bounded(ids: list) -> tuple[list, int]:
    return ids[:CONFIRM_SHOWN], max(0, len(ids) - CONFIRM_SHOWN)


class TextFileScreen:
    """The view and the save route of one operator file. Thread-safe; one per console."""

    def __init__(self, spec: FileSpec, *, state: Path, reports: Path, by: Callable[[], str],
                 now: Callable[[], datetime.datetime], actions: bool = False) -> None:
        self.spec = spec
        self.state = Path(state)
        self.reports = Path(reports)
        self.by = by
        self.now = now
        self.actions = actions
        self._write_lock = threading.Lock()

    @property
    def path(self) -> Path:
        return self.spec.path(self.state)

    # ---- reading ---------------------------------------------------------------------------

    def view(self) -> dict:
        """The file's part of ``GET /api/settings``: its state, its text as on disk (characters
        a stored file never holds replaced), its problems, and the kind's own part."""
        st = self.spec.state()
        status = getattr(st, "status", "none")
        return {"file": status, "text": getattr(st, "text", None) or "",
                "cut": bool(getattr(st, "cut", False)),
                "problems": [str(p) for p in getattr(st, "problems", ())],
                "reason": getattr(st, "reason", "") or None,
                "sha256": getattr(st, "sha256", None),
                "writable": self.actions and status != "unreadable",
                "limits": {"bytes": self.spec.max_bytes, "entries": self.spec.max_entries},
                **self.spec.extra()}

    # ---- the save --------------------------------------------------------------------------

    def save(self, body: object) -> tuple[int, object]:
        try:
            return self._save(body)
        except Refused as exc:
            return exc.answer()

    def _fields(self, body: object) -> tuple[str, bool, Optional[str], Optional[str]]:
        if not isinstance(body, dict) or set(body) - SAVE_FIELDS:
            raise Refused(UNKNOWN_FIELD[1]["error"])
        text = body.get("text")
        if not isinstance(text, str):
            raise Refused("text must be the file's whole text", "text")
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
        return text, confirmed, given, on_disk

    def _save(self, body: object) -> tuple[int, object]:
        text, confirmed, given, on_disk = self._fields(body)
        removal = not text.strip()
        if not removal:
            problems = [str(p) for p in self.spec.problems(text)]
            if problems:
                return 400, {"error": f"the text is refused; {self.spec.file_name} was not "
                                      "changed", "field": "text", "problems": problems}
        try:
            with self._write_lock, statefile.lock(self.path):
                return self._locked_save(text, removal, confirmed, given, on_disk)
        except OSError as exc:
            log.error("%s: the lock could not be taken (%s)", self.spec.kind,
                      type(exc).__name__)
            return 503, {"error": f"the lock beside {self.spec.file_name} cannot be opened (a "
                                  "link or a read error); nothing was changed"}

    def _locked_save(self, text: str, removal: bool, confirmed: bool,
                     given: Optional[str], on_disk: Optional[str]) -> tuple[int, object]:
        try:
            current = statefile.read(self.path, self.spec.max_bytes)
        except statefile.Unreadable:
            return self.spec.unreadable
        if current is None and removal:
            return 200, {"ok": True, "changed": False, "removed": False}
        if current is not None and not removal and current.raw == text.encode("utf-8"):
            return 200, {"ok": True, "changed": False}
        old = None
        if current is not None and not current.over and current.text is not None:
            old = self.spec.parse(current.text)
        refused_on_disk = current is not None and old is None
        old = old or {}
        new = {} if removal else (self.spec.parse(text) or {})
        added = [i for i in new if i not in old]
        removed = [i for i in old if i not in new]
        changed = [i for i in new if i in old and new[i] != old[i]]
        digest = statefile.text_sha256(text)
        file_digest = current.sha256 if current is not None else NO_FILE
        # Replacing a refused file always asks, whatever the new text holds.
        needs = (refused_on_disk or bool(added)
                 or any(self.spec.significant(old[i], new[i]) for i in changed))
        # The confirmation holds for this text over the file it was shown against: a file
        # changed since is answered with a new confirmation and its own lists, also when the
        # change as it now stands would need none (another console added an entry this text
        # leaves out).
        stale = (confirmed and on_disk is not None
                 and not secrets.compare_digest(on_disk, file_digest))
        if (needs or stale) and not (confirmed and given is not None and on_disk is not None
                          and secrets.compare_digest(given, digest)
                          and secrets.compare_digest(on_disk, file_digest)):
            shown = {name: _bounded(ids) for name, ids in
                     (("added", added), ("changed", changed), ("removed", removed))}
            return 409, {"error": self.spec.confirm_text, "needs_confirmation": True,
                         "confirm_hash": digest, "file_sha256": file_digest,
                         **{name: ids for name, (ids, _) in shown.items()},
                         "more": {name: more for name, (_, more) in shown.items()},
                         "replaces_refused_file": refused_on_disk}
        change = {"change": "c-" + secrets.token_hex(6),
                  "action": "remove" if removal else "save",
                  "added": added, "changed": changed, "removed": removed,
                  "sha256_before": current.sha256 if current is not None else None,
                  "sha256_after": None if removal else digest,
                  **({"replaced_refused_file": True} if refused_on_disk else {}),
                  "by": self.by()}
        self._commit(change, text, removal)
        return 200, {"ok": True, "changed": True, "removed": removal, "added": len(added),
                     "changed_entries": len(changed), "removed_entries": len(removed)}

    def _commit(self, change: dict, text: str, removal: bool) -> None:
        commit(self.spec, path=self.path, reports=self.reports, now=self.now, change=change,
               text=text, removal=removal)


def commit(spec: FileSpec, *, path: Path, reports: Path, now: Callable[[], datetime.datetime],
           change: dict, text: str, removal: bool) -> None:
    """Step 5 of a save: the audit record (``change`` under ``spec.kind``), synced; then the
    file at ``path``, written atomically and read back through ``spec.problems`` before the
    swap, or removed. A write that fails after the record adds a second record with the
    same change id marked failed. Raises ``Refused`` (500) when either fails. ``change``
    holds ``action``, ``by`` and the ``added``, ``changed`` and ``removed`` lists."""

    def audit(record: dict) -> None:
        name = f"{now().strftime('%Y%m%dT%H%M%SZ')}-{spec.kind}-{secrets.token_hex(3)}.json"
        statefile.write_audit(reports / "response" / name, record)

    def check_back(raw: bytes) -> None:
        if spec.problems(raw.decode("utf-8")):
            raise ValueError("the stored text does not pass the check")

    try:
        audit({"timestamp": now().isoformat(timespec="seconds"), spec.kind: change})
    except OSError as exc:
        log.error("%s: the console could not write an audit record (%s)", spec.kind,
                  type(exc).__name__)
        raise Refused(spec.write_failed[1]["error"], status=spec.write_failed[0]) from None
    try:
        if removal:
            statefile.remove(path)
        else:
            statefile.write(path, text, check_back)
    except (OSError, ValueError) as exc:
        log.error("%s: the console could not write a change (%s)", spec.kind,
                  type(exc).__name__)
        failed = {"timestamp": now().isoformat(timespec="seconds"),
                  spec.kind: {**change, "result": "failed", "reason": type(exc).__name__}}
        try:
            audit(failed)
        except OSError:
            log.error("%s: the failed change has no second audit record", spec.kind)
        raise Refused(spec.write_failed[1]["error"], status=spec.write_failed[0]) from None
    log.info("%s: %s %s by %s (%d added, %d changed, %d removed)", spec.kind,
             change["action"], spec.file_name, change["by"], len(change["added"]),
             len(change["changed"]), len(change["removed"]))
    if spec.on_change is not None:
        spec.on_change()
