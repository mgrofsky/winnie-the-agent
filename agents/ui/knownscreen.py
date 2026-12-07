"""The Known sources part of the console's Settings screen: every known source with its
addresses and ranges, and the operator's own entries, which the console adds, edits and
removes in ``<state dir>/known_sources.toml`` (``agents.knownsources``).

Entries in ``[known_sources]`` in ``config.ini`` are listed, marked as such, and never
changed here. A console entry follows the rules of that section (name, syntax, counts),
with a narrower widest range (/16 for IPv4, /48 for IPv6), and never reuses a
``config.ini`` name.

Each change writes an audit record to ``reports/response`` first (who, when, the action,
the entry name, and the addresses and ranges before and after), then the file, under a
lock beside it, as the Feeds and Rules screens do; a record that cannot be written stops
the change. A change that adds addresses (a new entry, or an edit that covers an address
the entry did not) is applied only with ``confirmed`` set, after the screen has said what
it means. A file whose content is refused can be replaced by a save; a link or anything
but a regular file in its place is refused.
"""

from __future__ import annotations

import datetime
import logging
import secrets
import threading
from pathlib import Path
from typing import Callable, Optional

from agents import knownsources
from agents.ui.feedscreen import NOT_FOUND, UNKNOWN_FIELD, Refused, _write_json

log = logging.getLogger("agents.ui.knownscreen")

SAVE_FIELDS = frozenset({"name", "networks", "mode", "confirmed"})
REMOVE_FIELDS = frozenset({"name"})
MODES = ("add", "replace")
FILE_REFUSED = (409, {"error": f"{knownsources.CONSOLE_FILE} in the state folder is a link "
                               "or not a regular file; fix it by hand, then try again"})
WRITE_FAILED = (500, {"error": "the known sources could not be written; nothing was "
                               "changed"})
EXISTS = (409, {"error": "an entry of that name exists; edit it instead", "field": "name"})
FROM_CONFIG = "the name is used in [known_sources] in config.ini, where that entry is changed"
CONFIRM = ("this change adds addresses: Winnie stops judging, responding to and sharing "
           "them, and what they send while the entry exists is never triaged, also after "
           "the entry is removed")
CONFIRM_SHOWN = 20          # normalized items listed in a confirmation answer


def needs_confirmation(nets: tuple) -> tuple[int, dict]:
    """The "confirmation needed" answer: the addresses and ranges as the server parsed them
    (the first ``CONFIRM_SHOWN``, with how many more), and the widest of each family, so
    a range wider than meant is seen before it is confirmed."""
    widest = []
    for version in (4, 6):
        family = [n for n in nets if n.version == version]
        if family:
            widest.append(str(min(family, key=lambda n: n.prefixlen)))
    return 409, {"error": CONFIRM, "needs_confirmation": True,
                 "networks": [str(n) for n in nets[:CONFIRM_SHOWN]],
                 "more": max(0, len(nets) - CONFIRM_SHOWN), "widest": widest}


def _widens(before: tuple, after: tuple) -> bool:
    """Whether ``after`` holds an address that no network of ``before`` holds."""
    for net in after:
        if not any(old.version == net.version and net.subnet_of(old) for old in before):
            return True
    return False


class KnownScreen:
    """The routes' work. Thread-safe; one per console. ``known`` is the console's view
    (``knownsources.LiveKnown``): its ``base`` is ``config.ini``'s entries, and it is
    refreshed after each change. ``published`` says whether a pipeline run publishes the
    console entries for the traps (an overlay is configured)."""

    def __init__(self, *, state: Path, reports: Path, known: knownsources.LiveKnown,
                 by: Callable[[], str], now: Callable[[], datetime.datetime],
                 published: bool = False, actions: bool = False,
                 on_change: Optional[Callable[[], None]] = None) -> None:
        self.state = Path(state)
        self.reports = Path(reports)
        self.known = known
        self.by = by
        self.now = now
        self.published = published
        self.actions = actions
        self.on_change = on_change
        self._write_lock = threading.Lock()

    # ---- reading ---------------------------------------------------------------------------

    def view(self) -> dict:
        """The Known sources section of ``GET /api/settings``."""
        self.known.refresh()
        path = knownsources.console_path(self.state)
        refused = knownsources.target_refused(path)
        console: tuple = ()
        problem = None
        try:
            console = knownsources.read_console(self.state)
            knownsources.combine(self.known.base, console)
        except knownsources.ConfigError as exc:
            problem = str(exc)[:300]
        entries = [{"name": name, "networks": [str(n) for n in nets], "from": "config"}
                   for name, nets in self.known.base.entries]
        config_names = set(self.known.base.names())
        # A console entry whose name config.ini also uses is marked: it is not in force,
        # and Remove clears the clash.
        entries += [{"name": name, "networks": [str(n) for n in nets], "from": "console",
                     **({"clash": True} if name in config_names else {})}
                    for name, nets in console]
        return {"entries": entries, "problem": problem,
                "writable": self.actions and refused is None,
                "published": self.published,
                "limits": {"entries": knownsources.MAX_ENTRIES,
                           "networks": knownsources.MAX_NETWORKS,
                           "widest_ipv4": knownsources.CONSOLE_MIN_PREFIX[4],
                           "widest_ipv6": knownsources.CONSOLE_MIN_PREFIX[6]}}

    # ---- changes -------------------------------------------------------------------------------

    def _current(self) -> tuple[tuple, Optional[str]]:
        """(console entries, why the file is not read) under the lock. A file whose content
        is refused counts as holding none, so a save replaces it; a link or a non-regular
        file is refused."""
        if knownsources.target_refused(knownsources.console_path(self.state)):
            raise Refused(FILE_REFUSED[1]["error"], status=FILE_REFUSED[0])
        try:
            return knownsources.read_console(self.state), None
        except knownsources.ConfigError as exc:
            return (), str(exc)[:300]

    def _audit(self, record: dict) -> None:
        now = self.now()
        name = f"{now.strftime('%Y%m%dT%H%M%SZ')}-known-{secrets.token_hex(3)}.json"
        _write_json(self.reports / "response" / name, record)

    def _commit(self, new: tuple, audit: dict) -> None:
        """Check the full file text, write the audit record, then the file. A refusal
        found by the check leaves no record (400); a write that fails after the record
        leaves a second record for the same change marked failed (500)."""
        try:
            body = knownsources.console_body(self.state, new)
        except knownsources.ConfigError as exc:
            raise Refused(str(exc)[:300]) from None
        record = {"timestamp": self.now().isoformat(timespec="seconds"),
                  "known_source": {**audit, "by": self.by()}}
        try:
            self._audit(record)
        except OSError as exc:
            log.error("known sources: the console could not write an audit record (%s)",
                      type(exc).__name__)
            raise Refused(WRITE_FAILED[1]["error"], status=WRITE_FAILED[0]) from None
        try:
            knownsources.write_console_body(self.state, body)
        except OSError as exc:
            log.error("known sources: the console could not write a change (%s)",
                      type(exc).__name__)
            failed = {"timestamp": self.now().isoformat(timespec="seconds"),
                      "known_source": {**record["known_source"], "result": "failed",
                                       "reason": type(exc).__name__}}
            try:
                self._audit(failed)
            except OSError:
                log.error("known sources: the failed change has no second audit record")
            raise Refused(WRITE_FAILED[1]["error"], status=WRITE_FAILED[0]) from None
        log.info("known sources: %s %s by %s", audit["action"], audit["name"],
                 record["known_source"]["by"])
        self.known.refresh()
        if self.on_change is not None:
            self.on_change()

    @staticmethod
    def _fields(body: object, allowed: frozenset) -> dict:
        if not isinstance(body, dict) or set(body) - allowed:
            raise Refused(UNKNOWN_FIELD[1]["error"])
        return body

    def _name(self, value: object) -> str:
        if not knownsources.valid_name(value):
            raise Refused(f"[{knownsources.SECTION}] {knownsources.NAME_RULE}", "name")
        if value in self.known.base.names():
            raise Refused(FROM_CONFIG, "name", status=409)
        return value

    def save(self, body: dict) -> tuple[int, object]:
        """Add one entry (``mode`` ``add``) or replace one (``replace``)."""
        try:
            fields = self._fields(body, SAVE_FIELDS)
            mode = fields.get("mode", "add")
            if mode not in MODES:
                raise Refused("mode must be add or replace", "mode")
            confirmed = fields.get("confirmed", False)
            if not isinstance(confirmed, bool):
                raise Refused("confirmed must be true or false", "confirmed")
            name = self._name(fields.get("name"))
            try:
                _, nets = knownsources.console_entry(
                    name, knownsources.split_items(fields.get("networks")))
            except knownsources.ConfigError as exc:
                raise Refused(str(exc)[:300], "networks") from None
            with self._locked():
                current, unread = self._current()
                old = dict(current)
                if mode == "add" and name in old:
                    return EXISTS
                if mode == "replace" and name not in old:
                    return NOT_FOUND
                before = old.get(name, ())
                if mode == "replace" and tuple(nets) == tuple(before):
                    return 200, self._answer(name, nets, changed=False)
                if _widens(before, nets) and not confirmed:
                    return needs_confirmation(tuple(nets))
                new = tuple((n, nets if n == name else v) for n, v in current) \
                    if name in old else tuple(current) + ((name, nets),)
                try:
                    knownsources.combine(self.known.base, new)
                except knownsources.ConfigError as exc:
                    raise Refused(str(exc)[:300], "name") from None
                self._commit(new, {
                    "action": mode, "name": name,
                    "before": [str(n) for n in before] if name in old else None,
                    "after": [str(n) for n in nets],
                    **({"replaced_unreadable_file": unread} if unread else {})})
            return 200, self._answer(name, nets, changed=True)
        except Refused as exc:
            return exc.answer()

    def remove(self, body: dict) -> tuple[int, object]:
        try:
            fields = self._fields(body, REMOVE_FIELDS)
            name = fields.get("name")
            if not knownsources.valid_name(name):
                return NOT_FOUND
            with self._locked():
                current, _unread = self._current()
                old = dict(current)
                if name not in old:
                    # A console entry whose name config.ini now uses is removed above;
                    # the config.ini entry itself is changed only there.
                    if name in self.known.base.names():
                        raise Refused(FROM_CONFIG, "name", status=409)
                    return NOT_FOUND
                new = tuple((n, v) for n, v in current if n != name)
                self._commit(new, {"action": "remove", "name": name,
                                   "before": [str(n) for n in old[name]], "after": None})
            return 200, {"ok": True, "name": name, "removed": True}
        except Refused as exc:
            return exc.answer()

    def _locked(self):
        return _Both(self._write_lock, self.state)

    @staticmethod
    def _answer(name: str, nets: tuple, changed: bool) -> dict:
        return {"ok": True, "name": name, "networks": [str(n) for n in nets],
                "changed": changed}


class _Both:
    """This process's lock, then the file lock beside the console file (a second
    console). A lock that cannot be opened (a link in its place) refuses the change."""

    def __init__(self, lock: threading.Lock, state: Path) -> None:
        self.lock, self.state = lock, state
        self._file = None

    def __enter__(self):
        self.lock.acquire()
        try:
            self._file = knownsources.console_lock(self.state)
            self._file.__enter__()
        except OSError:
            self.lock.release()
            raise Refused(FILE_REFUSED[1]["error"], status=FILE_REFUSED[0]) from None
        return self

    def __exit__(self, *exc):
        try:
            return self._file.__exit__(*exc)
        finally:
            self.lock.release()
