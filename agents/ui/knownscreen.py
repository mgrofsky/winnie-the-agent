"""The Known sources part of the console's Settings screen: every known source with its
addresses and ranges, and the operator's own entries, which the console adds, edits and
removes in ``<state dir>/known_sources.toml`` (``agents.knownsources``).

Entries in ``[known_sources]`` in ``config.ini`` are listed, marked as such, and never
changed here. A console entry follows the rules of that section (name, syntax, counts),
with a narrower widest range (/16 for IPv4, /48 for IPv6), and never reuses a
``config.ini`` name.

``[known_sources]`` is read from ``config.ini`` again for this screen (``config_now``), so
a name added there after the console started shows as a clash and is refused here; the
console's own views and decisions keep the section as read at start.

Each change writes an audit record to ``reports/response`` first (who, when, the action,
the entry name, the addresses and ranges before and after, and a change id), synced to
disk, then the file, under a lock beside it, as the Feeds and Rules screens do; a record
that cannot be written stops the change. A change that adds addresses (a new entry, or an
edit that covers an address the entry did not) is applied only with ``confirmed`` set,
after the screen has said what it means. A file whose content is refused can be replaced
by a save, only with ``replace_file`` set after its own confirmation; a link or anything
but a regular file in its place is refused. While the file cannot be read (a read error
that passes), every change is refused and nothing is written.
"""

from __future__ import annotations

import datetime
import logging
import secrets
import threading
from pathlib import Path
from typing import Callable, Optional

from agents import knownsources
from agents.ui.feedscreen import NOT_FOUND, UNKNOWN_FIELD, Refused

log = logging.getLogger("agents.ui.knownscreen")

SAVE_FIELDS = frozenset({"name", "networks", "mode", "confirmed", "replace_file"})
REMOVE_FIELDS = frozenset({"name"})
MODES = ("add", "replace")
FILE_REFUSED = (409, {"error": f"{knownsources.CONSOLE_FILE} in the state folder is a link "
                               "or not a regular file; fix it by hand, then try again"})
WRITE_FAILED = (500, {"error": "the known sources could not be written; nothing was "
                               "changed"})
READ_FAILED = (503, {"error": "the known sources file could not be read; nothing was "
                              "changed; try again shortly"})
REPLACES_FILE = ("The existing file could not be parsed. Saving replaces it; entries it "
                 "held are not kept.")
EXISTS = (409, {"error": "an entry of that name exists; edit it instead", "field": "name"})
FROM_CONFIG = "the name is used in [known_sources] in config.ini, where that entry is changed"
AT_START = ("the name was used in [known_sources] in config.ini when this console started; "
            "restart the console to use it for a console entry")
CONFIRM = ("this change adds addresses: Winnie stops judging, responding to and sharing "
           "them, and what they send while the entry exists is never triaged, also after "
           "the entry is removed")
CONFIRM_SHOWN = 20          # normalized items listed in a confirmation answer


def needs_confirmation(nets: tuple, replaces_file: bool = False) -> tuple[int, dict]:
    """The "confirmation needed" answer: the addresses and ranges as the server parsed them
    (the first ``CONFIRM_SHOWN``, with how many more), and the widest of each family, so
    a range wider than meant is seen before it is confirmed. ``replaces_file``: the
    existing file's content is refused and the save replaces it (``REPLACES_FILE``)."""
    widest = []
    for version in (4, 6):
        family = [n for n in nets if n.version == version]
        if family:
            widest.append(str(min(family, key=lambda n: n.prefixlen)))
    body = {"error": f"{REPLACES_FILE} {CONFIRM}" if replaces_file else CONFIRM,
            "needs_confirmation": True,
            "networks": [str(n) for n in nets[:CONFIRM_SHOWN]],
            "more": max(0, len(nets) - CONFIRM_SHOWN), "widest": widest}
    if replaces_file:
        body["replaces_file"] = True
    return 409, body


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
    console entries for the traps (an overlay is configured). ``config_now`` reads
    ``[known_sources]`` from ``config.ini`` as it is now (None when it cannot), for the
    list and the clash check; without it the start copy (``known.base``) is used."""

    def __init__(self, *, state: Path, reports: Path, known: knownsources.LiveKnown,
                 by: Callable[[], str], now: Callable[[], datetime.datetime],
                 published: bool = False, actions: bool = False,
                 on_change: Optional[Callable[[], None]] = None,
                 config_now: Optional[Callable[[], object]] = None) -> None:
        self.state = Path(state)
        self.reports = Path(reports)
        self.known = known
        self.by = by
        self.now = now
        self.published = published
        self.actions = actions
        self.on_change = on_change
        self.config_now = config_now
        self._write_lock = threading.Lock()

    # ---- reading ---------------------------------------------------------------------------

    def _base(self) -> knownsources.KnownSources:
        """``config.ini``'s entries as the file holds them now, or as read at start when
        it cannot be read."""
        fresh = self.config_now() if self.config_now is not None else None
        return fresh if isinstance(fresh, knownsources.KnownSources) else self.known.base

    def view(self) -> dict:
        """The Known sources section of ``GET /api/settings``."""
        self.known.refresh()
        base = self._base()
        path = knownsources.console_path(self.state)
        refused = knownsources.target_refused(path)
        console: tuple = ()
        problem = None
        read_failed = False
        try:
            console = knownsources.read_console(self.state)
            knownsources.combine(base, console)
        except knownsources.ReadError as exc:
            # The entries last read stay listed and in force.
            console, problem, read_failed = self.known.file_entries, str(exc)[:300], True
        except knownsources.ConfigError as exc:
            problem = str(exc)[:300]
        entries = [{"name": name, "networks": [str(n) for n in nets], "from": "config"}
                   for name, nets in base.entries]
        config_names = set(base.names())
        # A console entry whose name config.ini also uses is marked: it is not in force,
        # and Remove clears the clash.
        entries += [{"name": name, "networks": [str(n) for n in nets], "from": "console",
                     **({"clash": True} if name in config_names else {})}
                    for name, nets in console]
        return {"entries": entries, "problem": problem, "read_failed": read_failed,
                "writable": self.actions and refused is None,
                "published": self.published,
                "limits": {"entries": knownsources.MAX_ENTRIES,
                           "networks": knownsources.MAX_NETWORKS,
                           "widest_ipv4": knownsources.CONSOLE_MIN_PREFIX[4],
                           "widest_ipv6": knownsources.CONSOLE_MIN_PREFIX[6]}}

    # ---- changes -------------------------------------------------------------------------------

    def _current(self) -> tuple[tuple, Optional[str]]:
        """(console entries, why the file's content is refused) under the lock. A file
        whose content is refused counts as holding none, so a save can replace it; a link
        or a non-regular file is refused (409), and a file that cannot be read this time
        refuses the change (503), so no entry is lost to a read error."""
        if knownsources.target_refused(knownsources.console_path(self.state)):
            raise Refused(FILE_REFUSED[1]["error"], status=FILE_REFUSED[0])
        try:
            return knownsources.read_console(self.state), None
        except knownsources.ReadError:
            log.error("known sources: the console file could not be read; the change is "
                      "refused")
            raise Refused(READ_FAILED[1]["error"], status=READ_FAILED[0]) from None
        except knownsources.ConfigError as exc:
            return (), str(exc)[:300]

    def _audit(self, record: dict) -> None:
        now = self.now()
        name = f"{now.strftime('%Y%m%dT%H%M%SZ')}-known-{secrets.token_hex(3)}.json"
        knownsources.write_record(self.reports / "response" / name, record)

    def _commit(self, new: tuple, audit: dict) -> None:
        """Check the full file text, write the audit record (synced to disk), then the
        file. A refusal found by the check leaves no record (400); a write that fails after
        the record leaves a second record with the same change id marked failed (500)."""
        try:
            body = knownsources.console_body(self.state, new)
        except knownsources.ConfigError as exc:
            raise Refused(str(exc)[:300]) from None
        record = {"timestamp": self.now().isoformat(timespec="seconds"),
                  "known_source": {**audit, "by": self.by(),
                                   "change": secrets.token_hex(8)}}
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

    @staticmethod
    def _name(value: object, base: knownsources.KnownSources) -> str:
        if not knownsources.valid_name(value):
            raise Refused(f"[{knownsources.SECTION}] {knownsources.NAME_RULE}", "name")
        if value in base.names():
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
            replace_file = fields.get("replace_file", False)
            if not isinstance(replace_file, bool):
                raise Refused("replace_file must be true or false", "replace_file")
            base = self._base()
            name = self._name(fields.get("name"), base)
            # The console's own view still holds config.ini as read at start; an entry of
            # a name that copy uses would be refused there and take every console entry
            # out of that view.
            if name in self.known.base.names():
                raise Refused(AT_START, "name", status=409)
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
                # A file whose content is refused is replaced only with its own flag, after
                # the page has said that the entries it held are not kept.
                if (_widens(before, nets) and not confirmed) or (unread and not replace_file):
                    return needs_confirmation(tuple(nets), replaces_file=unread is not None)
                new = tuple((n, nets if n == name else v) for n, v in current) \
                    if name in old else tuple(current) + ((name, nets),)
                try:
                    knownsources.combine(base, new)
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
            base = self._base()
            with self._locked():
                current, _unread = self._current()
                old = dict(current)
                if name not in old:
                    # A console entry whose name config.ini now uses is removed above;
                    # the config.ini entry itself is changed only there.
                    if name in base.names():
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
