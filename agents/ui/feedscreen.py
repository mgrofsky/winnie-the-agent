"""The console's Feeds screen: what ``GET /api/feeds`` shows and what its change routes do.

The routes read and write the same files as the fetcher, through ``agents.feeds``:

- The view lists every catalog and custom feed with the operator's choice, the secret's
  *name* (an environment variable or a file path, never a key), the terms link and credit,
  and from the store and the fetch state the last fetch, entry count, next run, last error
  and stale flag. It reads only; the store is opened read-only.
- Switch, add and remove read the operator file, change it, check the result as the
  fetcher would (``feeds.custom_feed`` / ``feeds.feed_choice``, ``feeds.resolve``, the
  ``[feeds] max_feeds`` count and a round trip through ``parse_operator``) and write it with
  ``feeds.write_operator`` (atomic, 0600). One lock in the process and a file lock beside
  the operator file cover the read-modify-write, so two changes never lose one another.
  Each change leaves an audit record in ``<reports>/response`` before the file is written.
- A custom URL follows the fetch rules when it is saved: ``https``, port 443, no user
  information, no query string or fragment, and no private, loopback or link-local address
  as a literal or as what the host name resolves to now. The fetch checks it again.
- Test downloads and parses one feed (a catalog id, a saved custom id or an unsaved
  definition) and saves nothing: the entry count, the dropped count and up to five
  samples. It runs only when asked, one at a time, at most ``TEST_PER_MINUTE`` a minute,
  under the fetch timeout and caps.
- A secret name the console sets (switch, add, test) follows a narrower rule than the file
  (``console_secret_rule``): a ``WINNIE_FEED_...`` variable, or a file inside ``[feeds]
  secret_dir`` once symlinks are followed. Names written in the file by hand are kept.
- Every request field is named in a fixed list per route and bounded; a key never enters a
  request, an answer, the audit record or the log. Errors are fixed text and never echo the
  request.
"""

from __future__ import annotations

import contextlib
import datetime
import fcntl
import json
import logging
import os
import re
import secrets
import tempfile
import threading
from collections import deque
from dataclasses import replace
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import urlsplit

from agents import feedparse, feeds, feedstore, rulestore
from agents.connectors.base import DestinationError, pin_address

log = logging.getLogger(__name__)
UTC = datetime.timezone.utc

FIELD_CAP = feeds.MAX_URL_LEN          # the longest text any field may hold
SAMPLE_CAP = 200                       # characters of one sample shown
ERROR_CAP = 300
TEST_PER_MINUTE = 5
TEST_WINDOW_SECONDS = 60.0
UNSAVED_ID = "unsaved-feed"
ID_LEN = 48                            # feedstore.FEED_ID_RE's longest id

# The fields each route reads. Anything else in a request body is refused.
SWITCH_FIELDS = frozenset({"id", "on", "secret_env", "secret_file"})
TITLES_FIELDS = frozenset({"id", "show_titles"})
REMOVE_FIELDS = frozenset({"id"})
TEST_FIELDS = frozenset({"id", "feed"})
FEED_FIELDS = frozenset({
    "id", "name", "url", "format", "kind", "column", "has_header", "list_path", "value_path",
    "key_header", "key_prefix", "secret_env", "secret_file", "interval_minutes",
    "expires_hours", "enabled", "path", "show_titles"})
TEXT_FIELDS = frozenset({"id", "name", "url", "format", "kind", "list_path", "value_path",
                         "key_header", "key_prefix", "secret_env", "secret_file", "path"})
BOOL_FIELDS = frozenset({"has_header", "enabled", "on", "show_titles"})
NUMBER_FIELDS = frozenset({"interval_minutes", "expires_hours"})
# Field names a validator message may start with, for the screen's inline messages.
_MESSAGE_FIELDS = ("interval_minutes", "expires_hours", "has_header", "list_path",
                   "value_path", "key_header", "key_prefix", "secret_env", "secret_file",
                   "needs_key", "name", "url", "format", "kind", "column", "path", "id")
# What ``agents.feeds`` puts before a message: the table it names. Dropped, because the id
# in it came from the request.
_WHERE = re.compile(r"^(?:custom feed(?: \d+)?(?: \(?[a-z0-9][a-z0-9_-]{0,47}\)?)?"
                    r"|\[catalog\.[a-z0-9][a-z0-9_-]{0,47}\]): ")
_SLUG = re.compile(r"[^a-z0-9]+")
# feedparse names a missing csv column with a preview of the request's column name.
_COLUMN_PREVIEW = re.compile(r"csv header has no column .*", re.S)

# Why the add form cannot be used, as ``GET /api/feeds`` names it in ``add_form.reasons``;
# the screen says what turns each one on.
ACTIONS_OFF = "actions_off"                # the console runs read-only ([ui] actions)
FEEDS_UNREADABLE = "feeds_unreadable"      # [feeds] in config.ini is refused
FEEDS_DISABLED = "feeds_off"               # [feeds] enabled is false
CATALOG_MISSING = "catalog_missing"        # no file at the catalog path
CATALOG_REFUSED = "catalog_refused"        # the catalog file is refused
FEED_FILE_REFUSED = "feed_file_refused"    # the operator's feeds.toml is refused
ADD_FORM_REASONS = (ACTIONS_OFF, FEEDS_UNREADABLE, FEEDS_DISABLED, CATALOG_MISSING,
                    CATALOG_REFUSED, FEED_FILE_REFUSED)

NOT_FOUND = (404, {"error": "not found"})
UNKNOWN_FIELD = (400, {"error": "the request has a field this action does not take"})
NO_SETTINGS = (409, {"error": "[feeds] settings are invalid; nothing was changed (see the "
                              "console log)"})
FEEDS_OFF = (409, {"error": "threat feeds are off ([feeds] enabled in config.ini); the "
                            "screen is read-only"})
FILE_REFUSED = (409, {"error": "the catalog or the feed file is refused as it is on disk; "
                               "fix it by hand, then try again"})
WRITE_FAILED = (500, {"error": "the feed file could not be written; nothing was changed"})
TEST_BUSY = (429, {"error": "a feed test is already running; try again when it ends"})
TEST_LIMIT = (429, {"error": f"at most {TEST_PER_MINUTE} feed tests a minute; try again "
                             "shortly"})


class Refused(Exception):
    """A request refused with a fixed message, optionally naming the field it is about."""

    def __init__(self, error: str, field: Optional[str] = None, status: int = 400) -> None:
        super().__init__(error)
        self.error = error
        self.field = field
        self.status = status

    def answer(self) -> tuple[int, dict]:
        body: dict = {"error": self.error}
        if self.field:
            body["field"] = self.field
        return self.status, body


def _iso(dt: Optional[datetime.datetime]) -> Optional[str]:
    return dt.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z") \
        if dt else None


def _fixed(message: str) -> tuple[str, Optional[str]]:
    """A validator's message without the table it names, and the field it is about."""
    text = _WHERE.sub("", str(message), count=1)
    text = _COLUMN_PREVIEW.sub("csv header has no column of that name", text)
    field = next((f for f in _MESSAGE_FIELDS
                  if text.startswith(f + " ") or text.startswith(f + ":")), None)
    if text.startswith("a keyed feed needs secret_env") \
            or text.startswith("a secret is set for a feed") \
            or text.startswith("set secret_env or secret_file"):
        field = "secret_env"
    elif text.startswith("key_header and key_prefix"):
        field = "key_prefix"
    elif text.startswith("a keyed feed needs key_header"):
        field = "key_header"
    elif text.startswith("a named column needs has_header") or text.startswith("csv needs"):
        field = "column"
    elif text.startswith("jsonl needs value_path"):
        field = "value_path"
    return text[:ERROR_CAP], field


def _check_fields(body: dict, allowed: frozenset) -> dict:
    """``body`` with empty optional values dropped, after every key is a known field and
    every value has its type and length. Raises ``Refused``."""
    if set(body) - allowed:
        raise Refused(UNKNOWN_FIELD[1]["error"])
    out: dict = {}
    for name, value in body.items():
        if value is None or value == "":
            continue
        if name in TEXT_FIELDS:
            if not isinstance(value, str) or len(value) > FIELD_CAP:
                raise Refused(f"{name} must be text of at most {FIELD_CAP} characters", name)
        elif name in BOOL_FIELDS:
            if not isinstance(value, bool):
                raise Refused(f"{name} must be true or false", name)
        elif name in NUMBER_FIELDS:
            if isinstance(value, str) and value.isdigit() and len(value) <= 9:
                value = int(value)
            if isinstance(value, bool) or not isinstance(value, int) \
                    or not 0 < value <= 10 ** 9:
                raise Refused(f"{name} must be a whole number", name)
        elif name == "column":
            if isinstance(value, bool) or not isinstance(value, (int, str)) \
                    or (isinstance(value, str) and len(value) > 64) \
                    or (isinstance(value, int) and not 0 <= value <= feedparse.MAX_COLUMN):
                raise Refused("column must be a number or a name of 1 to 64 characters",
                              "column")
        out[name] = value
    return out


CONSOLE_SECRET_ENV = re.compile(r"WINNIE_FEED_[A-Z0-9_]{1,64}")
ENV_RULE = "a key variable set here must be named WINNIE_FEED_ and 1 to 64 capitals, digits or _"
NO_SECRET_DIR = ("a key file can be named here only when [feeds] secret_dir is set; name it "  # noqa: S105 - message text
                 "in feeds.toml by hand or use a WINNIE_FEED_ variable")
OUTSIDE_SECRET_DIR = "a key file set here must be inside [feeds] secret_dir"  # noqa: S105 - message text


def console_secret_rule(settings: feeds.FeedsSettings, secret_env: Optional[str],
                        secret_file: Optional[str]) -> None:
    """The console's narrower rule for a secret name it sets (switch, add and test): an
    environment variable named ``WINNIE_FEED_...``, or a file inside ``[feeds] secret_dir``
    once symlinks are followed, with no ``..`` in the path given. Names already in the feed
    file are not checked here; the file's own rules apply to them. Raises ``Refused``."""
    if secret_env is not None and not CONSOLE_SECRET_ENV.fullmatch(secret_env):
        raise Refused(ENV_RULE, "secret_env")
    if secret_file is None:
        return
    if settings.secret_dir is None:
        raise Refused(NO_SECRET_DIR, "secret_file")
    if ".." in Path(secret_file).parts:
        raise Refused(OUTSIDE_SECRET_DIR, "secret_file")
    try:
        base = os.path.realpath(settings.secret_dir)
        target = os.path.realpath(secret_file)
        inside = target != base and os.path.commonpath([base, target]) == base
    except (OSError, ValueError):
        inside = False
    if not inside:
        raise Refused(OUTSIDE_SECRET_DIR, "secret_file")


NO_RULES_DIR = ("a rule folder can be named here only when [feeds] rules_dir is set; name it "
                "in feeds.toml by hand")
OUTSIDE_RULES_DIR = "a rule folder set here must be inside [feeds] rules_dir"


def console_folder_rule(settings: feeds.FeedsSettings, path: Optional[str]) -> None:
    """The console's rule for a folder source's path: inside ``[feeds] rules_dir`` once
    symlinks are followed, with no ``..`` in the path given (the same handling as a key
    file in ``secret_dir``). Raises ``Refused``."""
    if path is None:
        return
    if settings.rules_dir is None:
        raise Refused(NO_RULES_DIR, "path")
    if ".." in Path(path).parts:
        raise Refused(OUTSIDE_RULES_DIR, "path")
    try:
        base = os.path.realpath(settings.rules_dir)
        target = os.path.realpath(path)
        inside = target != base and os.path.commonpath([base, target]) == base
    except (OSError, ValueError):
        inside = False
    if not inside:
        raise Refused(OUTSIDE_RULES_DIR, "path")


def _write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


class FeedsScreen:
    """The routes' work. Thread-safe; one per console.

    ``settings`` is None when ``[feeds]`` cannot be read (``settings_error`` says why).
    ``by`` names who decided (``ui:<operator>``). ``transport`` and ``resolver`` are the
    test action's and the save-time name check's (the real ones when None)."""

    def __init__(self, settings: Optional[feeds.FeedsSettings], *, reports: Path,
                 by: Callable[[], str], now: Callable[[], datetime.datetime],
                 clock: Callable[[], float], transport=None, resolver=None,
                 settings_error: str = "", actions: bool = False) -> None:
        self.settings = settings
        self.settings_error = settings_error
        self.actions = actions
        self.reports = Path(reports)
        self.by = by
        self.now = now
        self.clock = clock
        self.transport = transport
        self.resolver = resolver
        self._write_lock = threading.Lock()
        self._test_lock = threading.Lock()
        self._tests_lock = threading.Lock()
        self._tests: deque[float] = deque()

    # ---- the view ------------------------------------------------------------------------

    def view(self) -> dict:
        """The screen's data, with ``add_form``: whether the add form can be used and, when
        it cannot, every reason (``ADD_FORM_REASONS``) in the order the screen shows them."""
        reasons: list[str] = [] if self.actions else [ACTIONS_OFF]
        out = self._view(reasons)
        out["add_form"] = {"usable": not reasons, "reasons": reasons}
        return out

    def _view(self, reasons: list[str]) -> dict:
        """The screen's data; appends to ``reasons`` why the feed file cannot be changed."""
        s = self.settings
        if s is None:
            reasons.append(FEEDS_UNREADABLE)
        elif not s.enabled:
            reasons.append(FEEDS_DISABLED)
        out: dict = {"enabled": bool(s and s.enabled), "available": s is not None,
                     "writable": False, "feeds": [], "formats": list(feeds.FORMATS),
                     "kinds": list(feeds.KINDS),
                     "list_formats": list(feedparse.FORMATS),
                     "rule_kinds": list(rulestore.RULE_KINDS),
                     "rule_formats": list(rulestore.RULE_FORMATS),
                     "rule_folders": bool(s and s.rules_dir is not None),
                     "limits": {"max_custom": feeds.MAX_CUSTOM_FEEDS,
                                "max_on": s.max_feeds if s else 0,
                                "min_interval_minutes": feeds.MIN_INTERVAL_MINUTES,
                                "max_interval_minutes": feeds.MAX_INTERVAL_MINUTES,
                                "max_expires_hours": feeds.MAX_EXPIRES_HOURS,
                                "name": feedstore.MAX_NAME_LEN, "url": feeds.MAX_URL_LEN,
                                "tests_per_minute": TEST_PER_MINUTE},
                     "key_files": bool(s and s.secret_dir is not None)}
        if s is None:
            out["error"] = self.settings_error or "[feeds] settings are invalid"
            return out
        try:
            catalog = feeds.load_catalog(s.catalog)
        except feeds.CatalogError as exc:
            reasons.append(CATALOG_MISSING if isinstance(exc, feeds.CatalogMissing)
                           else CATALOG_REFUSED)
            out["error"] = "the catalog is refused: " + str(exc)[:ERROR_CAP]
            return out
        try:
            op = feeds.load_operator(s.operator_file)
            active, unknown = feeds.resolve(catalog, op)
            out["writable"] = s.enabled
        except feeds.OperatorError as exc:
            reasons.append(FEED_FILE_REFUSED)
            # Nothing in the file is fetched while it is refused, so every feed shows off.
            out["error"] = "the feed file is refused, so no feed is fetched: " + \
                str(exc)[:ERROR_CAP]
            active, unknown = feeds.resolve(catalog, feeds.OperatorFeeds())
        if unknown:
            out["unknown_catalog_ids"] = unknown[:20]
        states = feeds.load_state(s.state_file)
        reader = feedstore.FeedReader(s.store)
        try:
            stored = {st.feed_id: st for st in reader.feeds_status(now=self.now())}
        finally:
            reader.close()
        for f in active:
            if feeds.is_rule(f.feed):
                info = rulestore.source_info(s.rules_root, f.feed.id, self.now())
                out["feeds"].append(self._rule_view(f, states.get(f.feed.id), info))
                continue
            out["feeds"].append(self._feed_view(f, states.get(f.feed.id),
                                                stored.get(f.feed.id)))
        out["limits"]["custom"] = sum(1 for f in active if f.custom)
        out["limits"]["on"] = sum(1 for f in active if f.enabled)
        return out

    @staticmethod
    def _feed_view(f: feeds.ActiveFeed, st: Optional[feeds.FetchState],
                   sv: Optional[feedstore.FeedStatus]) -> dict:
        d = f.feed
        item = {"id": d.id, "name": d.name, "kind": d.kind, "format": d.format,
                "on": f.enabled, "custom": f.custom, "needs_key": d.needs_key,
                "url": d.url, "terms_url": d.terms_url, "attribution": d.attribution,
                "interval_minutes": f.interval_minutes, "expires_hours": d.expires_hours,
                "secret_env": f.secret_env, "secret_file": f.secret_file,
                "last_fetch": sv.fetched_at if sv else None,
                "entries": sv.entry_count if sv else 0,
                "expires_at": sv.expires_at if sv else None,
                "stale": bool(sv.stale) if sv else False,
                "last_error": sv.last_error if sv else None,
                "next_run": _iso(st.next_run) if st and f.enabled else None,
                "failures": st.failures if st and f.enabled else 0}
        if d.needs_key:
            item["key_header"] = d.key_header
        item["rule"] = False
        if d.format == "csv":
            item.update(column=d.column, has_header=d.has_header)
        elif d.format in ("json", "jsonl"):
            item.update(list_path=d.list_path, value_path=d.value_path)
        return item

    @staticmethod
    def _rule_view(f: feeds.ActiveFeed, st: Optional[feeds.FetchState],
                   info: Optional[rulestore.SourceInfo]) -> dict:
        """A rule source's row: the store's file count and left-out counts, never a rule
        or a file name from the source."""
        d = f.feed
        item = {"id": d.id, "name": d.name, "kind": d.kind, "format": d.format,
                "rule": True, "on": f.enabled, "custom": f.custom, "needs_key": d.needs_key,
                "show_titles": f.show_titles,
                "url": d.url or None, "path": d.path, "terms_url": d.terms_url,
                "attribution": d.attribution, "interval_minutes": f.interval_minutes,
                "expires_hours": d.expires_hours, "secret_env": f.secret_env,
                "secret_file": f.secret_file,
                "last_fetch": info.fetched_at if info else None,
                "entries": info.file_count if info else 0,
                "files": info.file_count if info else 0,
                "left_out": info.left_out if info else {},
                "expires_at": info.expires_at if info else None,
                "stale": bool(info.stale) if info else False,
                "last_error": info.last_error if info else None,
                "next_run": _iso(st.next_run) if st and f.enabled else None,
                "failures": st.failures if st and f.enabled else 0}
        if d.needs_key:
            item["key_header"] = d.key_header
        return item

    # ---- changes -------------------------------------------------------------------------

    def _ready(self) -> feeds.FeedsSettings:
        if self.settings is None:
            raise Refused(NO_SETTINGS[1]["error"], status=NO_SETTINGS[0])
        if not self.settings.enabled:
            raise Refused(FEEDS_OFF[1]["error"], status=FEEDS_OFF[0])
        return self.settings

    @contextlib.contextmanager
    def _locked(self, settings: feeds.FeedsSettings):
        """Both locks for one read-modify-write of the operator file: this process's, and
        a file lock beside the operator file for a second console."""
        with self._write_lock:
            path = settings.operator_file
            path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(path.with_name(path.name + ".lock")), os.O_RDWR | os.O_CREAT,
                         0o600)
            with os.fdopen(fd, "r+") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                yield

    def _load(self, settings: feeds.FeedsSettings) -> tuple[tuple, feeds.OperatorFeeds]:
        try:
            catalog = feeds.load_catalog(settings.catalog)
            op = feeds.load_operator(settings.operator_file)
            feeds.resolve(catalog, op)
        except (feeds.CatalogError, feeds.OperatorError):
            raise Refused(FILE_REFUSED[1]["error"], status=FILE_REFUSED[0]) from None
        return catalog, op

    def _accept(self, settings: feeds.FeedsSettings, catalog: tuple,
                op: feeds.OperatorFeeds) -> None:
        """Refuse ``op`` unless the fetcher would take it as it is written."""
        try:
            if feeds.parse_operator(feeds.operator_text(op)) != op:
                raise feeds.OperatorError("the feed settings do not survive being written")
            active, _ = feeds.resolve(catalog, op)
        except feeds.OperatorError as exc:
            raise Refused(*_fixed(str(exc))) from None
        on = sum(1 for f in active if f.enabled)
        if on > settings.max_feeds:
            raise Refused(f"turning this on would pass [feeds] max_feeds "
                          f"({settings.max_feeds} feeds on at once)", "on")

    def _commit(self, settings: feeds.FeedsSettings, op: feeds.OperatorFeeds,
                audit: dict) -> None:
        """Write the audit record, then the operator file. A record that cannot be written
        stops the change. The ids of rule sources hiding their titles are kept in
        ``[titles] hidden`` (``feeds.remember_hidden``), so removing one keeps them hidden."""
        catalog, before = self._load(settings)
        try:
            op = feeds.remember_hidden(catalog, before, op)
        except feeds.OperatorError as exc:
            raise Refused(*_fixed(str(exc))) from None
        now = self.now()
        record = {"timestamp": now.isoformat(timespec="seconds"),
                  "feed": {**audit, "by": self.by()}}
        name = f"{now.strftime('%Y%m%dT%H%M%SZ')}-feed-{secrets.token_hex(3)}.json"
        try:
            _write_json(self.reports / "response" / name, record)
            feeds.write_operator(settings.operator_file, op)
        except (OSError, feeds.OperatorError) as exc:
            log.error("feeds: the console could not write a change (%s)", type(exc).__name__)
            raise Refused(WRITE_FAILED[1]["error"], status=WRITE_FAILED[0]) from None
        log.info("feeds: %s %s by %s", audit.get("action"), audit.get("id"), record["feed"]["by"])

    @staticmethod
    def _secret_names(fields: dict, where: str) -> tuple[Optional[str], Optional[str]]:
        """The secret name in ``fields``, checked by the operator file's own rules."""
        names = {k: fields[k] for k in ("secret_env", "secret_file") if k in fields}
        try:
            choice = feeds.feed_choice(names, where)
        except feeds.OperatorError as exc:
            raise Refused(*_fixed(str(exc))) from None
        return choice.secret_env, choice.secret_file

    def switch(self, body: dict) -> tuple[int, object]:
        try:
            fields = _check_fields(body, SWITCH_FIELDS)
            settings = self._ready()
            fid, on = fields.get("id"), fields.get("on")
            if not isinstance(fid, str) or not feedstore.FEED_ID_RE.fullmatch(fid):
                return NOT_FOUND
            if not isinstance(on, bool):
                raise Refused("on must be true or false", "on")
            given = "secret_env" in fields or "secret_file" in fields
            env, path = self._secret_names(fields, "[catalog.x]")
            if given:
                console_secret_rule(settings, env, path)
            with self._locked(settings):
                catalog, op = self._load(settings)
                ids = {f.id: f for f in catalog}
                custom = {c.feed.id: c for c in op.custom}
                if fid in ids:
                    feed = ids[fid]
                    choice = op.catalog.get(fid, feeds.FeedChoice())
                    choice = replace(choice, enabled=on)
                    if given:
                        if not feed.needs_key:
                            raise Refused("this feed needs no key", "secret_env")
                        choice = replace(choice, secret_env=env, secret_file=path)
                    new = replace(op, catalog={**op.catalog, fid: choice})
                elif fid in custom:
                    item = replace(custom[fid], enabled=on)
                    if given:
                        if not item.feed.needs_key:
                            raise Refused("this feed needs no key", "secret_env")
                        item = replace(item, secret_env=env, secret_file=path)
                    new = replace(op, custom=tuple(item if c.feed.id == fid else c
                                                   for c in op.custom))
                else:
                    return NOT_FOUND
                if new == op:
                    return 200, {"ok": True, "id": fid, "on": on, "changed": False}
                self._accept(settings, catalog, new)
                audit = {"action": "on" if on else "off", "id": fid, "custom": fid in custom}
                if given:
                    audit.update(secret_env=env, secret_file=path)
                self._commit(settings, new, audit)
            return 200, {"ok": True, "id": fid, "on": on, "changed": True}
        except Refused as exc:
            return exc.answer()

    def titles(self, body: dict) -> tuple[int, object]:
        """Show or hide a rule source's titles (``show_titles``); audited as the switch is."""
        try:
            fields = _check_fields(body, TITLES_FIELDS)
            settings = self._ready()
            fid, show = fields.get("id"), fields.get("show_titles")
            if not isinstance(fid, str) or not feedstore.FEED_ID_RE.fullmatch(fid):
                return NOT_FOUND
            if not isinstance(show, bool):
                raise Refused("show_titles must be true or false", "show_titles")
            with self._locked(settings):
                catalog, op = self._load(settings)
                ids = {f.id: f for f in catalog}
                custom = {c.feed.id: c for c in op.custom}
                if fid in ids:
                    if not feeds.is_rule(ids[fid]):
                        raise Refused("show_titles is for rule sources", "show_titles")
                    choice = op.catalog.get(fid, feeds.FeedChoice())
                    new = replace(op, catalog={**op.catalog,
                                               fid: replace(choice, show_titles=show)})
                elif fid in custom:
                    item = custom[fid]
                    if not feeds.is_rule(item.feed):
                        raise Refused("show_titles is for rule sources", "show_titles")
                    item = replace(item, feed=replace(item.feed, show_titles=show))
                    new = replace(op, custom=tuple(item if c.feed.id == fid else c
                                                   for c in op.custom))
                else:
                    return NOT_FOUND
                current = {f.feed.id: f.show_titles for f in feeds.resolve(catalog, op)[0]}
                if current.get(fid) == show:
                    return 200, {"ok": True, "id": fid, "show_titles": show, "changed": False}
                self._accept(settings, catalog, new)
                self._commit(settings, new, {"action": "titles shown" if show
                                             else "titles hidden", "id": fid,
                                             "custom": fid in custom, "show_titles": show})
            return 200, {"ok": True, "id": fid, "show_titles": show, "changed": True}
        except Refused as exc:
            return exc.answer()

    def _definition(self, fields: dict, *, saving: bool) -> feeds.CustomFeed:
        """A custom feed from the request's fields, checked as the operator file is. The
        key header makes the feed keyed; ``enabled`` is off unless asked."""
        name = fields.get("name")
        fid = fields.get("id")
        if fid is None and isinstance(name, str):
            fid = _SLUG.sub("-", name.lower()).strip("-")[:ID_LEN].strip("-")
            if not fid and not saving:
                fid = UNSAVED_ID
        if not isinstance(fid, str) or not feedstore.FEED_ID_RE.fullmatch(fid):
            raise Refused("id must be 1 to 48 lower-case letters, digits, - or _, starting "
                          "with a letter or digit", "id")
        raw = {k: v for k, v in fields.items()
               if k not in ("id", "enabled", "key_header", "key_prefix")}
        raw.update(id=fid, needs_key="key_header" in fields,
                   enabled=fields.get("enabled", False))
        for key in ("key_header", "key_prefix"):
            if key in fields:
                raw[key] = fields[key]
        where = "path" if raw.get("format") == "folder" else "url"
        for key in ("name", where, "format", "kind", "interval_minutes", "expires_hours"):
            if key not in raw:
                raise Refused(f"{key} is required", key)
        try:
            item = feeds.custom_feed(raw)
        except feeds.OperatorError as exc:
            raise Refused(*_fixed(str(exc))) from None
        if item.feed.format == "folder":
            return item
        if saving:
            # A test resolves and checks the name itself, inside its limits.
            self._check_host(item.feed.url)
        return item

    def _check_host(self, url: str) -> None:
        """Refuse a host name that resolves to an address that is not public now. A name
        that does not resolve here is left to the fetch, which checks it again."""
        host = urlsplit(url).hostname or ""
        try:
            if self.resolver is None:
                pin_address(host, 443)
            else:
                pin_address(host, 443, resolver=self.resolver)
        except DestinationError as exc:
            if str(exc).startswith("cannot resolve"):
                return
            raise Refused("url: the URL's host resolves to an address that is not public",
                          "url") from None
        except (OSError, UnicodeError, ValueError):
            return

    def add(self, body: dict) -> tuple[int, object]:
        try:
            fields = _check_fields(body, FEED_FIELDS)
            settings = self._ready()
            item = self._definition(fields, saving=True)
            console_secret_rule(settings, item.secret_env, item.secret_file)
            console_folder_rule(settings, item.feed.path)
            fid = item.feed.id
            with self._locked(settings):
                catalog, op = self._load(settings)
                if fid in {f.id for f in catalog}:
                    raise Refused("a catalog feed has this id; choose another", "id")
                if fid in {c.feed.id for c in op.custom}:
                    raise Refused("a custom feed has this id; choose another", "id")
                if len(op.custom) >= feeds.MAX_CUSTOM_FEEDS:
                    raise Refused(f"the feed file holds at most {feeds.MAX_CUSTOM_FEEDS} "
                                  "custom feeds; remove one first")
                new = replace(op, custom=op.custom + (item,))
                self._accept(settings, catalog, new)
                audit = {"action": "add", "id": fid, "custom": True, "on": item.enabled,
                         "format": item.feed.format, "kind": item.feed.kind}
                if item.feed.format == "folder":
                    audit["path"] = item.feed.path
                else:
                    audit["url"] = item.feed.url
                if item.secret_env or item.secret_file:
                    audit.update(secret_env=item.secret_env, secret_file=item.secret_file)
                self._commit(settings, new, audit)
            return 200, {"ok": True, "id": fid, "on": item.enabled}
        except Refused as exc:
            return exc.answer()

    def remove(self, body: dict) -> tuple[int, object]:
        try:
            fields = _check_fields(body, REMOVE_FIELDS)
            settings = self._ready()
            fid = fields.get("id")
            if not isinstance(fid, str) or not feedstore.FEED_ID_RE.fullmatch(fid):
                return NOT_FOUND
            with self._locked(settings):
                catalog, op = self._load(settings)
                if fid in {f.id for f in catalog}:
                    raise Refused("a catalog feed is turned off, not removed", "id")
                if fid not in {c.feed.id for c in op.custom}:
                    return NOT_FOUND
                new = replace(op, custom=tuple(c for c in op.custom if c.feed.id != fid))
                self._accept(settings, catalog, new)
                self._commit(settings, new, {"action": "remove", "id": fid, "custom": True})
            return 200, {"ok": True, "id": fid}
        except Refused as exc:
            return exc.answer()

    # ---- test ----------------------------------------------------------------------------

    def _take_test_slot(self) -> bool:
        now = self.clock()
        with self._tests_lock:
            while self._tests and now - self._tests[0] >= TEST_WINDOW_SECONDS:
                self._tests.popleft()
            if len(self._tests) >= TEST_PER_MINUTE:
                return False
            self._tests.append(now)
            return True

    def test(self, body: dict) -> tuple[int, object]:
        try:
            fields = _check_fields(body, TEST_FIELDS)
            settings = self._ready()
            if ("id" in fields) == ("feed" in fields):
                raise Refused("name a feed by id, or give an unsaved feed, not both")
            if "id" in fields:
                fid = fields["id"]
                if not feedstore.FEED_ID_RE.fullmatch(fid):
                    return NOT_FOUND
                catalog, op = self._load(settings)
                active, _ = feeds.resolve(catalog, op)
                match = [f for f in active if f.feed.id == fid]
                if not match:
                    return NOT_FOUND
                feed = match[0]
            else:
                raw = fields["feed"]
                if not isinstance(raw, dict):
                    raise Refused("feed must be an object of feed fields", "feed")
                item = self._definition(_check_fields(raw, FEED_FIELDS), saving=False)
                console_secret_rule(settings, item.secret_env, item.secret_file)
                console_folder_rule(settings, item.feed.path)
                feed = feeds.ActiveFeed(item.feed, True, True, item.secret_env,
                                        item.secret_file)
        except Refused as exc:
            return exc.answer()
        if not self._test_lock.acquire(blocking=False):
            return TEST_BUSY
        try:
            if not self._take_test_slot():
                return TEST_LIMIT
            result = feeds.try_active(settings, feed, transport=self.transport,
                                      resolver=self.resolver)
        finally:
            self._test_lock.release()
        if "error" in result:
            text, _ = _fixed(str(result["error"]))
            return 200, {"ok": False, "error": text}
        if result.get("rule"):
            left = {str(r): int(n) for r, n in result.get("left_out", {}).items()
                    if r in rulestore.REASONS}
            kept = [{"name": str(k["name"]), "bytes": int(k["bytes"])}
                    for k in result.get("kept", [])[:feeds.MAX_SAMPLES]]
            return 200, {"ok": True, "rule": True, "files": int(result.get("files", 0)),
                         "left_out": left, "kept": kept}
        samples = [str(s)[:SAMPLE_CAP] for s in result.get("samples", [])[:feeds.MAX_SAMPLES]]
        return 200, {"ok": True, "entries": int(result.get("entries", 0)),
                     "dropped": int(result.get("dropped", 0)), "samples": samples}
