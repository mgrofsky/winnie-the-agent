"""Data API for the operator console (the ``Routes`` object ``server`` calls).

Everything returned here was typed by attackers or derived from it. The rules:

- GET never writes. Only loaders that are pure reads are called (``peek_blocklist``,
  ``DailyCallCounter.peek``, ``EngineState``'s constructor, ...); files without such a
  loader (approvals, tuner runs) are read directly. No lock file, directory, cursor or
  counter is created.
- Ids before paths. A request path component reaches the filesystem only after matching a
  strict pattern, and the final path must resolve inside its base directory. Record ids
  are looked up in the parsed record set and never become a path. Anything else is a 404.
- One sanitising boundary. ``Api.get`` passes its whole answer through ``scrub``, which
  removes control, format and other invisible characters from every string, drops any key
  that cleaning would change, and caps string, list and dict sizes, so a field added later
  cannot skip it.
- What is shown is what is acted on. An approval is served as a projection of named fields
  read by exact key, and is decidable here only when every value the engine acts on is
  already in its exact, clean form (``undecidable_reason``).
- Missing or corrupt data is normal: a fresh deployment answers with empty lists.
- Bounded work: the record set and the queue are cached and re-read only when a cheap
  directory signature changes; the event log is indexed incrementally (``logindex``).
- Errors are ``{"error": <fixed text>}``; request input and exception text are never
  echoed.
- POST (approve, reject, unblock, enforce) runs only for a signed-in operator with ``[ui]
  actions`` on (the shell checks that). It calls ``respond.approve`` / ``reject`` /
  ``unblock`` / ``enforce`` with the arguments the CLI passes, so every gate stays in one
  place. A decision names the ``view_hash`` the operator saw (the raw approval, what the
  card showed and, for ``publish_detection``, the files it names; for ``enforce``, the
  blocklist entry as listed); any difference now is a 409 and nothing changes.
  ``POST /api/queue/bulk`` decides up to ``BULK_MAX`` approvals, each through the same
  single-item path with its own ``view_hash``; each audit record names the batch.
- Activity (``agents.ui.activity``) reads the event log only: an in-memory index of every
  line, and back-reads of the lines shown (or searched, under a byte budget). Honeytoken
  values the sensor planted are masked in it.
- Where an address is (``agents.enrich``: country, city, network owner) is display only,
  from database files on disk. A record keeps the place stored when it was written; one
  written without it is looked up now. A live lookup never enters a ``view_hash``: queue
  cards carry it beside the hashed record summary, which shows only the stored place.
- What Shodan InternetDB knows about an address (``agents.internetdb``: open ports, host
  names, tags, CPEs, CVE ids) is display only, read from the local file the exporter
  writes; every value is checked again on read. A record keeps what was stored when it
  was written; one written without it shows the file's current answer. It never enters a
  ``view_hash`` or a record summary.
- Threat feeds (``agents.ui.feedscreen``): ``GET /api/feeds`` lists the catalog and custom
  feeds with their state. ``POST /api/feeds/switch``, ``add`` and ``remove`` change the
  operator file through ``agents.feeds``' own checks, with an audit record in
  ``reports/response``; ``POST /api/feeds/test`` downloads and parses one feed without
  saving, one at a time and a few a minute. Keys are named, never sent or shown.
  ``add_form`` says whether the add form can be used and every reason it cannot.
- Settings (``agents.ui.settingsscreen``): ``GET /api/settings`` lists ``config.ini`` as the
  console read it at start, with a value only for the pairs on its allowlist.
- Sightings (``agents.sightings``) are display only. The file is parsed strictly, the last
  good copy stays on show when a new one is refused, and only sightings of listed
  addresses are served.
"""

from __future__ import annotations

import bisect
import configparser
import dataclasses
import datetime
import getpass
import hashlib
import hmac
import ipaddress
import json
import logging
import math
import os
import re
import stat
import sys
import threading
import time
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from pydantic import ValidationError

from agents import actor, analyses, identity, knownsources, ruletitles, triage
from agents import engage as engage_mod
from agents.budget import ip_key
from agents.chain import source_key
from agents.feeds import FeedsSettings
from agents.indicators import CONFIDENCE_RANK, FRAMEWORK_PATTERN
from agents.indicators import ID_PATTERN as SIGNAL_ID_PATTERN
from agents.llm import DailyCallCounter
from agents.playbooks import PLAYBOOKS_DIR, load_playbooks, tier_of
from agents.respond import (
    APPROVAL_ID_RE,
    BULK_MAX,
    DETECTION_FILE_RE,
    ENFORCED,
    TRACKED,
    TRACKED_FILE,
    ApprovalError,
    EnforceChanged,
    EnforceError,
    EngineState,
    RespondSettings,
    approve,
    enforce,
    entry_status,
    new_batch,
    peek_blocklist,
    reject,
    size_alarm,
    unblock,
)
from agents.sightings import SightingsReader, SightingsSettings, by_address
from agents.runtime import event_log_state
from agents.statefile import HIDDEN_RE
from agents.source_state import load as load_source_state
from agents.source_state import valid_source_key
from agents.triage import (
    JUDGEMENT_RANK,
    NETCLASS_CLASSES,
    TECHNIQUE_RE,
    Judgement,
    TriageRecord,
    geo_view,
    rank,
    shodan_view,
    file_entry_unset,
    findings_lines,
    record_layout,
    with_geo,
)
from agents.tuner import history as tuner_history
from agents.ui import activity, logindex, rollup
from agents.ui.activity import EventIndex
from agents.ui import settingsscreen
from agents.ui.feedscreen import FeedsScreen
from agents import behaviours as behaviours_mod
from agents import indicators as indicators_mod
from agents.ui import behaviourscreen, indicatorscreen
from agents.ui.knownscreen import KnownScreen
from agents.ui.rulescreen import RulesScreen
from agents.ui.switchscreen import SwitchScreen
from agents.ui.textfilescreen import TextFileScreen
from agents import switches
from agents.ui.logindex import DEFAULT_MAX_SESSIONS, RangeTooLarge, SessionIndex
from scenarios.loader import load_overlay

log = logging.getLogger(__name__)
UTC = datetime.timezone.utc

TEXT_CAP = 4_000
LONG_TEXT_CAP = 200_000
KEY_CAP = 200
MAX_DEPTH = 32
DEFAULT_PER = 50
MAX_PER = 200
MAX_PAGE = 1_000_000
CACHE_SECONDS = 3.0
SLOW_CACHE_SECONDS = 60.0
SHIP_TAIL_BYTES = 64 * 1024
SHIP_TAIL_EVENTS = 10
TOP_SOURCES = 10
HONEYTOKEN_HITS = 20
OVERVIEW_INCIDENTS = 5
TUNER_RECORDS = 20
MAX_TUNER_FILE = 1024 * 1024
MAX_JSON_FILE = 16 * 1024 * 1024
WINDOWS = {"24h": datetime.timedelta(hours=24), "7d": datetime.timedelta(days=7)}
# The map screen (``Api.map``): its windows, the events and sources one answer carries, and
# how far past the window start the backward scan reads (lines are not strictly in time
# order across services).
MAP_WINDOWS = {"5m": 300, "15m": 900, "1h": 3600, "1d": 86_400, "7d": 604_800,
               "30d": 2_592_000}
# ``totals.per_minute`` covers at most this many of the window's newest minutes.
MAP_MINUTES = 60
MAP_ITEMS = 300
MAP_SOURCES = 200
MAP_LOOKUPS = 2_000
MAP_SLACK_SECONDS = rollup.SLACK_SECONDS
# Windows whose sources and totals come from the hourly rollup (``rollup.HourlyRollup``)
# rather than the event index alone.
MAP_LONG = {"1d", "7d", "30d"}
MAP_LABEL_MAX = 64
# Where the sensor is drawn without ``[ui] map_home``: open sea in the South Atlantic.
MAP_HOME_DEFAULT = (-10.0, -25.0)
# Size caps of the response boundary: a hostile file cannot make any route's body unbounded.
LIST_CAP = 2_000
DICT_CAP = 500


# Characters that make text render other than it reads, or not at all
# (``agents.statefile.HIDDEN_RE``); an operator file the console stores never holds one.
_STRIP_RE = HIDDEN_RE
# The record id shape triage.write_record produces (its _safe_filename alphabet).
RECORD_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}")
DAY_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
DETECTION_RE = re.compile(DETECTION_FILE_RE)
TOKEN_NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")
PROTOCOL_RE = re.compile(r"[a-z0-9]{1,16}")
COUNTRY_RE = re.compile(r"[A-Z]{2}")
TUNER_FILE_RE = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{6}\.json")
APPROVAL_RE = re.compile(APPROVAL_ID_RE)
APPROVAL_FILE_RE = re.compile(APPROVAL_ID_RE + r"\.json")
RECORD_FILE_RE = re.compile(r"[^.].*\.json")   # what triage.load_records globs (*.json)
VIEW_HASH_RE = re.compile(r"[0-9a-f]{64}")
FRAMEWORK_RE = re.compile(FRAMEWORK_PATTERN)
TECHNIQUE_ID_RE = re.compile(TECHNIQUE_RE)
# A behaviour, indicator, feed or technique id, or a rule's ``rule.<source id>.<rule id>``
# (a Sigma rule's UUID, a YARA rule's name, a STIX indicator's id or a Suricata alert's
# <gid>:<sid>).
RULE_SIGNAL_PATTERN = (r"^(?:rule\.[a-z0-9][a-z0-9_-]{0,47}\."
                       r"(?:(?:indicator--)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-"
                       r"[0-9a-f]{12}"
                       r"|[A-Za-z_][A-Za-z0-9_]{0,127}|[1-9][0-9]{0,9}:[1-9][0-9]{0,9})"
                       r"|rule\.incomplete)$")
SIGNAL_RE = re.compile(f"(?:{SIGNAL_ID_PATTERN})|(?:{RULE_SIGNAL_PATTERN})")
# Signals on the Records list: technique ids on one item, and the facet entries served.
SUMMARY_TECHNIQUES = 6
FACET_FRAMEWORKS = 10
FACET_TECHNIQUES = 20
FACET_SIGNALS = 30                           # per kind: behaviours, indicators, feeds, rules
FACET_OPERATOR_SIGNALS = 10                  # operator behaviour rules, after the shipped ones
# The Records filter of each signal kind: its query value and the ``_Signals`` id set it
# matches, and the kind each facet entry type belongs to.
SIGNAL_KINDS = {"behaviour": "behaviour_ids", "indicator": "indicator_ids",
                "feed": "feed_ids", "rule": "rule_ids"}
SIGNAL_TYPE_KIND = {"behaviour": "behaviour", "trap": "behaviour", "indicator": "indicator",
                    "feed": "feed", "rule": "rule"}
DECIDE_RE = re.compile(r"queue/([^/]+)/(approve|reject)")
BULK_ROUTE = "queue/bulk"
# The fields of each decided approval a bulk answer carries.
BULK_FIELDS = ("id", "status", "action", "subject", "playbook", "result")
SIGHTING_ROWS = 20
MAX_TARGET = 64
ERROR_CAP = 200
# Approved actions that send through a connector, and the connector each one needs.
CONNECTOR_FOR = {"open_ticket": "ticket", "block_webhook": "block_webhook"}
# Actions respond.approve executes, and the params keys each one reads.
PARAMS_USED: dict[str, tuple[str, ...]] = {"export_blocklist": (), "publish_detection": ("files",),
                                           "open_ticket": ("priority",), "block_webhook": ()}
TICKET_PRIORITIES = ("low", "medium", "high")
MAX_DETECTION_FILES = 50
# Approval fields served, each read by exact key from the file as parsed.
APPROVAL_FIELDS = ("id", "status", "action", "tier", "playbook", "record_id", "subject",
                   "unverified_source", "created_at", "expires_at", "summary", "approved_by",
                   "approved_at", "rejected_by", "rejected_at", "expired_at", "evidence")
RESULT_FIELDS = ("ok", "status", "files", "entries")
# Stand-in digest of a detection file named by an approval that is not in pending/.
MISSING_FILE = "missing"

NOT_FOUND = (404, {"error": "not found"})
BAD_QUERY = (400, {"error": "bad query"})
CHANGED = (409, {"error": "changed"})
BAD_VIEW_HASH = (400, {"error": "view_hash must be the 64-character hex value from the queue"})
BAD_TARGET = (400, {"error": "target must be an IP address or network"})
NO_CONNECTOR = (400, {"error": "connector not available here; approve with the CLI in the "
                               "agents container"})
BAD_SETTINGS = (500, {"error": "[respond] settings are invalid; nothing was changed (see the "
                               "server log)"})
BAD_BULK = (400, {"error": "body must be {\"verb\": \"approve\" or \"reject\", \"items\": "
                           "[{\"id\", \"view_hash\"}, ...]} with each id and view_hash as the "
                           "queue gives them"})
BULK_TOO_MANY = (400, {"error": f"at most {BULK_MAX} items are decided in one request"})
UNDECIDABLE = (400, {"error": "this item cannot be decided in the console; nothing was "
                              "changed. Decide it with the CLI (python -m agents approve or "
                              "reject <id>) after checking the file"})
# Why an approval is not decidable here (fixed texts; never built from the file).
WHY_ID = "its id does not match its file name"
WHY_ACTION = "its action is not one the engine runs"
WHY_SUBJECT = "its target is not an address or /64 in the exact form the engine acts on"
WHY_PLAYBOOK = "its playbook name is missing or contains hidden characters"
WHY_PARAMS = "its parameters are not in the exact form the engine acts on"
WHY_EXPIRY = "its expiry time is missing or malformed"
WHY_FILES = "a detection file it names is not a regular file inside detections/pending"
WHY_UNREADABLE = "the file cannot be read in full"


# ---- sanitising boundary -------------------------------------------------------------------

class LongText(str):
    """A string allowed the long cap (a digest or detection file)."""
    CAP = LONG_TEXT_CAP


class FileText(LongText):
    """An operator file's whole text (``agents.ui.textfilescreen``), sent back in full so a
    save of the text as shown changes nothing."""
    CAP = 256 * 1024


def clean_text(value: str, cap: int = TEXT_CAP) -> str:
    """Invisible and control characters removed (``\\n`` and ``\\t`` kept), then capped.
    The input is cut first so a huge string costs no more than a capped one."""
    return _STRIP_RE.sub("", value[:cap * 2])[:cap]


class _Scrubber:
    """One pass of ``scrub``; ``cut`` records whether anything was dropped or capped."""

    def __init__(self) -> None:
        self.cut = False

    def __call__(self, value: object, depth: int = 0) -> object:
        if depth > MAX_DEPTH:
            self.cut = True
            return None
        if value is None or isinstance(value, bool) or isinstance(value, int):
            return value
        if isinstance(value, float):
            return value if math.isfinite(value) else None
        if isinstance(value, str):
            return clean_text(value, value.CAP if isinstance(value, LongText) else TEXT_CAP)
        if isinstance(value, dict):
            return self._dict(value, depth)
        if isinstance(value, (list, tuple)):
            if len(value) > LIST_CAP:
                self.cut = True
            return [self(v, depth + 1) for v in value[:LIST_CAP]]
        return clean_text(str(value))

    def _dict(self, value: dict, depth: int) -> dict:
        # A key that cleaning would change is dropped, never renamed: renaming could make
        # "subject‎" replace "subject", so the page would show one value while the
        # engine reads the other. Dropping also means no two keys can become one.
        out: dict = {}
        for k, v in value.items():
            if len(out) >= DICT_CAP:
                self.cut = True
                break
            key = k if isinstance(k, str) else str(k)
            if key in out or clean_text(key, KEY_CAP) != key:
                self.cut = True
                continue
            out[key] = self(v, depth + 1)
        return out


def scrub_flagged(value: object) -> tuple[object, bool]:
    """``scrub`` and whether it dropped a key or cut a list, dict or nesting level."""
    s = _Scrubber()
    out = s(value)
    return out, s.cut


def scrub(value: object) -> object:
    """The response boundary: every string cleaned and capped, numbers made JSON-safe, any
    other type turned into cleaned text, keys that cleaning would change dropped, lists
    and dicts capped (``LIST_CAP``, ``DICT_CAP``). Applied to the whole answer, so no field
    can skip it."""
    return _Scrubber()(value)


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      default=str)


def view_hash(raw: dict, approval: dict, record: Optional[dict],
              files: Optional[dict[str, str]] = None) -> str:
    """SHA-256 over what a decision depends on: the approval as parsed from disk, the
    approval and record summary as served (after ``scrub``) and, for ``publish_detection``,
    the SHA-256 of each named pending file. The approve and reject calls send it back, so a
    decision is only made on what the operator saw. Raises ValueError or RecursionError
    when ``raw`` cannot be serialised (such an item is not decidable here)."""
    text = _canonical({"raw": raw, "approval": approval, "record": record,
                       "files": files or {}})
    return hashlib.sha256(text.encode("ascii")).hexdigest()


# The entry fields a blocklist view hash covers, and ``enforce`` re-checks under its lock.
# ``approval_id`` is not shown; it tells apart an entry removed and approved again within
# the same second.
VIEW_FIELDS = ("approved_at", "expires_at", "approval_id")


def blocklist_view_hash(key: str, entry: dict) -> str:
    """What the blocklist row showed and ``enforce`` acts on: the key, its stage and times
    (and the approval that put it there)."""
    shown = {"target": key, "status": entry_status(entry),
             **{k: entry.get(k) for k in VIEW_FIELDS}}
    return hashlib.sha256(_canonical(shown).encode()).hexdigest()


def sightings_summary(rows: list) -> dict:
    """Total count, last seen and the most recent rows (where, service, count, times)."""
    rows = sorted(rows, key=lambda s: s.last_seen, reverse=True)
    return {"total": sum(s.count for s in rows),
            "last_seen": rows[0].last_seen.isoformat(timespec="seconds") if rows else None,
            "places": len(rows),
            "rows": [{"where": s.where, "service": s.service, "count": s.count,
                      "first_seen": s.first_seen.isoformat(timespec="seconds"),
                      "last_seen": s.last_seen.isoformat(timespec="seconds"),
                      "source": s.source} for s in rows[:SIGHTING_ROWS]]}


def project_approval(raw: dict) -> dict:
    """The served approval: named fields read by exact key, never the whole object, so a
    look-alike key cannot stand in for one the engine reads. Only the params the action
    uses are served (all of them are what it acts on)."""
    out = {k: raw[k] for k in APPROVAL_FIELDS if k in raw}
    params = raw.get("params")
    if isinstance(params, dict):
        used = PARAMS_USED.get(raw.get("action"), ()) if isinstance(raw.get("action"), str) \
            else ()
        out["params"] = {k: params[k] for k in used if k in params}
    result = raw.get("result")
    if isinstance(result, dict):
        out["result"] = {k: result[k] for k in RESULT_FIELDS if k in result}
    return out


def _clean_same(value: object, cap: int = TEXT_CAP) -> bool:
    """A string that the response boundary would serve unchanged."""
    return isinstance(value, str) and clean_text(value, cap) == value


def _exact_source_key(value: object) -> bool:
    """``value`` is a source key (IPv4 address or IPv6 /64) in the exact canonical text
    ``ip_key`` writes, so the target shown is byte for byte the target acted on."""
    if not isinstance(value, str) or not _clean_same(value, MAX_TARGET) \
            or not valid_source_key(value):
        return False
    try:
        canon = str(ipaddress.ip_network(value, strict=True)) if "/" in value \
            else str(ipaddress.ip_address(value))
    except ValueError:
        return False
    return canon == value


def undecidable_reason(stem: str, raw: dict) -> Optional[str]:
    """None when every value ``respond.approve`` / ``reject`` act on is in its exact clean
    form, so the card shows what would be acted on; else a fixed reason. ``stem`` is the
    file name without ``.json``: the id a decision is sent to."""
    aid = raw.get("id")
    if not isinstance(aid, str) or aid != stem or not APPROVAL_RE.fullmatch(aid):
        return WHY_ID
    action = raw.get("action")
    if not isinstance(action, str) or action not in PARAMS_USED:
        return WHY_ACTION
    if not _exact_source_key(raw.get("subject")):
        return WHY_SUBJECT
    playbook = raw.get("playbook")
    if not _clean_same(playbook, KEY_CAP) or not playbook:
        return WHY_PLAYBOOK
    if _parse_ts(raw.get("expires_at")) is None:
        return WHY_EXPIRY
    params = raw.get("params", {})
    if not isinstance(params, dict):
        return WHY_PARAMS
    if action == "publish_detection":
        files = params.get("files")
        if not isinstance(files, list) or not 0 < len(files) <= MAX_DETECTION_FILES \
                or not all(isinstance(n, str) and DETECTION_RE.fullmatch(n) for n in files):
            return WHY_PARAMS
    if action == "open_ticket" and params.get("priority", "medium") not in TICKET_PRIORITIES:
        return WHY_PARAMS
    return None


def _file_digest(base: Path, name: str) -> Optional[str]:
    """SHA-256 of ``base/name`` read in chunks, ``MISSING_FILE`` when it does not exist,
    or None when it is not a regular file directly inside ``base`` (a symlink out, a
    directory): the engine would move such an entry without the console seeing it."""
    path = _inside(base, name)
    if path is None:
        return None
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return MISSING_FILE
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


# ---- small helpers -------------------------------------------------------------------------

class _BadQuery(Exception):
    pass


def _int(query: dict[str, str], name: str, default: int, low: int, high: int) -> int:
    raw = query.get(name)
    if raw is None or raw == "":
        return default
    if not re.fullmatch(r"\d{1,9}", raw):
        raise _BadQuery
    return max(low, min(high, int(raw)))


def paginate(items: list, query: dict[str, str]) -> dict:
    page = _int(query, "page", 1, 1, MAX_PAGE)
    per = _int(query, "per", DEFAULT_PER, 1, MAX_PER)
    start = (page - 1) * per
    return {"total": len(items), "page": page, "per": per, "items": items[start:start + per]}


def _parse_ts(value: object) -> Optional[datetime.datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.datetime.fromisoformat(value)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _inside(base: Path, name: str) -> Optional[Path]:
    """``base / name`` when it resolves to a direct child of ``base``; else None."""
    path = base / name
    try:
        if path.resolve().parent != base.resolve():
            return None
    except (OSError, RuntimeError):
        return None
    return path


def _read_text(path: Path, cap: int) -> Optional[tuple[str, bool]]:
    """(text, truncated) of at most ``cap`` characters, or None when unreadable."""
    try:
        with open(path, "rb") as f:
            raw = f.read(cap * 4 + 1)
            more = f.read(1) != b""
    except OSError:
        return None
    text = raw.decode("utf-8", errors="replace")
    return text[:cap], more or len(text) > cap


def _read_json(path: Path, default):
    """Parsed JSON of the expected type, or ``default`` (missing, oversized, corrupt)."""
    try:
        if path.stat().st_size > MAX_JSON_FILE:
            return default
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return default
    return data if isinstance(data, type(default)) else default


def _list_names(directory: Path, pattern: re.Pattern) -> list[str]:
    try:
        with os.scandir(directory) as it:
            return sorted(e.name for e in it if pattern.fullmatch(e.name) and e.is_file())
    except OSError:
        return []


def _signature(dirs: tuple[Path, ...]) -> tuple:
    """Entry count and newest mtime per directory, from one scandir pass each."""
    sig = []
    for d in dirs:
        try:
            dir_mtime = d.stat().st_mtime_ns
            count, newest = 0, 0
            with os.scandir(d) as it:
                for entry in it:
                    count += 1
                    try:
                        newest = max(newest, entry.stat(follow_symlinks=False).st_mtime_ns)
                    except OSError:
                        continue
        except OSError:
            sig.append(None)
            continue
        sig.append((dir_mtime, count, newest))
    return tuple(sig)


class _DirCache:
    """A value loaded from some directories, re-loaded only when their signature changes,
    checked at most every ``min_interval`` seconds."""

    def __init__(self, dirs: tuple[Path, ...], load: Callable[[], object], min_interval: float,
                 clock: Callable[[], float],
                 also: Optional[Callable[[], object]] = None) -> None:
        self.dirs, self.load, self.min_interval, self.clock = dirs, load, min_interval, clock
        self.also = also          # something else the value depends on, compared like the dirs
        self._lock = threading.Lock()
        self._value: object = None
        self._sig: object = None
        self._checked = float("-inf")
        self.loads = 0

    def get(self):
        with self._lock:
            now = self.clock()
            if self._value is None or now - self._checked >= self.min_interval:
                self._checked = now
                sig = (_signature(self.dirs), self.also() if self.also else None)
                if self._value is None or sig != self._sig:
                    self._value = self.load()
                    self._sig = sig
                    self.loads += 1
            return self._value

    def invalidate(self) -> None:
        """Check the signature on the next ``get`` (after this process wrote)."""
        with self._lock:
            self._checked = float("-inf")


@dataclass(frozen=True)
class _Signals:
    """A record's frameworks, techniques, behaviours, indicators and feed matches, indexed
    once per load for the Records filters and facets. Framework names that do not match
    ``FRAMEWORK_PATTERN`` are left out, so every name served can be filtered on."""

    frameworks: dict[str, str]               # name -> highest confidence of its matches
    framework_keys: frozenset[str]           # names casefolded
    techniques: tuple[tuple[str, str], ...]  # (id, name), first of each id
    covers: frozenset[str]                   # ids a technique filter matches: each id and
                                             # the parent of each sub-technique
    signals: tuple[tuple[str, str, str], ...]  # (id, label, type): type "behaviour",
                                               # "trap", "indicator", "feed" or "rule"
    signal_ids: frozenset[str]               # every id of every kind
    behaviours: int
    indicators: int
    # The ids of each filter kind. Behaviour and indicator ids carry no prefix, so the kind
    # of an id is kept here rather than worked out from it.
    behaviour_ids: frozenset[str] = frozenset()   # behaviours and listed trap signals
    indicator_ids: frozenset[str] = frozenset()
    feed_ids: frozenset[str] = frozenset()        # feed matches and malware families
    rule_ids: frozenset[str] = frozenset()        # rule matches and their ATT&CK techniques
    # The behaviour ids matched by the operator's rules (``agents.behaviours``): counted in
    # the facets in their own allowance, after the shipped ones.
    operator_ids: frozenset[str] = frozenset()
    identity: tuple[str, str] = ("unidentified", "Unidentified")   # (class, label)
    net: str = ""                            # network class of the source, or empty
    actor: str = ""                          # the source's actor assessment key, or empty
    engage: frozenset[str] = frozenset()     # MITRE Engage activity ids (``agents.engage``)


FEED_SIGNAL_PREFIX = "feed."


def feed_signal_id(feed_id: str) -> str:
    """The signal id of a feed's matches (the Feeds filter): the feed id after ``feed.``,
    which keeps it apart from behaviour and indicator ids and gives every feed id the signal
    form."""
    return FEED_SIGNAL_PREFIX + feed_id


RULE_SIGNAL_PREFIX = "rule."
ATTACK_SIGNAL_PREFIX = "attack."


RULE_INCOMPLETE_SIGNAL = "rule.incomplete"


def rule_signal_id(source_id: str, rule_id: str) -> str:
    """The signal id of a rule's matches (the Rules filter): ``rule.<source id>.<rule id>``;
    for events or files whose matching did not finish (no source or rule),
    ``rule.incomplete``."""
    if not source_id and not rule_id:
        return RULE_INCOMPLETE_SIGNAL
    return f"{RULE_SIGNAL_PREFIX}{source_id}.{rule_id}"


def attack_signal_id(technique: str) -> str:
    """The signal id of an ATT&CK technique a matched rule names (the Rules filter):
    ``attack.<id>``, the id in lower case (``attack.t1059.004``)."""
    return ATTACK_SIGNAL_PREFIX + technique.lower()


MALWARE_SIGNAL_PREFIX = "malware."
_SLUG_RUN = re.compile(r"[^a-z0-9]+")
# Trap signals the console lists in the Behaviours filter (type "trap"), by name prefix: the
# model server and MCP traps'. Other traps' signals show on the record only.
TRAP_SIGNAL_PREFIXES = ("llm_", "mcp_")


# The acknowledge probe's reaction on a record (``agents.ackprobe``), listed with the trap
# signals: its signal id and label by meaning.
ACK_SIGNALS = {"ai_agent": ("ack_ai_agent", "Followed the planted acknowledge note"),
               "replayed_script": ("ack_replayed", "Sent a stale acknowledge number")}


def _trap_signals(r: TriageRecord) -> list[tuple[str, str, str]]:
    """(id, label, "trap") for each listed trap signal on the record, and the acknowledge
    probe's reaction."""
    out = [(name, triage.SIGNAL_ACTIONS.get(name, name), "trap")
           for name in sorted(r.high_signal)
           if name.startswith(TRAP_SIGNAL_PREFIXES) and SIGNAL_RE.fullmatch(name)]
    meaning = r.ack_probe.meaning if r.ack_probe is not None else None
    if meaning in ACK_SIGNALS:
        out.append((*ACK_SIGNALS[meaning], "trap"))
    return out


def malware_signal_id(family: str) -> Optional[str]:
    """The signal id (the Feeds filter) of a malware family a captured upload's hash was
    known as: the family in lower case with every other run of characters a dash, after
    ``malware.``; None when nothing is left."""
    slug = _SLUG_RUN.sub("-", str(family).lower()).strip("-")[:56].strip("-")
    return MALWARE_SIGNAL_PREFIX + slug if slug else None


SURICATA_LABEL = "Suricata rule source says: "


def rule_label(title: str, author: str) -> str:
    """A rule's title with its author, as the Detection Rule License asks wherever a match
    is shown."""
    return f"{title} (by {author})" if author else title


def _net_of(r: TriageRecord) -> str:
    g = r.src_geo
    return g.netclass.klass if g is not None and g.netclass is not None else ""


def _engage_of(r: TriageRecord, data) -> frozenset[str]:
    """The MITRE Engage activity ids of a record; none with the labels off or when they
    cannot be worked out."""
    if data is None:
        return frozenset()
    try:
        return engage_mod.activity_ids(r, data)
    except Exception:  # noqa: BLE001 - display only
        return frozenset()


def _signals_of(r: TriageRecord, kinds: Optional[dict] = None, engage=None) -> _Signals:
    frameworks: dict[str, str] = {}
    for m in r.indicator_matches:
        if m.framework and FRAMEWORK_RE.fullmatch(m.framework):
            had = frameworks.get(m.framework)
            if had is None or CONFIDENCE_RANK[m.confidence] > CONFIDENCE_RANK[had]:
                frameworks[m.framework] = m.confidence
    named: dict[str, tuple[str, str]] = {}
    for t in r.techniques:
        named.setdefault(t.id, (t.id, t.name))
    techniques = tuple(named.values())
    ids = set(named)
    # One dict per kind, so an id one kind holds never hides the same id in another.
    behaviours: dict[str, tuple[str, str, str]] = {}
    for b in r.behaviours:
        behaviours.setdefault(b.id, (b.id, b.label, "behaviour"))
    for entry in _trap_signals(r):
        behaviours.setdefault(entry[0], entry)
    indicators: dict[str, tuple[str, str, str]] = {}
    for m in r.indicator_matches:
        indicators.setdefault(m.id, (m.id, m.label, "indicator"))
    # A feed holding the source or a captured upload's hash is one signal either way.
    feeds: dict[str, tuple[str, str, str]] = {}
    for f in [*r.feed_matches, *(m for fe in r.files for m in fe.feed_matches)]:
        sid = feed_signal_id(f.feed_id)
        feeds.setdefault(sid, (sid, f.feed_name, "feed"))
    # The malware family MalwareBazaar knew a captured upload as, grouped with the feeds.
    for fe in r.files:
        if fe.family and (sid := malware_signal_id(fe.family)) is not None:
            feeds.setdefault(sid, (sid, fe.family, "feed"))
    # Each rule that matched, labelled with its title and author, and each ATT&CK technique
    # such a rule names (an id without a name, so it stays with the rules).
    rules: dict[str, tuple[str, str, str]] = {}
    for m in r.rule_matches:
        sid = rule_signal_id(m.source_id, m.rule_id)
        # A Suricata signature is third-party text, labelled as what the rule source says.
        label = SURICATA_LABEL + m.title if m.format == "suricata" else \
            rule_label(m.title, m.author)
        rules.setdefault(sid, (sid, label, "rule"))
        for t in m.techniques:
            sid = attack_signal_id(t)
            rules.setdefault(sid, (sid, "ATT&CK " + t, "rule"))
    kinds_of = (behaviours, indicators, feeds, rules)
    return _Signals(frameworks=frameworks,
                    framework_keys=frozenset(f.casefold() for f in frameworks),
                    techniques=techniques,
                    covers=frozenset(ids | {i.split(".", 1)[0] for i in ids}),
                    signals=tuple(e for d in kinds_of for e in d.values()),
                    signal_ids=frozenset(k for d in kinds_of for k in d),
                    behaviours=len(r.behaviours), indicators=len(r.indicator_matches),
                    behaviour_ids=frozenset(behaviours), indicator_ids=frozenset(indicators),
                    feed_ids=frozenset(feeds), rule_ids=frozenset(rules),
                    operator_ids=frozenset(b.id for b in r.behaviours
                                           if b.origin == "operator"),
                    identity=_identity_of(r, kinds), net=_net_of(r),
                    engage=_engage_of(r, engage))


def _identity_of(r: TriageRecord, kinds: Optional[dict] = None) -> tuple[str, str]:
    """(class, label) of ``identity.of_record``; unidentified if it cannot be worked out."""
    try:
        found = identity.of_record(r, kinds)
    except Exception:  # noqa: BLE001 - display only
        return ("unidentified", "Unidentified")
    return (found["class"], found["label"])


def _identity_view(pair: tuple[str, str]) -> dict:
    return {"class": pair[0], "label": pair[1]}


def _signals_view(sig: _Signals) -> dict:
    """The small ``signals`` object on a Records list item."""
    return {"frameworks": [{"name": n, "confidence": sig.frameworks[n]}
                           for n in sorted(sig.frameworks)],
            "techniques": [t[0] for t in sig.techniques[:SUMMARY_TECHNIQUES]],
            "behaviours": sig.behaviours, "indicators": sig.indicators,
            "identity": _identity_view(sig.identity)}


def _facets(groups: dict[str, list[_Signals]], engage=None) -> dict:
    """Framework, technique and signal entries with their record counts, most first, each
    group counted over the records ``groups`` names for it. With ``engage``
    (``agents.engage.Engage``), the MITRE Engage activities in matrix order."""
    frameworks: Counter = Counter()
    framework_names: dict[str, str] = {}
    for sig in groups["framework"]:
        for name in sig.frameworks:
            framework_names.setdefault(name.casefold(), name)
        frameworks.update(sig.framework_keys)
    techniques: Counter = Counter()
    technique_names: dict[str, str] = {}
    for sig in groups["technique"]:
        for tid, name in sig.techniques:
            technique_names.setdefault(tid, name)
        techniques.update(sig.covers)
    identities: Counter = Counter(sig.identity[0] for sig in groups["identity"])
    nets: Counter = Counter(sig.net for sig in groups["net"] if sig.net)
    actors: Counter = Counter(sig.actor for sig in groups.get("actor", ()) if sig.actor)

    def top(counts: Counter, keep, cap: int) -> list:
        ranked = sorted((k for k in counts if k in keep), key=lambda k: (-counts[k], k))
        return ranked[:cap]

    # Behaviours, indicators, feeds and rules, each counted over its own group and capped
    # on its own, so many entries of one kind never push another out.
    signals: list[dict] = []
    for kind, attr in SIGNAL_KINDS.items():
        # The operator's behaviour rules have their own allowance after the shipped ones, so
        # they never push a shipped entry out. A match counts as the operator's only on a
        # record that marks it so: one id can be counted in both lists (a rule the operator
        # added before a rule of that id shipped).
        shipped: Counter = Counter()
        mine: Counter = Counter()
        info: dict[str, tuple[str, str]] = {}
        for sig in groups[kind]:
            held = getattr(sig, attr)
            for sid, label, typ in sig.signals:
                if sid in held and SIGNAL_TYPE_KIND.get(typ) == kind:
                    info.setdefault(sid, (label, typ))
            ops = sig.operator_ids if kind == "behaviour" else frozenset()
            shipped.update(held - ops)
            mine.update(held & ops)
        signals += [{"id": k, "label": info[k][0], "type": info[k][1], "records": shipped[k]}
                    for k in top(shipped, info, FACET_SIGNALS)]
        signals += [{"id": k, "label": info[k][0], "type": info[k][1],
                     "records": mine[k], "origin": "operator"}
                    for k in top(mine, info, FACET_OPERATOR_SIGNALS)]

    out = {"frameworks": [{"name": framework_names[k], "records": frameworks[k]}
                          for k in top(frameworks, framework_names, FACET_FRAMEWORKS)],
           "techniques": [{"id": k, "name": technique_names[k], "records": techniques[k]}
                          for k in top(techniques, technique_names, FACET_TECHNIQUES)],
           "signals": signals,
           "identities": [{"class": k, "records": identities[k]}
                          for k in identity.CLASSES if identities[k]],
           "networks": [{"class": k, "records": nets[k]} for k in NETCLASS_CLASSES if nets[k]]}
    # Actor assessments (``agents.actor``): present only when a record's source has one.
    if actors:
        out["actors"] = [{"key": k, "label": actor.LABELS[k], "records": actors[k]}
                         for k in actor.KEYS if actors[k]]
    # MITRE Engage activities (``agents.engage``): present only with the labels on.
    if engage is not None:
        acts: Counter = Counter()
        for sig in groups.get("engage", ()):
            acts.update(sig.engage)
        out["engage"] = [{"id": k, "name": a.name, "records": acts[k]}
                         for k, a in engage.activities.items() if acts[k]]
    return out


def source_group(value: object) -> Optional[str]:
    """The source a record or filter value belongs to, grouped as source state and campaigns
    group them (an IPv4 address, or an IPv6 /64 written ``2001:db8:1:2::/64``), or None for
    anything that is not an address or a /64. The actor stage groups by the same function."""
    return actor.source_group(value)


def actor_summary(a: actor.Assessment) -> dict:
    """The short form of a source's actor assessment on a Records list item."""
    return {"key": a.assessment, "label": a.label, "confidence": a.confidence,
            "basis": a.basis}


def actor_view(a: actor.Assessment, titles: ruletitles.TitlePolicy, mask) -> dict:
    """A source's actor assessment for the record page, in the standard format: every
    category in order with its rows (an empty list where there are none), then the rows
    against. A rule match row whose source hides its titles shows the rule id; row text is
    masked like other attacker text."""
    cited = set(a.cites)

    def text(r: actor.Row) -> str:
        source, _, rule_id = r.rule.partition("/")
        if r.rule and titles.hides(source):
            return f"Rule match: {rule_id}"[:actor.ROW_TEXT_MAX]
        return mask(r.text) or ""

    def row(r: actor.Row, i: Optional[int] = None) -> dict:
        out = {"text": text(r), "origin": r.origin}
        if i is not None:
            out["cited"] = i in cited
        return out

    return {**actor_summary(a), "source": a.source, "records": a.records,
            "first_seen": a.first_seen, "last_seen": a.last_seen, "updated": a.updated,
            "categories": [{"key": c, "label": actor.CATEGORY_LABELS[c],
                            "rows": [row(r, i) for i, r in enumerate(a.evidence)
                                     if r.category == c]} for c in actor.CATEGORIES],
            "against": [row(r) for r in a.against]}


def _record_groups(r: TriageRecord) -> frozenset[str]:
    """Every source group a record names: its source and each of its source addresses (the
    same addresses the Records ``src`` filter matches)."""
    return frozenset(g for a in (r.src_ip, *r.src_addresses)
                     if (g := source_group(a)) is not None)


def _by_source(records: list[TriageRecord],
               groups: dict[str, frozenset[str]]) -> dict[str, list[tuple]]:
    """{source group: [(first seen, id), ...] oldest first} over ``records``; a record
    without a readable time is left out, and so is the aggregated unverified record, whose
    one first-seen time belongs to no single address of its sample."""
    out: dict[str, list[tuple]] = {}
    for r in records:
        seen = _parse_ts(r.first_seen) or _stamp(r)
        if seen is None or r.src_ip == triage.UNVERIFIED_SOURCE:
            continue
        for g in groups[r.id]:
            out.setdefault(g, []).append((seen, r.id))
    for entries in out.values():
        entries.sort()
    return out


@dataclass
class _Records:
    newest: list[TriageRecord]               # newest first
    ranked: list[TriageRecord]               # triage.rank order
    by_id: dict[str, TriageRecord]
    stamps: dict[str, Optional[datetime.datetime]]
    signals: dict[str, _Signals] = field(default_factory=dict)
    groups: dict[str, frozenset[str]] = field(default_factory=dict)   # id -> source groups
    by_source: dict[str, list[tuple]] = field(default_factory=dict)   # see ``_by_source``
    actors: dict[str, actor.Assessment] = field(default_factory=dict)  # source -> assessment
    # id -> ``[known_sources]`` entry name of each record of a known source.
    known: dict[str, str] = field(default_factory=dict)
    # The same without the records of known sources (what the console shows by default);
    # None when there are none.
    hidden: Optional["_Records"] = None


@dataclass(frozen=True)
class _Approval:
    """One approval file: its name without ``.json`` (the id a decision is sent to, already
    matching ``APPROVAL_ID_RE``) and its content as parsed."""

    stem: str
    raw: dict

    def status_at(self, now: datetime.datetime) -> object:
        """The status, with an overdue pending item judged expired (as ``peek_queue``)."""
        status = self.raw.get("status")
        if status == "pending":
            expires = _parse_ts(self.raw.get("expires_at"))
            if expires is not None and expires <= now:
                return "expired"
        return status


@dataclass(frozen=True)
class _View:
    shown: dict                      # the served approval projection (status as on disk)
    record: Optional[dict]           # the served record summary, or None
    reason: Optional[str]            # why it is not decidable here, or None
    files: dict[str, str]            # publish_detection: name -> SHA-256 or MISSING_FILE
    digest: Optional[str]            # the view_hash, when decidable


def _bounded(value: object) -> object:
    """``scrub``, with ``"truncated": true`` added to a dict answer when a list, dict or
    nesting level was cut or a key dropped (as routes flag a cut string)."""
    out, cut = scrub_flagged(value)
    if cut and isinstance(out, dict):
        out["truncated"] = True
    return out


def _stamp(r: TriageRecord) -> Optional[datetime.datetime]:
    return _parse_ts(r.last_seen) or _parse_ts(r.first_seen)


def _summary(r: TriageRecord) -> dict:
    return {"id": r.id, "kind": r.kind, "protocol": r.protocol, "src_ip": r.src_ip,
            "first_seen": r.first_seen, "last_seen": r.last_seen,
            "judgement": r.judgement.value, "stage": r.stage.value, "intent": r.intent.value,
            "skill": r.skill.value, "username": r.username, "commands": r.commands,
            "auth_attempts": r.auth_attempts, "auth_successes": r.auth_successes,
            "connections": r.connections, "honeytokens": list(r.honeytokens),
            "high_signal": sum(r.high_signal.values()), "llm_used": r.llm_used,
            "analysis_reused": r.analysis_reused,
            "unverified_source": r.unverified_source, "narrative": r.narrative[:300],
            "layout": record_layout(r),
            **({"geo": geo_view(r.src_geo)} if r.src_geo is not None else {})}


def _placed(item: dict, geo: Optional[dict]) -> dict:
    """``item`` with ``"geo"`` added when there is a place (absent otherwise, so answers
    are as before with the lookup off)."""
    if geo is not None:
        item["geo"] = geo
    return item


def _subject(item: "_Approval") -> object:
    """An approval's subject: the address or network it acts on, or another value."""
    return item.raw.get("subject")


def _known_as(item: dict, known: Optional[dict]) -> dict:
    """``item`` with ``"shodan"`` added when the InternetDB file has an answer (absent
    otherwise, so answers are as before with the feature off)."""
    if known is not None:
        item["shodan"] = known
    return item


def _rule_kinds(directory: Path) -> dict[str, str]:
    """Each shipped or configured behaviour rule's kind by id, for records whose matches
    were written before they carried their kind. Empty when the rules do not load."""
    try:
        from agents.behaviours import load_rules

        return load_rules(directory).kinds() if directory.is_dir() else {}
    except Exception:  # noqa: BLE001 - display only
        return {}


def _identified(item: dict, src: object, identities: dict, mask) -> dict:
    """``item`` with ``"identity"`` (class and label of its source's newest record) added
    when there is one and masking leaves the source as it is."""
    pair = identities.get(src) if isinstance(src, str) else None
    if pair is not None and mask(src) == src:
        item["identity"] = _identity_view(pair)
    return item


def _framed(item: dict, src: object, frameworks: dict, mask) -> dict:
    """``item`` with ``"frameworks"`` added when the newest record of its source matched an
    indicator naming a framework, and masking leaves the source as it is."""
    names = frameworks.get(src) if isinstance(src, str) else None
    if names and mask(src) == src:
        item["frameworks"] = names
    return item


def _haystack(r: TriageRecord) -> str:
    parts = [r.id, r.src_ip, r.username or "", r.narrative, r.headline, *r.actions,
             *r.assessment, *r.clients, *r.command_sample,
             *(i.value for i in r.iocs), *r.honeytokens, *r.src_addresses]
    parts += [u for u, _ in r.credentials.top_usernames]
    return "\n".join(parts).lower()


MASK = "......"
MASK_PREFIX_MIN = 8   # shorter values show nothing: two characters would be most of them


def _mask(value: str) -> str:
    """A honeytoken value hidden: its first two characters only when it is long enough
    that they give little away, otherwise nothing at all."""
    return value[:2] + MASK if len(value) >= MASK_PREFIX_MIN else MASK


def pair_inputs(turns: list[dict]) -> list[tuple[str, Optional[str]]]:
    """One (input text, reply) pair per input turn, in order: the reply is the decoy's
    response turns that follow the input (before the next input) joined by newlines, or
    None when none was logged. Responses before the first input belong to no command."""
    out: list[list] = []
    for t in turns:
        text = t.get("text") if isinstance(t.get("text"), str) else ""
        if t.get("role") == "input":
            out.append([text, None])
        elif t.get("role") == "response" and out:
            out[-1][1] = text if out[-1][1] is None else out[-1][1] + "\n" + text
    return [(i, r) for i, r in out]


def pair_replies(turns: list[dict]) -> list[Optional[str]]:
    """The replies of ``pair_inputs`` alone."""
    return [r for _, r in pair_inputs(turns)]


def _merge(first: list[dict], second: list[dict], second_first) -> list[dict]:
    """Two lists, each kept in its own order, merged: the next of ``second`` goes before
    the next of ``first`` when ``second_first(next_second, next_first)`` says so."""
    out: list[dict] = []
    i = j = 0
    while i < len(first) and j < len(second):
        if second_first(second[j], first[i]):
            out.append(second[j])
            j += 1
        else:
            out.append(first[i])
            i += 1
    return out + first[i:] + second[j:]


def parse_map_home(text: object) -> Optional[tuple[float, float]]:
    """``[ui] map_home`` (``<latitude>,<longitude>`` in degrees) as a pair, or None when it is
    empty. Raises ValueError for anything else, without echoing the value."""
    if text is None or not str(text).strip():
        return None
    parts = str(text).split(",")
    if len(parts) != 2 or any(not re.fullmatch(r"\s*-?\d{1,3}(\.\d{1,6})?\s*", p)
                              for p in parts):
        raise ValueError("[ui] map_home must be <latitude>,<longitude> in degrees")
    lat, lon = (float(p) for p in parts)
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        raise ValueError("[ui] map_home is out of range (latitude -90 to 90, "
                         "longitude -180 to 180)")
    return (lat, lon)


def _iso_ts(value: Optional[float]) -> Optional[str]:
    if value is None:
        return None
    try:
        return datetime.datetime.fromtimestamp(value, UTC).isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return None


# ---- the API -------------------------------------------------------------------------------

@dataclass(frozen=True)
class ApiPaths:
    """Where the API reads. None of these is ever written."""

    reports: Path
    state: Path
    data: Path
    detections: Path
    overlay: Path
    source_state: Path
    playbooks: Path = PLAYBOOKS_DIR
    log: Optional[Path] = None
    budget_state: Optional[Path] = None   # default <data>/budget_state.json


@dataclass
class ApiLimits:
    """Numbers shown next to today's counts (caps, not secrets)."""

    analyst_calls_per_day: int = 500
    frontend_tokens_per_day: Optional[int] = None
    index_sessions: int = DEFAULT_MAX_SESSIONS
    activity_entries: int = activity.DEFAULT_MAX_ENTRIES


@dataclass
class Api:
    """The console's routes. Thread-safe; build once and share.

    ``respond_settings`` and ``connectors`` are what the CLI's approve / reject / unblock
    use (``runtime.respond_settings`` and ``runtime.respond_connectors``). The settings are
    re-read on every decision so a bad ``[respond]`` refuses it instead of falling back to
    defaults; without the callable, ``settings`` is used. ``operator`` is the ``[ui]``
    label; decisions are recorded as ``ui:<operator>`` (the OS user when it is empty)."""

    paths: ApiPaths
    settings: RespondSettings = field(default_factory=RespondSettings)
    limits: ApiLimits = field(default_factory=ApiLimits)
    cache_seconds: float = CACHE_SECONDS
    clock: Callable[[], float] = time.monotonic
    now: Callable[[], datetime.datetime] = lambda: datetime.datetime.now(UTC)
    operator: str = ""
    respond_settings: Optional[Callable[[], RespondSettings]] = None
    connectors: Optional[Callable[[], object]] = None
    sensor: str = ""
    sightings: SightingsSettings = field(default_factory=SightingsSettings)
    # ``agents.enrich.GeoLookup`` (address -> GeoInfo or None, never raises), or None.
    geo: Optional[Callable] = None
    # ``agents.internetdb.InternetDbReader`` (address -> ShodanInfo or None, never raises),
    # or None when ``[connector.internetdb]`` is off.
    shodan: Optional[Callable] = None
    # ``agents.indicators.IndicatorSet`` for the provenance of a record's indicator
    # matches (sources, report date, notes), or None when ``[indicators]`` is off; or the
    # console's live view (``indicators.for_console``). A set is wrapped in a live view
    # that adds the operator's file in ``<state>/indicators.toml``.
    indicators: Optional[object] = None
    # The console's live view of the behaviour rules (``behaviours.for_console``): the
    # configured shipped rules and the operator's file in ``<state>/behaviours.toml``. None
    # or a ``RuleSet`` is wrapped in a live view over the rules the Rules screen lists.
    behaviours: Optional[object] = None
    # ``[ui] map_home`` (latitude, longitude) and ``map_label``: where and how the map draws
    # the sensor. Without a position it is drawn at ``MAP_HOME_DEFAULT``.
    map_home: Optional[tuple[float, float]] = None
    map_label: str = ""
    # Each configured behaviour rule's kind by id, for matches written before they carried
    # their kind; without it the rule files under ``detections`` are read.
    rule_kinds: Optional[dict] = None
    # ``[feeds]`` for the Feeds screen (``agents.feeds.FeedsSettings``), or None with
    # ``feed_settings_error`` saying why. The transport and resolver are the feed test's
    # and the save-time host check's; None uses the real ones.
    feed_settings: Optional[FeedsSettings] = None
    feed_settings_error: str = ""
    feed_transport: Optional[object] = None
    feed_resolver: Optional[Callable] = None
    # ``[suricata] show_titles``; None when ``[suricata]`` does not read, which hides every
    # rule title, as a refused ``[feeds]`` does.
    suricata_show_titles: Optional[bool] = True
    # ``[suricata] enabled``: the built-in ``suricata`` rule source counts as on.
    suricata_on: bool = False
    # ``[rules] enabled``: with rule matching off no rule source makes new matches, so none
    # counts as on.
    rules_on: bool = False
    # ``[actor] enabled``: the per-source actor assessments under ``<reports>/actors`` are
    # shown. Off, they are not read and every answer is as without them.
    actor_enabled: bool = True
    # The shipped indicator and behaviour rules for the Rules screen: a callable returning
    # (IndicatorSet or None, RuleSet or None, {"indicators": on, "behaviours": on}); None
    # reads the files under ``paths.detections``.
    shipped_rules: Optional[Callable[[], tuple]] = None
    # The known sources (``agents.knownsources``): their records, events and sources are
    # left out of every list and total unless a request asks for them (``known=1``), and
    # then carry the entry name. ``[known_sources]`` (a ``KnownSources``, or the console's
    # ``LiveKnown`` from ``knownsources.for_console``); the console's own entries in
    # ``<state>/known_sources.toml`` are read beside it and re-read when the file changes.
    known_sources: Optional[object] = None
    # Whether a pipeline run publishes the console's entries for the traps (an overlay is
    # configured); the Settings screen says when the traps honor a change.
    known_published: bool = False
    # ``[known_sources]`` as config.ini holds it now (``knownsources.config_reader``), for
    # the Settings screen's clash check; None, or an answer of None, uses the start copy.
    known_config: Optional[Callable[[], object]] = None
    # Whether the console runs with actions on (``[ui] actions`` or ``--actions``): the Feeds
    # screen names it when the add form cannot be used.
    actions: bool = False
    # The Settings screen's Configuration part (``agents.ui.settingsscreen.configuration``),
    # built once at start from ``config.ini`` as the console read it; None when the console
    # was given none.
    configuration: Optional[dict] = None
    # The feature switches (``agents.switches``): a function that reads config.ini as it is
    # now (None when it cannot be read; unset, an empty configuration), and each switch's
    # value this console runs on, as read at start.
    switch_config: Optional[Callable[[], object]] = None
    switch_running: Optional[dict] = None
    # The MITRE Engage data (``agents.engage.Engage``) with ``[engage]`` on: each record
    # page lists its Engage activities and the Records filter has an Engage group. None
    # leaves both out.
    engage: Optional[object] = None

    def __post_init__(self) -> None:
        self._sightings = SightingsReader(self.sightings.file(self.paths.state), self.sightings)
        self._connectors_lock = threading.Lock()
        self._connectors_built = False
        self._connectors_value: object = None
        p = self.paths
        # The indicators: the configured shipped set with the operator's file, read again
        # when it changes (provenance, the Rules screen, the Settings screen's counts).
        if not getattr(self.indicators, "live", False):
            self.indicators = indicators_mod.console_view(
                self.indicators, p.state,
                listing=lambda: (self.shipped_rules or self._shipped_rules)()[0])
        # The behaviour rules likewise (the Rules screen, the Settings screen's counts).
        if not getattr(self.behaviours, "live", False):
            self.behaviours = behaviours_mod.console_view(
                self.behaviours, p.state,
                listing=lambda: (self.shipped_rules or self._shipped_rules)()[1])
        if not getattr(self.known_sources, "live", False):
            self.known_sources = knownsources.console_view(
                self.known_sources or knownsources.NONE, p.state)
        self._known_seen = self.known_sources.generation
        self._known_lock = threading.Lock()
        self._records = _DirCache((p.reports / "sessions", p.reports / "campaigns",
                                   actor.folder(p.reports)),
                                  self._load_records, self.cache_seconds, self.clock,
                                  also=lambda: (self._geo_generation(), self._titles(),
                                                self.known_sources.generation))
        self._queue = _DirCache((p.state / "approvals",), self._load_queue,
                                self.cache_seconds, self.clock)
        self.index = SessionIndex(p.log, max_sessions=self.limits.index_sessions,
                                  min_interval=self.cache_seconds, clock=self.clock)
        self.events = EventIndex(p.log, max_entries=self.limits.activity_entries,
                                 min_interval=self.cache_seconds, clock=self.clock,
                                 history=rollup.HourlyRollup(
                                     now=lambda: self.now().timestamp(),
                                     known=self.known_sources))
        self._facets_lock = threading.Lock()
        self._facets: tuple[object, dict] = (None, {})
        # (index generation, entry count, entries without known sources), see _entries_shown.
        self._hidden_entries: Optional[tuple] = None
        self._alarm_lock = threading.Lock()
        self._alarm: tuple[float, object] = (float("-inf"), None)
        self._judged: tuple[object, dict, dict, dict] = (None, {}, {}, {})
        self._rule_kinds = dict(self.rule_kinds) if self.rule_kinds \
            else _rule_kinds(p.detections / "behaviours")
        self._feeds = FeedsScreen(self.feed_settings, reports=p.reports, by=self._by,
                                  now=self.now, clock=self.clock,
                                  transport=self.feed_transport, resolver=self.feed_resolver,
                                  settings_error=self.feed_settings_error,
                                  actions=self.actions)
        self._rules = RulesScreen(state=p.state, reports=p.reports, records=self._dated_records,
                                  shipped=self._listed_rules,
                                  by=self._by, now=self.now, clock=self.clock,
                                  sources_on=self._rule_sources_on,
                                  fresh=self._records.invalidate)
        self._known_screen = KnownScreen(state=p.state, reports=p.reports,
                                         known=self.known_sources, by=self._by, now=self.now,
                                         published=self.known_published, actions=self.actions,
                                         on_change=self._known_fresh,
                                         config_now=self.known_config)
        self._indicator_screen = TextFileScreen(
            indicatorscreen.spec(self.indicators), state=p.state, reports=p.reports,
            by=self._by, now=self.now, actions=self.actions)
        self._behaviour_screen = TextFileScreen(
            behaviourscreen.spec(self.behaviours), state=p.state, reports=p.reports,
            by=self._by, now=self.now, actions=self.actions)
        self._switch_screen = SwitchScreen(
            state=p.state, reports=p.reports,
            config_now=self.switch_config or configparser.ConfigParser,
            running=self.switch_running or {s.id: s.default for s in switches.SWITCHES},
            by=self._by, now=self.now, actions=self.actions)
        self._post_routes: dict[str, Callable[[dict], tuple[int, object]]] = {
            "settings/switches/save": self._switch_screen.save,
            "settings/known/save": self._known_screen.save,
            "settings/indicators/save": self._indicator_screen.save,
            "settings/behaviours/save": self._behaviour_screen.save,
            "settings/known/remove": self._known_screen.remove,
            "rules/switch": self._rules.switch, "rules/bulk_off": self._rules.bulk_off,
            "feeds/switch": self._feeds.switch, "feeds/add": self._feeds.add,
            "feeds/remove": self._feeds.remove, "feeds/test": self._feeds.test,
            "feeds/titles": self._feed_titles}
        self._routes: list[tuple[re.Pattern, Callable]] = [
            (re.compile(r"overview"), self.overview),
            (re.compile(r"records"), self.records),
            (re.compile(r"records/([^/]+)"), self.record),
            (re.compile(r"records/([^/]+)/transcript"), self.transcript),
            (re.compile(r"records/([^/]+)/replies"), self.replies),
            (re.compile(r"activity"), self.activity),
            (re.compile(r"activity/session/([^/]+)"), self.activity_session),
            (re.compile(r"map"), self.map),
            (re.compile(r"queue"), self.queue),
            (re.compile(r"blocklist"), self.blocklist),
            (re.compile(r"digests"), self.digests),
            (re.compile(r"digests/([^/]+)"), self.digest),
            (re.compile(r"decoy"), self.decoy),
            (re.compile(r"playbooks"), self.playbooks),
            (re.compile(r"detections"), self.detections),
            (re.compile(r"detections/([^/]+)/([^/]+)"), self.detection),
            (re.compile(r"honeytokens"), self.honeytokens),
            (re.compile(r"feeds"), self.feeds_view),
            (re.compile(r"rules"), self.rules_view),
            (re.compile(r"rules/covered"), self.rules_covered),
            (re.compile(r"settings"), self.settings_view),
        ]

    # -- Routes protocol --

    def get(self, path: str, query: dict[str, str]) -> tuple[int, object]:
        self._known_fresh()
        self._indicators_fresh()
        status, value = self._dispatch(path, query)
        return status, _bounded(value)

    def post(self, path: str, body: dict) -> tuple[int, object]:
        self._known_fresh()
        self._indicators_fresh()
        status, value = self._dispatch_post(path, body)
        return status, _bounded(value)

    def _indicators_fresh(self) -> None:
        """Take the operator's indicator and behaviour rule files again when they changed (a
        save here, by a second console or by hand): provenance, the Rules screen and the
        counts follow."""
        for name, view in (("indicators", self.indicators), ("behaviours", self.behaviours)):
            try:
                view.refresh()
            except Exception:  # noqa: BLE001 - a check never takes the console down
                log.exception("%s check failed", name)

    def _known_fresh(self) -> None:
        """Take the console's known sources file again when it changed (a write here, by a
        second console or by hand), and drop what was built from the old list: the records,
        the filtered event entries, the facets and the event index with its hourly counts,
        which are read again."""
        try:
            self.known_sources.refresh()
        except Exception:  # noqa: BLE001 - a check never takes the console down
            log.exception("known sources check failed")
            return
        with self._known_lock:
            generation = self.known_sources.generation
            if generation == self._known_seen:
                return
            self._known_seen = generation
            self._records.invalidate()
            self._hidden_entries = None
            with self._facets_lock:
                self._facets = (None, {})
            self.events.rebuild()

    def _dispatch_post(self, path: str, body: dict) -> tuple[int, object]:
        if not path.startswith("/api/"):
            return NOT_FOUND
        rest = path[len("/api/"):]
        m = DECIDE_RE.fullmatch(rest)
        if m is None and rest not in ("blocklist/unblock", "blocklist/enforce", BULK_ROUTE) \
                and rest not in self._post_routes:
            return NOT_FOUND
        try:
            if rest in self._post_routes:
                return self._post_routes[rest](body)
            if rest == BULK_ROUTE:
                return self._bulk(body)
            if m is not None:
                return self._decide(m.group(1), m.group(2), body)
            if rest == "blocklist/enforce":
                return self._enforce(body)
            return self._unblock(body)
        except Exception:  # noqa: BLE001 - details go to the log, never to the client
            log.exception("api action failed")
            return 500, {"error": "internal error"}

    def _dispatch(self, path: str, query: dict[str, str]) -> tuple[int, object]:
        if not path.startswith("/api/"):
            return NOT_FOUND
        rest = path[len("/api/"):]
        for pattern, handler in self._routes:
            m = pattern.fullmatch(rest)
            if m is None:
                continue
            try:
                return handler(query, *m.groups())
            except _BadQuery:
                return BAD_QUERY
            except Exception:  # noqa: BLE001 - a bad file must not take the console down
                log.exception("api route failed")
                return 500, {"error": "internal error"}
        return NOT_FOUND

    # -- loaders --

    def _dated_records(self) -> list:
        """The records as shown (titles hidden as set), newest first, with their times;
        none of a known source."""
        recs = self._recs()
        return [(r, recs.stamps.get(r.id)) for r in recs.newest]

    def _rule_sources_on(self) -> frozenset:
        """The rule sources that are on now: the fetched ones, and ``suricata`` when
        ``[suricata]`` is on; none while ``[rules]`` is off. Raises when the feed files are
        refused."""
        from agents.feeds import rule_sources_on

        if not self.rules_on:
            return frozenset()
        fetched = rule_sources_on(self.feed_settings) if self.feed_settings else frozenset()
        return fetched | ({"suricata"} if self.suricata_on else set())

    def _shipped_rules(self) -> tuple:
        from agents.behaviours import load_rules
        from agents.indicators import load_indicators

        base = self.paths.detections
        return (load_indicators(base / "indicators"),
                load_rules(base / "behaviours", base / "data"),
                {"indicators": True, "behaviours": True})

    def _listed_rules(self) -> tuple:
        """The Rules screen's rules: the shipped ones, then the operator's indicators and
        behaviour rules."""
        found, behaviours, sections = (self.shipped_rules or self._shipped_rules)()
        self.indicators.refresh()
        self.behaviours.refresh()
        return self.indicators.listed(found), self.behaviours.listed(behaviours), sections

    def rules_view(self, query: dict[str, str]) -> tuple[int, object]:
        return self._rules.view(query)

    def rules_covered(self, query: dict[str, str]) -> tuple[int, object]:
        return self._rules.preview(query)

    def _feed_titles(self, body: dict) -> tuple[int, object]:
        """The Feeds screen's titles switch; the records are shown again with it next."""
        try:
            return self._feeds.titles(body)
        finally:
            self._records.invalidate()

    def _titles(self) -> ruletitles.TitlePolicy:
        """Which rule sources' titles are shown, read now (the Feeds screen can change it).
        A refused ``[feeds]`` or ``[suricata]`` hides every title."""
        if self.feed_settings_error or self.suricata_show_titles is None:
            return ruletitles.TitlePolicy(every=True)
        return ruletitles.policy(self.feed_settings, self.suricata_show_titles)

    def _load_records(self) -> _Records:
        titles = self._titles()
        records = []
        # triage.load_records' files, each kept inside its directory as the digest and
        # detection routes are (a symlink out of reports/sessions is not followed).
        for sub in ("sessions", "campaigns"):
            base = self.paths.reports / sub
            for name in _list_names(base, RECORD_FILE_RE):
                path = _inside(base, name)
                try:
                    if path is None or path.stat().st_size > MAX_JSON_FILE:
                        continue
                    records.append(ruletitles.hide_record(TriageRecord.model_validate_json(
                        path.read_text(encoding="utf-8")), titles))
                except (OSError, ValidationError, ValueError, RecursionError):
                    log.warning("skipping invalid record %s", name[:80])
        known = {r.id: name for r in records
                 if (name := triage.known_entry(r, self.known_sources)) is not None}
        # Each source's actor assessment (``agents.actor``), when the feature is on; a file
        # that does not validate is left out. A known source's record carries none: the
        # stage leaves known sources out, so a file left from before is not theirs.
        actors = actor.load_all(self.paths.reports) if self.actor_enabled else {}
        signals = {}
        for r in records:
            sig = _signals_of(self._shown(r), self._rule_kinds, self.engage)
            found = actors.get(source_group(r.src_ip)) if actors and r.id not in known else None
            signals[r.id] = dataclasses.replace(sig, actor=found.assessment) if found else sig
        full = self._built(records, signals, known, actors)
        if known:
            full.hidden = self._built([r for r in records if r.id not in known], signals, {},
                                      actors)
        return full

    @staticmethod
    def _built(records: list[TriageRecord], signals: dict, known: dict,
               actors: dict) -> _Records:
        stamps = {r.id: _stamp(r) for r in records}
        floor = datetime.datetime.min.replace(tzinfo=UTC)
        newest = sorted(records, key=lambda r: stamps[r.id] or floor, reverse=True)
        groups = {r.id: _record_groups(r) for r in records}
        return _Records(newest=newest, ranked=rank(records), by_id={r.id: r for r in records},
                        stamps=stamps, groups=groups, by_source=_by_source(records, groups),
                        signals={r.id: signals[r.id] for r in records}, known=known,
                        actors=actors)

    def _actor_of(self, r: TriageRecord) -> Optional[actor.Assessment]:
        """The actor assessment of ``r``'s source, or None (see ``_actor_for``)."""
        return self._actor_for(r, self._records.get(), self._masker())

    @staticmethod
    def _show_known(query: Optional[dict[str, str]]) -> bool:
        """The ``known`` query value: ``1`` shows known sources' records and events, ``0``
        or none hides them; anything else is refused."""
        raw = (query or {}).get("known") or "0"
        if raw not in ("0", "1"):
            raise _BadQuery
        return raw == "1"

    def _recs(self, query: Optional[dict[str, str]] = None) -> _Records:
        """The records as shown: without known sources' records unless the query asks for
        them (``known=1``)."""
        recs = self._records.get()
        if recs.hidden is None or self._show_known(query):
            return recs
        return recs.hidden

    def _entries_shown(self, entries: list, info: dict,
                       query: Optional[dict[str, str]]) -> list:
        """Event index entries, without known sources' unless the query asks for them. The
        filtered list is kept per index generation (``info["generation"]``), so a request
        filters only when the index changed. The cache is one tuple, swapped whole."""
        if not self.known_sources or self._show_known(query):
            return entries
        generation = info.get("generation")
        cached = self._hidden_entries
        if cached is not None and cached[0] == generation and cached[1] == len(entries):
            return cached[2]
        known = self.known_sources
        shown = [e for e in entries if e[activity.SRC] is None or not known.holds(e[activity.SRC])]
        self._hidden_entries = (generation, len(entries), shown)
        return shown

    def _known_label(self, src: object) -> Optional[str]:
        """The ``[known_sources]`` entry of a raw source address, or None."""
        return self.known_sources.entry_for(src) if self.known_sources else None

    def _known_target(self, target: object) -> Optional[str]:
        """The ``[known_sources]`` entry of an action target (an address or a network that
        shares an address with an entry, as approval refuses it), or None."""
        return self.known_sources.entry_overlapping(target) if self.known_sources else None

    def _targets_shown(self, items: list, target, query: Optional[dict[str, str]]) -> list:
        """``items`` without those whose ``target(item)`` is a known source, unless the
        query asks for them (``known=1``)."""
        if not self.known_sources or self._show_known(query):
            return items
        return [i for i in items if self._known_target(target(i)) is None]

    def _known_info(self, out: dict, query: Optional[dict[str, str]]) -> dict:
        """``out`` with ``known_sources``: the entry names and whether they are shown, when
        ``[known_sources]`` has any entry (the control is offered only then)."""
        if self.known_sources:
            out["known_sources"] = {"entries": self.known_sources.names(),
                                    "shown": self._show_known(query)}
        return out

    def _known_tagged(self, item: dict, target: object) -> dict:
        """``item`` with ``known_source`` when the action target ``target`` is known."""
        name = self._known_target(target)
        if name is not None:
            item["known_source"] = name
        return item

    def _labelled(self, item: dict, src: object) -> dict:
        """``item`` with ``known_source`` (the entry name) when ``src`` is a known source."""
        name = self._known_label(src)
        if name is not None:
            item["known_source"] = name
        return item

    def _load_queue(self) -> list[_Approval]:
        """Every approval file, as ``peek_queue`` lists them (a pure read; a file without a
        parseable ``expires_at`` is skipped), keeping each file's name for decisions."""
        adir = self.paths.state / "approvals"
        items = []
        for name in _list_names(adir, APPROVAL_FILE_RE):
            raw = _read_json(adir / name, {})
            if _parse_ts(raw.get("expires_at")) is not None:
                items.append(_Approval(name[:-len(".json")], raw))
        return sorted(items, key=lambda a: str(a.raw.get("created_at", "")), reverse=True)

    def _queue_now(self) -> list[_Approval]:
        """The cached queue; callers judge expiry at request time (``status_at``): the cache
        only reloads when the directory changes, and an item can pass its expiry without
        any file changing."""
        return self._queue.get()

    def _view(self, item: _Approval, by_id: dict[str, TriageRecord],
              titles: Optional[ruletitles.TitlePolicy] = None) -> _View:
        """What the queue serves for ``item`` and its ``view_hash``, from the file as it is
        on disk. The queue route and a decision both call this, so they hash alike. Rule
        titles are shown as ``titles`` (read now when None) has them."""
        raw = item.raw
        if titles is None:
            titles = self._titles()
        shown = scrub(project_approval(ruletitles.hide_approval(raw, titles)))
        rid = raw.get("record_id")
        r = by_id.get(rid) if isinstance(rid, str) else None
        record = scrub(_summary(r)) if r is not None else None
        reason = undecidable_reason(item.stem, raw)
        files = self._detection_files(raw) if reason is None else {}
        if files is None:
            reason, files = WHY_FILES, {}
        digest = None
        if reason is None:
            try:
                digest = view_hash(raw, shown, record, files)
            except (ValueError, TypeError, RecursionError):
                reason = WHY_UNREADABLE
        return _View(shown, record, reason, files, digest)

    def _card(self, item: _Approval, now: datetime.datetime,
              by_id: dict[str, TriageRecord],
              titles: Optional[ruletitles.TitlePolicy] = None) -> dict:
        """One queue entry: the served approval, the record summary shown beside it, the
        detection files it names, and a ``view_hash`` when it can be decided here now."""
        v = self._view(item, by_id, titles)
        status = item.status_at(now)
        # Only an untouched pending item can be decided; one past its expiry is shown as
        # expired (it is still pending on disk, and respond would refuse it).
        decidable = v.reason is None and status == "pending"
        out = {"id": item.stem, "approval": {**v.shown, "status": scrub(status)},
               "view_hash": v.digest if decidable else None,
               "can_decide_here": decidable,
               "can_approve_here": decidable and self._connector_ready(item.raw),
               "undecidable_reason": v.reason,
               "record": v.record}
        # Beside the hashed parts: a looked-up place can change with the database.
        _placed(out, self._where(item.raw.get("subject")))
        if item.raw.get("action") == "publish_detection" and v.reason is None:
            out["detection_files"] = [{"name": n, "present": d != MISSING_FILE}
                                      for n, d in v.files.items()]
        return out

    def _detection_files(self, raw: dict) -> Optional[dict[str, str]]:
        """{name: SHA-256 or MISSING_FILE} for the pending files a ``publish_detection``
        approval names ({} for other actions), or None when one is not a regular file
        inside detections/pending. Names were checked by ``undecidable_reason``."""
        if raw.get("action") != "publish_detection":
            return {}
        out = {}
        for name in raw["params"]["files"]:
            digest = _file_digest(self.paths.detections / "pending", name)
            if digest is None:
                return None
            out[name] = digest
        return out

    def _where(self, value: object) -> Optional[dict]:
        """Where an address or network is, as served (``triage.geo_view``), or None."""
        if self.geo is None or not isinstance(value, str):
            return None
        return geo_view(self.geo(value))

    def _known(self, value: object) -> Optional[dict]:
        """What the InternetDB file holds for an address, as served, or None."""
        if self.shodan is None or not isinstance(value, str):
            return None
        try:
            return shodan_view(self.shodan(value))
        except Exception:  # noqa: BLE001 - display only
            return None

    def _src_where(self, raw: object, mask) -> Optional[dict]:
        """``_where`` for an event-log source, only when masking leaves it as it is."""
        return self._where(raw) if isinstance(raw, str) and mask(raw) == raw else None

    def _geo_generation(self) -> object:
        """Changes when the lookup files do: a record with no stored place is shown, filtered
        and counted with one looked up now, so the record set is indexed again then."""
        generation = getattr(self.geo, "generation", None)
        try:
            return generation() if callable(generation) else None
        except Exception:  # noqa: BLE001 - a lookup that cannot say never breaks the console
            return None

    def _shown(self, r: TriageRecord) -> TriageRecord:
        """``r`` as displayed: its stored place, or one looked up now when it has none."""
        return with_geo(r, self.geo)

    def _record_id(self, raw: str) -> Optional[TriageRecord]:
        if not RECORD_ID_RE.fullmatch(raw):
            return None
        return self._records.get().by_id.get(raw)

    def _engine(self) -> Optional[EngineState]:
        try:
            return EngineState(self.paths.state)   # the constructor only reads
        except (TypeError, ValueError, AttributeError):
            return None

    def _size_alarm(self):
        """``respond.size_alarm`` walks three directories; refreshed once a minute."""
        with self._alarm_lock:
            at, value = self._alarm
            now = self.clock()
            if now - at >= SLOW_CACHE_SECONDS:
                value = size_alarm(self.paths.state, self.paths.reports, self.settings)
                self._alarm = (now, value)
            return value

    # -- routes --

    def overview(self, query: dict[str, str]) -> tuple[int, object]:
        window = query.get("window") or "24h"
        if window not in WINDOWS:
            raise _BadQuery
        now = self.now()
        since = now - WINDOWS[window]
        recs = self._recs(query)
        inside = [r for r in recs.newest
                  if recs.stamps[r.id] is not None and recs.stamps[r.id] >= since]
        by_protocol = Counter(r.protocol for r in inside)
        by_judgement = Counter(r.judgement.value for r in inside)
        sources: Counter = Counter(r.src_ip for r in inside)
        worst: dict[str, Judgement] = {}
        for r in inside:
            seen = worst.get(r.src_ip)
            if seen is None or JUDGEMENT_RANK[r.judgement] > JUDGEMENT_RANK[seen]:
                worst[r.src_ip] = r.judgement
        matches = [r for r in inside if r.honeytokens]
        hits = [_summary(self._shown(r)) for r in matches[:HONEYTOKEN_HITS]]
        mask = self._masker()
        recent = [{"id": r.id if RECORD_ID_RE.fullmatch(r.id) and mask(r.id) == r.id else None,
                   "time": recs.stamps[r.id].isoformat(timespec="seconds"),
                   "judgement": r.judgement.value, "src_ip": mask(r.src_ip),
                   "protocol": mask(r.protocol), "summary": mask(r.headline or r.narrative)[:300]}
                  for r in inside[:OVERVIEW_INCIDENTS]]
        pending = [a.raw for a in self._targets_shown(self._queue_now(), _subject, query)
                   if a.status_at(now) == "pending"]
        expiries = sorted(str(a.get("expires_at", "")) for a in pending if a.get("expires_at"))
        return 200, self._known_info({
            "window": window, "since": since.isoformat(timespec="seconds"),
            "totals": {"records": len(inside),
                       "sessions": sum(1 for r in inside if r.kind == "session"),
                       "campaigns": sum(1 for r in inside if r.kind == "campaign"),
                       "by_protocol": dict(sorted(by_protocol.items())),
                       "by_judgement": {j.value: by_judgement.get(j.value, 0)
                                        for j in Judgement}},
            "top_sources": [self._labelled(_known_as(_placed(
                {"src_ip": ip, "records": n, "worst": worst[ip].value}, self._where(ip)),
                self._known(ip)), ip) for ip, n in sources.most_common(TOP_SOURCES)],
            "recent_incidents": recent,
            "honeytoken_records": len(matches),
            "honeytoken_hits": hits,
            "approvals": {"pending": len(pending),
                          "soonest_expiry": expiries[0] if expiries else None},
            "health": self._health(recs, now),
        }, query)

    def _health(self, recs: _Records, now: datetime.datetime) -> dict:
        p = self.paths
        log_state, _ = event_log_state(p.log)   # the message names the path: not returned
        log_info: dict = {"state": log_state}
        if log_state == "ok":
            try:
                log_info["bytes"] = os.stat(p.log).st_size
            except OSError:
                pass
            self.index.refresh()
            log_info["index"] = self.index.stats()
        stamps = [s for s in recs.stamps.values() if s is not None]
        counter = DailyCallCounter(p.state / "analyst_calls.json",
                                   self.limits.analyst_calls_per_day).peek()
        counter["reused"] = analyses.reused_today(p.state, now.timestamp())
        today = now.date().isoformat()
        budget = _read_json(p.budget_state or p.data / "budget_state.json", {})
        tokens = budget.get("global_tokens") if budget.get("day") == today else 0
        limits = triage.sensor_limit_totals(p.reports, today)
        return {
            "event_log": log_info,
            "newest_record": max(stamps).isoformat(timespec="seconds") if stamps else None,
            "records_total": len(recs.newest),
            "analyst_calls": counter,
            "frontend_tokens": {"day": today,
                                "tokens": tokens if isinstance(tokens, int) and tokens >= 0 else 0,
                                "limit": self.limits.frontend_tokens_per_day},
            "sensor_limits": [{"protocol": proto, "reason": reason, "pool": pool, "count": n}
                              for (proto, reason, pool), n in limits.most_common()],
            "size_alarm": self._size_alarm(),
            "ship_failures": self._ship_failures(),
            "match_loop": self._match_loop(now),
        }

    def _match_loop(self, now: datetime.datetime) -> Optional[dict]:
        """The match loop's heartbeat, whitelisted fields only; None when no loop has run
        with this state directory."""
        from agents.matchloop import read_heartbeat

        hb = read_heartbeat(self.paths.state, now)
        if hb is None:
            return None
        return {k: hb.get(k) for k in (
            "state", "last_turn_at", "age_s", "stale", "failure_alarm",
            "consecutive_failures", "last_error", "lag_bytes", "turns", "matches_total",
            "actions_total", "stale_after_s")}

    def _ship_failures(self) -> list[dict]:
        path = self.paths.state / "ship_events.jsonl"
        try:
            with open(path, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - SHIP_TAIL_BYTES))
                raw = f.read(SHIP_TAIL_BYTES)
        except OSError:
            return []
        lines = raw.split(b"\n")
        if size > SHIP_TAIL_BYTES:
            lines = lines[1:]   # the first one is probably cut
        out = []
        for line in reversed(lines):
            try:
                ev = json.loads(line.decode("utf-8", errors="replace"))
            except (ValueError, RecursionError):
                continue
            if isinstance(ev, dict):
                # Whitelisted fields: the object key carries the configured bucket prefix.
                out.append({k: ev.get(k) for k in ("timestamp", "event", "error", "lines")})
            if len(out) >= SHIP_TAIL_EVENTS:
                break
        return out

    def records(self, query: dict[str, str]) -> tuple[int, object]:
        recs = self._recs(query)
        sort = query.get("sort") or "newest"
        if sort not in ("newest", "rank"):
            raise _BadQuery
        items = recs.ranked if sort == "rank" else recs.newest
        kind = query.get("kind") or ""
        if kind:
            if kind not in ("session", "campaign"):
                raise _BadQuery
            items = [r for r in items if r.kind == kind]
        protocol = (query.get("protocol") or "").lower()
        if protocol:
            if not PROTOCOL_RE.fullmatch(protocol):
                raise _BadQuery
            items = [r for r in items if r.protocol == protocol]
        judgement = (query.get("judgement") or "").upper()
        if judgement:
            if judgement not in {j.value for j in Judgement}:
                raise _BadQuery
            items = [r for r in items if r.judgement.value == judgement]
        honeytoken = query.get("honeytoken") or ""
        if honeytoken:
            if honeytoken not in ("0", "1"):
                raise _BadQuery
            items = [r for r in items if bool(r.honeytokens) == (honeytoken == "1")]
        src = query.get("src") or ""
        if src:
            if len(src) > 64:
                raise _BadQuery
            # An IPv4 address or an IPv6 /64 also matches every record of that source
            # group; a single IPv6 address matches exactly.
            group = source_group(src) if "/" in src or ":" not in src else None
            items = [r for r in items if r.src_ip == src or src in r.src_addresses
                     or (group is not None and group in recs.groups[r.id])]
        country = (query.get("country") or "").strip().upper()
        if country:
            if not COUNTRY_RE.fullmatch(country):
                raise _BadQuery
            items = [r for r in items
                     if (g := self._shown(r).src_geo) is not None and g.country_code == country]
        q = (query.get("q") or "").strip().lower()
        if q:
            if len(q) > 200:
                raise _BadQuery
            items = [r for r in items if q in _haystack(r)]
        if not self.actor_enabled:
            # With [actor] off the filter does not exist: the value is ignored, as before.
            query = {k: v for k, v in query.items() if k != "actor"}
        mask = self._masker()
        if self.engage is None:
            # With the Engage labels off the filter does not exist: the value is ignored.
            query = {k: v for k, v in query.items() if k != "engage"}
        items, facets = self._signal_filter(items, self._actor_signals(items, recs, mask), query,
                                            self.engage)
        page = paginate(items, query)
        page["items"] = [self._listed(r, recs, mask) for r in page["items"]]
        page["facets"] = facets
        page["sort"] = sort
        if self.geo is not None:
            page["geo"] = bool(getattr(self.geo, "enabled", True))
        return 200, self._known_info(page, query)

    def _listed(self, r: TriageRecord, recs: _Records, mask) -> dict:
        """One Records list item; ``known_source`` is added for a known source's record and
        ``actor`` when its source's assessment is shown (``_actor_for``)."""
        item = {**_summary(self._shown(r)), "signals": _signals_view(recs.signals[r.id]),
                **({"known_source": recs.known[r.id]} if r.id in recs.known else {})}
        found = self._actor_for(r, recs, mask)
        if found is not None:
            item["actor"] = actor_summary(found)
        return item

    @staticmethod
    def _actor_for(r: TriageRecord, recs: _Records, mask) -> Optional[actor.Assessment]:
        """The actor assessment shown for ``r``, or None: none stored, the feature off, the
        aggregated unverified record, a known source's record (the stage leaves known
        sources out), or a source that masking would change. The list item, the ``actor``
        facet and filter, and the record page all follow this."""
        found = recs.actors.get(source_group(r.src_ip)) if recs.actors else None
        if found is None or r.id in recs.known or mask(r.src_ip) != r.src_ip:
            return None
        return found

    def _actor_signals(self, items: list[TriageRecord], recs: _Records,
                       mask) -> dict[str, _Signals]:
        """``recs.signals`` with the actor key cleared on each record whose assessment
        ``_actor_for`` does not show; decided per request, as the mask can change."""
        hidden = [r.id for r in items
                  if recs.signals[r.id].actor and self._actor_for(r, recs, mask) is None]
        if not hidden:
            return recs.signals
        out = dict(recs.signals)
        for rid in hidden:
            out[rid] = dataclasses.replace(out[rid], actor="")
        return out

    @staticmethod
    def _signal_filter(items: list[TriageRecord], index: dict[str, _Signals],
                       query: dict[str, str], engage=None) -> tuple[list[TriageRecord], dict]:
        """``items`` narrowed by ``framework`` (exact, any case), ``technique`` (an id; a
        technique also matches its sub-techniques), ``behaviour`` (a behaviour or listed
        trap signal id), ``indicator`` (an indicator id), ``feed`` (``feed.<feed id>`` or
        ``malware.<family>``), ``rule`` (``rule.<source id>.<rule id>``, ``rule.incomplete``
        or ``attack.<technique>``), ``signal`` (an id of any of those four kinds),
        ``identity`` (a class of ``agents.identity``), ``net`` (a network class of
        ``agents.netclass``), ``actor`` (an actor assessment key of ``agents.actor``) and
        ``engage`` (a MITRE Engage activity id of ``engage``, the loaded
        ``agents.engage.Engage``), and the facets of what remains. Each facet group is
        counted over the records that match every filter but its own, so an entry's count
        is the list it selects."""
        framework = (query.get("framework") or "").strip()
        technique = (query.get("technique") or "").strip().upper()
        signal = (query.get("signal") or "").strip()
        wanted = {kind: (query.get(kind) or "").strip() for kind in SIGNAL_KINDS}
        if any(v and not SIGNAL_RE.fullmatch(v) for v in wanted.values()):
            raise _BadQuery
        ident = (query.get("identity") or "").strip()
        if ident and ident not in identity.CLASSES:
            raise _BadQuery
        net = (query.get("net") or "").strip()
        if net and net not in NETCLASS_CLASSES:
            raise _BadQuery
        who = (query.get("actor") or "").strip()
        if who and who not in actor.KEYS:
            raise _BadQuery
        act = (query.get("engage") or "").strip()
        if act and (engage is None or not engage_mod.ACTIVITY_RE.fullmatch(act)
                    or act not in engage.activities):
            raise _BadQuery
        if framework and not FRAMEWORK_RE.fullmatch(framework):
            raise _BadQuery
        if technique and not TECHNIQUE_ID_RE.fullmatch(technique):
            raise _BadQuery
        if signal and not SIGNAL_RE.fullmatch(signal):
            raise _BadQuery
        want_fw = framework.casefold()

        def held(attr: str, value: str):
            return lambda s: value in getattr(s, attr)

        tests = {"framework": (lambda s: want_fw in s.framework_keys) if framework else None,
                 "technique": (lambda s: technique in s.covers) if technique else None,
                 **{kind: held(attr, wanted[kind]) if wanted[kind] else None
                    for kind, attr in SIGNAL_KINDS.items()},
                 "signal": (lambda s: signal in s.signal_ids) if signal else None,
                 "identity": (lambda s: s.identity[0] == ident) if ident else None,
                 "net": (lambda s: s.net == net) if net else None,
                 "actor": (lambda s: s.actor == who) if who else None,
                 "engage": (lambda s: act in s.engage) if act else None}
        pairs = [(r, index[r.id]) for r in items]

        def keep(*but: str) -> list[tuple[TriageRecord, _Signals]]:
            active = [t for k, t in tests.items() if t is not None and k not in but]
            return [p for p in pairs if all(t(p[1]) for t in active)] if active else pairs

        # ``signal`` has no facet group of its own. It narrows every group but the one of
        # the kind that holds its id: choosing another option there replaces it, so that
        # group is counted without it and each count stays the list its option selects.
        home = next((kind for kind, attr in SIGNAL_KINDS.items()
                     if any(signal in getattr(p[1], attr) for p in pairs)), "") if signal else ""
        groups = {k: [p[1] for p in (keep(k, "signal") if k == home else keep(k))]
                  for k in tests if k != "signal"}
        return [p[0] for p in keep()], _facets(groups, engage)

    def record(self, query: dict[str, str], rid: str) -> tuple[int, object]:
        r = self._record_id(rid)
        if r is None:
            return NOT_FOUND
        approvals = [a.stem for a in self._queue_now() if a.raw.get("record_id") == r.id]
        stored = r.src_geo is not None
        r = self._shown(r)
        # Without a stored answer the record is served exactly as before.
        exclude = ({"src_shodan"} if r.src_shodan is None else set()) | \
            (set() if r.sites else {"sites"}) | (set() if r.files else {"files"}) | \
            (set() if r.feed_matches else {"feed_matches"}) | \
            (set() if r.rule_matches else {"rule_matches"})
        dumped = r.model_dump(mode="json", exclude=exclude or None)
        if dumped.get("request_sequence"):
            # Request text can carry a planted value in the path or query: masked, like the
            # transcript and Activity views.
            mask = self._masker()
            for e in dumped["request_sequence"]:
                for key in ("path", "query", "client"):
                    e[key] = mask(e.get(key))
        if dumped.get("files"):
            # A written or deleted name is attacker text and can carry a planted value. An
            # entry's empty optional keys are left out, as in the stored record.
            mask = self._masker()
            for e, f in zip(dumped["files"], r.files):
                e["name"] = mask(e.get("name"))
                for key in file_entry_unset(f):
                    e.pop(key, None)
        out = {"record": dumped, "layout": record_layout(r),
               "approvals": approvals,
               "transcript_available": False, "transcript_withheld": None}
        if r.src_geo is not None:
            out.update(geo=geo_view(r.src_geo), geo_stored=stored)
        out["identity"] = _identity_view(_identity_of(r, self._rule_kinds))
        if self.engage is not None:
            try:
                out["engage"] = engage_mod.for_record(r, self.engage)
            except Exception:  # noqa: BLE001 - display only
                out["engage"] = []
        known = self._records.get().known.get(r.id)
        if known is not None:
            out["known_source"] = known
        if (history := self._source_history(r)) is not None:
            out["source_history"] = history
        if (found := self._actor_of(r)) is not None:
            out["actor"] = actor_view(found, self._titles(), self._masker())
        if r.indicator_matches or r.behaviours or r.feed_matches or r.rule_matches:
            out["findings"] = self._findings(r)
        if r.src_shodan is not None:
            out.update(shodan=shodan_view(r.src_shodan), shodan_stored=True)
        elif (known := self._known(r.src_ip)) is not None:
            out.update(shodan=known, shodan_stored=False)
        places = {a: g for a in r.src_addresses[:20] if (g := self._where(a)) is not None}
        if places:
            out["address_geo"] = places
        span = self.index.range_of(r.id) if r.kind == "session" and r.protocol == "ssh" \
            else None
        if span is not None and span[1] - span[0] > logindex.MAX_RANGE_BYTES:
            # Said up front, rather than offering a transcript that then answers 422. The id
            # matched RECORD_ID_RE, so it is safe to quote in the command.
            out["transcript_withheld"] = (
                f"This session's lines span more than "
                f"{logindex.MAX_RANGE_BYTES // (1024 * 1024)} MiB of the event log, so the "
                f"console does not replay it. Read it on the host with: "
                f"grep -F '\"{r.id}\"' <event log>")
        else:
            out["transcript_available"] = span is not None
        return 200, out

    def _source_history(self, r: TriageRecord) -> Optional[dict]:
        """The earliest record of ``r``'s source among the records kept and how many of them
        began before ``r``: a dict lookup and a binary search in the record set's index.
        None for the aggregated unverified record, a source that is not an address, and a
        source that masking would change."""
        if r.src_ip == triage.UNVERIFIED_SOURCE:
            return None
        group = source_group(r.src_ip)
        recs = self._records.get()
        if r.id not in recs.known:          # a known source's records count only for itself
            recs = self._recs()
        entries = recs.by_source.get(group) if group is not None else None
        seen = _parse_ts(r.first_seen) or _stamp(r)
        if not entries or seen is None or self._masker()(r.src_ip) != r.src_ip:
            return None
        first_at, first_id = entries[0]
        return {"source": group, "first_seen": first_at.isoformat(timespec="seconds"),
                "first_id": first_id, "earlier": bisect.bisect_left(entries, (seen,)),
                "records": len(entries)}

    def _findings(self, r: TriageRecord) -> dict:
        """The record's behaviour, indicator and feed matches for display. Each indicator
        match carries the entry's provenance from the loaded files (None when the entry is no
        longer loaded); ``like`` names the frameworks of the record's indicator matches,
        which a behaviour is described as resembling, never as attributed to. ``feeds`` is
        present only when the record has feed matches."""
        lookup = getattr(self.indicators, "provenance", None)
        indicators = []
        for m in r.indicator_matches:
            try:
                prov = lookup(m.id) if lookup is not None else None
            except Exception:  # noqa: BLE001 - display only
                prov = None
            indicators.append({**m.model_dump(mode="json"), "provenance": prov})
        out = {"identity": _identity_view(_identity_of(r, self._rule_kinds)),
               "like": sorted({m.framework for m in r.indicator_matches if m.framework}),
               "behaviours": [b.model_dump(mode="json") for b in r.behaviours],
               "indicators": indicators, "lines": findings_lines(r)}
        if r.feed_matches:
            out["feeds"] = [{**f.model_dump(mode="json"), "signal": feed_signal_id(f.feed_id)}
                            for f in r.feed_matches]
        if r.rule_matches:
            out["rules"] = [{**m.model_dump(mode="json"),
                             "signal": rule_signal_id(m.source_id, m.rule_id)}
                            for m in r.rule_matches]
        return out

    def transcript(self, query: dict[str, str], rid: str) -> tuple[int, object]:
        r = self._record_id(rid)
        if r is None or r.kind != "session" or r.protocol != "ssh":
            return NOT_FOUND
        try:
            t = self.index.transcript(r.id)
        except RangeTooLarge:
            return 422, {"error": "transcript too large"}
        if t is None:
            return 404, {"error": "transcript not available"}
        # Masked whole, then cut by ``scrub``: honeytoken values are masked everywhere in
        # the console except the explicit reveal on the honeytokens screen.
        mask = self._masker()
        turns = []
        for turn in t["turns"]:
            text = mask(turn["text"])
            turns.append({**turn, "text": text, "truncated": len(text) > TEXT_CAP})
        t["turns"] = paginate(turns, query)
        t["auth_attempts"] = [{**a, "username": mask(a["username"]),
                               "password": mask(a["password"])} for a in t["auth_attempts"]]
        t["username"], t["src_ip"] = mask(t["username"]), mask(t["src_ip"])
        return 200, t

    def replies(self, query: dict[str, str], rid: str) -> tuple[int, object]:
        """What the decoy answered to each command of an SSH session record, paired with
        the record's command list by place in the session (the n-th input turn is the n-th
        command), never by text. As a check on the pairing, the paired input must start
        with the record's command; when it does not, the pair is marked ``unmatched`` and
        no reply is shown. ``status`` per command: ``reply``, ``none`` (no reply logged),
        ``unmatched``, or ``not_read`` (past ``activity.READ_BUDGET`` of the session)."""
        r = self._record_id(rid)
        if r is None or r.kind != "session" or r.protocol != "ssh":
            return NOT_FOUND
        try:
            t = self.index.transcript(r.id, max_bytes=activity.READ_BUDGET)
        except RangeTooLarge:
            return 422, {"error": "transcript too large"}
        if t is None:
            return 404, {"error": "transcript not available"}
        mask = self._masker()
        pairs = pair_inputs(t["turns"])
        cut = t.get("cut") is True
        items = []
        for i, command in enumerate(r.command_sample):
            item = {"index": i, "command": mask(command), "status": "none",
                    "recorded": False, "reply": None, "truncated": False}
            if i >= len(pairs):
                if cut:
                    item["status"] = "not_read"
            elif not pairs[i][0].startswith(command):
                item["status"] = "unmatched"
            elif pairs[i][1] is not None:
                reply = mask(pairs[i][1])
                # The last pair read may be missing reply lines past the read limit.
                partial = cut and i == len(pairs) - 1
                item.update(status="reply", recorded=True, reply=reply[:TEXT_CAP],
                            truncated=len(reply) > TEXT_CAP or partial)
            items.append(item)
        return 200, {"id": r.id, "items": items, "commands_in_session": len(pairs),
                     "read_cut": cut}

    # -- activity --

    def _masker(self) -> Callable[[Optional[str]], Optional[str]]:
        """Replaces the sensor's own honeytoken values in attacker text, as the honeytoken
        screen shows them (``_mask``). Typed passwords are otherwise shown as logged."""
        registry = _read_json(self.paths.reports / "honeytokens.json", {})
        raw = registry.get("tokens") if isinstance(registry.get("tokens"), list) else []
        values = sorted({t["value"] for t in raw if isinstance(t, dict)
                         and isinstance(t.get("value"), str) and len(t["value"]) >= 4},
                        key=len, reverse=True)[:500]

        def mask(text: Optional[str]) -> Optional[str]:
            # Hidden characters are removed first (``scrub`` would remove them anyway), so
            # a value split by one is still found. Callers mask whole text and cut after.
            if not isinstance(text, str):
                return text
            text = _STRIP_RE.sub("", text)
            for v in values:
                if v in text:
                    text = text.replace(v, _mask(v))
            return text
        return mask

    def _activity_filters(self, query: dict[str, str]) -> activity.Filters:
        def ts(name: str) -> Optional[float]:
            raw = query.get(name) or ""
            if not raw:
                return None
            dt = _parse_ts(raw) if len(raw) <= 40 else None
            if dt is None:
                raise _BadQuery
            return dt.timestamp()

        def text(name: str, cap: int, pattern: Optional[re.Pattern] = None) -> Optional[str]:
            raw = (query.get(name) or "").strip()
            if not raw:
                return None
            if len(raw) > cap or clean_text(raw, cap) != raw \
                    or (pattern is not None and not pattern.fullmatch(raw)):
                raise _BadQuery
            return raw

        src = text("src", 64)
        if src is not None and "/" in src:
            try:
                ipaddress.ip_network(src, strict=False)
            except ValueError:
                raise _BadQuery from None
        kind = text("kind", 16)
        if kind is not None and kind not in activity.KINDS:
            raise _BadQuery
        outcome = text("outcome", 8)
        if outcome is not None and outcome not in ("success", "failure"):
            raise _BadQuery
        service = text("service", 16)
        if service is not None:
            service = service.lower()
            if not activity.SERVICE_RE.fullmatch(service):
                raise _BadQuery
        return activity.Filters(since=ts("from"), until=ts("to"), src=src, service=service,
                                kind=kind, outcome=outcome, username=text("user", 64),
                                session=text("session", 128, activity.SESSION_ID_RE))

    def _activity_facets(self, entries: list, info: dict, mask, show_known: bool = False) -> dict:
        with self._facets_lock:
            key, value = self._facets
            if key != (info["generation"], show_known):
                value = activity.facets(entries)
                self._facets = ((info["generation"], show_known), value)
        # Counted on the raw values, masked as served (the registry can change).
        return {"services": {mask(k): n for k, n in value["services"].items()},
                "kinds": value["kinds"], "approximate": value["approximate"],
                "top_sources": [{"src": mask(s["src"]), "events": s["events"]}
                                for s in value["top_sources"]]}

    def _activity_item(self, e: tuple, rec: Optional[dict], mask) -> dict:
        outcome = None if e[activity.OK] is None else \
            "success" if e[activity.OK] else "failure"
        # Every text is masked whole and cut after (``describe`` does the same), so a
        # honeytoken across a cut point is never shown in part.
        user = mask(e[activity.USER])
        item = {"offset": e[activity.OFF], "src": mask(e[activity.SRC]),
                "service": mask(e[activity.SERVICE]), "kind": e[activity.KIND],
                "session": mask(e[activity.SESSION]), "username": user,
                "outcome": outcome}
        self._labelled(item, e[activity.SRC])
        _placed(item, self._src_where(e[activity.SRC], mask))
        if rec is None:
            item.update(time=None, summary="this line is no longer in the event log",
                        unreadable=True)
            return item
        when = rec.get("timestamp")
        d = activity.describe(rec, e[activity.SERVICE], e[activity.KIND], TEXT_CAP, mask)
        item["time"] = when[:40] if isinstance(when, str) else None
        item["summary"] = activity.summary(e[activity.KIND], user, e[activity.OK], d)
        item["message"] = d["message"]
        for name in ("sent", "answered", "result"):
            value = d[name]
            item[name] = value[:TEXT_CAP] if isinstance(value, str) else None
            item[name + "_truncated"] = isinstance(value, str) and len(value) > TEXT_CAP
        if "password" in d:
            item["password"] = d["password"]
        if d.get("site"):
            item["site"] = d["site"]
        return item

    def activity(self, query: dict[str, str]) -> tuple[int, object]:
        """Raw events, newest first. Structured filters run on the in-memory index; the
        lines shown (and, for ``q``, the candidate lines) are read back under
        ``activity.READ_BUDGET`` bytes per request, and when it runs out the answer says so
        (``read_cut``) and hands back a cursor (``next_before``) to continue from. ``after``
        returns only how many matching events are newer than that offset (for the "new
        events" notice). Every answer carries ``log_id``; a cursor (``before``, ``after``)
        must come with the ``log_id`` it was handed out with, and one from another log (the
        log was rotated or truncated, or the console restarted) is refused with 409."""
        filters = self._activity_filters(query)
        q = (query.get("q") or "").strip()
        if len(q) > 200 or clean_text(q, 200) != q:
            raise _BadQuery
        q = q.lower()
        before = self._offset_param(query, "before")
        after = self._offset_param(query, "after")
        per = _int(query, "per", activity.PAGE_SIZE, 1, activity.MAX_PAGE_SIZE)
        show = self._show_known(query)
        entries, info = self.events.snapshot()
        entries = self._entries_shown(entries, info, query)
        log_id = info["log_id"]
        if (before is not None or after is not None) and query.get("log_id") != log_id:
            return 409, {"error": "the event log changed since this list was loaded",
                         "log_id": log_id}
        newest = entries[-1][activity.OFF] if entries else None
        if after is not None:
            start = activity.before_index(entries, after + 1)
            n = sum(1 for e in entries[start:] if filters.match(e))
            return 200, {"new": n, "newest": newest, "approximate": bool(q), "log_id": log_id}
        mask = self._masker()
        items: list[dict] = []
        budget = activity.READ_BUDGET
        i = activity.before_index(entries, before) - 1
        last_examined: Optional[tuple] = None
        exhausted = False
        f = activity.open_log(self.paths.log)
        try:
            while i >= 0 and len(items) < per:
                e = entries[i]
                if filters.match(e):
                    if budget <= 0:
                        exhausted = True
                        break
                    budget -= activity.read_cost(e)
                    rec = activity.read_line(f, e) if f is not None else None
                    if not q or (rec is not None and q in self._haystack(e, rec)):
                        items.append(self._activity_item(e, rec, mask))
                last_examined = e
                i -= 1
        finally:
            if f is not None:
                f.close()
        # A row whose source's newest record matched a framework indicator says so (a
        # served source equals the raw one only when masking left it as it is).
        frameworks = self._source_frameworks()
        for item in items:
            _framed(item, item["src"], frameworks, mask)
        # Stopped with older entries left (a full page or the read budget): continue below
        # the last one examined.
        next_before = last_examined[activity.OFF] \
            if i >= 0 and last_examined is not None else None
        out: dict = {"items": items, "per": per, "next_before": next_before, "newest": newest,
                     "log_id": log_id, "read_cut": exhausted,
                     "budget_bytes": activity.READ_BUDGET,
                     "window": self._activity_window(entries, info),
                     "facets": self._activity_facets(entries, info, mask, show)}
        if q:
            reached = last_examined[activity.TS] if last_examined else None
            out["search"] = {"complete": not exhausted, "budget_bytes": activity.READ_BUDGET,
                             "searched_back_to": _iso_ts(reached)}
        return 200, self._known_info(out, query)

    # -- map --

    def map(self, query: dict[str, str]) -> tuple[int, object]:
        """The live map: recent events with where each came from, the sensor, and counts.

        Without a cursor: the newest ``MAP_ITEMS`` events of the window (``5m``, ``15m``,
        ``1h``, ``1d``, ``7d`` or ``30d``), oldest first. With ``after`` and ``log_id`` (as ``activity`` hands them out):
        only the window's events past that offset, the newest ``MAP_ITEMS`` of them, with
        ``skipped`` counting the rest. ``since`` is the window's start.

        ``sources`` and ``totals`` cover the window as far back as the log is counted, and
        ``history.covered_since`` says from when: the counts hold every event from then to
        now. Up to an hour they come from the event index. Day, week and month add up the
        hourly rollup's whole hours; the window's first, partial hour is counted from the
        event index when the index reaches back to the window's start, and otherwise left
        out, with ``covered_since`` at the next whole hour. When the record starts inside
        the window (the log's first event, or for the short windows the index's first),
        ``covered_since`` is that time and ``history.record_start`` is true.
        ``history.loading`` is true while the rollup is still reading older log and the
        counts start after the window does.
        ``totals.per_minute`` and the items always come from the index. A source is placed
        only when masking leaves its address as it is."""
        win = query.get("window") or "15m"
        if win not in MAP_WINDOWS:
            raise _BadQuery
        ident = (query.get("identity") or "").strip()
        if ident and ident not in identity.CLASSES:
            raise _BadQuery
        net = (query.get("net") or "").strip()
        if net and net not in NETCLASS_CLASSES:
            raise _BadQuery
        after = self._offset_param(query, "after")
        show = self._show_known(query)
        entries, info = self.events.snapshot()
        entries = self._entries_shown(entries, info, query)
        log_id = info["log_id"]
        if after is not None and query.get("log_id") != log_id:
            return 409, {"error": "the event log changed since this map was loaded",
                         "log_id": log_id}
        now = self.now().timestamp()
        since = now - MAP_WINDOWS[win]
        window: list[tuple] = []
        for i in range(len(entries) - 1, -1, -1):
            ts = entries[i][activity.TS]
            if ts is None:
                continue
            if ts >= since:
                window.append(entries[i])
            elif ts < since - MAP_SLACK_SECONDS:
                break
        window.reverse()
        fresh = window if after is None else [e for e in window if e[activity.OFF] > after]
        mask = self._masker()
        judged, frameworks = self._by_source()
        identities = self._source_identities()
        if ident:
            fresh = [e for e in fresh if (identities.get(e[activity.SRC]) or ("",))[0] == ident]
        counts, covered, record, loading = self._map_counts(win, window, entries, info, since,
                                                            now, show)
        looked, over = self._map_lookups(counts, window, mask)
        places: dict[str, tuple] = {}

        def where(src: Optional[str]) -> tuple:
            """(point, place, country code, network class) of a raw source, looked up once
            per answer and only for the sources ``_map_lookups`` picked."""
            if src not in places:
                places[src] = self._map_place(src) if src in looked \
                    else (None, None, None, None)
            return places[src]

        def net_of(src: Optional[str]) -> str:
            found = where(src)[3]
            return found["class"] if found else ""

        if net:
            fresh = [e for e in fresh if net_of(e[activity.SRC]) == net]
        shown = fresh[-MAP_ITEMS:]

        items = []
        budget = activity.READ_BUDGET
        f = activity.open_log(self.paths.log)
        try:
            for e in shown:
                rec = None
                if f is not None and budget > 0:
                    budget -= activity.read_cost(e)
                    rec = activity.read_line(f, e)
                items.append(_identified(
                    self._map_item(e, rec, mask, where(e[activity.SRC]), judged, frameworks),
                    e[activity.SRC], identities, mask))
        finally:
            if f is not None:
                f.close()
        newest = entries[-1][activity.OFF] if entries else None
        sources = self._map_sources(counts, mask, where, judged, frameworks, identities, ident,
                                    net)
        # Sources of the window per identity class (a source with no record has none).
        facet = Counter(identities[src][0] for src in counts.sources if src in identities)
        # And per network class, over the sources given a lookup.
        nets = Counter(c for src in counts.sources if (c := net_of(src)))
        return 200, self._known_info({"items": items, "skipped": len(fresh) - len(shown),
                                      "newest": newest,
                     "log_id": log_id, "window": win, "since": _iso_ts(since),
                     "history": {"covered_since": _iso_ts(covered), "record_start": record,
                                 "loading": loading},
                     "located": bool(getattr(self.geo, "enabled", self.geo is not None)),
                     "sources": sources,
                     # False when the list may be cut at its cap, or a class filter is on
                     # and some sources had no lookup, so a source it leaves out may still
                     # belong to it.
                     "sources_complete": len(sources) < MAP_SOURCES
                     and not (net and over),
                     "identity": ident or None,
                     "identities": [{"class": k, "sources": facet[k]}
                                    for k in identity.CLASSES if facet[k]],
                     "net": net or None,
                     "networks": [{"class": k, "sources": nets[k]}
                                  for k in NETCLASS_CLASSES if nets[k]],
                     "totals": self._map_totals(counts, window, mask, where, since, now),
                     "sensor": {"name": self.sensor, "label": self.map_label or self.sensor,
                                "point": list(self.map_home or MAP_HOME_DEFAULT),
                                "placed": self.map_home is not None}}, query)

    @staticmethod
    def _map_lookups(counts: "rollup.Counts", window: list, mask) -> tuple[set, bool]:
        """The raw sources one map answer looks up, and whether more placeable sources were
        left without one. A source is placeable when masking leaves it as it is. The pick is
        the window's ``MAP_LOOKUPS`` busiest placeable sources by its counts (ties by
        address), then those only the index holds, so it is the same for every cursor and
        every event order."""
        ranked = [src for src, _ in sorted(counts.sources.items(),
                                           key=lambda kv: (-kv[1][0], kv[0]))]
        extra = Counter(e[activity.SRC] for e in window
                        if e[activity.SRC] is not None and e[activity.SRC] not in counts.sources)
        ranked += [src for src, _ in sorted(extra.items(), key=lambda kv: (-kv[1], kv[0]))]
        looked: set = set()
        for src in ranked:
            if src is None or mask(src) != src:
                continue
            if len(looked) >= MAP_LOOKUPS:
                return looked, True
            looked.add(src)
        return looked, False

    def _map_place(self, src: str) -> tuple:
        point = getattr(self.geo, "point", None) if self.geo is not None else None
        try:
            at = point(src) if point is not None else None
        except Exception:  # noqa: BLE001 - display only
            at = None
        g = None
        if self.geo is not None:
            try:
                g = self.geo(src)
            except Exception:  # noqa: BLE001 - display only
                g = None
        place = None
        if g is not None and not g.empty:
            place = ", ".join(p for p in (g.city, g.country) if p) or g.note or None
        net = g.netclass.model_dump(mode="json") if g is not None and g.netclass else None
        return (list(at) if at is not None else None, place,
                g.country_code if g is not None and g.country_code else None, net)

    def _by_source(self) -> tuple[dict, dict]:
        """{(source, service): judgement} and {source: judgement} of the newest triage record
        for each, and {source: framework names} of each source whose newest record matched
        an indicator naming a framework, built once per records load."""
        recs = self._records.get()
        key, judged, frameworks, _ = self._judged
        if key is recs:
            return judged, frameworks
        judged, newest = {}, {}
        for r in recs.newest:
            for src in (r.src_ip, *r.src_addresses):
                judged.setdefault((src, r.protocol), r.judgement.value)
                judged.setdefault(src, r.judgement.value)
                newest.setdefault(src, r.id)
        frameworks = {src: names for src, rid in newest.items()
                      if (names := sorted(recs.signals[rid].frameworks))}
        identities = {src: recs.signals[rid].identity for src, rid in newest.items()}
        self._judged = (recs, judged, frameworks, identities)
        return judged, frameworks

    def _source_identities(self) -> dict:
        """{source: (class, label)} of the identity of each source's newest record."""
        self._by_source()
        return self._judged[3]

    def _judgements(self) -> dict:
        return self._by_source()[0]

    def _source_frameworks(self) -> dict:
        return self._by_source()[1]

    def _map_item(self, e: tuple, rec: Optional[dict], mask, place: tuple,
                  judged: dict, frameworks: dict) -> dict:
        outcome = None if e[activity.OK] is None else \
            "success" if e[activity.OK] else "failure"
        user = mask(e[activity.USER])
        item = {"offset": e[activity.OFF], "time": _iso_ts(e[activity.TS]),
                "src": mask(e[activity.SRC]), "service": mask(e[activity.SERVICE]),
                "kind": e[activity.KIND], "outcome": outcome, "username": user,
                "point": place[0], "place": place[1],
                "dst_port": None, "summary": e[activity.KIND]}
        self._labelled(item, e[activity.SRC])
        if place[3] is not None:
            item["net"] = place[3]
        j = judged.get((e[activity.SRC], e[activity.SERVICE]))
        if j is not None:
            item["judgement"] = j
        _framed(item, e[activity.SRC], frameworks, mask)
        if rec is not None:
            port = rec.get("dst_port")
            if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535:
                item["dst_port"] = port
            d = activity.describe(rec, e[activity.SERVICE], e[activity.KIND], TEXT_CAP, mask)
            item["summary"] = activity.summary(e[activity.KIND], user, e[activity.OK], d)
        return item

    def _map_counts(self, win: str, window: list, entries: list, info: dict, since: float,
                    now: float, show_known: bool = False) -> tuple:
        """(``rollup.Counts`` of the window, the time from which they hold every event,
        whether that time is where the record starts, whether the rollup is still loading
        older log) under the rule in ``map``. Known sources' events count only with
        ``show_known`` (``window`` and ``entries`` are already narrowed to match)."""
        # The index holds every event from its first one on (plus the slack for lines out
        # of order) or, when it starts at the start of the log, every event.
        first = next((e[activity.TS] for e in entries if e[activity.TS] is not None), None)
        if not info["older_outside"]:
            indexed = -math.inf
        else:
            indexed = first + MAP_SLACK_SECONDS if first is not None else now
        history = self.events.history_coverage() if win in MAP_LONG else None
        if history is None:
            # Up to an hour: every event the index holds in the window, from its first.
            counts = rollup.Counts()
            for e in window:
                counts.add_event(e[activity.TS], e[activity.SRC], e[activity.SERVICE])
            covered = since if first is None else max(since, first)
            return counts, min(now, covered), covered > since, False
        complete, _, log_first = history
        complete = min(complete, now)
        hour = rollup.HOUR
        first_whole = math.ceil(since / hour)
        if indexed <= since:
            first_hour, covered = first_whole, since
        else:
            first_hour = max(first_whole, math.ceil(complete / hour)) \
                if complete > -math.inf else first_whole
            covered = first_hour * hour
        counts, _, loading = self.events.history_counts(first_hour, show_known)
        if indexed <= since:
            edge = first_whole * hour
            for e in window:
                if e[activity.TS] < edge:
                    counts.add_event(e[activity.TS], e[activity.SRC], e[activity.SERVICE])
        # A log that starts inside the window: the counts reach back to its first event.
        if log_first is None and not info["older_outside"]:
            log_first = first
        record = log_first is not None and log_first > covered
        if record:
            covered = log_first
        covered = min(now, covered)
        return counts, covered, record, loading and covered > since

    def _map_sources(self, counts: "rollup.Counts", mask, where, judged: dict,
                     frameworks: dict, identities: Optional[dict] = None,
                     ident: str = "", net: str = "") -> list[dict]:
        ranked = sorted(counts.sources.items(), key=lambda kv: (-kv[1][0], kv[0]))
        if ident:
            ranked = [kv for kv in ranked if (identities.get(kv[0]) or ("",))[0] == ident]
        if net:
            ranked = [kv for kv in ranked if (where(kv[0])[3] or {}).get("class") == net]
        top = ranked[:MAP_SOURCES]
        out = []
        for src, (n, last, service) in top:
            point, place, country, netclass = where(src)
            item = {"src": mask(src), "events": n, "point": point, "place": place,
                    "country": country, "service": mask(service), "last": _iso_ts(last)}
            self._labelled(item, src)
            if netclass is not None:
                item["net"] = netclass
            if src in judged:
                item["judgement"] = judged[src]
            _framed(item, src, frameworks, mask)
            _identified(item, src, identities or {}, mask)
            out.append(item)
        return out

    def _map_totals(self, counts: "rollup.Counts", window: list, mask, where, since: float,
                    now: float) -> dict:
        """Events, services and countries of ``counts`` (a source without a lookup counts
        as ``unknown``), and the newest ``MAP_MINUTES`` minutes of the window from the
        index."""
        countries: dict[str, int] = {}
        if counts.unattributed:
            countries["unknown"] = counts.unattributed
        for src, (n, _, _) in sorted(counts.sources.items(), key=lambda kv: -kv[1][0]):
            country = where(src)[2] or "unknown"
            countries[country] = countries.get(country, 0) + n
        minutes: dict[int, int] = {}
        start = max(int(since // 60), int(now // 60) - MAP_MINUTES + 1)
        for e in window:
            m = int(e[activity.TS] // 60)
            if m >= start:
                minutes[m] = minutes.get(m, 0) + 1
        services = sorted(counts.services.items(), key=lambda kv: (-kv[1], kv[0]))
        top_countries = sorted(countries.items(), key=lambda kv: (-kv[1], kv[0]))
        return {"events": counts.total,
                "services": {mask(k): n for k, n in services[:activity.TOP_SERVICES]},
                "countries": dict(top_countries[:activity.TOP_SOURCES]),
                "per_minute": [{"minute": _iso_ts(m * 60), "events": minutes.get(m, 0)}
                               for m in range(start, int(now // 60) + 1)]}

    @staticmethod
    def _offset_param(query: dict[str, str], name: str) -> Optional[int]:
        raw = query.get(name)
        if raw is None or raw == "":
            return None
        if not re.fullmatch(r"\d{1,15}", raw):
            raise _BadQuery
        return int(raw)

    @staticmethod
    def _activity_window(entries: list, info: dict) -> dict:
        times = [e[activity.TS] for e in (entries[0], entries[-1])] if entries else [None, None]
        return {"entries": len(entries), "max_entries": info["max_entries"],
                "older_outside": info["older_outside"], "caught_up": info["caught_up"],
                "oldest": _iso_ts(times[0]), "newest": _iso_ts(times[1])}

    @staticmethod
    def _haystack(e: tuple, rec: dict) -> str:
        d = activity.describe(rec, e[activity.SERVICE], e[activity.KIND], TEXT_CAP)
        parts = [d.get(k) for k in ("sent", "answered", "result", "message", "password")]
        parts += [e[activity.USER], e[activity.SRC], e[activity.SESSION]]
        return "\n".join(p for p in parts if isinstance(p, str)).lower()

    def activity_session(self, query: dict[str, str], sid: str) -> tuple[int, object]:
        """Every event of one session in order, any service, read under
        ``activity.READ_BUDGET`` bytes (``events_cut`` and ``read_cut`` say when the view
        stops short). An SSH session's logins and turns are replayed from the transcript
        code (``SessionIndex.transcript``), as on its record page, with its connection,
        close and error lines from the indexed window merged in."""
        if not activity.SESSION_ID_RE.fullmatch(sid):
            return NOT_FOUND
        mask = self._masker()
        key = sid[:activity.SESSION_CAP]       # the index keeps session ids this long
        entries, info = self.events.snapshot()
        mine = [e for e in entries if e[activity.SESSION] == key]
        if sid.startswith("session-"):
            try:
                t = self.index.transcript(sid, max_bytes=activity.READ_BUDGET)
            except RangeTooLarge:
                return 422, {"error": "transcript too large"}
            if t is not None:
                return 200, self._ssh_session(sid, t, mine, mask)
        if not mine:
            return 404, {"error": "session not in the indexed window"}
        events, read_cut = self._read_events(mine[:activity.SESSION_EVENTS],
                                             activity.READ_BUDGET, mask)
        cut = len(mine) > activity.SESSION_EVENTS or read_cut
        first = next((e for e in mine if e[activity.SRC]), mine[0])
        times = [ev["time"] for ev in events if ev.get("time")]
        out = {"id": sid, "service": mask(mine[0][activity.SERVICE]),
               "src": mask(first[activity.SRC]),
               "start": times[0] if times else None, "end": times[-1] if times else None,
               "from": "index", "events": events, "events_cut": cut,
               "read_cut": read_cut, "log_id": info["log_id"],
               "record_id": self._record_for(sid, mine[0][activity.SERVICE],
                                             first[activity.SRC], mine[0][activity.TS])}
        return 200, _placed(out, self._src_where(first[activity.SRC], mask))

    def _read_events(self, mine: list, budget: int, mask) -> tuple[list[dict], bool]:
        """Items for ``mine`` in order, read back until ``budget`` bytes run out, and
        whether they ran out first."""
        events: list[dict] = []
        f = activity.open_log(self.paths.log)
        try:
            for e in mine:
                if budget <= 0:
                    return events, True
                budget -= activity.read_cost(e)
                events.append(self._activity_item(e, activity.read_line(f, e) if f else None,
                                                  mask))
        finally:
            if f is not None:
                f.close()
        return events, False

    # Kinds an SSH session view takes from the transcript; every other kind of the
    # session's lines (connection, close, error, other) comes from the index.
    SSH_TRANSCRIPT_KINDS = ("login", "input", "reply")

    def _ssh_session(self, sid: str, t: dict, mine: list, mask) -> dict:
        """Logins and turns from the transcript, turns in transcript order and logins
        merged by parsed time (a login whose time, or the next turn's, is missing comes
        first, as auth lines come before the shell's); then the connection, close and error
        lines the index holds, merged by parsed time (without one, a connection line comes
        first and the others last, each in file order)."""
        logins = []
        for a in t["auth_attempts"]:
            user = mask(a["username"])
            logins.append({"time": a["ts"], "_t": activity._ts(a["ts"]), "kind": "login",
                           "username": user, "password": mask(a["password"]),
                           "outcome": "success" if a["success"] else "failure",
                           "summary": activity.summary("login", user, a["success"], {})})
        turns = []
        for turn in t["turns"]:
            name = "sent" if turn["role"] == "input" else "answered"
            text = mask(turn["text"])
            turns.append({"time": turn["ts"], "_t": activity._ts(turn["ts"]),
                          "kind": "input" if turn["role"] == "input" else "reply",
                          name: text[:TEXT_CAP], name + "_truncated": len(text) > TEXT_CAP,
                          "summary": text.strip().split("\n", 1)[0][:activity.SUMMARY_CAP]})
        events = _merge(turns, logins, lambda login, turn: login["_t"] is None
                        or turn["_t"] is None or login["_t"] <= turn["_t"])
        others = [e for e in mine if e[activity.KIND] not in self.SSH_TRANSCRIPT_KINDS]
        budget = activity.READ_BUDGET - int(t.get("read_bytes") or 0)
        extra, read_cut = self._read_events(others[:activity.SESSION_EVENTS], budget, mask)
        for item, e in zip(extra, others):
            item["_t"] = e[activity.TS]

        def extra_first(x: dict, y: dict) -> bool:
            if x["_t"] is not None and y["_t"] is not None:
                return x["_t"] < y["_t"]
            return x["kind"] == "connection"
        events = _merge(events, extra, extra_first)
        for ev in events:
            del ev["_t"]
        read_cut = read_cut or t.get("cut") is True
        cut = len(events) > activity.SESSION_EVENTS or read_cut \
            or len(others) > activity.SESSION_EVENTS
        return _placed({"id": sid, "service": "ssh", "src": mask(t["src_ip"]), "start": t["start"],
                "end": t["end"], "from": "transcript", "events": events[:activity.SESSION_EVENTS],
                "events_cut": cut, "read_cut": read_cut, "connection_lines": bool(others),
                "record_id": sid if sid in self._records.get().by_id else None},
                       self._src_where(t["src_ip"], mask))

    def _record_for(self, sid: str, service: str, src: Optional[str],
                    ts: Optional[float]) -> Optional[str]:
        """The triage record a listener session went into: the campaign for its service
        and source whose time span holds it."""
        recs = self._records.get()
        if sid in recs.by_id:
            return sid
        if src is None or ts is None:
            return None
        for r in recs.newest:
            if r.kind != "campaign" or r.protocol != service:
                continue
            if r.src_ip != src and src not in r.src_addresses:
                continue
            first, last = _parse_ts(r.first_seen), _parse_ts(r.last_seen)
            if first is not None and last is not None \
                    and first.timestamp() - 1 <= ts <= last.timestamp() + 1:
                return r.id
        return None

    def queue(self, query: dict[str, str]) -> tuple[int, object]:
        everything = query.get("all") or "0"
        if everything not in ("0", "1"):
            raise _BadQuery
        now = self.now()
        items = self._targets_shown(self._queue_now(), _subject, query)
        if everything == "0":
            items = [a for a in items if a.status_at(now) == "pending"]
        page = paginate(items, query)
        by_id = self._records.get().by_id
        titles = self._titles()
        page["items"] = [self._known_tagged(self._card(a, now, by_id, titles), _subject(a))
                         for a in page["items"]]
        page["mode"] = {"track_before_enforce": bool(self.settings.track_before_enforce)}
        return 200, self._known_info(page, query)

    def _block_connector(self) -> bool:
        conns = self._connectors()
        return conns is not None and bool(conns.enabled("block_webhook"))

    def blocklist(self, query: dict[str, str]) -> tuple[int, object]:
        now = self.now()
        entries = peek_blocklist(self.paths.state, now, self.settings.blocklist_ttl_days)
        track = bool(self.settings.track_before_enforce)
        staged = track or any(entry_status(v) == TRACKED for v in entries.values())
        items = sorted(({"target": k, "approved_at": v["approved_at"],
                         "expires_at": v["expires_at"]} for k, v in entries.items()),
                       key=lambda e: e["approved_at"], reverse=True)
        page = paginate(self._targets_shown(items, lambda e: e["target"], query), query)
        self._known_info(page, query)
        for e in page["items"]:
            self._known_tagged(_placed(e, self._where(e["target"])), e["target"])
        if not staged:
            return 200, page
        seen = self._sightings.read(now)
        groups = by_address(seen["doc"], (e["target"] for e in page["items"]))
        for e in page["items"]:
            value = entries[e["target"]]
            e["status"] = entry_status(value)
            if e["status"] == ENFORCED and isinstance(value.get("enforced_at"), str):
                e["enforced_at"] = value["enforced_at"]
            if e["status"] == TRACKED:
                e["view_hash"] = blocklist_view_hash(e["target"], value)
            e["sightings"] = sightings_summary(groups.get(e["target"], []))
        page["mode"] = {"track_before_enforce": track, "block_connector": self._block_connector(),
                        "blocklist_file": self._blocklist_file_name(),
                        "tracked_file": TRACKED_FILE}
        page["sightings"] = {k: seen[k] for k in ("state", "error", "generated_at",
                                                    "age_hours", "stale", "stale_hours")}
        return 200, page

    def _blocklist_file_name(self) -> str:
        name = Path(self.settings.blocklist_file).name if self.settings.blocklist_file \
            else "approved.txt"
        return name[:64]

    def digests(self, query: dict[str, str]) -> tuple[int, object]:
        names = _list_names(self.paths.reports / "daily", re.compile(r"\d{4}-\d{2}-\d{2}\.md"))
        return 200, paginate([n[:-3] for n in reversed(names)], query)

    def digest(self, query: dict[str, str], day: str) -> tuple[int, object]:
        if not DAY_RE.fullmatch(day):
            return NOT_FOUND
        path = _inside(self.paths.reports / "daily", f"{day}.md")
        got = _read_text(path, LONG_TEXT_CAP) if path is not None else None
        if got is None:
            return NOT_FOUND
        text, truncated = got
        return 200, {"day": day, "text": LongText(text), "truncated": truncated}

    def detections(self, query: dict[str, str]) -> tuple[int, object]:
        base = self.paths.detections
        return 200, {kind: _list_names(base / kind, DETECTION_RE)
                     for kind in ("pending", "approved")}

    def detection(self, query: dict[str, str], kind: str, name: str) -> tuple[int, object]:
        if kind not in ("pending", "approved") or not DETECTION_RE.fullmatch(name):
            return NOT_FOUND
        path = _inside(self.paths.detections / kind, name)
        got = _read_text(path, LONG_TEXT_CAP) if path is not None else None
        if got is None:
            return NOT_FOUND
        text, truncated = got
        return 200, {"kind": kind, "name": name, "text": LongText(text), "truncated": truncated}

    def decoy(self, query: dict[str, str]) -> tuple[int, object]:
        p = self.paths
        try:
            overlay: Optional[dict] = load_overlay(p.overlay).model_dump(mode="json")
            overlay_error = None
        except (OSError, ValueError):
            overlay, overlay_error = None, "overlay file is not valid"
        tuner_runs = []
        for name in reversed(_list_names(p.reports / "tuner", TUNER_FILE_RE)[-TUNER_RECORDS:]):
            path = _inside(p.reports / "tuner", name)   # no symlink out of the directory
            try:
                if path is None or path.stat().st_size > MAX_TUNER_FILE:
                    continue
            except OSError:
                continue
            data = _read_json(path, {})
            if data:
                tuner_runs.append({"file": name, "timestamp": data.get("timestamp"),
                                   "snapshot": data.get("snapshot"),
                                   "changes": data.get("changes") or [],
                                   "rejected": data.get("rejected") or [],
                                   "commit": data.get("commit")})
        state = load_source_state(p.source_state)
        entries = sorted((e.model_dump(mode="json") for e in state.entries.values()),
                         key=lambda e: e["updated_at"], reverse=True)
        # A known source's entry no longer shapes its replies (``hooks.source_entry``): it is
        # hidden with the other known-source data unless the query asks for it.
        if self.known_sources and not self._show_known(query):
            entries = [e for e in entries if self._known_label(e.get("key")) is None]
        page = paginate(entries, query)
        seen = self._last_seen_by_source(query)
        for e in page["items"]:
            stamp = seen.get(e["key"])
            e["last_seen"] = stamp.isoformat(timespec="seconds") if stamp else None
            _known_as(_placed(e, self._where(e.get("key"))), self._known(e.get("key")))
            self._labelled(e, e.get("key"))
        return 200, self._known_info({
            "overlay": overlay, "overlay_error": overlay_error,
            "history": list(reversed(tuner_history(p.state / "tuner")))[:50],
            "tuner_runs": tuner_runs, "source_state": page}, query)

    def _last_seen_by_source(self, query: Optional[dict[str, str]] = None
                             ) -> dict[str, datetime.datetime]:
        """Source key (IPv4 address or IPv6 /64, as source state keys them) -> the newest
        time a stored triage record saw it (a known source's only when the query shows
        them)."""
        recs = self._recs(query)
        out: dict[str, datetime.datetime] = {}
        for r in recs.newest:
            stamp = recs.stamps.get(r.id)
            if stamp is None:
                continue
            for addr in {r.src_ip, *r.src_addresses}:
                key = ip_key(addr)
                if key not in out or stamp > out[key]:
                    out[key] = stamp
        return out

    def playbooks(self, query: dict[str, str]) -> tuple[int, object]:
        pbs, errors = load_playbooks(self.paths.playbooks)
        engine = self._engine()
        today = self.now().date().isoformat()
        counts = engine.counts if engine is not None and engine.day == today else {}
        items = [{"name": pb.name, "enabled": pb.enabled, "priority": pb.priority,
                  "description": pb.description, "cooldown_minutes": pb.cooldown_minutes,
                  "max_runs_per_day": pb.max_runs_per_day,
                  "runs_today": counts.get(pb.name, 0),
                  "when": pb.when.model_dump(mode="json", exclude_defaults=True),
                  "steps": [{"action": st.action, "tier": tier_of(st)} for st in pb.steps]}
                 for pb in pbs]
        cooldowns = sorted(({"key": k, "at": v} for k, v in
                            (engine.cooldowns.items() if engine is not None else [])),
                           key=lambda c: c["at"], reverse=True)
        return 200, {"playbooks": items, "errors": errors,
                     "engine": {"day": engine.day if engine is not None else None,
                                "counts": counts,
                                "notify_sent": engine.sent if engine is not None
                                and engine.day == today else {},
                                "cooldowns": paginate(cooldowns, query)}}

    def honeytokens(self, query: dict[str, str]) -> tuple[int, object]:
        reveal = query.get("reveal") or ""
        if reveal and not TOKEN_NAME_RE.fullmatch(reveal):
            raise _BadQuery
        registry = _read_json(self.paths.reports / "honeytokens.json", {})
        raw = registry.get("tokens") if isinstance(registry.get("tokens"), list) else []
        hits: Counter = Counter()
        for r in self._recs(query).newest:
            hits.update(set(r.honeytokens))
        tokens = []
        for t in raw:
            if not isinstance(t, dict) or not isinstance(t.get("name"), str) \
                    or not isinstance(t.get("value"), str):
                continue
            planted = t.get("planted_in") if isinstance(t.get("planted_in"), list) else []
            tokens.append({"name": t["name"], "kind": str(t.get("kind", "")),
                           "planted_in": [str(x) for x in planted][:50],
                           "planted_for": t.get("planted_for"),
                           "legacy": t.get("legacy") is True,
                           "hits": hits.get(t["name"], 0), "value": t["value"]})
        if reveal:
            match = next((t for t in tokens if t["name"] == reveal), None)
            if match is None:
                return NOT_FOUND
            return 200, {"name": match["name"], "value": match["value"]}
        for t in tokens:
            t["value"] = _mask(t["value"])
        return 200, self._known_info({"scenario": registry.get("scenario"),
                                      "tokens": paginate(tokens, query)}, query)

    def settings_view(self, query: dict[str, str]) -> tuple[int, object]:
        """``GET /api/settings``: the Settings screen (``agents.ui.settingsscreen``). Reads
        only, from what the console read at start."""
        parts = {}
        for name, screen in (("indicators", self._indicator_screen),
                             ("behaviours", self._behaviour_screen)):
            part = screen.view()
            part["text"] = FileText(part["text"])
            part["example"] = LongText(part["example"])
            parts[name] = part
        override = self._switch_screen.read()
        switch_part = self._switch_screen.view(override)
        configuration = self.configuration if self.configuration is not None \
            else settingsscreen.configuration(None, "none")
        return 200, {"switches": switch_part,
                     "known_sources": self._known_screen.view(),
                     **parts,
                     "configuration": settingsscreen.mark_overrides(
                         configuration, switch_part["switches"])}

    def feeds_view(self, query: dict[str, str]) -> tuple[int, object]:
        """The Feeds screen: every catalog and custom feed, its setting and its state
        (``agents.ui.feedscreen``). Reads only."""
        return 200, self._feeds.view()

    # -- decisions --

    def _connectors(self):
        """The ``Connectors`` object, built once (building sends nothing), or None."""
        with self._connectors_lock:
            if not self._connectors_built:
                self._connectors_built = True
                if self.connectors is not None:
                    try:
                        self._connectors_value = self.connectors()
                    except Exception:  # noqa: BLE001 - no connectors is a working state
                        log.exception("building connectors failed; connector actions are off")
            return self._connectors_value

    @staticmethod
    def _needed_connector(action: str, track: bool) -> Optional[str]:
        """The connector approving ``action`` calls, or None. With track before enforce on,
        approving ``block_webhook`` only tracks the source (enforce calls the connector)."""
        if track and action == "block_webhook":
            return None
        return CONNECTOR_FOR.get(action)

    def _connector_ready(self, approval: dict) -> bool:
        """Whether approving would run the action here rather than consume the approval: a
        connector action needs that connector enabled in this process."""
        name = self._needed_connector(str(approval.get("action", "")),
                                      bool(self.settings.track_before_enforce))
        if name is None:
            return True
        conns = self._connectors()
        return conns is not None and bool(conns.enabled(name))

    def _decision_settings(self) -> Optional[RespondSettings]:
        if self.respond_settings is None:
            return self.settings
        try:
            return self.respond_settings()
        except ValueError as exc:
            log.error("refusing a console decision: %s", str(exc)[:200])
            return None

    def _by(self) -> str:
        """``ui:<operator>``; never from the request. ``respond`` sanitises it as for the CLI."""
        name = self.operator.strip()
        if not name:
            try:
                name = getpass.getuser()
            except (OSError, KeyError):   # a container user without a passwd entry
                name = "unknown"
        return "ui:" + name

    def _decide(self, aid: str, verb: str, body: dict,
                settings: Optional[RespondSettings] = None,
                batch: Optional[dict] = None) -> tuple[int, object]:
        """Decide one approval. A bulk request passes the settings it read once and its
        ``batch`` for the audit record; every check is the same."""
        if not APPROVAL_RE.fullmatch(aid):
            return NOT_FOUND
        path = self.paths.state / "approvals" / f"{aid}.json"
        if not path.is_file():
            return NOT_FOUND
        given = body.get("view_hash")
        if not isinstance(given, str) or not VIEW_HASH_RE.fullmatch(given):
            return BAD_VIEW_HASH
        if settings is None:
            settings = self._decision_settings()
        if settings is None:
            return BAD_SETTINGS
        current = self.view_of(aid)
        if current.reason is not None:
            # Approve and reject alike: reject also acts on the raw subject, playbook and
            # action (its suppression key), so it could be misdirected the same way.
            return UNDECIDABLE
        if current.digest is None or \
                not hmac.compare_digest(current.digest.encode(), given.encode()):
            return CHANGED
        state, reports = self.paths.state, self.paths.reports
        try:
            if verb == "reject":
                result = reject(aid, state, by=self._by(),
                                suppress_hours=settings.reject_suppress_hours,
                                reports_dir=reports, batch=batch, titles=self._titles())
            else:
                conns = self._connectors()
                needed = self._needed_connector(str(current.shown.get("action", "")),
                                                bool(settings.track_before_enforce))
                if needed is not None and (conns is None or not conns.enabled(needed)):
                    # approve would mark it executing and then failed: refuse, keep it pending.
                    return NO_CONNECTOR
                result = approve(aid, state, reports, self.paths.detections, connectors=conns,
                                 by=self._by(), blocklist_file=settings.blocklist_file,
                                 blocklist_format=settings.blocklist_format,
                                 blocklist_ttl_days=settings.blocklist_ttl_days,
                                 expired_suppress_hours=settings.expired_suppress_hours,
                                 never_act_on=settings.never_act_on,
                                 track_before_enforce=settings.track_before_enforce,
                                 sensor=self.sensor, batch=batch, titles=self._titles())
        except ApprovalError as exc:
            # Fixed text from respond: the validated id and status / expiry read from disk.
            return 400, {"error": clean_text(str(exc), ERROR_CAP)}
        finally:
            self._queue.invalidate()
        return 200, {"approval": project_approval(result) if isinstance(result, dict) else None}

    def _bulk(self, body: dict) -> tuple[int, object]:
        """Decide up to ``BULK_MAX`` approvals in one request, each through ``_decide`` (its
        ``view_hash`` comparison against the file on disk, the connector refusal and the
        error texts of the single route), one after another. The whole body is checked
        before anything is decided; repeated ids are decided once (the first hash given is
        used); one item failing never stops the rest. Each audit record carries the batch."""
        verb, items = body.get("verb"), body.get("items")
        if verb not in ("approve", "reject") or not isinstance(items, list) or not items:
            return BAD_BULK
        if len(items) > BULK_MAX:
            return BULK_TOO_MANY
        wanted: dict[str, str] = {}
        for item in items:
            if not isinstance(item, dict):
                return BAD_BULK
            aid, given = item.get("id"), item.get("view_hash")
            if not isinstance(aid, str) or not APPROVAL_RE.fullmatch(aid) \
                    or not isinstance(given, str) or not VIEW_HASH_RE.fullmatch(given):
                return BAD_BULK
            wanted.setdefault(aid, given)
        settings = self._decision_settings()
        if settings is None:
            return BAD_SETTINGS
        batch = new_batch(len(wanted), "console")
        results, counts = [], {"decided": 0, "failed": 0, "refused": 0}
        for aid, given in wanted.items():
            try:
                status, out = self._decide(aid, verb, {"view_hash": given}, settings, batch)
            except Exception:  # noqa: BLE001 - one item never stops the rest
                log.exception("bulk decision failed")
                self._queue.invalidate()
                status, out = 500, {"error": "internal error"}
            entry: dict = {"id": aid, "code": status}
            if status == 200:
                shown = out.get("approval") if isinstance(out, dict) else None
                shown = shown if isinstance(shown, dict) else {}
                entry["approval"] = {k: shown[k] for k in BULK_FIELDS if k in shown}
                ok = shown.get("status") in ("done", "rejected")
                counts["decided" if ok else "failed"] += 1
            else:
                entry["error"] = out.get("error", "refused") if isinstance(out, dict) \
                    else "refused"
                counts["refused"] += 1
            results.append(entry)
        return 200, {"verb": verb, "batch": batch["id"], "results": results,
                     "counts": {"total": len(results), **counts,
                                "duplicates": len(items) - len(wanted)}}

    def view_of(self, aid: str) -> _View:
        """The view of approval ``aid`` as the queue would serve it now, read fresh from disk
        (the record set's signature is re-checked first, so a record re-triaged since the
        page loaded changes the hash). ``aid`` must already match ``APPROVAL_ID_RE``. The
        status and expiry are re-checked by respond under its lock; this makes sure the
        operator decided on what is on disk now."""
        raw = _read_json(self.paths.state / "approvals" / f"{aid}.json", {})
        self._records.invalidate()
        return self._view(_Approval(aid, raw), self._records.get().by_id)

    # One fixed answer for every refused unblock: the console removes single listed entries,
    # and a range (which can empty the whole list in one click) is a CLI decision.
    UNBLOCK_REFUSED = (400, {"error": "target must be one blocklist entry exactly as listed; "
                                      "unblock a range with the CLI (python -m agents unblock)"})

    def _unblock(self, body: dict) -> tuple[int, object]:
        """Remove exactly one listed entry. ``target`` must parse (``ipaddress``) to a value
        equal to an existing key; covering networks such as 0.0.0.0/0 are refused here."""
        raw = body.get("target")
        if not isinstance(raw, str) or len(raw) > MAX_TARGET:
            return self.UNBLOCK_REFUSED
        wanted = self._unblock_network(raw.strip())
        if wanted is None:
            return self.UNBLOCK_REFUSED
        settings = self._decision_settings()
        if settings is None:
            return BAD_SETTINGS
        entries = peek_blocklist(self.paths.state, self.now(), settings.blocklist_ttl_days)
        key = next((k for k in entries if self._unblock_network(k) == wanted), None)
        if key is None:
            return self.UNBLOCK_REFUSED
        try:
            # respond.unblock also removes entries inside the given network; keys are single
            # addresses or IPv6 /64s, so for an exact key that is only the key itself.
            result = unblock(key, self.paths.state, self.paths.reports,
                             blocklist_file=settings.blocklist_file,
                             blocklist_format=settings.blocklist_format,
                             ttl_days=settings.blocklist_ttl_days, by=self._by(),
                             track_before_enforce=settings.track_before_enforce,
                             sensor=self.sensor)
        except ValueError:
            return self.UNBLOCK_REFUSED
        return 200, result

    ENFORCE_REFUSED = (400, {"error": "target must be one tracked blocklist entry exactly as "
                                      "listed"})

    def _enforce(self, body: dict) -> tuple[int, object]:
        """Move exactly one listed tracked entry to enforced. ``view_hash`` must match the
        entry as it is on disk now (status and times), so an entry that changed, expired or
        was enforced since the page loaded is a 409 and nothing changes."""
        raw = body.get("target")
        if not isinstance(raw, str) or len(raw) > MAX_TARGET:
            return self.ENFORCE_REFUSED
        wanted = self._unblock_network(raw.strip())
        if wanted is None:
            return self.ENFORCE_REFUSED
        given = body.get("view_hash")
        if not isinstance(given, str) or not VIEW_HASH_RE.fullmatch(given):
            return BAD_VIEW_HASH
        settings = self._decision_settings()
        if settings is None:
            return BAD_SETTINGS
        entries = peek_blocklist(self.paths.state, self.now(), settings.blocklist_ttl_days)
        key = next((k for k in entries if self._unblock_network(k) == wanted), None)
        if key is None:
            return CHANGED
        if not hmac.compare_digest(blocklist_view_hash(key, entries[key]).encode(),
                                   given.encode()):
            return CHANGED
        # The read above takes no lock; enforce compares what was checked here again under
        # its lock, so a change in between (unblock and approve again) is still refused.
        seen = {k: entries[key].get(k) for k in VIEW_FIELDS}
        seen["status"] = entries[key].get("status")
        try:
            result = enforce(key, self.paths.state, self.paths.reports,
                             connectors=self._connectors(), by=self._by(),
                             blocklist_file=settings.blocklist_file,
                             blocklist_format=settings.blocklist_format,
                             ttl_days=settings.blocklist_ttl_days,
                             never_act_on=settings.never_act_on,
                             track_before_enforce=settings.track_before_enforce,
                             sensor=self.sensor, expected=seen)
        except EnforceChanged:
            return CHANGED
        except EnforceError as exc:
            # Fixed text from respond: the listed key and the check that refused it.
            return 400, {"error": clean_text(str(exc), ERROR_CAP)}
        return 200, result

    @staticmethod
    def _unblock_network(value: str):
        """``value`` as an ``ip_network`` (an address is its /32 or /128), or None. Host bits
        set under a prefix are refused rather than masked, so 198.51.100.7/24 is no key."""
        if "%" in value:   # scoped IPv6 addresses are never blocklist keys
            return None
        try:
            return ipaddress.ip_network(value, strict=True)
        except ValueError:
            return None
