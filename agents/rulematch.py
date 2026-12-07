"""The rule match stage: new log lines, normalized and matched against the Sigma rules of
the rule sources that are on, into a bounded store.

``run(settings, state_dir, log_path)`` reads the event log from a saved cursor
(``rulematch_cursor.json``, the same ``agents.sessions.Cursor`` the triage and export
readers use: a byte offset plus the log's inode, first-line hash and the bytes before the
offset, so a rotated, truncated or rewritten log is read again from the start). Each line
is normalized (``agents.normevent``) and matched (``agents.sigmamatch``); the matches go to
``<state dir>/rulematches.sqlite``, one row per event and rule (a line read twice writes
nothing new), and the cursor is saved after the batch's matches are stored. At most
``max_lines_per_run`` lines and ``max_bytes_per_run`` bytes are read per call; the result
says how far the cursor is behind the log (``lag_bytes``). Rows older than the record
retention are removed, and the oldest beyond ``max_stored``.

Correlation rules are counted per source address in ``sigmamatch.CorrelationState``,
carried between calls in ``rulecorr_state.json`` (mode 0600, atomic, no links, a size cap
on read). Write order: store, state, cursor; a stop between them reads the lines again and
neither the store nor the state counts a line twice. A dry run writes neither.

An event whose matching ``event_time_ms`` cut short is queued in ``rulematch_pending.json``
(its line's offset and digest, and the fields an ``incomplete`` match records) and finished
at the start of the next call with ``retry_time_ms``; cut short again, its line gone or the
queue full, it is stored as a match of kind ``incomplete``. One call stops after
``max_run_seconds`` before its next line, with the cursor at the last line finished. Write
order: store, correlation state, queue, cursor.

With a quarantine (``RulesSettings.quarantine_dir``) and YARA rules loaded
(``agents.yaramatch``), a line naming a captured upload (``file_sha256``) gets its file
scanned before the line counts as done; with no room left in this call for another scan the
line waits. The rest of the quarantine is then swept for files not scanned with the current
rule set. Each scan goes to the store (its earlier YARA rows replaced, the ``yara_scans``
table updated) after the matches; a dry run writes nothing.

Triage reads no further than ``triage_bound``: the cursor, and the first queued line. The
first call (no cursor file yet) starts at triage's cursor, since lines before it belong
only to records already written.

``python -m agents rules match`` runs it by hand and ``run-all`` runs it before triage;
``python -m agents rules status`` shows per source the rules loaded, left out by reason,
not applicable, the matches of the last day, and the cursor lag. Nothing here prints,
stores or logs rule text, a pattern or a matched value.

Off unless ``[rules] enabled``; rule sources are fetched and turned on in ``[feeds]``
(``agents.feeds``), and none is on while ``[feeds] enabled`` is off.
"""

from __future__ import annotations

import contextlib
import dataclasses
import datetime
import fcntl
import hashlib
import ipaddress
import json
import logging
import os
import re
import sqlite3
import stat
import time
import urllib.parse
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from agents import ruletitles, sigmamatch, stixmatch, yaramatch
from agents.sessions import Cursor, iter_records

log = logging.getLogger(__name__)

UTC = datetime.timezone.utc
SECTION = "rules"
CURSOR_FILE = "rulematch_cursor.json"
TRIAGE_CURSOR_FILE = "triage_cursor.json"        # agents.rotation.TRIAGE_CURSOR
STORE_FILE = "rulematches.sqlite"
CORRELATION_FILE = "rulecorr_state.json"
PENDING_FILE = "rulematch_pending.json"
YARA_RUN_FILE = "yara_last_run.json"
STIX_STATE_FILE = "stixcorr_state.json"
STIX_RUN_FILE = "stix_last_run.json"
MAX_PENDING_FILE = 4 * 1024 * 1024
DEFAULT_MAX_RUN_SECONDS = 60.0
DEFAULT_MAX_PENDING = 200
# The correlation state file written and read back at most (an entry is about 110 bytes, so
# the default bounds need about 11 MB); past it at save, the addresses seen longest ago go.
MAX_CORRELATION_FILE = 64 * 1024 * 1024
STATE_LINE_DIGEST = 32          # hex characters of a line's digest kept in the state
SCHEMA_VERSION = 1
BUSY_TIMEOUT = 5.0

DEFAULT_MAX_LINES = 20_000
DEFAULT_MAX_BYTES = 32 * 1024 * 1024
DEFAULT_MAX_STORED = 100_000
DEFAULT_RETENTION_DAYS = 90.0
# What a lookup for one record returns at most, before the record's own cap.
MAX_LOOKUP_ROWS = 5_000
# Seconds outside a record's time span a Suricata alert of its source still belongs to it.
DEFAULT_ALERT_SLACK = 120.0


class ConfigError(ValueError):
    pass


# ---- the stage lock --------------------------------------------------------------------------

STAGE_LOCK_FILE = "rulematch.lock"
# Longer than one stage call may take (DEFAULT_MAX_RUN_SECONDS), so run-all normally gets
# the stage once the loop's turn ends.
DEFAULT_STAGE_LOCK_WAIT = 90.0


class StageBusy(RuntimeError):
    """Another process (the match loop, ``run-all`` or ``rules match``) is running the stage."""


@contextlib.contextmanager
def stage_lock(state_dir, wait_s: float = 0.0, *, clock=time.monotonic, sleep=time.sleep):
    """Exclusive lock over the match stage (``<state dir>/rulematch.lock``, opened without
    following a link), held by the match loop for each turn and by ``run-all`` and
    ``rules match`` around their stage. Waits up to ``wait_s`` seconds, then raises
    ``StageBusy``."""
    state_dir = Path(state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    fd = os.open(state_dir / STAGE_LOCK_FILE,
                 os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        deadline = clock() + max(0.0, wait_s)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                left = deadline - clock()
                if left <= 0:
                    raise StageBusy("the rule match stage is running in another process "
                                    "(the match loop, run-all or rules match)") from None
                sleep(min(0.25, left))
        yield
    finally:
        os.close(fd)


def flag_value(raw: Optional[str], name: str) -> bool:
    """A ``[rules]`` true-or-false key such as ``yara_scan_events``: absent or empty is on;
    a word other than ``true false yes no on off 1 0`` raises ConfigError."""
    word = (raw or "").strip().lower()
    if word not in ("", "true", "false", "yes", "no", "on", "off", "1", "0"):
        raise ConfigError(f"[rules] {name} must be true or false")
    return word in ("", "true", "yes", "on", "1")


@dataclass(frozen=True)
class RulesSettings:
    """``[rules]``. ``feeds`` is the ``[feeds]`` settings the rule sources come from."""
    feeds: object = None
    enabled: bool = False
    max_lines_per_run: int = DEFAULT_MAX_LINES
    max_bytes_per_run: int = DEFAULT_MAX_BYTES
    max_stored: int = DEFAULT_MAX_STORED
    retention_days: float = DEFAULT_RETENTION_DAYS
    limits: sigmamatch.Limits = field(default_factory=sigmamatch.Limits)
    # Wall-clock time one call may spend matching; past it the cursor is saved at the last
    # line finished, so triage always gets its turn.
    max_run_seconds: float = DEFAULT_MAX_RUN_SECONDS
    # Events cut short by the time bound, queued to be finished at the next call.
    max_pending: int = DEFAULT_MAX_PENDING
    # How long run-all and rules match wait for the stage lock the match loop holds.
    stage_lock_wait_s: float = DEFAULT_STAGE_LOCK_WAIT
    # YARA bounds (``[rules] yara_*``) and the quarantine its rules scan; no quarantine, no
    # file scans.
    yara: yaramatch.Limits = field(default_factory=yaramatch.Limits)
    quarantine_dir: Optional[Path] = None
    # STIX bounds (``[rules] stix_*``).
    stix: stixmatch.Limits = field(default_factory=stixmatch.Limits)
    # ``[suricata]`` (``agents.suricata.SuricataSettings``): the EVE alerts this stage reads
    # too; None or not enabled, none.
    suricata: object = None
    # ``[known_sources]`` (``agents.knownsources.KnownSources``): their lines and alerts are
    # read past and matched against nothing.
    known: object = None

    def titles(self) -> ruletitles.TitlePolicy:
        """Which sources' titles are hidden (``show_titles``), read now. Never raises."""
        return ruletitles.policy(self.feeds, getattr(self.suricata, "show_titles", True))

    @classmethod
    def from_config(cls, config, state_dir, detections_dir,
                    quarantine_dir=None) -> "RulesSettings":
        """Read ``[rules]`` (and ``[feeds]``, ``[agents] record_retention_days``); missing
        keys keep their defaults. Raises ``ConfigError``."""
        from agents import feeds

        try:
            feed_settings = feeds.FeedsSettings.from_config(config, state_dir, detections_dir)
        except feeds.ConfigError as exc:
            raise ConfigError(str(exc)) from None
        local = config[SECTION] if config is not None and config.has_section(SECTION) else {}

        def num(name: str, default, lo, hi, kind=int):
            raw = (local.get(name, "") or "").strip()
            if not raw:
                return default
            try:
                value = kind(raw)
            except ValueError:
                raise ConfigError(f"[rules] {name} must be a number") from None
            if not lo <= value <= hi:
                raise ConfigError(f"[rules] {name} must be between {lo} and {hi}")
            return value

        raw = (local.get("enabled", "") or "").strip().lower()
        if raw not in ("", "true", "false", "yes", "no", "on", "off", "1", "0"):
            raise ConfigError("[rules] enabled must be true or false")
        retention = DEFAULT_RETENTION_DAYS
        if config is not None and config.has_section("agents"):
            try:
                retention = float(config["agents"].get("record_retention_days",
                                                       DEFAULT_RETENTION_DAYS))
            except ValueError:
                raise ConfigError("[agents] record_retention_days must be a number") from None
        d = sigmamatch.Limits()
        limits = sigmamatch.Limits(
            max_file_bytes=num("max_file_bytes", d.max_file_bytes, 1024, 16 * 1024 * 1024),
            max_yaml_depth=num("max_yaml_depth", d.max_yaml_depth, 4, 128),
            max_yaml_nodes=num("max_yaml_nodes", d.max_yaml_nodes, 100, 1_000_000),
            max_rules_per_source=num("max_rules_per_source", d.max_rules_per_source, 1,
                                     50_000),
            max_rules=num("max_rules", d.max_rules, 1, 100_000),
            max_rule_values=num("max_rule_values", d.max_rule_values, 1, 10_000),
            max_rule_patterns=num("max_rule_patterns", d.max_rule_patterns, 1, 1_000),
            max_pattern_length=num("max_pattern_length", d.max_pattern_length, 16, 65_536),
            max_matcher_cost_per_source=num("max_matcher_cost_per_source",
                                            d.max_matcher_cost_per_source, 1_000,
                                            100_000_000),
            max_matcher_cost=num("max_matcher_cost", d.max_matcher_cost, 1_000, 400_000_000),
            max_pattern_size_per_source=num("max_pattern_size_per_source",
                                            d.max_pattern_size_per_source, 1_000,
                                            100_000_000),
            max_pattern_size=num("max_pattern_size", d.max_pattern_size, 1_000, 400_000_000),
            load_time_s=num("load_time_s", d.load_time_s, 1, 3_600, float),
            event_time_ms=num("event_time_ms", d.event_time_ms, 1, 10_000),
            max_field_chars=num("max_field_chars", d.max_field_chars, 64, 65_536),
            retry_time_ms=num("retry_time_ms", d.retry_time_ms, 1, 60_000),
            correlation_max_sources=num("correlation_max_sources",
                                        d.correlation_max_sources, 1, 100_000),
            correlation_max_events=num("correlation_max_events", d.correlation_max_events,
                                       2, 10_000),
            correlation_max_timespan=num("correlation_max_timespan",
                                         d.correlation_max_timespan, 1, 30 * 86_400))
        y = yaramatch.Limits()
        yara = yaramatch.Limits(
            scan_events=flag_value(local.get("yara_scan_events"), "yara_scan_events"),
            max_event_chars=num("yara_max_event_chars", y.max_event_chars, 64, 65_536),
            event_timeout_s=num("yara_event_timeout_s", y.event_timeout_s, 1, 60),
            max_file_bytes=num("yara_max_file_bytes", y.max_file_bytes, 1024,
                               16 * 1024 * 1024),
            max_rules_per_source=num("yara_max_rules_per_source", y.max_rules_per_source, 1,
                                     50_000),
            max_rules=num("yara_max_rules", y.max_rules, 1, 100_000),
            compile_time_s=num("yara_compile_time_s", y.compile_time_s, 1, 3_600, float),
            max_scan_bytes=num("yara_max_scan_bytes", y.max_scan_bytes, 1024,
                               256 * 1024 * 1024),
            scan_timeout_s=num("yara_scan_timeout_s", y.scan_timeout_s, 1, 600),
            max_files_per_run=num("yara_max_files_per_run", y.max_files_per_run, 1, 100_000),
            max_matches_per_pattern=num("yara_max_matches_per_pattern",
                                        y.max_matches_per_pattern, 1, 10_000),
            text_budget_s=num("yara_text_budget_s", y.text_budget_s, 0.1, 3_600, float),
            file_budget_s=num("yara_file_budget_s", y.file_budget_s, 1, 3_600, float),
            source_timeouts=num("yara_source_timeouts", y.source_timeouts, 1, 1_000),
            file_wait_s=num("yara_file_wait_s", y.file_wait_s, 0, 86_400, float),
            file_retries=num("yara_file_retries", y.file_retries, 0, 100))
        s = stixmatch.Limits()
        feed_store = flag_value(local.get("stix_feed_store"), "stix_feed_store")
        stix = stixmatch.Limits(
            max_file_bytes=num("stix_max_file_bytes", s.max_file_bytes, 1024,
                               16 * 1024 * 1024),
            max_json_depth=num("stix_max_json_depth", s.max_json_depth, 4, 128),
            max_objects=num("stix_max_objects", s.max_objects, 1, 1_000_000),
            max_indicators_per_source=num("stix_max_indicators_per_source",
                                          s.max_indicators_per_source, 1, 500_000),
            max_indicators=num("stix_max_indicators", s.max_indicators, 1, 1_000_000),
            max_pattern_length=num("stix_max_pattern_length", s.max_pattern_length, 16,
                                   65_536),
            max_pattern_depth=num("stix_max_pattern_depth", s.max_pattern_depth, 2, 64),
            max_pattern_nodes=num("stix_max_pattern_nodes", s.max_pattern_nodes, 1, 1_000),
            max_set_size=num("stix_max_set_size", s.max_set_size, 1, 10_000),
            max_repeats=num("stix_max_repeats", s.max_repeats, 1, stixmatch.MAX_BINDINGS),
            compile_time_s=num("stix_compile_time_s", s.compile_time_s, 0.1, 3_600, float),
            feed_min_rewrite_s=num("stix_feed_min_rewrite_s", s.feed_min_rewrite_s, 0,
                                   86_400),
            max_regex_length=num("stix_max_regex_length", s.max_regex_length, 16, 65_536),
            max_regex_size_per_source=num("stix_max_regex_size_per_source",
                                          s.max_regex_size_per_source, 1_000, 100_000_000),
            max_regex_size=num("stix_max_regex_size", s.max_regex_size, 1_000, 400_000_000),
            max_sources=num("stix_max_sources", s.max_sources, 1, 100_000),
            max_events=num("stix_max_events", s.max_events, 2, 10_000),
            max_window_s=num("stix_max_window_s", s.max_window_s, 1, 30 * 86_400),
            budget_s=num("stix_budget_s", s.budget_s, 0.1, 3_600, float),
            max_field_chars=num("stix_max_field_chars", s.max_field_chars, 64, 65_536),
            feed_store=feed_store,
            feed_horizon_s=num("stix_feed_horizon_s", s.feed_horizon_s, 60, 30 * 86_400))
        from agents import knownsources, suricata

        try:
            suricata_settings = suricata.SuricataSettings.from_config(config)
        except suricata.ConfigError as exc:
            raise ConfigError(str(exc)) from None
        try:
            known = knownsources.union(config, state_dir)
        except knownsources.ConfigError as exc:
            raise ConfigError(str(exc)) from None
        return cls(feeds=feed_settings, enabled=raw in ("true", "yes", "on", "1"),
                   known=known,
                   yara=yara, stix=stix, suricata=suricata_settings,
                   quarantine_dir=Path(quarantine_dir) if quarantine_dir else None,
                   max_lines_per_run=num("max_lines_per_run", DEFAULT_MAX_LINES, 1,
                                         1_000_000),
                   max_bytes_per_run=num("max_bytes_per_run", DEFAULT_MAX_BYTES, 65_536,
                                         1024 * 1024 * 1024),
                   max_stored=num("max_stored", DEFAULT_MAX_STORED, 100, 5_000_000),
                   retention_days=max(0.0, retention), limits=limits,
                   max_run_seconds=num("max_run_seconds", DEFAULT_MAX_RUN_SECONDS, 1, 86_400,
                                       float),
                   max_pending=num("max_pending", DEFAULT_MAX_PENDING, 1, 100_000),
                   stage_lock_wait_s=num("stage_lock_wait_s", DEFAULT_STAGE_LOCK_WAIT, 0, 600,
                                         float))


# ---- the store -----------------------------------------------------------------------------

_SCHEMA = """
CREATE TABLE IF NOT EXISTS matches (
    key TEXT PRIMARY KEY,
    source_id TEXT NOT NULL, rule_id TEXT NOT NULL, title TEXT NOT NULL,
    author TEXT NOT NULL, level TEXT NOT NULL, techniques TEXT NOT NULL,
    format TEXT NOT NULL, kind TEXT NOT NULL, time TEXT NOT NULL, ts REAL NOT NULL,
    protocol TEXT NOT NULL, session TEXT NOT NULL, src_ip TEXT NOT NULL,
    src_net TEXT NOT NULL, added REAL NOT NULL, sha256 TEXT NOT NULL DEFAULT '',
    seq INTEGER, phases TEXT NOT NULL DEFAULT '[]', count INTEGER NOT NULL DEFAULT 1,
    last_ts REAL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS suricata_seen (id TEXT PRIMARY KEY, ts REAL NOT NULL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS suricata_seen_by_time ON suricata_seen (ts);
CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS matches_by_session ON matches (session);
CREATE INDEX IF NOT EXISTS matches_by_source ON matches (src_ip, ts);
CREATE INDEX IF NOT EXISTS matches_by_network ON matches (src_net, ts);
CREATE INDEX IF NOT EXISTS matches_by_time ON matches (ts);
CREATE TABLE IF NOT EXISTS yara_scans (
    sha256 TEXT PRIMARY KEY, set_digest TEXT NOT NULL, status TEXT NOT NULL,
    scanned REAL NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS yara_partial (
    sha256 TEXT PRIMARY KEY, set_digest TEXT NOT NULL, tries INTEGER NOT NULL,
    sources TEXT NOT NULL, complete INTEGER NOT NULL, rules TEXT NOT NULL,
    updated REAL NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS yara_sweep (
    set_digest TEXT PRIMARY KEY, after TEXT NOT NULL
) WITHOUT ROWID;
"""
# The insertion order the match loop checkpoints on: a counter kept in ``meta`` that only
# grows (pruning never lowers it), so a clock step cannot reorder or hide a row. Stores
# made before it have the column added; their older rows have none and are never read by
# the loop.
_SEQ_INDEX = "CREATE INDEX IF NOT EXISTS matches_by_seq ON matches (seq)"
# Files cut short by the file budget kept between runs at most (about one is added a run).
MAX_PARTIAL_FILES = 1_000
_KEEP = object()
# Run after the matches table is brought up to date (a store from before the sha256 column).
_SCHEMA_AFTER = "CREATE INDEX IF NOT EXISTS matches_by_file ON matches (sha256);"
_COLUMNS = ("source_id", "rule_id", "title", "author", "level", "techniques", "format",
            "kind", "time", "protocol", "session", "src_ip", "sha256", "phases", "count")
# Suricata alerts already counted (``suricata_seen``) are kept at most this many.
MAX_SEEN_ALERTS = 1_000_000


def store_path(state_dir) -> Path:
    return Path(state_dir) / STORE_FILE


def _ts(value: str, fallback: float) -> float:
    try:
        dt = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return fallback
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).timestamp()


def source_network(src_ip: str) -> str:
    """The network a campaign keys an address by: an IPv6 address's /64, else the address
    itself; empty when it is not an address."""
    try:
        ip = ipaddress.ip_address(src_ip)
    except ValueError:
        return ""
    if ip.version == 6:
        return str(ipaddress.ip_network(f"{ip}/64", strict=False))
    return str(ip)


def row_key(line_digest: str, m: sigmamatch.RuleMatch) -> str:
    """One row per event and rule: the line's digest, the source, the rule and the kind
    (and the format, for any but Sigma). A YARA file match passes the file's SHA-256 as
    ``line_digest``: one row per file and rule."""
    parts = (line_digest, m.source_id, m.rule_id, m.kind) + \
        (() if m.format == sigmamatch.FORMAT else (m.format,))
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()


def _match_from_row(row: Iterable,
                    titles: ruletitles.TitlePolicy = ruletitles.SHOWN) -> Optional[dict]:
    """A stored row as a match dict, or None when it does not validate. A match of a source
    whose titles are hidden has its rule id as the title (a row stored before the switch)."""
    values = dict(zip(_COLUMNS, row))
    try:
        techniques = json.loads(values["techniques"])
        phases = json.loads(values.get("phases") or "[]")
        if not isinstance(techniques, list) or not isinstance(phases, list):
            return None
        m = sigmamatch.RuleMatch(**{**values, "techniques": tuple(techniques),
                                    "phases": tuple(phases)})
    except (ValueError, TypeError, KeyError, RecursionError):
        return None
    return ruletitles.hide_match(m, titles).as_dict()


STORE_SIDE_FILES = ("-journal", "-wal", "-shm")


def _check_store_entries(path: Path, *, create: bool) -> None:
    """Open the store's directory once and check its entries there: the store and its
    journal, WAL and shared-memory files must not be links (``OSError`` if one is). With
    ``create`` the store is created, mode 0600, without following a link. The directory is
    then checked to be the one the path still names, so SQLite opens the files checked.
    The state directory must be writable only by the agents user: between this check and
    SQLite's open, only that user can change the entries."""
    dir_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        for name in (path.name, *(path.name + s for s in STORE_SIDE_FILES)):
            try:
                st = os.lstat(name, dir_fd=dir_fd)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(st.st_mode):
                raise OSError(f"{name} is a link")
            if name == path.name and not stat.S_ISREG(st.st_mode):
                raise OSError(f"{name} is not a file")
        if create:
            fd = os.open(path.name, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
                         0o600, dir_fd=dir_fd)
            os.close(fd)
        here, there = os.fstat(dir_fd), os.stat(path.parent)
        if (here.st_dev, here.st_ino) != (there.st_dev, there.st_ino):
            raise OSError("the state directory changed while the store was opened")
    finally:
        os.close(dir_fd)


class MatchStore:
    """The SQLite store at ``<state dir>/rulematches.sqlite`` (mode 0600). A link at the path
    is refused."""

    def __init__(self, path, max_rows: int = DEFAULT_MAX_STORED,
                 titles: ruletitles.TitlePolicy = ruletitles.SHOWN) -> None:
        self.path = Path(path)
        self.max_rows = max_rows
        # Sources whose titles are hidden are stored with the rule id as the title.
        self.titles = titles

    @contextlib.contextmanager
    def _open(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        _check_store_entries(self.path, create=True)
        con = sqlite3.connect(str(self.path), timeout=BUSY_TIMEOUT, isolation_level=None)
        try:
            con.executescript(_SCHEMA)
            columns = {r[1] for r in con.execute("PRAGMA table_info(matches)")}
            if "sha256" not in columns:
                con.execute("ALTER TABLE matches ADD COLUMN sha256 TEXT NOT NULL DEFAULT ''")
            if "seq" not in columns:
                con.execute("ALTER TABLE matches ADD COLUMN seq INTEGER")
            if "phases" not in columns:
                con.execute("ALTER TABLE matches ADD COLUMN phases TEXT NOT NULL DEFAULT '[]'")
            if "count" not in columns:
                con.execute("ALTER TABLE matches ADD COLUMN count INTEGER NOT NULL DEFAULT 1")
            if "last_ts" not in columns:
                con.execute("ALTER TABLE matches ADD COLUMN last_ts REAL")
            con.executescript(_SCHEMA_AFTER)
            con.execute(_SEQ_INDEX)
            con.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            yield con
        finally:
            con.close()

    def _insert(self, con, rows: list[tuple[str, sigmamatch.RuleMatch]], now: float,
                seq: Optional[int] = None) -> None:
        """Insert rows; with ``seq`` (the insertion counter before them) each gets the next
        number, the order the match loop reads in. A captured file's rows get none. A match
        of a source whose titles are hidden is stored with its rule id as the title."""
        rows = [(key, ruletitles.hide_match(m, self.titles)) for key, m in rows]
        con.executemany(
            "INSERT OR IGNORE INTO matches (key, source_id, rule_id, title, author, "
            "level, techniques, format, kind, time, ts, protocol, session, src_ip, "
            "src_net, added, sha256, seq, phases, count) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "
            "?, ?, ?, ?, ?, ?, ?, ?)",
            [(key, m.source_id, m.rule_id, m.title, m.author, m.level,
              json.dumps(list(m.techniques)), m.format, m.kind, m.time,
              _ts(m.time, now), m.protocol, m.session, m.src_ip,
              source_network(m.src_ip), now, m.sha256,
              None if seq is None else seq + i + 1, json.dumps(list(m.phases)),
              m.count)
             for i, (key, m) in enumerate(rows)])

    def add(self, rows: list[tuple[str, sigmamatch.RuleMatch]], now: float) -> int:
        """Insert the rows not stored yet; returns how many were new."""
        if not rows:
            return 0
        with self._open() as con:
            con.execute("BEGIN IMMEDIATE")
            try:
                found = con.execute("SELECT value FROM meta WHERE name = 'seq'").fetchone()
                seq = int(found[0]) if found else 0
                before = con.total_changes
                self._insert(con, rows, now, seq)
                added = con.total_changes - before
                con.execute("INSERT OR REPLACE INTO meta (name, value) VALUES ('seq', ?)",
                            (seq + len(rows),))
                con.execute("COMMIT")
            except BaseException:
                con.execute("ROLLBACK")
                raise
        return added

    def add_alerts(self, alerts: list[tuple[str, str, sigmamatch.RuleMatch]], now: float,
                   seen_cutoff: float) -> tuple[int, int]:
        """Store Suricata alerts (``agents.suricata``): each is (alert id, row key, match).
        An alert whose id is already in ``suricata_seen`` is not counted again, so a line
        read twice (after a stop before the EVE cursor was saved) counts once. A new row
        gets the next insertion number, as ``add`` gives; a repeat of a stored row adds to
        its ``count`` and keeps its number, so the match loop sees one match, and moves the
        row's ``last_ts`` to the latest alert counted, so the row covers the span of its
        alerts. Ids of alerts older than ``seen_cutoff`` go. Returns (rows added, alerts
        counted)."""
        if not alerts:
            return 0, 0
        with self._open() as con:
            con.execute("BEGIN IMMEDIATE")
            try:
                fresh: dict[str, list] = {}
                for alert_id, key, m in alerts:
                    cur = con.execute("INSERT OR IGNORE INTO suricata_seen (id, ts) "
                                      "VALUES (?, ?)", (alert_id, _ts(m.time, now)))
                    if cur.rowcount != 1:
                        continue
                    at = _ts(m.time, now)
                    if key in fresh:
                        fresh[key][1] += 1
                        fresh[key][2] = max(fresh[key][2], at)
                    else:
                        fresh[key] = [m, 1, at]
                found = con.execute("SELECT value FROM meta WHERE name = 'seq'").fetchone()
                seq = int(found[0]) if found else 0
                added = 0
                for key, (m, n, last) in fresh.items():
                    cur = con.execute(
                        "UPDATE matches SET count = MIN(count + ?, ?), "
                        "last_ts = MAX(COALESCE(last_ts, ts), ?) WHERE key = ?",
                        (n, sigmamatch.COUNT_MAX, last, key))
                    if cur.rowcount:
                        continue
                    self._insert(con, [(key, dataclasses.replace(m, count=n))], now, seq)
                    con.execute("UPDATE matches SET last_ts = ? WHERE key = ?", (last, key))
                    seq += 1
                    added += 1
                con.execute("INSERT OR REPLACE INTO meta (name, value) VALUES ('seq', ?)",
                            (seq,))
                con.execute("DELETE FROM suricata_seen WHERE ts < ?", (seen_cutoff,))
                con.execute("DELETE FROM suricata_seen WHERE id IN (SELECT id FROM "
                            "suricata_seen ORDER BY ts DESC, id LIMIT -1 OFFSET ?)",
                            (MAX_SEEN_ALERTS,))
                con.execute("COMMIT")
            except BaseException:
                con.execute("ROLLBACK")
                raise
        return added, sum(n for _m, n, _last in fresh.values())

    def add_file_scans(self, scans: list, set_digest: str, now: float, *,
                       partials: Iterable = (), sweep_after=_KEEP) -> int:
        """Record YARA scans of captured files (``yaramatch.FileScan``): each file's earlier
        YARA rows are replaced by this scan's, and the file is marked scanned with the rule
        set ``set_digest``. In the same transaction: the files cut short to try again
        (``yaramatch.Partial``; those of another rule set and those now scanned go), and
        the sweep's position (``None`` clears it). Returns the rows stored."""
        partials = list(partials)
        if not scans and not partials and sweep_after is _KEEP:
            return 0
        stored = 0
        with self._open() as con:
            con.execute("BEGIN IMMEDIATE")
            try:
                for scan in scans:
                    con.execute("DELETE FROM matches WHERE sha256 = ? AND format = ?",
                                (scan.sha256, sigmamatch.YARA_FORMAT))
                    before = con.total_changes
                    self._insert(con, [(row_key(scan.sha256, m), m) for m in scan.matches],
                                 now)
                    stored += con.total_changes - before
                    con.execute("INSERT OR REPLACE INTO yara_scans (sha256, set_digest, "
                                "status, scanned) VALUES (?, ?, ?, ?)",
                                (scan.sha256, set_digest, scan.status, now))
                    con.execute("DELETE FROM yara_partial WHERE sha256 = ?", (scan.sha256,))
                con.execute("DELETE FROM yara_partial WHERE set_digest != ?", (set_digest,))
                con.executemany(
                    "INSERT OR REPLACE INTO yara_partial (sha256, set_digest, tries, sources, "
                    "complete, rules, updated) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    [(p.sha256, set_digest, p.tries, json.dumps(list(p.sources)),
                      int(bool(p.complete)),
                      json.dumps([[h.source_id, h.rule_id, h.title, h.author, h.level,
                                   list(h.techniques)] for h in (
                                      ruletitles.hide_match(r, self.titles) for r in p.rules)]),
                      now)
                     for p in partials])
                con.execute("DELETE FROM yara_partial WHERE sha256 IN (SELECT sha256 FROM "
                            "yara_partial ORDER BY updated DESC, sha256 LIMIT -1 OFFSET ?)",
                            (MAX_PARTIAL_FILES,))
                if sweep_after is not _KEEP:
                    con.execute("DELETE FROM yara_sweep")
                    if sweep_after:
                        con.execute("INSERT INTO yara_sweep (set_digest, after) VALUES (?, ?)",
                                    (set_digest, sweep_after))
                con.execute("COMMIT")
            except BaseException:
                con.execute("ROLLBACK")
                raise
        return stored

    def prune(self, cutoff: float) -> int:
        """Remove rows older than ``cutoff`` (by event time) and the oldest beyond
        ``max_rows``; returns how many went."""
        with self._open() as con:
            con.execute("BEGIN IMMEDIATE")
            try:
                before = con.total_changes
                con.execute("DELETE FROM matches WHERE ts < ?", (cutoff,))
                (count,) = con.execute("SELECT COUNT(*) FROM matches").fetchone()
                if count > self.max_rows:
                    con.execute("DELETE FROM matches WHERE key IN (SELECT key FROM matches "
                                "ORDER BY ts, key LIMIT ?)", (count - self.max_rows,))
                removed = con.total_changes - before
                # A file scanned before the cutoff is scanned again if it is still there.
                con.execute("DELETE FROM yara_scans WHERE scanned < ?", (cutoff,))
                con.execute("DELETE FROM yara_partial WHERE updated < ?", (cutoff,))
                con.execute("COMMIT")
            except BaseException:
                con.execute("ROLLBACK")
                raise
        return removed


class MatchReader:
    """Read-only lookups in the store, for triage and status. A missing or unreadable store
    answers with nothing. Never raises. ``alert_slack_s`` is how far outside a record's
    time span a Suricata alert of its source still belongs to it (``[suricata] slack_s``)."""

    def __init__(self, path, alert_slack_s: float = DEFAULT_ALERT_SLACK,
                 titles: ruletitles.TitlePolicy = ruletitles.SHOWN) -> None:
        self.path = Path(path)
        self.alert_slack_s = alert_slack_s
        self.titles = titles

    def _query(self, sql: str, params) -> list:
        if not self.path.is_file() or self.path.is_symlink():
            return []
        try:
            _check_store_entries(self.path, create=False)
            uri ="file:" + urllib.parse.quote(str(self.path.resolve())) + "?mode=ro"
            con = sqlite3.connect(uri, uri=True, timeout=BUSY_TIMEOUT)
        except Exception:  # noqa: BLE001 - an unreadable store answers with nothing
            return []
        try:
            return con.execute(sql, params).fetchall()
        except Exception:  # noqa: BLE001
            return []
        finally:
            con.close()

    def for_item(self, sessions: Iterable[str], *, src_ip: str = "", protocol: str = "",
                 start: Optional[datetime.datetime] = None,
                 end: Optional[datetime.datetime] = None) -> list[dict]:
        """The stored matches of a session or campaign, oldest first: those of the
        connection ids given, and with ``src_ip`` also those of that address (or IPv6 /64)
        on ``protocol`` between ``start`` and ``end``."""
        cols = ", ".join(_COLUMNS)
        rows: list = []
        ids = [s for s in sessions if isinstance(s, str) and s][:MAX_LOOKUP_ROWS]
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            rows += self._query(
                f"SELECT {cols}, key, ts FROM matches WHERE session IN "  # noqa: S608 - placeholders only
                f"({', '.join('?' * len(chunk))}) ORDER BY ts LIMIT ?",
                [*chunk, MAX_LOOKUP_ROWS])
        if src_ip and protocol and start is not None and end is not None:
            try:
                net = ipaddress.ip_network(src_ip, strict=False)
            except ValueError:
                net = None
            if net is not None:
                # A campaign's IPv6 /64 by the stored network column; any other network by
                # protocol and window only. Every row is checked exactly below.
                if net.num_addresses == 1:
                    where, params = "src_ip = ?", (str(net.network_address),)
                elif net.version == 6 and net.prefixlen == 64:
                    where, params = "src_net = ?", (str(net),)
                else:
                    where, params = "1 = 1", ()
                found = self._query(
                    f"SELECT {cols}, key, ts FROM matches WHERE {where} AND protocol = ? "  # noqa: S608 - placeholders only
                    "AND ts >= ? AND ts < ? ORDER BY ts LIMIT ?",
                    (*params, protocol, start.timestamp(), end.timestamp(), MAX_LOOKUP_ROWS))
                for row in found:
                    try:
                        inside = ipaddress.ip_address(row[_COLUMNS.index("src_ip")]) in net
                    except ValueError:
                        inside = False
                    if inside:
                        rows.append(row)
        seen: set = set()
        out = []
        for row in sorted(rows, key=lambda r: (r[-1], r[-2])):
            if row[-2] in seen:
                continue
            seen.add(row[-2])
            m = _match_from_row(row[:len(_COLUMNS)], self.titles)
            if m is not None:
                out.append(m)
        return out

    def alerts_for(self, src_ip: str, protocol: str, start: Optional[datetime.datetime],
                   end: Optional[datetime.datetime]) -> list[dict]:
        """The stored Suricata alerts of a record, oldest first: those of its source address
        (an IPv6 campaign's /64) whose alerts, from the first to the last counted, come
        within ``alert_slack_s`` of the span from ``start`` to ``end``, and that were tied to the record's protocol or to none (an
        alert kept by source address only)."""
        if start is None:
            return []
        end = end if end is not None and end >= start else start
        try:
            net = ipaddress.ip_network(src_ip, strict=False)
        except ValueError:
            return []
        if net.num_addresses == 1:
            where, params = "src_ip = ?", (str(net.network_address),)
        elif net.version == 6 and net.prefixlen == 64:
            where, params = "src_net = ?", (str(net),)
        else:
            return []
        cols = ", ".join(_COLUMNS)
        out = []
        for row in self._query(
                f"SELECT {cols} FROM matches WHERE {where} AND format = ? "  # noqa: S608 - placeholders only
                "AND (protocol = '' OR protocol = ?) AND COALESCE(last_ts, ts) >= ? "
                "AND ts <= ? ORDER BY ts, key LIMIT ?",
                (*params, sigmamatch.SURICATA_FORMAT, protocol,
                 start.timestamp() - self.alert_slack_s, end.timestamp() + self.alert_slack_s,
                 MAX_LOOKUP_ROWS)):
            m = _match_from_row(row, self.titles)
            if m is not None:
                out.append(m)
        return out

    def last_seq(self) -> int:
        """The insertion counter's current value (0 for a new or missing store)."""
        rows = self._query("SELECT value FROM meta WHERE name = 'seq'", ())
        return int(rows[0][0]) if rows and isinstance(rows[0][0], int) else 0

    def after_seq(self, seq: int, limit: int) -> list[dict]:
        """Matches stored after insertion number ``seq``, in the order they were stored, at
        most ``limit``: each a match dict with its row ``key`` and ``seq``, for the match
        loop's checkpoint. A row that does not validate comes back as kind ``invalid``."""
        cols = ", ".join(_COLUMNS)
        out = []
        for row in self._query(
                f"SELECT {cols}, key, seq FROM matches WHERE seq > ? "  # noqa: S608 - placeholders only
                "ORDER BY seq LIMIT ?", (seq, limit)):
            if not isinstance(row[-1], int) or not isinstance(row[-2], str):
                continue
            m = _match_from_row(row[:len(_COLUMNS)], self.titles)
            out.append({**m, "key": row[-2], "seq": row[-1]} if m is not None
                       else {"key": row[-2], "seq": row[-1], "kind": "invalid"})
        return out

    def for_files(self, shas: Iterable[str]) -> dict[str, list[dict]]:
        """The stored YARA matches of each captured file named, by its SHA-256, oldest
        first."""
        ids = list(dict.fromkeys(s for s in shas if isinstance(s, str)
                                 and sigmamatch.SHA256_RE.fullmatch(s)))[:MAX_LOOKUP_ROWS]
        cols = ", ".join(_COLUMNS)
        out: dict[str, list[dict]] = {}
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            for row in self._query(
                    f"SELECT {cols} FROM matches WHERE format = ? AND sha256 IN "  # noqa: S608 - placeholders only
                    f"({', '.join('?' * len(chunk))}) ORDER BY ts, key LIMIT ?",
                    [sigmamatch.YARA_FORMAT, *chunk, MAX_LOOKUP_ROWS]):
                m = _match_from_row(row, self.titles)
                if m is not None and m.get("sha256") in chunk:
                    out.setdefault(m["sha256"], []).append(m)
        return out

    def scanned(self, shas: Iterable[str], set_digest: str) -> set:
        """The captured files among ``shas`` already scanned with the YARA rule set
        ``set_digest``."""
        ids = [s for s in shas if isinstance(s, str) and sigmamatch.SHA256_RE.fullmatch(s)]
        out: set = set()
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            out.update(r[0] for r in self._query(
                f"SELECT sha256 FROM yara_scans WHERE set_digest = ? AND sha256 IN "  # noqa: S608 - placeholders only
                f"({', '.join('?' * len(chunk))})", [set_digest, *chunk]))
        return out

    def partial(self, sha256: str, set_digest: str) -> Optional["yaramatch.Partial"]:
        """The captured file ``sha256`` as the file budget left it with the rule set
        ``set_digest``, or None (none kept, or it does not validate: the file starts
        over)."""
        rows = self._query("SELECT tries, sources, complete, rules FROM yara_partial WHERE "
                           "sha256 = ? AND set_digest = ?", (sha256, set_digest))
        if not rows:
            return None
        tries, sources, complete, found = rows[0]
        try:
            sources, found = json.loads(sources), json.loads(found)
            if not (isinstance(tries, int) and 0 <= tries <= 1_000
                    and isinstance(sources, list) and len(sources) <= 1_000
                    and all(isinstance(s, str) and _SOURCE_ID_RE.fullmatch(s) for s in sources)
                    and isinstance(found, list) and len(found) <= yaramatch.MATCHES_PER_FILE_MAX):
                return None
            metas = []
            for r in found:
                if not (isinstance(r, list) and len(r) == 6 and all(isinstance(v, str)
                                                                    for v in r[:5])
                        and isinstance(r[5], list) and all(isinstance(t, str) for t in r[5])):
                    return None
                metas.append(sigmamatch.RuleMeta(*r[:5], tuple(r[5])))
        except (ValueError, TypeError, RecursionError):
            return None
        return yaramatch.Partial(sha256, tries, sources, bool(complete), metas)

    def sweep_after(self, set_digest: str) -> Optional[str]:
        """The sweep's saved position for the rule set ``set_digest`` (a sidecar name), or
        None: start from the beginning."""
        rows = self._query("SELECT after FROM yara_sweep WHERE set_digest = ?", (set_digest,))
        after = rows[0][0] if rows else None
        return after if isinstance(after, str) and len(after) <= 64 else None

    def files_scanned_since(self, cutoff: float) -> dict[str, int]:
        """Captured files scanned at or after ``cutoff``, by how the scan ended."""
        return {st: n for st, n in self._query(
            "SELECT status, COUNT(*) FROM yara_scans WHERE scanned >= ? GROUP BY status",
            (cutoff,)) if isinstance(st, str) and isinstance(n, int)}

    def counts_since(self, cutoff: float) -> dict[str, int]:
        """Matches per source with an event time at or after ``cutoff``."""
        return {sid: n for sid, n in self._query(
            "SELECT source_id, COUNT(*) FROM matches WHERE ts >= ? AND kind != 'incomplete' "
            "GROUP BY source_id", (cutoff,)) if isinstance(sid, str)}

    def incomplete_since(self, cutoff: float) -> int:
        """Events whose matching did not finish, with an event time at or after ``cutoff``."""
        rows = self._query("SELECT COUNT(*) FROM matches WHERE ts >= ? AND kind = "
                           "'incomplete'", (cutoff,))
        return int(rows[0][0]) if rows and isinstance(rows[0][0], int) else 0


# ---- correlation state ---------------------------------------------------------------------

def correlation_path(state_dir) -> Path:
    return Path(state_dir) / CORRELATION_FILE


def load_correlation_state(path, rules: "sigmamatch.SigmaRules") -> "sigmamatch.CorrelationState":
    """The saved correlation state, for the correlation rules loaded now. A missing file
    starts empty; a link, an oversized, unreadable or malformed file starts empty and says
    so in ``note``. Never raises."""
    path = Path(path)
    active = rules.active_correlations()
    if not path.exists() and not path.is_symlink():
        return sigmamatch.CorrelationState(rules.limits, active)
    raw, note = _read_private_json(path, MAX_CORRELATION_FILE)
    state = sigmamatch.CorrelationState.from_dict(raw, rules.limits, active)
    if note:
        state.note = note
    if state.note:
        log.warning("rules: %s", state.note)
    return state


class _StateRefused(Exception):
    pass


def _read_private_json(path: Path, cap: int) -> tuple[object, str]:
    """A state file read back: (its JSON, "") or (None, why it was not used). A missing file
    is (None, ""). A link is not followed. Never raises."""
    if not path.exists() and not path.is_symlink():
        return None, ""
    try:
        if path.is_symlink():
            raise _StateRefused("is a link")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as f:
            if os.fstat(f.fileno()).st_size > cap:
                raise _StateRefused("is too large")
            data = f.read(cap + 1)
        if len(data) > cap:
            raise _StateRefused("is too large")
        return json.loads(data.decode("utf-8")), ""
    except _StateRefused as exc:
        return None, f"{path.name} {exc}; starting empty"
    except (OSError, ValueError, RecursionError):
        return None, f"{path.name} cannot be read; starting empty"


def _write_private(path: Path, data: bytes) -> None:
    """Write a state file atomically, mode 0600. A link at the path is refused
    (``OSError``)."""
    if path.is_symlink():
        raise OSError(f"{path.name} is a link")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with contextlib.suppress(FileNotFoundError):
        os.unlink(tmp)                                 # left by a run that stopped
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def save_correlation_state(path, state: "sigmamatch.CorrelationState") -> None:
    """Write the state atomically, mode 0600. A link at the path is refused (``OSError``)."""
    path = Path(path)
    payload = state.to_dict()
    data = json.dumps(payload, separators=(",", ":")).encode()
    # Within the read cap, whatever the bounds: the addresses seen longest ago go first.
    while len(data) > MAX_CORRELATION_FILE and payload["sources"]:
        names = list(payload["sources"])
        drop = max(1, len(names) // 10)
        for name in names[:drop]:
            del payload["sources"][name]
        state.stats["sources_trimmed"] += drop
        data = json.dumps(payload, separators=(",", ":")).encode()
    _write_private(path, data)


# ---- events whose matching was cut short ---------------------------------------------------

PENDING_VERSION = 1
_DIGEST_RE = re.compile(r"[0-9a-f]{64}")


def pending_path(state_dir) -> Path:
    return Path(state_dir) / PENDING_FILE


def _pending_entry(offset: int, digest: str, data: dict) -> dict:
    """What the queue keeps of an event cut short: where its line is, the line's digest, and
    the fields an ``incomplete`` match records (time, protocol, connection, address)."""
    return {"o": offset, "d": digest, "t": data.get("time", ""), "p": data.get("protocol", ""),
            "s": data.get("session", ""), "a": data.get("src_ip", "")}


def _entry_data(entry: dict) -> dict:
    return {"time": entry["t"], "protocol": entry["p"], "session": entry["s"],
            "src_ip": entry["a"]}


def load_pending(path, cap: int) -> tuple[list[dict], str]:
    """The queue of events to finish, oldest first, at most ``cap``; and a note when the
    file was not used. Never raises."""
    raw, note = _read_private_json(Path(path), MAX_PENDING_FILE)
    if raw is None:
        return [], note
    out = []
    try:
        if not isinstance(raw, dict) or raw.get("version") != PENDING_VERSION or \
                not isinstance(raw.get("events"), list):
            raise ValueError
        for e in raw["events"]:
            if not (isinstance(e, dict) and set(e) == {"o", "d", "t", "p", "s", "a"}
                    and isinstance(e["o"], int) and not isinstance(e["o"], bool)
                    and e["o"] >= 0 and isinstance(e["d"], str) and _DIGEST_RE.fullmatch(e["d"])
                    and all(isinstance(e[k], str) for k in "tpsa")
                    and sigmamatch.incomplete_match(_entry_data(e)) is not None):
                raise ValueError
            out.append(e)
    except (ValueError, TypeError, KeyError):
        return [], f"{PENDING_FILE} is malformed; starting empty"
    return out[-cap:], ""


def save_pending(path, entries: list[dict]) -> None:
    _write_private(Path(path), json.dumps({"version": PENDING_VERSION, "events": entries},
                                          separators=(",", ":")).encode())


# ---- what the last run's YARA scanning left undone -----------------------------------------

YARA_RUN_COUNTS = ("texts_skipped", "texts_incomplete", "left_for_later", "out_of_retries",
                   "waiting_for_file")
YARA_RUN_FLAGS = ("text_budget_spent", "file_budget_spent")
_SOURCE_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def _yara_run_note(yara: dict, now: datetime.datetime) -> dict:
    """What ``rules status`` shows of the last run's YARA scanning: when, what was not
    scanned and why, and the sources set aside. Counts and source ids only."""
    return {"at": now.isoformat(timespec="seconds"),
            **{k: int(yara.get(k, 0)) for k in YARA_RUN_COUNTS},
            **{k: bool(yara.get(k)) for k in YARA_RUN_FLAGS},
            "sources_set_aside": [s for s in yara.get("sources_set_aside", [])
                                  if isinstance(s, str) and _SOURCE_ID_RE.fullmatch(s)][:100]}


def load_yara_run(state_dir) -> Optional[dict]:
    """The last run's ``_yara_run_note``, or None when there is none or it is malformed.
    Never raises."""
    raw, _note = _read_private_json(Path(state_dir) / YARA_RUN_FILE, 64 * 1024)
    if not isinstance(raw, dict) or not isinstance(raw.get("at"), str) or len(raw["at"]) > 40:
        return None
    aside = raw.get("sources_set_aside")
    try:
        return {"at": raw["at"],
                **{k: max(0, int(raw.get(k, 0))) for k in YARA_RUN_COUNTS},
                **{k: raw.get(k) is True for k in YARA_RUN_FLAGS},
                "sources_set_aside": [s for s in (aside if isinstance(aside, list) else [])
                                      if isinstance(s, str) and _SOURCE_ID_RE.fullmatch(s)][:100]}
    except (TypeError, ValueError, OverflowError):
        return None


def _record_at(log_path, offset: int) -> Optional[dict]:
    """The log record whose line starts at ``offset``, or None."""
    for line_start, _end, rec in iter_records(log_path, offset):
        return rec if line_start == offset and isinstance(rec, dict) else None
    return None


# ---- the stage -----------------------------------------------------------------------------

def _line_digest(rec: dict) -> str:
    return hashlib.sha256(json.dumps(rec, sort_keys=True, default=str,
                                     ensure_ascii=True).encode()).hexdigest()


def _log_end(log_path) -> Optional[int]:
    sample = Cursor.sample(log_path)
    return sample.end if sample is not None else None


def _quarantine_name(rec) -> str:
    """The stored file's name an upload line gives (``data.quarantine_name``), or ""."""
    data = rec.get("data") if isinstance(rec, dict) else None
    name = data.get("quarantine_name") if isinstance(data, dict) else None
    return name if isinstance(name, str) and len(name) <= 64 else ""


def _file_stage(settings: RulesSettings, state_dir: Path, yara_rules,
                now: datetime.datetime) -> Optional["yaramatch.FileStage"]:
    """The YARA scans of one call (captured files, and event text), or None with no YARA
    rule loaded, or with no quarantine and event text off."""
    if settings.quarantine_dir is None and not settings.yara.scan_events:
        return None
    if yara_rules is None:
        yara_rules = yaramatch.load(settings.feeds, settings.yara, now=now)
    if not yara_rules.rule_count:
        return None
    return yaramatch.FileStage(yara_rules, settings.quarantine_dir,
                               MatchReader(store_path(state_dir), titles=settings.titles()),
                               limits=settings.yara,
                               now=now, known=settings.known)


def stix_state_path(state_dir) -> Path:
    return Path(state_dir) / STIX_STATE_FILE


def load_stix_state(path, rules: "stixmatch.StixRules") -> "stixmatch.StixState":
    """The saved state of the STIX patterns over several events, for the indicators loaded
    now; as ``load_correlation_state``. Never raises."""
    path = Path(path)
    raw, note = _read_private_json(path, MAX_CORRELATION_FILE)
    state = stixmatch.StixState.from_dict(raw, rules.limits, rules.active_keys())
    if note:
        state.note = note
    if state.note:
        log.warning("rules: %s", state.note)
    return state


def save_stix_state(path, state: "stixmatch.StixState") -> None:
    """Write the state atomically, mode 0600, within the read cap (the addresses seen
    longest ago go first). A link at the path is refused (``OSError``)."""
    payload = state.to_dict()
    data = json.dumps(payload, separators=(",", ":")).encode()
    while len(data) > MAX_CORRELATION_FILE and payload["sources"]:
        names = list(payload["sources"])
        for name in names[:max(1, len(names) // 10)]:
            del payload["sources"][name]
        data = json.dumps(payload, separators=(",", ":")).encode()
    _write_private(Path(path), data)


STIX_RUN_COUNTS = ("events", "events_skipped", "events_cut_short")


def _stix_run_note(stix: dict, now: datetime.datetime) -> dict:
    """What ``rules status`` shows of the last run's STIX evaluation. Counts only."""
    return {"at": now.isoformat(timespec="seconds"),
            **{k: int(stix.get(k, 0)) for k in STIX_RUN_COUNTS},
            "budget_spent": bool(stix.get("budget_spent"))}


def load_stix_run(state_dir) -> Optional[dict]:
    """The last run's ``_stix_run_note``, or None. Never raises."""
    raw, _note = _read_private_json(Path(state_dir) / STIX_RUN_FILE, 64 * 1024)
    if not isinstance(raw, dict) or not isinstance(raw.get("at"), str) or len(raw["at"]) > 40:
        return None
    try:
        return {"at": raw["at"], **{k: max(0, int(raw.get(k, 0))) for k in STIX_RUN_COUNTS},
                "budget_spent": raw.get("budget_spent") is True}
    except (TypeError, ValueError, OverflowError):
        return None


def _alert_reader(settings: RulesSettings, state_dir: Path, now: datetime.datetime):
    """This call's Suricata EVE reader (``agents.suricata.Reader``), or None while
    ``[suricata] enabled`` is off."""
    if settings.suricata is None or not getattr(settings.suricata, "enabled", False):
        return None
    from agents import suricata

    return suricata.Reader(settings.suricata, state_dir, now, known=settings.known)


def run(settings: RulesSettings, state_dir, log_path, *, rules=None, dry_run: bool = False,
        now: Optional[datetime.datetime] = None, yara_rules=None, stix_rules=None,
        clock=time.monotonic) -> dict:
    """Match the log lines past the cursor; see the module docstring. ``rules`` is a loaded
    ``sigmamatch.SigmaRules``, ``yara_rules`` a loaded ``yaramatch.YaraRules`` and
    ``stix_rules`` a loaded ``stixmatch.StixRules`` (each loaded from the rule sources when
    None). ``clock`` times the STIX budget. A store failure is returned as an error and
    leaves the cursor where it was."""
    if not settings.enabled:
        return {"status": "disabled"}
    from agents import normevent
    from agents.runtime import event_log_state

    state_dir = Path(state_dir)
    now = now or datetime.datetime.now(UTC)
    known = settings.known
    if rules is None:
        rules = sigmamatch.load(settings.feeds, settings.limits, now=now)
    files = _file_stage(settings, state_dir, yara_rules, now)
    stix = stix_rules if stix_rules is not None else \
        stixmatch.load(settings.feeds, settings.stix, now=now)
    alerts = _alert_reader(settings, state_dir, now)
    summary: dict = {"rules": rules.rule_count, "correlations": rules.correlation_count,
                     "lines": 0, "events": 0, "matches": 0, "correlation_matches": 0,
                     "stored": 0, "malformed": 0, "more_pending": False}
    log_state, log_error = event_log_state(log_path)
    if log_state == "missing":
        summary["status"] = "no_log"
        return summary
    if log_error:
        return {"error": log_error}
    stix_run = None
    # Simple indicators go to the feed store first; what it answers for is not evaluated
    # here. A source left with none (all revoked, say), or no longer loaded, has its row
    # removed. A dry run writes nothing and evaluates them all.
    if not dry_run:
        summary["stix_feed_store"] = stixmatch.sync_feed_store(stix, settings.feeds,
                                                              state_dir, now)
    if stix.indicator_count:
        stix_state = load_stix_state(stix_state_path(state_dir), stix) \
            if stix.has_temporal else None
        if stix_state is not None and stix_state.note:
            summary["stix_state_note"] = stix_state.note
        stix_run = stixmatch.StixRun(stix, stix_state, clock=clock)
    summary["stix_indicators"] = stix.rule_count
    corr_state = None
    if rules.has_correlations:
        corr_state = load_correlation_state(correlation_path(state_dir), rules)
        if corr_state.note:
            summary["correlation_note"] = corr_state.note
    cursor = Cursor(state_dir / CURSOR_FILE)
    before = Cursor.sample(log_path)
    start = cursor.start_offset(log_path)
    if not cursor.path.exists():
        # The first call: start where triage stands. Lines before it belong only to records
        # already written, which no match read now would reach; triage waits for the rest.
        start = Cursor(state_dir / TRIAGE_CURSOR_FILE).start_offset(log_path)
        summary["started_at_triage"] = start
    summary["start_offset"] = start
    end = start
    rows: list[tuple[str, sigmamatch.RuleMatch]] = []
    began = time.monotonic()
    deadline = began + settings.max_run_seconds
    summary.update({"retried": 0, "incomplete": 0, "queued": 0, "time_bound": False})

    def incomplete(entry: dict) -> None:
        m = sigmamatch.incomplete_match(_entry_data(entry))
        if m is not None:
            rows.append((row_key(entry["d"], m), m))
            summary["incomplete"] += 1

    # Events cut short at an earlier call, finished first with a larger budget; one cut
    # short again, or whose line is gone, is stored as an incomplete match.
    pending, note = load_pending(pending_path(state_dir), settings.max_pending)
    if note:
        summary["pending_note"] = note
        log.warning("rules: %s", note)
    waiting: list[dict] = []
    for i, entry in enumerate(pending):
        if time.monotonic() > deadline:
            waiting = pending[i:]
            summary["time_bound"] = True
            break
        # An event queued before its source was named known is dropped: no retry and no
        # incomplete match.
        if known and known.holds(entry["a"]):
            summary["known_lines"] = summary.get("known_lines", 0) + 1
            continue
        rec = _record_at(log_path, entry["o"])
        if rec is not None and _line_digest(rec) == entry["d"] and rules.rule_count:
            found, complete = rules.match_detail(
                normevent.normalize(rec), corr_state, entry["d"][:STATE_LINE_DIGEST],
                time_ms=settings.limits.retry_time_ms)
            rows.extend((row_key(entry["d"], m), m) for m in found)
            summary["retried"] += 1
            if complete:
                continue
        incomplete(entry)
    for line_start, line_end, rec in iter_records(log_path, start):
        # The byte bound never stops the first line, so one long line cannot stall the stage.
        if summary["lines"] >= settings.max_lines_per_run or \
                (summary["lines"] and line_end - start > settings.max_bytes_per_run):
            summary["more_pending"] = True
            break
        # The time bound stops before a line; the cursor is saved after the last one done.
        if summary["lines"] and time.monotonic() > deadline:
            summary["more_pending"] = summary["time_bound"] = True
            break
        # A known source's line is read past: no match, no file scan, no correlation or
        # alert-linking state.
        if known and rec and known.holds(rec.get("src_ip")):
            summary["lines"] += 1
            summary["known_lines"] = summary.get("known_lines", 0) + 1
            end = line_end
            continue
        # A captured file the line names is scanned before the line counts as done; with no
        # room left this run, or its scan cut short by the file budget, the line waits, and
        # so does a recent line whose file is not in the quarantine yet. A first line waits
        # too: a file cut short is tried again at most yara_file_retries times, each with
        # the sources not run on it yet, and a missing file at most yara_file_wait_s.
        if files is not None and rec:
            ready = files.for_event(normevent.normalize(rec), _quarantine_name(rec))
            if ready in (yaramatch.WAIT, yaramatch.NO_ROOM):
                summary["more_pending"] = True
                break
        summary["lines"] += 1
        end = line_end
        if rec is None:
            summary["malformed"] += 1
            continue
        if alerts is not None and rec:
            alerts.observe(normevent.normalize(rec))
        if not rec or not (rules.rule_count or files is not None or stix_run is not None):
            continue
        # The line's digest names its rows, lets the correlation state count a line read
        # again (after a stop before the cursor was saved) only once, and finds the line
        # again if its matching is cut short.
        digest = _line_digest(rec)
        event = normevent.normalize(rec)
        if files is not None:
            rows.extend((row_key(digest, m), m) for m in files.for_text(event))
        if stix_run is not None:
            rows.extend((row_key(digest, m), m)
                        for m in stix_run.match(event, digest[:STATE_LINE_DIGEST]))
        if not rules.rule_count:
            continue
        found, complete = rules.match_detail(event, corr_state, digest[:STATE_LINE_DIGEST])
        summary["events"] += 1
        rows.extend((row_key(digest, m), m) for m in found)
        if not complete and all(e["d"] != digest for e in waiting):
            waiting.append(_pending_entry(line_start, digest, sigmamatch.event_data(event)))
            summary["queued"] += 1
            while len(waiting) > settings.max_pending:
                incomplete(waiting.pop(0))      # the queue is full: never silent
    if files is not None:
        files.sweep(deadline)
        summary["yara"] = files.summary()
    if stix_run is not None:
        summary["stix"] = stix_run.summary()
        if stix_run.state is not None:
            summary["stix"]["state"] = {
                "sources": len(stix_run.state.sources),
                **{k: stix_run.state.stats.get(k, 0)
                   for k in ("sources_evicted", "events_evicted", "repeated")}}
    if alerts is not None:
        # Suricata alerts, after the lines above told the reader what the sensor saw.
        alerts.read()
        summary["suricata"] = alerts.summary()
        summary["more_pending"] = summary["more_pending"] or alerts.more
    summary["pending"] = len(waiting)
    summary["matches"] = len(rows)
    summary["correlation_matches"] = sum(m.kind == "correlation" for _, m in rows)
    summary["seconds"] = round(time.monotonic() - began, 3)
    summary["events_cut_short"] = rules.stats.get("events_cut_short", 0)
    if corr_state is not None:
        summary["correlation_state"] = {
            "sources": len(corr_state.sources),
            **{k: corr_state.stats.get(k, 0) for k in ("sources_evicted", "events_evicted",
                                                         "repeated")}}
    if dry_run:
        summary["dry_run"] = True
        return summary
    store = MatchStore(store_path(state_dir), settings.max_stored, titles=settings.titles())
    stamp = now.timestamp()
    # Store, then correlation state, then cursor: a stop between them reads the lines again,
    # and the store and the state each count a line read again once.
    try:
        summary["stored"] = store.add(rows, stamp)
        # [agents] record_retention_days = 0 keeps records, and so the matches too.
        cutoff = stamp - settings.retention_days * 86400 if settings.retention_days > 0 \
            else float("-inf")
        summary["pruned"] = store.prune(cutoff)
        if files is not None:
            summary["yara"]["stored"] = store.add_file_scans(
                files.scans, files.rules.set_digest, stamp,
                partials=files.partials.values(),
                sweep_after=files.sweep_next if files.sweep_next != files.sweep_after
                else _KEEP)
    except (OSError, sqlite3.Error) as exc:
        summary["error"] = f"rule match store not written ({type(exc).__name__})"
        log.error("rules: %s; the cursor stays where it was", summary["error"])
        return summary
    if alerts is not None:
        # Its own store transaction, state and cursor: a failure here leaves the EVE cursor
        # where it was and never holds back the rest of the stage.
        try:
            alerts.commit(store, stamp)
            summary["suricata"] = alerts.summary()
        except (OSError, sqlite3.Error) as exc:
            summary["suricata"]["error"] = f"alerts not stored ({type(exc).__name__})"
            log.error("rules: suricata alerts not stored (%s); the EVE cursor stays where "
                      "it was", type(exc).__name__)
    if files is not None:
        try:
            _write_private(Path(state_dir) / YARA_RUN_FILE, json.dumps(
                _yara_run_note(summary["yara"], now), separators=(",", ":")).encode())
        except OSError as exc:      # only what status shows: the run goes on
            log.warning("rules: %s not written (%s)", YARA_RUN_FILE, type(exc).__name__)
    if stix_run is not None:
        try:
            _write_private(Path(state_dir) / STIX_RUN_FILE, json.dumps(
                _stix_run_note(summary["stix"], now), separators=(",", ":")).encode())
        except OSError as exc:      # only what status shows: the run goes on
            log.warning("rules: %s not written (%s)", STIX_RUN_FILE, type(exc).__name__)
    if corr_state is not None:
        try:
            save_correlation_state(correlation_path(state_dir), corr_state)
            summary["correlation_state"]["sources_trimmed"] = \
                corr_state.stats.get("sources_trimmed", 0)
        except OSError as exc:
            summary["error"] = f"correlation state not written ({type(exc).__name__})"
            log.error("rules: %s; the cursor stays where it was", summary["error"])
            return summary
    if stix_run is not None and stix_run.state is not None:
        try:
            save_stix_state(stix_state_path(state_dir), stix_run.state)
        except OSError as exc:
            summary["error"] = f"STIX pattern state not written ({type(exc).__name__})"
            log.error("rules: %s; the cursor stays where it was", summary["error"])
            return summary
    try:
        if waiting or pending or pending_path(state_dir).exists():
            save_pending(pending_path(state_dir), waiting)
    except OSError as exc:
        summary["error"] = f"pending events not written ({type(exc).__name__})"
        log.error("rules: %s; the cursor stays where it was", summary["error"])
        return summary
    if end > start:
        cursor.set_position(end, log_path, before)
        cursor.save()
    log_end = _log_end(log_path)
    summary["lag_bytes"] = max(0, log_end - cursor.offset) if log_end is not None else None
    return summary


def triage_bound(state_dir, log_path, max_pending: int = DEFAULT_MAX_PENDING) -> int:
    """How far triage may read the log: the offset up to which every line's matches are
    stored. That is the match cursor, when it is a position in this log (else 0: nothing of
    this log is matched yet), and at most the first line still queued for another try.
    Read only; never raises."""
    try:
        bound = Cursor(Path(state_dir) / CURSOR_FILE).start_offset(log_path)
        queued, _note = load_pending(pending_path(state_dir), max_pending)
        return min([bound, *(e["o"] for e in queued)])
    except Exception:  # noqa: BLE001 - an unreadable cursor holds triage at the start
        return 0


# ---- status --------------------------------------------------------------------------------

def _stix_feed_written(state_dir) -> dict:
    """Source id -> when its simple indicators were last written to the feed store
    (``stixmatch.FEED_STATE_FILE``), for status. Never raises."""
    raw, _note = _read_private_json(Path(state_dir) / stixmatch.FEED_STATE_FILE,
                                    stixmatch.MAX_FEED_STATE)
    sources = raw.get("sources") if isinstance(raw, dict) else None
    return {sid: float(v["at"]) for sid, v in (sources or {}).items()
            if isinstance(sid, str) and isinstance(v, dict)
            and isinstance(v.get("at"), (int, float)) and not isinstance(v.get("at"), bool)}


def status(settings: RulesSettings, state_dir, log_path, *, rules=None,
           now: Optional[datetime.datetime] = None, yara_rules=None,
           stix_rules=None) -> dict:
    """Per source: rules loaded, left out by reason, not applicable, matches in the last
    day; the captured files YARA scanned in the last day; and the cursor's lag behind the
    log. No rule text."""
    now = now or datetime.datetime.now(UTC)
    state_dir = Path(state_dir)
    if rules is None:
        rules = sigmamatch.load(settings.feeds, settings.limits, now=now)
    if yara_rules is None:
        yara_rules = yaramatch.load(settings.feeds, settings.yara, now=now)
    if stix_rules is None:
        stix_rules = stixmatch.load(settings.feeds, settings.stix, now=now)
    stix_rules.route(now.timestamp(), _stix_feed_written(state_dir))
    reader = MatchReader(store_path(state_dir), titles=settings.titles())
    day = reader.counts_since(now.timestamp() - 86400)
    incomplete = reader.incomplete_since(now.timestamp() - 86400)
    pending, _note = load_pending(pending_path(state_dir), settings.max_pending)
    by_id = {s["source_id"]: s for s in rules.source_status()}
    sources = []
    for info in rules.status:
        entry = {"source_id": info["source_id"], "stale": info["stale"],
                 "fetched_at": info["fetched_at"]}
        entry.update({k: v for k, v in by_id.get(info["source_id"], {
            "rules": 0, "correlations": 0, "left_out": {}, "not_applicable": 0}).items()
            if k != "source_id"})
        entry["matches_last_day"] = day.get(info["source_id"], 0)
        sources.append(entry)
    yara_by_id = {s["source_id"]: s for s in yara_rules.source_status()}
    for info in yara_rules.status:
        entry = {"source_id": info["source_id"], "stale": info["stale"],
                 "fetched_at": info["fetched_at"]}
        entry.update({k: v for k, v in yara_by_id.get(info["source_id"], {
            "format": yaramatch.FORMAT, "rules": 0, "files": 0, "left_out": {}}).items()
            if k != "source_id"})
        entry["matches_last_day"] = day.get(info["source_id"], 0)
        sources.append(entry)
    stix_by_id = {s["source_id"]: s for s in stix_rules.source_status()}
    for info in stix_rules.status:
        entry = {"source_id": info["source_id"], "stale": info["stale"],
                 "fetched_at": info["fetched_at"]}
        entry.update({k: v for k, v in stix_by_id.get(info["source_id"], {
            "format": stixmatch.FORMAT, "indicators": 0, "feed_store": 0, "evaluated": 0,
            "not_applicable": 0, "revoked": 0, "expired": 0, "left_out": {}}).items()
            if k != "source_id"})
        entry["matches_last_day"] = day.get(info["source_id"], 0)
        sources.append(entry)
    cursor = Cursor(state_dir / CURSOR_FILE)
    lag = None
    if log_path:
        log_end = _log_end(log_path)
        if log_end is not None:
            lag = max(0, log_end - cursor.start_offset(log_path))
    from agents.matchloop import read_heartbeat

    alerts = None
    if settings.suricata is not None and getattr(settings.suricata, "enabled", False):
        from agents import suricata

        alerts = suricata.status(settings.suricata, state_dir, now,
                                 day.get(suricata.SOURCE_ID, 0))
    return {"enabled": settings.enabled, "suricata": alerts, "feeds_enabled": bool(
        getattr(settings.feeds, "enabled", False)), "sources": sources, "lag_bytes": lag,
        "rules": rules.rule_count, "correlations": rules.correlation_count,
        "incomplete_last_day": incomplete, "pending": len(pending),
        "yara_rules": yara_rules.rule_count,
        "quarantine": settings.quarantine_dir is not None,
        "files_scanned_last_day": reader.files_scanned_since(now.timestamp() - 86400),
        "yara_last_run": load_yara_run(state_dir),
        "stix_indicators": stix_rules.indicator_count,
        "stix_last_run": load_stix_run(state_dir),
        "loop": read_heartbeat(state_dir, now)}


def status_text(out: dict) -> str:
    lines = [f"rules: {'on' if out.get('enabled') else 'off'}"
             + ("" if out.get("feeds_enabled") else " (no rule source is on: [feeds] enabled "
                                                    "is off)"),
             f"rules loaded: {out.get('rules', 0)}"
             f" (and {out.get('correlations', 0)} correlation rules)",
             f"cursor lag: {out.get('lag_bytes') if out.get('lag_bytes') is not None else '-'}"
             " bytes",
             f"matching not finished: {out.get('incomplete_last_day', 0)} events in the last "
             f"day, {out.get('pending', 0)} waiting to be tried again"]
    scanned = Counter(out.get("files_scanned_last_day") or {})
    lines.append(f"YARA rules loaded: {out.get('yara_rules', 0)}; captured files scanned in "
                 f"the last day: {sum(scanned.values())}"
                 + (" (" + ", ".join(f"{k}: {n}" for k, n in sorted(scanned.items())) + ")"
                    if scanned else "")
                 + ("" if out.get("quarantine", True) else "; no quarantine to scan"))
    last = out.get("yara_last_run")
    if last:
        aside = last.get("sources_set_aside") or []
        lines.append(
            f"last YARA run ({last.get('at', '-')}): "
            f"{last.get('texts_skipped', 0)} events not scanned as text"
            + (" (text time budget spent)" if last.get("text_budget_spent") else "")
            + f", {last.get('texts_incomplete', 0)} text scans timed out"
            + f", {last.get('left_for_later', 0)} files left for the next run"
            + (" (file time budget spent)" if last.get("file_budget_spent") else "")
            + (f", {last['out_of_retries']} files recorded incomplete after their retries"
               if last.get("out_of_retries") else "")
            + f", {last.get('waiting_for_file', 0)} lines waiting for their file"
            + (f"; set aside after repeated timeouts: {', '.join(aside)}" if aside else ""))
    stix_last = out.get("stix_last_run")
    lines.append(f"STIX indicators loaded: {out.get('stix_indicators', 0)}"
                 + (f"; last run ({stix_last.get('at', '-')}): {stix_last.get('events', 0)} "
                    f"events evaluated, {stix_last.get('events_skipped', 0)} not evaluated"
                    + (" (STIX time budget spent)" if stix_last.get("budget_spent") else "")
                    + f", {stix_last.get('events_cut_short', 0)} evaluated only in part"
                    if stix_last else ""))
    from agents.matchloop import heartbeat_text

    lines.append(heartbeat_text(out.get("loop")))
    if out.get("suricata"):
        from agents.suricata import status_text as alert_text

        lines.append(alert_text(out["suricata"]) + (
            "" if out.get("enabled") else "; NOT READ: the match stage runs only while "
                                          "[rules] enabled is on"))
    for s in out.get("sources", []):
        left = Counter(s.get("left_out") or {})
        if s.get("format") == stixmatch.FORMAT:
            lines.append(
                f"{s['source_id']} (stix): {s.get('indicators', 0)} indicators loaded, "
                f"{s.get('feed_store', 0)} written to the feed store, "
                f"{s.get('evaluated', 0)} evaluated, "
                f"{s.get('not_applicable', 0)} not applicable, "
                f"{sum(left.values())} left out"
                + (" (" + ", ".join(f"{k}: {n}" for k, n in sorted(left.items())) + ")"
                   if left else "")
                + f", {s.get('expired', 0)} expired, {s.get('revoked', 0)} revoked"
                + f", {s.get('matches_last_day', 0)} matches in the last day"
                + (", stale" if s.get("stale") else "")
                + (", loaded only in part (compile time bound)" if s.get("partial") else ""))
            continue
        if s.get("format") == yaramatch.FORMAT:
            lines.append(
                f"{s['source_id']} (yara): {s.get('rules', 0)} loaded from "
                f"{s.get('files', 0)} files, {sum(left.values())} left out"
                + (" (" + ", ".join(f"{k}: {n}" for k, n in sorted(left.items())) + ")"
                   if left else "")
                + f", {s.get('matches_last_day', 0)} matches in the last day"
                + (", stale" if s.get("stale") else "")
                + (", loaded only in part (compile time bound)" if s.get("load_cut_short")
                   else ""))
            continue
        lines.append(
            f"{s['source_id']}: {s.get('rules', 0)} loaded, "
            f"{s.get('correlations', 0)} correlation rules, "
            f"{s.get('not_applicable', 0)} not applicable, "
            f"{sum(left.values())} left out"
            + (" (" + ", ".join(f"{k}: {n}" for k, n in sorted(left.items())) + ")"
               if left else "")
            + f", {s.get('matches_last_day', 0)} matches in the last day"
            + (", stale" if s.get("stale") else "")
            + (", loaded only in part (load time bound)" if s.get("load_cut_short") else ""))
    return "\n".join(lines)


def command(settings: RulesSettings, target: Optional[str], state_dir, log_path, *,
            dry_run: bool = False) -> dict:
    """``rules match`` and ``rules status``."""
    if target == "match":
        if not settings.enabled:
            return {"status": "disabled", "note": "[rules] enabled is off"}
        try:
            if dry_run:
                return run(settings, state_dir, log_path, dry_run=True)
            with stage_lock(state_dir, settings.stage_lock_wait_s):
                return run(settings, state_dir, log_path)
        except StageBusy as exc:
            return {"error": str(exc)}
        except Exception as exc:  # noqa: BLE001 - the type only; messages may quote a rule
            return {"error": f"rule matching failed ({type(exc).__name__})"}
    if target == "status":
        try:
            out = status(settings, state_dir, log_path)
        except Exception as exc:  # noqa: BLE001 - the type only
            return {"error": f"rule status failed ({type(exc).__name__})"}
        out["text"] = status_text(out)
        return out
    return {"error": "rules: give match or status"}
