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

``python -m agents rules match`` runs it by hand and ``run-all`` runs it before triage;
``python -m agents rules status`` shows per source the rules loaded, left out by reason,
not applicable, the matches of the last day, and the cursor lag. Nothing here prints,
stores or logs rule text, a pattern or a matched value.

Off unless ``[rules] enabled``; rule sources are fetched and turned on in ``[feeds]``
(``agents.feeds``), and none is on while ``[feeds] enabled`` is off.
"""

from __future__ import annotations

import contextlib
import datetime
import hashlib
import ipaddress
import json
import logging
import os
import sqlite3
import time
import urllib.parse
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from agents import sigmamatch
from agents.sessions import Cursor, iter_records

log = logging.getLogger(__name__)

UTC = datetime.timezone.utc
SECTION = "rules"
CURSOR_FILE = "rulematch_cursor.json"
STORE_FILE = "rulematches.sqlite"
CORRELATION_FILE = "rulecorr_state.json"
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


class ConfigError(ValueError):
    pass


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

    @classmethod
    def from_config(cls, config, state_dir, detections_dir) -> "RulesSettings":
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
            event_time_ms=num("event_time_ms", d.event_time_ms, 1, 10_000),
            correlation_max_sources=num("correlation_max_sources",
                                        d.correlation_max_sources, 1, 100_000),
            correlation_max_events=num("correlation_max_events", d.correlation_max_events,
                                       2, 10_000),
            correlation_max_timespan=num("correlation_max_timespan",
                                         d.correlation_max_timespan, 1, 30 * 86_400))
        return cls(feeds=feed_settings, enabled=raw in ("true", "yes", "on", "1"),
                   max_lines_per_run=num("max_lines_per_run", DEFAULT_MAX_LINES, 1,
                                         1_000_000),
                   max_bytes_per_run=num("max_bytes_per_run", DEFAULT_MAX_BYTES, 65_536,
                                         1024 * 1024 * 1024),
                   max_stored=num("max_stored", DEFAULT_MAX_STORED, 100, 5_000_000),
                   retention_days=max(0.0, retention), limits=limits)


# ---- the store -----------------------------------------------------------------------------

_SCHEMA = """
CREATE TABLE IF NOT EXISTS matches (
    key TEXT PRIMARY KEY,
    source_id TEXT NOT NULL, rule_id TEXT NOT NULL, title TEXT NOT NULL,
    author TEXT NOT NULL, level TEXT NOT NULL, techniques TEXT NOT NULL,
    format TEXT NOT NULL, kind TEXT NOT NULL, time TEXT NOT NULL, ts REAL NOT NULL,
    protocol TEXT NOT NULL, session TEXT NOT NULL, src_ip TEXT NOT NULL,
    src_net TEXT NOT NULL, added REAL NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS matches_by_session ON matches (session);
CREATE INDEX IF NOT EXISTS matches_by_source ON matches (src_ip, ts);
CREATE INDEX IF NOT EXISTS matches_by_network ON matches (src_net, ts);
CREATE INDEX IF NOT EXISTS matches_by_time ON matches (ts);
"""
_COLUMNS = ("source_id", "rule_id", "title", "author", "level", "techniques", "format",
            "kind", "time", "protocol", "session", "src_ip")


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
    """One row per event and rule: the line's digest, the source, the rule and the kind."""
    return hashlib.sha256("\x1f".join((line_digest, m.source_id, m.rule_id, m.kind))
                          .encode()).hexdigest()


def _match_from_row(row: Iterable) -> Optional[dict]:
    """A stored row as a match dict, or None when it does not validate."""
    values = dict(zip(_COLUMNS, row))
    try:
        techniques = json.loads(values["techniques"])
        m = sigmamatch.RuleMatch(**{**values, "techniques": tuple(techniques)})
    except (ValueError, TypeError, KeyError):
        return None
    return m.as_dict()


class MatchStore:
    """The SQLite store at ``<state dir>/rulematches.sqlite`` (mode 0600). A link at the path
    is refused."""

    def __init__(self, path, max_rows: int = DEFAULT_MAX_STORED) -> None:
        self.path = Path(path)
        self.max_rows = max_rows

    @contextlib.contextmanager
    def _open(self):
        if self.path.is_symlink():
            raise OSError(f"{self.path.name} is a link")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        os.close(fd)
        con = sqlite3.connect(str(self.path), timeout=BUSY_TIMEOUT, isolation_level=None)
        try:
            con.executescript(_SCHEMA)
            con.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            yield con
        finally:
            con.close()

    def add(self, rows: list[tuple[str, sigmamatch.RuleMatch]], now: float) -> int:
        """Insert the rows not stored yet; returns how many were new."""
        if not rows:
            return 0
        with self._open() as con:
            con.execute("BEGIN IMMEDIATE")
            try:
                before = con.total_changes
                con.executemany(
                    "INSERT OR IGNORE INTO matches (key, source_id, rule_id, title, author, "
                    "level, techniques, format, kind, time, ts, protocol, session, src_ip, "
                    "src_net, added) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [(key, m.source_id, m.rule_id, m.title, m.author, m.level,
                      json.dumps(list(m.techniques)), m.format, m.kind, m.time,
                      _ts(m.time, now), m.protocol, m.session, m.src_ip,
                      source_network(m.src_ip), now)
                     for key, m in rows])
                added = con.total_changes - before
                con.execute("COMMIT")
            except BaseException:
                con.execute("ROLLBACK")
                raise
        return added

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
                con.execute("COMMIT")
            except BaseException:
                con.execute("ROLLBACK")
                raise
        return removed


class MatchReader:
    """Read-only lookups in the store, for triage and status. A missing or unreadable store
    answers with nothing. Never raises."""

    def __init__(self, path) -> None:
        self.path = Path(path)

    def _query(self, sql: str, params) -> list:
        if not self.path.is_file() or self.path.is_symlink():
            return []
        try:
            uri = "file:" + urllib.parse.quote(str(self.path.resolve())) + "?mode=ro"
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
            m = _match_from_row(row[:len(_COLUMNS)])
            if m is not None:
                out.append(m)
        return out

    def counts_since(self, cutoff: float) -> dict[str, int]:
        """Matches per source with an event time at or after ``cutoff``."""
        return {sid: n for sid, n in self._query(
            "SELECT source_id, COUNT(*) FROM matches WHERE ts >= ? GROUP BY source_id",
            (cutoff,)) if isinstance(sid, str)}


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
    note = ""
    raw = None
    try:
        if path.is_symlink():
            raise _StateRefused("is a link")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as f:
            if os.fstat(f.fileno()).st_size > MAX_CORRELATION_FILE:
                raise _StateRefused("is too large")
            data = f.read(MAX_CORRELATION_FILE + 1)
        if len(data) > MAX_CORRELATION_FILE:
            raise _StateRefused("is too large")
        raw = json.loads(data.decode("utf-8"))
    except _StateRefused as exc:
        note = f"{CORRELATION_FILE} {exc}; starting empty"
    except (OSError, ValueError, RecursionError):
        note = f"{CORRELATION_FILE} cannot be read; starting empty"
    state = sigmamatch.CorrelationState.from_dict(raw, rules.limits, active)
    if note:
        state.note = note
    if state.note:
        log.warning("rules: %s", state.note)
    return state


class _StateRefused(Exception):
    pass


def save_correlation_state(path, state: "sigmamatch.CorrelationState") -> None:
    """Write the state atomically, mode 0600. A link at the path is refused (``OSError``)."""
    path = Path(path)
    if path.is_symlink():
        raise OSError(f"{path.name} is a link")
    path.parent.mkdir(parents=True, exist_ok=True)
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


# ---- the stage -----------------------------------------------------------------------------

def _line_digest(rec: dict) -> str:
    return hashlib.sha256(json.dumps(rec, sort_keys=True, default=str,
                                     ensure_ascii=True).encode()).hexdigest()


def _log_end(log_path) -> Optional[int]:
    sample = Cursor.sample(log_path)
    return sample.end if sample is not None else None


def run(settings: RulesSettings, state_dir, log_path, *, rules=None, dry_run: bool = False,
        now: Optional[datetime.datetime] = None) -> dict:
    """Match the log lines past the cursor; see the module docstring. ``rules`` is a loaded
    ``sigmamatch.SigmaRules`` (loaded from the rule sources when None). A store failure is
    returned as an error and leaves the cursor where it was."""
    if not settings.enabled:
        return {"status": "disabled"}
    from agents import normevent
    from agents.runtime import event_log_state

    state_dir = Path(state_dir)
    now = now or datetime.datetime.now(UTC)
    if rules is None:
        rules = sigmamatch.load(settings.feeds, settings.limits, now=now)
    summary: dict = {"rules": rules.rule_count, "correlations": rules.correlation_count,
                     "lines": 0, "events": 0, "matches": 0, "correlation_matches": 0,
                     "stored": 0, "malformed": 0, "more_pending": False}
    log_state, log_error = event_log_state(log_path)
    if log_state == "missing":
        summary["status"] = "no_log"
        return summary
    if log_error:
        return {"error": log_error}
    corr_state = None
    if rules.has_correlations:
        corr_state = load_correlation_state(correlation_path(state_dir), rules)
        if corr_state.note:
            summary["correlation_note"] = corr_state.note
    cursor = Cursor(state_dir / CURSOR_FILE)
    before = Cursor.sample(log_path)
    start = cursor.start_offset(log_path)
    summary["start_offset"] = start
    end = start
    rows: list[tuple[str, sigmamatch.RuleMatch]] = []
    began = time.monotonic()
    for line_start, line_end, rec in iter_records(log_path, start):
        # The byte bound never stops the first line, so one long line cannot stall the stage.
        if summary["lines"] >= settings.max_lines_per_run or \
                (summary["lines"] and line_end - start > settings.max_bytes_per_run):
            summary["more_pending"] = True
            break
        summary["lines"] += 1
        end = line_end
        if rec is None:
            summary["malformed"] += 1
            continue
        if not rec or not rules.rule_count:
            continue
        # The line's digest names its rows, and lets the correlation state count a line
        # read again (after a stop before the cursor was saved) only once.
        digest = _line_digest(rec) if corr_state is not None else ""
        found = rules.match(normevent.normalize(rec), corr_state, digest[:STATE_LINE_DIGEST])
        summary["events"] += 1
        if found:
            digest = digest or _line_digest(rec)
            rows.extend((row_key(digest, m), m) for m in found)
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
    store = MatchStore(store_path(state_dir), settings.max_stored)
    stamp = now.timestamp()
    # Store, then correlation state, then cursor: a stop between them reads the lines again,
    # and the store and the state each count a line read again once.
    try:
        summary["stored"] = store.add(rows, stamp)
        # [agents] record_retention_days = 0 keeps records, and so the matches too.
        cutoff = stamp - settings.retention_days * 86400 if settings.retention_days > 0 \
            else float("-inf")
        summary["pruned"] = store.prune(cutoff)
    except (OSError, sqlite3.Error) as exc:
        summary["error"] = f"rule match store not written ({type(exc).__name__})"
        log.error("rules: %s; the cursor stays where it was", summary["error"])
        return summary
    if corr_state is not None:
        try:
            save_correlation_state(correlation_path(state_dir), corr_state)
            summary["correlation_state"]["sources_trimmed"] = \
                corr_state.stats.get("sources_trimmed", 0)
        except OSError as exc:
            summary["error"] = f"correlation state not written ({type(exc).__name__})"
            log.error("rules: %s; the cursor stays where it was", summary["error"])
            return summary
    if end > start:
        cursor.set_position(end, log_path, before)
        cursor.save()
    log_end = _log_end(log_path)
    summary["lag_bytes"] = max(0, log_end - cursor.offset) if log_end is not None else None
    return summary


# ---- status --------------------------------------------------------------------------------

def status(settings: RulesSettings, state_dir, log_path, *, rules=None,
           now: Optional[datetime.datetime] = None) -> dict:
    """Per source: rules loaded, left out by reason, not applicable, matches in the last
    day; and the cursor's lag behind the log. No rule text."""
    now = now or datetime.datetime.now(UTC)
    state_dir = Path(state_dir)
    if rules is None:
        rules = sigmamatch.load(settings.feeds, settings.limits, now=now)
    day = MatchReader(store_path(state_dir)).counts_since(now.timestamp() - 86400)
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
    cursor = Cursor(state_dir / CURSOR_FILE)
    lag = None
    if log_path:
        log_end = _log_end(log_path)
        if log_end is not None:
            lag = max(0, log_end - cursor.start_offset(log_path))
    return {"enabled": settings.enabled, "feeds_enabled": bool(
        getattr(settings.feeds, "enabled", False)), "sources": sources, "lag_bytes": lag,
        "rules": rules.rule_count, "correlations": rules.correlation_count}


def status_text(out: dict) -> str:
    lines = [f"rules: {'on' if out.get('enabled') else 'off'}"
             + ("" if out.get("feeds_enabled") else " (no rule source is on: [feeds] enabled "
                                                    "is off)"),
             f"rules loaded: {out.get('rules', 0)}"
             f" (and {out.get('correlations', 0)} correlation rules)",
             f"cursor lag: {out.get('lag_bytes') if out.get('lag_bytes') is not None else '-'}"
             " bytes"]
    for s in out.get("sources", []):
        left = Counter(s.get("left_out") or {})
        lines.append(
            f"{s['source_id']}: {s.get('rules', 0)} loaded, "
            f"{s.get('correlations', 0)} correlation rules, "
            f"{s.get('not_applicable', 0)} not applicable, "
            f"{sum(left.values())} left out"
            + (" (" + ", ".join(f"{k}: {n}" for k, n in sorted(left.items())) + ")"
               if left else "")
            + f", {s.get('matches_last_day', 0)} matches in the last day"
            + (", stale" if s.get("stale") else ""))
    return "\n".join(lines)


def command(settings: RulesSettings, target: Optional[str], state_dir, log_path, *,
            dry_run: bool = False) -> dict:
    """``rules match`` and ``rules status``."""
    if target == "match":
        if not settings.enabled:
            return {"status": "disabled", "note": "[rules] enabled is off"}
        try:
            return run(settings, state_dir, log_path, dry_run=dry_run)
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
