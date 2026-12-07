"""Suricata alerts: the EVE reader.

Suricata runs beside the sensor as its own container (the ``suricata`` compose profile)
with the operator's ruleset and its own updater, and writes ``eve.json`` to a volume the
agents mount read-only. Winnie reads only the alerts in that file; it never reads, ships or
fetches a Suricata rule.

The rule match stage (``agents.rulematch.run``) drives a ``Reader`` once per call, under the
stage lock, so ``run-all`` and the match loop both pick alerts up before triage:

- Every log line the stage reads is noted in a bounded index of recent sensor activity per
  source address, an IPv6 address by its /64 (connection id, protocol, first and last
  time; TCP lines only).
- The EVE file is read from a saved cursor (``suricata_cursor.json``, the same
  ``agents.sessions.Cursor`` the match stage and triage use, so a rotated, truncated or
  rewritten file is read again from the start). A line over ``max_line_bytes`` is skipped
  without being held, and only complete lines are read. Work per call is bounded by lines,
  bytes, time and new matches; the rest waits for the next call.
- Only ``event_type`` ``alert`` lines are used, and only these fields, each validated and
  bounded: ``timestamp``, ``src_ip``, ``dest_ip``, ``src_port``, ``dest_port``, ``proto``,
  ``app_proto``, ``flow_id`` and ``alert.signature``, ``signature_id``, ``gid``, ``rev``,
  ``category``, ``severity`` and the ATT&CK technique ids in ``alert.metadata``. Anything
  else in a line is ignored. A line that is not JSON, too deep, or has a field out of range
  is counted and skipped.
- The attacker is the address that is not the sensor's: ``src_ip`` when ``dest_ip`` is in
  ``[suricata] sensor_addresses`` (or ``[listeners] ftp_pasv_address``), ``dest_ip`` when
  ``src_ip`` is. An alert between two other addresses, or between two sensor addresses, is
  counted and left out, and so is every alert while no sensor address is set.
- A kept alert becomes a ``sigmamatch.RuleMatch`` of format ``suricata``: source id
  ``suricata``, rule id ``<gid>:<sid>``, title the signature text, level from the severity
  (1 high, 2 medium, 3 low, 4 informational, anything else none), techniques from the
  metadata, the alert's time and the attacker's address. An alert over TCP is tied to the
  sensor activity of its source within ``slack_s`` (protocol and connection id); with none
  yet it waits up to ``record_wait_s`` for the event log to show it. An alert that waited
  that long, or that is not over TCP, is kept by source address only (no protocol): its
  source may be forged, so the match loop never acts on it.
- Repeats of one signature from one source on one connection in one ``repeat_window_s``
  window are one row with a count (``rulematch.MatchStore.add_alerts``, which also keeps the ids of alerts
  counted, so a line read twice counts once). At most ``max_signatures_per_source`` new
  rows per source and ``max_rows_per_run`` in all come from one call.

Write order: the store (rows, counts and counted ids in one transaction), the reader's state
(``suricata_state.json``: index, alerts waiting, counts by reason; mode 0600), the cursor.

Triage attaches the stored alerts to each record of the same source whose time span, widened
by ``slack_s``, holds them (``rulematch.MatchReader.alerts_for``). ``rules status`` shows the
alerts read, kept and left out by reason, the cursor's lag behind the file and whether the
file is missing or stale. Signature text is third-party text: it is cleaned of control
characters, clipped, and never logged.
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import logging
import os
import re
import stat
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterator, Optional

from agents import sigmamatch
from agents.sessions import Cursor

log = logging.getLogger(__name__)

UTC = datetime.timezone.utc
SECTION = "suricata"
SOURCE_ID = sigmamatch.SURICATA_FORMAT
CURSOR_FILE = "suricata_cursor.json"
STATE_FILE = "suricata_state.json"
STATE_VERSION = 1
MAX_STATE_FILE = 16 * 1024 * 1024
DEFAULT_EVE_FILE = "/suricata/eve.json"

LEVELS = {1: "high", 2: "medium", 3: "low", 4: "informational"}
# The metadata keys technique ids are taken from (as Emerging Threats rules write them).
TECHNIQUE_KEYS = ("mitre_technique_id",)
METADATA_VALUES_MAX = 32
CATEGORY_MAX = 200
U32 = 2 ** 32 - 1
TRANSPORTS = {"tcp": "tcp", "udp": "udp", "icmp": "icmp", "ipv6-icmp": "icmp", "sctp": "sctp"}
APP_PROTO_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
EVE_TIME_RE = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?"
                         r"(Z|[+-]\d{2}:?\d{2})?")
# Suricata's application protocol names, as the sensor's protocol they most likely are.
APP_PROTOCOLS = {"http": "http", "http2": "http", "ssh": "ssh", "ftp": "ftp",
                 "ftp-data": "ftp", "smtp": "smtp", "sip": "sip", "telnet": "telnet",
                 "pgsql": "postgres", "mysql": "mysql", "tds": "mssql", "redis": "redis"}
FUTURE_SLACK_S = 300.0           # an alert later than now by more than this is refused
INDEX_PER_SOURCE = 16            # connections kept per source in the activity index
_ID_RE = re.compile(r"[0-9a-f]{32}")

# Why a line or alert was left out.
OTHER_EVENT = "other event type"
MALFORMED = "malformed"
TOO_LONG = "line too long"
TOO_DEEP = "too deep"
INVALID = "field out of range"
NO_SENSOR = "no sensor address set"
NOT_SENSOR = "neither address is the sensor's"
BOTH_SENSOR = "both addresses are the sensor's"
TOO_OLD = "too old"
AHEAD = "time ahead of the clock"
OVER_SOURCE = "over the per-source bound"
KNOWN_SOURCE = "known source"
REASONS = (OTHER_EVENT, MALFORMED, TOO_LONG, TOO_DEEP, INVALID, NO_SENSOR, NOT_SENSOR,
           BOTH_SENSOR, TOO_OLD, AHEAD, OVER_SOURCE, KNOWN_SOURCE)


class ConfigError(ValueError):
    pass


# ---- settings ------------------------------------------------------------------------------

def flag_value(raw: Optional[str], name: str, default: bool = True) -> bool:
    """A ``[suricata]`` true-or-false key such as ``show_titles``: absent or empty is
    ``default``; a word other than ``true false yes no on off 1 0`` raises ConfigError."""
    value = (raw or "").strip().lower()
    if value not in ("", "true", "false", "yes", "no", "on", "off", "1", "0"):
        raise ConfigError(f"[suricata] {name} must be true or false")
    return default if not value else value in ("true", "yes", "on", "1")


@dataclass(frozen=True)
class SuricataSettings:
    """``[suricata]``. ``sensor_networks``: ``sensor_addresses`` and ``[listeners]
    ftp_pasv_address``."""
    enabled: bool = False
    eve_file: Path = Path(DEFAULT_EVE_FILE)
    sensor_networks: tuple = ()
    max_lines_per_run: int = 20_000
    max_bytes_per_run: int = 32 * 1024 * 1024
    max_line_bytes: int = 65_536
    max_json_depth: int = 16
    max_run_seconds: float = 20.0
    max_age_hours: float = 24.0
    stale_hours: float = 24.0
    slack_s: float = 120.0
    record_wait_s: float = 300.0
    repeat_window_s: float = 3600.0
    max_signatures_per_source: int = 50
    max_rows_per_run: int = 2_000
    max_pending: int = 2_000
    max_index_sources: int = 5_000
    # False: a signature's rule id (gid:sid) stands in for its text wherever it is shown,
    # sent or stored (agents/ruletitles.py).
    show_titles: bool = True

    @classmethod
    def from_config(cls, config) -> "SuricataSettings":
        """Missing keys keep their defaults. Raises ``ConfigError``."""
        local = config[SECTION] if config is not None and config.has_section(SECTION) else {}

        def num(name: str, default, lo, hi, kind=int):
            raw = (local.get(name, "") or "").strip()
            if not raw:
                return default
            try:
                value = kind(raw)
            except ValueError:
                raise ConfigError(f"[suricata] {name} must be a number") from None
            if not lo <= value <= hi:
                raise ConfigError(f"[suricata] {name} must be between {lo} and {hi}")
            return value

        def flag(name: str, default: bool) -> bool:
            return flag_value(local.get(name, ""), name, default)

        raw = (local.get("enabled", "") or "").strip().lower()
        if raw not in ("", "true", "false", "yes", "no", "on", "off", "1", "0"):
            raise ConfigError("[suricata] enabled must be true or false")
        eve = (local.get("eve_file", "") or "").strip() or DEFAULT_EVE_FILE
        networks = []
        for item in (local.get("sensor_addresses", "") or "").replace(",", " ").split()[:64]:
            try:
                networks.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                raise ConfigError(f"[suricata] sensor_addresses: {item[:60]!r} is not an "
                                  "address or network") from None
        from agents.otx import own_networks

        for net in own_networks(config):
            if net not in networks:
                networks.append(net)
        d = cls()
        return cls(
            enabled=raw in ("true", "yes", "on", "1"), eve_file=Path(eve),
            sensor_networks=tuple(networks),
            max_lines_per_run=num("max_lines_per_run", d.max_lines_per_run, 1, 1_000_000),
            max_bytes_per_run=num("max_bytes_per_run", d.max_bytes_per_run, 65_536,
                                  1024 * 1024 * 1024),
            max_line_bytes=num("max_line_bytes", d.max_line_bytes, 1024, 1024 * 1024),
            max_json_depth=num("max_json_depth", d.max_json_depth, 4, 64),
            max_run_seconds=num("max_run_seconds", d.max_run_seconds, 1, 3_600, float),
            max_age_hours=num("max_age_hours", d.max_age_hours, 1, 24 * 30, float),
            stale_hours=num("stale_hours", d.stale_hours, 1, 24 * 30, float),
            slack_s=num("slack_s", d.slack_s, 0, 3_600, float),
            record_wait_s=num("record_wait_s", d.record_wait_s, 0, 86_400, float),
            repeat_window_s=num("repeat_window_s", d.repeat_window_s, 60, 86_400, float),
            max_signatures_per_source=num("max_signatures_per_source",
                                          d.max_signatures_per_source, 1, 10_000),
            max_rows_per_run=num("max_rows_per_run", d.max_rows_per_run, 1, 100_000),
            max_pending=num("max_pending", d.max_pending, 1, 100_000),
            max_index_sources=num("max_index_sources", d.max_index_sources, 1, 100_000),
            show_titles=flag("show_titles", True))


# ---- one alert -----------------------------------------------------------------------------

@dataclass(frozen=True)
class Alert:
    """What is kept of one EVE alert line, every field validated."""
    id: str                      # digest of the line: an alert read twice counts once
    time: str                    # ISO, UTC
    ts: float
    rule_id: str                 # gid:sid
    title: str
    level: str
    techniques: tuple
    src_ip: str
    dest_ip: str
    proto: str                   # tcp, udp, icmp, sctp or other
    app_proto: str = ""


def canonical_address(value) -> str:
    """An address as stored: an IPv4-mapped IPv6 address as IPv4; "" when not an address."""
    if not isinstance(value, str) or not 2 <= len(value) <= 45:
        return ""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return ""
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return str(ip)


def index_key(address: str) -> str:
    """The activity index's key for an address: an IPv6 address's /64 (as every per-source
    control groups it), else the address."""
    ip = ipaddress.ip_address(address)
    return str(ipaddress.ip_network(f"{ip}/64", strict=False)) if ip.version == 6 else str(ip)


def _valid_index_key(value) -> bool:
    if not isinstance(value, str) or len(value) > 64:
        return False
    try:
        return index_key(value.split("/", 1)[0]) == value
    except ValueError:
        return False


def parse_time(value) -> Optional[datetime.datetime]:
    """An EVE timestamp (``2026-11-01T12:00:00.123456+0000``) or ISO time, as an aware
    datetime; None when it is not one."""
    if not isinstance(value, str) or len(value) > 40:
        return None
    m = EVE_TIME_RE.fullmatch(value)
    if m is None:
        return None
    frac = (m.group(2) or "")[:6]
    zone = m.group(3) or "+00:00"
    if zone != "Z" and ":" not in zone:
        zone = zone[:3] + ":" + zone[3:]
    try:
        dt = datetime.datetime.fromisoformat(
            m.group(1) + (f".{frac.ljust(6, '0')}" if frac else "") + zone.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.astimezone(UTC)


def _depth_within(obj, limit: int) -> bool:
    stack = [(obj, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > limit:
            return False
        if isinstance(node, dict):
            stack.extend((v, depth + 1) for v in node.values())
        elif isinstance(node, list):
            stack.extend((v, depth + 1) for v in node)
    return True


def _int(value, lo: int, hi: int) -> Optional[int]:
    if isinstance(value, int) and not isinstance(value, bool) and lo <= value <= hi:
        return value
    return None


def _techniques(metadata) -> tuple:
    out: list[str] = []
    if not isinstance(metadata, dict):
        return ()
    for key in TECHNIQUE_KEYS:
        values = metadata.get(key)
        if isinstance(values, str):
            values = [values]
        if not isinstance(values, list):
            continue
        for v in values[:METADATA_VALUES_MAX]:
            t = v.strip().upper() if isinstance(v, str) and len(v) <= 16 else ""
            if sigmamatch.TECHNIQUE_RE.fullmatch(t) and t not in out:
                out.append(t)
    return tuple(out[:sigmamatch.TECHNIQUES_MAX])


def parse_alert(raw: bytes, settings: SuricataSettings) -> tuple[Optional[Alert], str]:
    """One EVE line as an ``Alert``, or (None, why it was left out). Never raises."""
    if b"alert" not in raw:
        return None, OTHER_EVENT
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        return None, MALFORMED
    if not isinstance(obj, dict):
        return None, MALFORMED
    if obj.get("event_type") != "alert":
        return None, OTHER_EVENT
    if not _depth_within(obj, settings.max_json_depth):
        return None, TOO_DEEP
    alert = obj.get("alert")
    if not isinstance(alert, dict):
        return None, INVALID
    sid = _int(alert.get("signature_id"), 1, U32)
    gid = _int(alert.get("gid", 1), 1, U32)
    rev = alert.get("rev", 0)
    if sid is None or gid is None or _int(rev, 0, U32) is None:
        return None, INVALID
    dt = parse_time(obj.get("timestamp"))
    src, dest = canonical_address(obj.get("src_ip")), canonical_address(obj.get("dest_ip"))
    if dt is None or not src or not dest:
        return None, INVALID
    for key in ("src_port", "dest_port"):
        if key in obj and _int(obj[key], 0, 65_535) is None:
            return None, INVALID
    if "flow_id" in obj and _int(obj["flow_id"], 0, 2 ** 64 - 1) is None:
        return None, INVALID
    category = alert.get("category", "")
    if not isinstance(category, str) or len(category) > CATEGORY_MAX * 4:
        return None, INVALID
    signature = alert.get("signature")
    if signature is not None and not isinstance(signature, str):
        return None, INVALID
    rule_id = f"{gid}:{sid}"
    title = sigmamatch.clean_label(signature, sigmamatch.TITLE_MAX) or \
        f"Suricata signature {rule_id}"
    severity = _int(alert.get("severity"), 1, 4)
    proto = obj.get("proto")
    proto = TRANSPORTS.get(proto.lower(), "other") if isinstance(proto, str) and \
        len(proto) <= 16 else "other"
    app = obj.get("app_proto")
    app = app.lower() if isinstance(app, str) and APP_PROTO_RE.fullmatch(app.lower()) else ""
    return Alert(id=hashlib.sha256(raw.rstrip(b"\r\n")).hexdigest()[:32],
                 time=dt.isoformat(timespec="microseconds"), ts=dt.timestamp(),
                 rule_id=rule_id, title=title, level=LEVELS.get(severity or 0, ""),
                 techniques=_techniques(alert.get("metadata")), src_ip=src, dest_ip=dest,
                 proto=proto, app_proto=app), ""


def _in(address: str, networks) -> bool:
    ip = ipaddress.ip_address(address)
    return any(ip.version == n.version and ip in n for n in networks)


def attacker(alert: Alert, networks) -> tuple[str, str]:
    """(the source address an alert belongs to, "") or ("", why it is left out)."""
    if not networks:
        return "", NO_SENSOR
    src, dest = _in(alert.src_ip, networks), _in(alert.dest_ip, networks)
    if dest and not src:
        return alert.src_ip, ""
    if src and not dest:
        return alert.dest_ip, ""
    return "", BOTH_SENSOR if src else NOT_SENSOR


# ---- reading the file ----------------------------------------------------------------------

def iter_lines(path, start: int, max_line: int) -> Iterator[tuple[int, int, Optional[bytes]]]:
    """(start, end, line) for each complete line from ``start``; line is None for one over
    ``max_line`` bytes, which is skipped without being held. A last line with no newline
    yet is not read. Opens only a regular file."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb", buffering=0) as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise OSError("not a regular file")
        f.seek(start)
        pos, buf, skipping = start, b"", False
        line_start = start
        while True:
            chunk = f.read(65_536)
            if not chunk:
                return
            buf += chunk
            while True:
                i = buf.find(b"\n")
                if i < 0:
                    if len(buf) > max_line:
                        pos += len(buf)
                        buf, skipping = b"", True
                    break
                end = pos + i + 1
                line, buf, pos = buf[:i + 1], buf[i + 1:], end
                too_long = skipping or len(line) > max_line + 1
                yield line_start, end, None if too_long else line
                line_start, skipping = end, False


# ---- the reader ----------------------------------------------------------------------------

def state_path(state_dir) -> Path:
    return Path(state_dir) / STATE_FILE


def cursor_path(state_dir) -> Path:
    return Path(state_dir) / CURSOR_FILE


def _empty_state() -> dict:
    return {"index": {}, "pending": [], "totals": {"lines": 0, "alerts": 0, "kept": 0,
                                                   "left_out": {}}, "last_run": None}


def _valid_pending(e) -> bool:
    try:
        return (isinstance(e, dict) and set(e) == {"i", "t", "s", "r", "n", "l", "k", "a", "f"}
                and isinstance(e["i"], str) and _ID_RE.fullmatch(e["i"]) is not None
                and parse_time(e["t"]) is not None and parse_time(e["f"]) is not None
                and canonical_address(e["s"]) == e["s"]
                and isinstance(e["r"], str) and sigmamatch.SURICATA_RULE_ID_RE.fullmatch(e["r"])
                and isinstance(e["n"], str) and e["n"] == sigmamatch.clean_label(
                    e["n"], sigmamatch.TITLE_MAX) and e["n"] != ""
                and e["l"] in ("", *LEVELS.values())
                and isinstance(e["k"], list) and len(e["k"]) <= sigmamatch.TECHNIQUES_MAX
                and all(isinstance(t, str) and sigmamatch.TECHNIQUE_RE.fullmatch(t)
                        for t in e["k"])
                and isinstance(e["a"], str) and (e["a"] == "" or APP_PROTO_RE.fullmatch(e["a"])))
    except (TypeError, KeyError):
        return False


def _valid_activity(e) -> bool:
    return (isinstance(e, list) and len(e) == 4 and isinstance(e[0], str) and len(e[0]) <= 128
            and isinstance(e[1], str) and sigmamatch.PROTOCOL_RE.fullmatch(e[1]) is not None
            and all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in e[2:])
            and e[2] <= e[3])


def load_state(state_dir) -> tuple[dict, str]:
    """The reader's saved state, each part checked; a missing file is empty, a link or a
    malformed or oversized file starts empty with a note. Never raises."""
    from agents.rulematch import _read_private_json

    raw, note = _read_private_json(state_path(state_dir), MAX_STATE_FILE)
    state = _empty_state()
    if raw is None:
        return state, note
    if not isinstance(raw, dict) or raw.get("version") != STATE_VERSION:
        return state, f"{STATE_FILE} is malformed; starting empty"
    index = raw.get("index")
    if isinstance(index, dict):
        for src, entries in index.items():
            if _valid_index_key(src) and isinstance(entries, list):
                kept = [e for e in entries[:INDEX_PER_SOURCE] if _valid_activity(e)]
                if kept:
                    state["index"][src] = kept
    pending = raw.get("pending")
    if isinstance(pending, list):
        state["pending"] = [e for e in pending if _valid_pending(e)]
    totals = raw.get("totals")
    if isinstance(totals, dict):
        for k in ("lines", "alerts", "kept"):
            v = totals.get(k)
            if isinstance(v, int) and not isinstance(v, bool) and v >= 0:
                state["totals"][k] = v
        left = totals.get("left_out")
        if isinstance(left, dict):
            state["totals"]["left_out"] = {k: v for k, v in left.items()
                                           if k in REASONS and isinstance(v, int)
                                           and not isinstance(v, bool) and v >= 0}
    last = raw.get("last_run")
    if isinstance(last, dict):
        state["last_run"] = _clean_run(last)
    return state, ""


_RUN_INTS = ("lines", "alerts", "kept", "rows", "waiting", "stored_waited", "lag_bytes")


def _clean_run(run: dict) -> dict:
    out: dict = {}
    at = run.get("at")
    if isinstance(at, str) and parse_time(at) is not None:
        out["at"] = at
    for k in _RUN_INTS:
        v = run.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and v >= 0:
            out[k] = v
    left = run.get("left_out")
    if isinstance(left, dict):
        out["left_out"] = {k: v for k, v in left.items() if k in REASONS and isinstance(v, int)
                           and not isinstance(v, bool) and v >= 0}
    for k in ("more_pending", "time_bound"):
        out[k] = run.get(k) is True
    note = run.get("note")
    if isinstance(note, str) and len(note) <= 80 and note.isprintable():
        out["note"] = note
    return out


def _bucket_key(src: str, rule_id: str, protocol: str, session: str, ts: float,
                window: float) -> str:
    """The row repeats of one signature fall in: one per source, connection and window, so
    an alert on another connection is a row of its own, tied to that connection."""
    bucket = int(ts // window)
    return hashlib.sha256("\x1f".join((SOURCE_ID, src, rule_id, protocol, session,
                                       str(bucket))).encode()).hexdigest()


@dataclass
class Reader:
    """One call's reading of the EVE file: ``observe`` each event log line the stage reads,
    then ``read``, then (unless a dry run) ``commit``. ``now`` is the call's time and
    ``clock`` a monotonic clock for the time bound. An alert whose attacker is a ``known``
    source (``agents.knownsources.KnownSources``) is left out."""
    settings: SuricataSettings
    state_dir: Path
    now: datetime.datetime
    clock: Callable[[], float] = time.monotonic
    alerts: list = field(default_factory=list)       # (alert id, row key, RuleMatch)
    more: bool = False
    known: object = None

    def __post_init__(self) -> None:
        self.state_dir = Path(self.state_dir)
        self.state, note = load_state(self.state_dir)
        self.notes = [note] if note else []
        if note:
            log.warning("suricata: %s", note)
        self.run: dict = {"lines": 0, "alerts": 0, "kept": 0, "rows": 0, "waiting": 0,
                          "stored_waited": 0, "left_out": Counter(), "more_pending": False,
                          "time_bound": False}
        self._keys: dict[str, set] = {}
        self._end: Optional[int] = None
        self._before = None
        self._cursor: Optional[Cursor] = None

    # ---- the sensor's own activity ----

    def observe(self, event: dict) -> None:
        """Note one normalized event log line in the activity index (TCP lines only)."""
        if not isinstance(event, dict) or event.get("transport") == "udp":
            return
        src = canonical_address(event.get("src_ip"))
        protocol = event.get("protocol")
        dt = parse_time(event.get("time")) if isinstance(event.get("time"), str) else None
        if not src or not isinstance(protocol, str) or dt is None:
            return
        if self.known and self.known.holds(src):
            return
        session = event.get("session") if isinstance(event.get("session"), str) else ""
        session = sigmamatch.clean_label(session, sigmamatch.SESSION_MAX)
        ts = dt.timestamp()
        index = self.state["index"]
        src = index_key(src)
        entries = index.pop(src, [])
        for e in entries:
            if e[0] == session and e[1] == protocol:
                e[2], e[3] = min(e[2], ts), max(e[3], ts)
                break
        else:
            entries.append([session, protocol, ts, ts])
        entries.sort(key=lambda e: e[3])
        index[src] = entries[-INDEX_PER_SOURCE:]      # the newest source goes last
        while len(index) > self.settings.max_index_sources:
            index.pop(next(iter(index)))

    def _link(self, src: str, ts: float, app_proto: str) -> Optional[tuple[str, str]]:
        """(protocol, connection id) of the sensor activity of ``src`` nearest ``ts``
        within the slack, preferring the protocol Suricata saw; None without one."""
        slack = self.settings.slack_s
        found = [e for e in self.state["index"].get(index_key(src), ())
                 if e[2] - slack <= ts <= e[3] + slack]
        if not found:
            return None
        wanted = APP_PROTOCOLS.get(app_proto, "")
        best = min(found, key=lambda e: (e[1] != wanted, 0 if e[2] <= ts <= e[3]
                                         else min(abs(ts - e[2]), abs(ts - e[3]))))
        return best[1], best[0]

    # ---- alerts ----

    def _keep(self, alert_id: str, src: str, rule_id: str, title: str, level: str,
              techniques: tuple, when: str, protocol: str, session: str) -> bool:
        """Queue one alert for the store; False when the per-source bound leaves it out, or
        its source is known (an alert that waited from before the entry was added)."""
        if self.known and self.known.holds(src):
            self.run["left_out"][KNOWN_SOURCE] += 1
            return False
        ts = parse_time(when).timestamp()
        key = _bucket_key(src, rule_id, protocol, session, ts, self.settings.repeat_window_s)
        keys = self._keys.setdefault(src, set())
        if key not in keys:
            if len(keys) >= self.settings.max_signatures_per_source:
                self.run["left_out"][OVER_SOURCE] += 1
                return False
            keys.add(key)
            self.run["rows"] += 1
        if not self.settings.show_titles:
            title = rule_id
        m = sigmamatch.RuleMatch(source_id=SOURCE_ID, rule_id=rule_id, title=title, author="",
                                 level=level, techniques=tuple(techniques),
                                 format=sigmamatch.SURICATA_FORMAT, kind="event", time=when,
                                 protocol=protocol, session=session, src_ip=src)
        self.alerts.append((alert_id, key, m))
        self.run["kept"] += 1
        return True

    def _pending_entry(self, alert: Alert, src: str) -> dict:
        title = alert.title if self.settings.show_titles else alert.rule_id
        return {"i": alert.id, "t": alert.time, "s": src, "r": alert.rule_id, "n": title,
                "l": alert.level, "k": list(alert.techniques), "a": alert.app_proto,
                "f": self.now.isoformat(timespec="seconds")}

    def _resolve(self, e: dict, final: bool) -> bool:
        """Keep a waiting alert when its source's activity is known, or when it waited long
        enough (``final``: by source address only). False: it waits on."""
        ts = parse_time(e["t"]).timestamp()
        link = self._link(e["s"], ts, e["a"])
        waited = (self.now - parse_time(e["f"])).total_seconds()
        if link is None and not final and waited < self.settings.record_wait_s:
            return False
        protocol, session = link if link is not None else ("", "")
        if link is None:
            self.run["stored_waited"] += 1
        self._keep(e["i"], e["s"], e["r"], e["n"], e["l"], tuple(e["k"]), e["t"], protocol,
                   session)
        return True

    def read(self) -> None:
        """Finish alerts that were waiting, then read new EVE lines within the bounds."""
        s = self.settings
        began = self.clock()
        waiting = []
        for e in self.state["pending"]:
            # Past the row bound the rest wait for the next call.
            if self.run["rows"] >= s.max_rows_per_run or not self._resolve(e, final=False):
                waiting.append(e)
        path = s.eve_file
        if not path.exists():
            self.run["note"] = "file missing"
            self.state["pending"] = self._trim(waiting)
            return
        self._cursor = Cursor(cursor_path(self.state_dir))
        self._before = Cursor.sample(path)
        if self._before is None:
            # Not a regular file, unreadable, or a line still being written past 1 MiB:
            # nothing is read and the cursor stays where it is.
            self.run["note"] = "file cannot be read"
            self.state["pending"] = self._trim(waiting)
            return
        start = self._cursor.start_offset(path)
        self._end = start
        oldest = self.now.timestamp() - s.max_age_hours * 3600
        newest = self.now.timestamp() + FUTURE_SLACK_S
        try:
            for line_start, line_end, raw in iter_lines(path, start, s.max_line_bytes):
                if line_end > self._before.end:
                    break                     # written after the sample: the next call
                if self.run["lines"] and (
                        self.run["lines"] >= s.max_lines_per_run
                        or line_end - start > s.max_bytes_per_run
                        or self.run["rows"] >= s.max_rows_per_run):
                    self.run["more_pending"] = True
                    break
                if self.run["lines"] and self.clock() - began > s.max_run_seconds:
                    self.run["more_pending"] = self.run["time_bound"] = True
                    break
                self.run["lines"] += 1
                self._end = line_end
                if raw is None:
                    self.run["left_out"][TOO_LONG] += 1
                    continue
                if not raw.strip():
                    continue
                alert, why = parse_alert(raw, s)
                if alert is None:
                    self.run["left_out"][why] += 1
                    continue
                self.run["alerts"] += 1
                src, why = attacker(alert, s.sensor_networks)
                if not src:
                    self.run["left_out"][why] += 1
                    continue
                if self.known and self.known.holds(src):
                    self.run["left_out"][KNOWN_SOURCE] += 1
                    continue
                if alert.ts < oldest or alert.ts > newest:
                    self.run["left_out"][TOO_OLD if alert.ts < oldest else AHEAD] += 1
                    continue
                if alert.proto != "tcp":
                    # Its source may be forged: kept by address only, never tied to a
                    # connection.
                    self._keep(alert.id, src, alert.rule_id, alert.title, alert.level,
                               alert.techniques, alert.time, "", "")
                    continue
                entry = self._pending_entry(alert, src)
                if not self._resolve(entry, final=s.record_wait_s <= 0):
                    waiting.append(entry)
                    if len(waiting) > s.max_pending:
                        # No room to wait: the oldest is kept now by source address only.
                        # It counts toward the row bound, which ends this call's reading.
                        self._resolve(waiting.pop(0), final=True)
        except OSError:
            self.run["note"] = "file cannot be read"
        self.more = self.run["more_pending"]
        self.state["pending"] = self._trim(waiting)

    def _trim(self, waiting: list) -> list:
        """At most ``max_pending`` alerts wait; the oldest beyond it are kept now by source
        address only, within the row bound (the rest wait for the next call)."""
        while len(waiting) > self.settings.max_pending and \
                self.run["rows"] < self.settings.max_rows_per_run:
            self._resolve(waiting.pop(0), final=True)
        if len(waiting) > self.settings.max_pending:
            self.more = self.run["more_pending"] = True
        self.run["waiting"] = len(waiting)
        return waiting

    def summary(self) -> dict:
        out = {k: v for k, v in self.run.items() if k != "left_out"}
        out["left_out"] = dict(sorted(self.run["left_out"].items()))
        if self.notes:
            out["state_note"] = self.notes[0]
        return out

    def commit(self, store, stamp: float) -> None:
        """Store the alerts, then save the state, then the cursor. Raises ``OSError`` or
        ``sqlite3.Error`` when the store or state cannot be written (the cursor then stays
        where it was)."""
        cutoff = stamp - self.settings.max_age_hours * 3600 - 86_400
        added, counted = store.add_alerts(self.alerts, stamp, cutoff)
        self.run["rows"] = added
        totals = self.state["totals"]
        totals["lines"] += self.run["lines"]
        totals["alerts"] += self.run["alerts"]
        totals["kept"] += counted
        for k, n in self.run["left_out"].items():
            totals["left_out"][k] = totals["left_out"].get(k, 0) + n
        path = self.settings.eve_file
        lag = None
        if self._before is not None and self._end is not None:
            lag = max(0, self._before.end - self._end)
        run = {**self.summary(), "at": self.now.isoformat(timespec="seconds"),
               "lag_bytes": lag}
        self.state["last_run"] = _clean_run(run)
        save_state(self.state_dir, self.state)
        if self._cursor is not None and self._end is not None and \
                self._end > self._cursor.start_offset(path):
            self._cursor.set_position(self._end, path, self._before)
            self._cursor.save()


def save_state(state_dir, state: dict) -> None:
    from agents.rulematch import _write_private

    payload = {"version": STATE_VERSION, "index": state["index"], "pending": state["pending"],
               "totals": state["totals"], "last_run": state["last_run"]}
    _write_private(state_path(state_dir), json.dumps(payload, separators=(",", ":")).encode())


# ---- status --------------------------------------------------------------------------------

def status(settings: SuricataSettings, state_dir, now: datetime.datetime,
           kept_last_day: int = 0) -> dict:
    """What ``rules status`` shows of the Suricata source: the file (missing, stale, not
    readable), the cursor's lag behind it in bytes, alerts read, kept and left out by
    reason (since the state began, and in the last run), and alerts waiting. Never
    raises."""
    path = settings.eve_file
    out: dict = {"source_id": SOURCE_ID, "format": sigmamatch.SURICATA_FORMAT,
                 "enabled": settings.enabled, "eve_file": str(path),
                 "sensor_addresses": len(settings.sensor_networks),
                 "matches_last_day": kept_last_day}
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            out["file"] = "not a file"
        else:
            age = now.timestamp() - st.st_mtime
            out["file"] = "stale" if age > settings.stale_hours * 3600 else "ok"
            out["file_age_s"] = round(max(0.0, age), 1)
    except FileNotFoundError:
        out["file"] = "missing"
    except OSError:
        out["file"] = "not readable"
    out["lag_bytes"] = None
    if out["file"] in ("ok", "stale"):
        sample = Cursor.sample(path)
        if sample is not None:
            out["lag_bytes"] = max(0, sample.end - Cursor(cursor_path(state_dir)).start_offset(path))
    state, note = load_state(state_dir)
    out["totals"] = state["totals"]
    out["last_run"] = state["last_run"]
    out["waiting"] = len(state["pending"])
    if note:
        out["state_note"] = note
    return out


def status_text(s: dict) -> str:
    totals = s.get("totals") or {}
    left = Counter(totals.get("left_out") or {})
    text = (f"suricata (alerts): {'on' if s.get('enabled') else 'off'}, file {s.get('eve_file')}"
            f" {s.get('file', '-')}, lag "
            f"{s.get('lag_bytes') if s.get('lag_bytes') is not None else '-'} bytes; "
            f"{totals.get('alerts', 0)} alerts read, {totals.get('kept', 0)} kept, "
            f"{sum(left.values())} lines or alerts left out"
            + (" (" + ", ".join(f"{k}: {n}" for k, n in sorted(left.items())) + ")"
               if left else "")
            + f", {s.get('waiting', 0)} waiting for the source's activity"
            + f", {s.get('matches_last_day', 0)} matches in the last day")
    if not s.get("sensor_addresses"):
        text += "; NO SENSOR ADDRESS: set [suricata] sensor_addresses, or every alert is left out"
    if s.get("file") == "stale":
        text += "; STALE: the file has not changed for longer than stale_hours"
    return text
