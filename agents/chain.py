"""Per-source evidence across services, for the ``service_chain`` and ``client_mix``
behaviour rules.

Parsing the log (``agents.sessions.parse_log`` with a ``Ledger``) records, per source
(``ip_key``: an IPv4 address or an IPv6 /64) and per minute, these kinds of evidence:

- ``sweep``: destination ports the source connected to, on any service;
- ``enumeration``: distinct HTTP paths it requested (the path without the query);
- ``probing``: HTTP requests carrying an injection or traversal marker (``MARKERS``);
- ``authentication``: authentication attempts on any service;
- ``client``: the known client families of the client strings it sent (an HTTP or SIP user
  agent, an SSH identification string, another trap's client value), recorded only when
  the ledger has a ``ClientFamilies`` index. A family is the tool or framework name of an
  indicator entry that matched the string; each item is the family's short hash with the
  service in its low four bits.

Only events whose source is verified count: TCP, or UDP that completed a nonce round trip,
the same test the campaign code uses. Every item is a short stable hash of the event's own
content (or the port number), and each minute keeps a set per stage, so merging the same
lines twice, in any order or split across runs, gives the same ledger. When a set is full
it keeps its smallest values, which is again independent of order.

Triage keeps the ledger in the state directory between runs and evaluates a record of a
source against it: ``service_chain`` matches when some window of ``window_seconds`` (whole
minutes) that overlaps the record's span holds at least ``min_stages`` stages at their
thresholds; ``client_mix`` when such a window holds at least ``min_families`` families of
the rule's indicator classes.

The stored file is version 1. Client evidence is kept under its own top-level ``clients``
key (``{source: {minute: entry}}``, each minute also present in ``sources``), so a reader
that knows only the four stages loads the rest of the file unchanged.
"""

from __future__ import annotations

import bisect
import datetime
import hashlib
import ipaddress
import json
import logging
import os
import tempfile
from pathlib import Path
from typing import Iterable, Optional
from urllib.parse import unquote, unquote_plus

log = logging.getLogger("agents.chain")

UTC = datetime.timezone.utc
STAGES = ("sweep", "enumeration", "probing", "authentication")
_KEY = {"sweep": "s", "enumeration": "e", "probing": "p", "authentication": "a"}
CLIENT = "client"
CLIENT_KEY = "c"
_KEYS = {**_KEY, CLIENT: CLIENT_KEY}
# Services, in a fixed order: a stage's services are stored as a bit mask over this tuple,
# so new names are only ever appended.
SERVICES = ("ssh", "sip", "ftp", "telnet", "postgres", "mysql", "mssql", "redis", "smtp",
            "http", "mllp", "s3", "llm", "mcp")
_BIT = {name: 1 << i for i, name in enumerate(SERVICES)}
# A client item is a family's hash shifted left by FAMILY_SHIFT, with the service's index in
# SERVICES (OTHER_SERVICE for any other) in the low bits, so SERVICES stays under 15 names.
FAMILY_SHIFT = 4
OTHER_SERVICE = (1 << FAMILY_SHIFT) - 1

# Bounds. A slot is one minute of one source: per evidence kind at most ITEMS_PER_SLOT items
# (port numbers or hashes), a service mask and the first and last second. Worst case per
# slot, with client evidence, is about 0.9 KB of JSON and about 4.3 KB of memory, so
# MAX_TOTAL_SLOTS caps the file near 11 MB and memory near 52 MB; a source sending thousands
# of attempts a minute costs one slot (at most 80 integers) per minute.
SLOT_SECONDS = 60
ITEMS_PER_SLOT = 16
MAX_SLOTS_PER_SOURCE = 360            # six hours of minutes with activity
MAX_SOURCES = 6_000                   # least recently seen sources are evicted first
MAX_TOTAL_SLOTS = 12_000
RETENTION_SECONDS = 6 * 3600          # more than the 120-minute SSH idle time plus a window
MAX_FILE_BYTES = 24 << 20
HASH_BYTES = 4
MAX_TEXT = 2048                       # characters of a path, query or body checked for markers
CLIENT_MAX = 200                      # characters of a client string, as campaigns keep it
FAMILY_CACHE_MAX = 4096               # client strings remembered per run, then started over

# Lower-cased substrings, checked with ``in`` against the path, query and logged body before
# and after one percent-decode. A coarse list: each is rare in ordinary requests.
MARKERS = (
    "../", "..\\", "%2e%2e",                                  # traversal
    "' or ", "union select", "sleep(", "benchmark(",          # SQL
    ";cat ", "$(", "|id",                                     # command
    "{{", "${",                                               # template
    "<script",                                                # script
    "/etc/passwd", "php://",                                  # file
)


def short_hash(*parts: object) -> int:
    """A stable 32-bit hash of the parts (never Python's salted ``hash``)."""
    text = "\x1f".join("" if p is None else str(p) for p in parts)
    return int.from_bytes(hashlib.blake2b(text.encode("utf-8", "replace"),
                                          digest_size=HASH_BYTES).digest(), "big")


def has_marker(*texts: object) -> bool:
    """Whether any text carries a marker, as sent or after one percent-decode. A backtick
    pair (a command wrapped in backticks) also counts."""
    for value in texts:
        if not isinstance(value, str) or not value:
            continue
        raw = value[:MAX_TEXT].lower()
        for text in (raw, unquote(raw), unquote_plus(raw)):
            if text.count("`") >= 2 or any(m in text for m in MARKERS):
                return True
    return False


def source_key(ip: object) -> Optional[str]:
    """The ledger key of a source (an IPv4 address, or the first address of the IPv6 /64, so
    a key is its own key), or None if not one. Accepts an address or a campaign's source,
    which for IPv6 is its /64 network."""
    if not isinstance(ip, str) or not ip or len(ip) > 64:
        return None
    try:
        addr = ipaddress.ip_address(ip[:-3] if ip.endswith("/64") else ip)
    except ValueError:
        return None
    if addr.version == 6:
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(ipaddress.ip_network(f"{addr}/64", strict=False).network_address)
    return str(addr)


def _port(value: object) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        return None
    return value


def _epoch(ts: datetime.datetime) -> int:
    return int(ts.timestamp())


def _iso(epoch: int) -> str:
    return datetime.datetime.fromtimestamp(epoch, UTC).isoformat()


def family_key(name: str) -> str:
    """A family name as families compare: trimmed and case-folded."""
    return name.strip().casefold()


def family_hash(name: str, cls: str = "") -> int:
    """The evidence hash of a family as matched by an entry of class ``cls``: the class is
    part of it, so a rule's ``classes`` apply to the entry that matched."""
    return short_hash("client-family", cls, family_key(name))


def family_item(fhash: int, service: str) -> int:
    """The ledger item for a family seen on a service."""
    index = SERVICES.index(service) if service in _BIT else OTHER_SERVICE
    return (fhash << FAMILY_SHIFT) | index


class ClientFamilies:
    """The client families of an indicator set (``agents.indicators.IndicatorSet``): every
    entry for a client string (``user_agent``, ``sip_user_agent``, ``ssh_client``,
    ``client``) whose family is its framework name (an entry of class ``framework``) or its
    tool name. Entries naming neither have no family. Two entries with the same name, after
    trimming and case-folding, are one family; the evidence keeps the class of the entry
    that matched. ``resolve`` remembers at most
    FAMILY_CACHE_MAX strings and starts over when full."""

    def __init__(self, indicators: object) -> None:
        from agents.indicators import CLIENT_TYPES

        self.entries: list[tuple[object, int]] = []
        self.names: dict[int, str] = {}
        self.classes: dict[int, str] = {}
        for ind in getattr(indicators, "entries", ()):
            if ind.type not in CLIENT_TYPES and ind.type != "client":
                continue
            name = (ind.framework if ind.cls == "framework" and ind.framework else ind.tool)
            name = name.strip()
            if not name:
                continue
            fhash = family_hash(name, ind.cls)
            self.names.setdefault(fhash, name)
            self.classes[fhash] = ind.cls
            self.entries.append((ind, fhash))
        self._cache: dict[tuple[str, str], tuple[int, ...]] = {}

    def allowed(self, classes: Iterable[str]) -> dict[int, str]:
        """Evidence hash to family name, for the entries of one of ``classes``."""
        want = set(classes)
        return {h: self.names[h] for h, cls in self.classes.items() if cls in want}

    def resolve(self, protocol: str, value: str) -> tuple[int, ...]:
        """The family hashes of the entries for ``protocol`` that match ``value``."""
        from agents.indicators import _for_protocol, _hit

        key = (protocol, value)
        found = self._cache.get(key)
        if found is not None:
            return found
        found = tuple(sorted({h for ind, h in self.entries
                              if _for_protocol(ind, protocol) and _hit(ind, value)}))
        if len(self._cache) >= FAMILY_CACHE_MAX:
            self._cache.clear()
        self._cache[key] = found
        return found


def _add_item(items: list, item: int) -> None:
    """Insert into a sorted list that keeps the ITEMS_PER_SLOT smallest values."""
    i = bisect.bisect_left(items, item)
    if i < len(items) and items[i] == item:
        return
    if len(items) >= ITEMS_PER_SLOT:
        if i >= ITEMS_PER_SLOT:
            return
        items.pop()
    items.insert(i, item)


class Ledger:
    """The bounded per-source evidence: ``sources[key] = {"seen": epoch, "slots": {minute:
    {kind key: [items, service mask, first second, last second]}}}``."""

    def __init__(self, bounded: bool = True,
                 families: Optional[ClientFamilies] = None) -> None:
        """``bounded=False`` lifts the source and slot caps while recording, for a read-only
        pass over a whole log whose records are all evaluated after the last line. With
        ``families``, client strings add ``client`` evidence."""
        self.sources: dict[str, dict] = {}
        self.slots = 0
        self.bounded = bounded
        self.families = families

    # ---- recording -----------------------------------------------------------------------

    def add(self, ip: object, ts: datetime.datetime, stage: str, item: int,
            service: str) -> None:
        key = source_key(ip)
        if key is None:
            return
        epoch = _epoch(ts)
        minute, second = divmod(epoch, SLOT_SECONDS)
        src = self.sources.get(key)
        if src is None:
            src = self.sources[key] = {"seen": epoch, "slots": {}}
        src["seen"] = max(src["seen"], epoch)
        slot = src["slots"].get(minute)
        if slot is None:
            slot = src["slots"][minute] = {}
            self.slots += 1
        entry = slot.get(_KEYS[stage])
        if entry is None:
            entry = slot[_KEYS[stage]] = [[], 0, second, second]
        _add_item(entry[0], item)
        entry[1] |= _BIT.get(service, 0)
        entry[2] = min(entry[2], second)
        entry[3] = max(entry[3], second)
        if not self.bounded:
            return
        if len(src["slots"]) > MAX_SLOTS_PER_SOURCE:
            self._trim_source(src)
        if self.slots > 2 * MAX_TOTAL_SLOTS or len(self.sources) > 2 * MAX_SOURCES:
            self.trim()

    def observe(self, rec: dict, ts: datetime.datetime, protocol: str, ip: str,
                verified: bool) -> None:
        """Record one parsed log line. ``verified``: TCP, or UDP whose source answered our
        nonce; unverified lines add nothing (their source address may be forged)."""
        if not verified:
            return
        service = protocol if protocol in _BIT else ""
        port = _port(rec.get("dst_port"))
        if port is not None:
            self.add(ip, ts, "sweep", port, service)
        task = rec.get("task_name")
        stamp = rec.get("timestamp")
        if self.families is not None and (protocol != "ssh"
                                          or rec.get("message") == "SSH client version"):
            client = rec.get("client")
            if isinstance(client, str) and client:
                for fhash in self.families.resolve(protocol, client[:CLIENT_MAX]):
                    self.add(ip, ts, CLIENT, family_item(fhash, service), service)
        if protocol == "ssh":
            message = rec.get("message")
            if message in ("Authentication success", "Authentication failed"):
                self.add(ip, ts, "authentication", short_hash(
                    "ssh", task, stamp, message, rec.get("username")), service)
            return
        event = rec.get("event")
        data = rec.get("data") if isinstance(rec.get("data"), dict) else {}
        if event == "auth_attempt":
            self.add(ip, ts, "authentication", short_hash(
                protocol, task, stamp, rec.get("username"), data.get("method"),
                data.get("seq")), service)
        elif event == "command" and protocol == "http":
            path = data.get("path") if isinstance(data.get("path"), str) else ""
            self.add(ip, ts, "enumeration", short_hash(path[:500]), service)
            if data.get("path_traversal") is True or has_marker(
                    path, data.get("query"), data.get("body")):
                self.add(ip, ts, "probing", short_hash(
                    task, stamp, data.get("seq"), data.get("req"), path[:500],
                    data.get("query")), service)

    # ---- bounds --------------------------------------------------------------------------

    def _trim_source(self, src: dict) -> None:
        slots = src["slots"]
        for minute in sorted(slots)[:max(0, len(slots) - MAX_SLOTS_PER_SOURCE)]:
            del slots[minute]
            self.slots -= 1

    def trim(self) -> None:
        """Apply the source and slot caps, evicting the least recently seen sources."""
        if len(self.sources) <= MAX_SOURCES and self.slots <= MAX_TOTAL_SLOTS:
            return
        order = sorted(self.sources, key=lambda k: (self.sources[k]["seen"], k))
        for key in order:
            if len(self.sources) <= MAX_SOURCES and self.slots <= MAX_TOTAL_SLOTS:
                break
            self.slots -= len(self.sources.pop(key)["slots"])

    def prune(self) -> None:
        """Drop slots older than RETENTION_SECONDS before the newest evidence (event time,
        not the clock, so an old log is pruned against itself), then apply the caps."""
        if not self.sources:
            return
        newest = max(src["seen"] for src in self.sources.values())
        cutoff = (newest - RETENTION_SECONDS) // SLOT_SECONDS
        for key in list(self.sources):
            slots = self.sources[key]["slots"]
            for minute in [m for m in slots if m < cutoff]:
                del slots[minute]
                self.slots -= 1
            if not slots:
                del self.sources[key]
        self.trim()

    # ---- evaluation ----------------------------------------------------------------------

    def best_window(self, src_ip: str, first: datetime.datetime, last: datetime.datetime,
                    window_seconds: int, thresholds: dict[str, int], min_stages: int
                    ) -> Optional[list[dict]]:
        """The stages met in the earliest window with the most stages, among windows of
        ``window_seconds`` (whole minutes) overlapping [first, last]; None when no window
        holds ``min_stages``. Each stage: name, first and last time, count, services."""
        best: Optional[list[dict]] = None
        for slots, inside in self._windows(src_ip, first, last, window_seconds):
            met = self._stages(slots, inside, thresholds)
            if best is None or len(met) > len(best):
                best = met
        return best if best is not None and len(best) >= min_stages else None

    def best_families(self, src_ip: str, first: datetime.datetime,
                      last: datetime.datetime, window_seconds: int, allowed: dict[int, str],
                      min_families: int) -> Optional[list[dict]]:
        """The families in the earliest window with the most families of ``allowed`` (hash
        to name), among windows as in ``best_window``; None when no window holds
        ``min_families``. Each family: name and services, sorted by name."""
        best: Optional[dict[str, list]] = None
        for slots, inside in self._windows(src_ip, first, last, window_seconds):
            # One family per name, whichever allowed entries matched it.
            seen: dict[str, list] = {}
            for minute in inside:
                entry = slots[minute].get(CLIENT_KEY)
                for item in entry[0] if entry else ():
                    fhash, index = item >> FAMILY_SHIFT, item & OTHER_SERVICE
                    name = allowed.get(fhash)
                    if name is None:
                        continue
                    family = seen.setdefault(family_key(name), [name, 0])
                    family[1] |= 1 << index if index < len(SERVICES) else 0
            if best is None or len(seen) > len(best):
                best = seen
        if best is None or len(best) < min_families:
            return None
        out = [{"name": name,
                "services": [s for i, s in enumerate(SERVICES) if mask & (1 << i)]}
               for name, mask in best.values()]
        return sorted(out, key=lambda f: (family_key(f["name"]), f["name"]))

    def _windows(self, src_ip: str, first: datetime.datetime, last: datetime.datetime,
                 window_seconds: int):
        """(slots, minutes with evidence inside) for each window of ``window_seconds`` (whole
        minutes) overlapping [first, last] that can hold the most evidence. A window
        starting before its first slot with evidence holds no more than the one starting at
        that slot (or at the record's last minute), so only those are tried."""
        key = source_key(src_ip)
        src = self.sources.get(key) if key else None
        if src is None or not src["slots"]:
            return
        width = max(1, window_seconds // SLOT_SECONDS)
        lo, hi = _epoch(first) // SLOT_SECONDS, _epoch(last) // SLOT_SECONDS
        minutes = sorted(src["slots"])
        for start in sorted({m for m in minutes if lo - width + 1 <= m <= hi} | {hi}):
            end = start + width - 1
            yield src["slots"], minutes[bisect.bisect_left(minutes, start):
                                        bisect.bisect_right(minutes, end)]

    @staticmethod
    def _stages(slots: dict, inside: list, thresholds: dict[str, int]) -> list[dict]:
        met = []
        for stage in STAGES:
            items: set[int] = set()
            mask, lo, hi = 0, None, None
            for minute in inside:
                entry = slots[minute].get(_KEY[stage])
                if entry is None:
                    continue
                items.update(entry[0])
                mask |= entry[1]
                t0, t1 = minute * SLOT_SECONDS + entry[2], minute * SLOT_SECONDS + entry[3]
                lo = t0 if lo is None else min(lo, t0)
                hi = t1 if hi is None else max(hi, t1)
            if lo is None or len(items) < thresholds[stage]:
                continue
            met.append({"name": stage, "first": _iso(lo), "last": _iso(hi),
                        "count": len(items),
                        "services": [s for s in SERVICES if mask & _BIT[s]]})
        return met

    # ---- storage -------------------------------------------------------------------------

    def merge(self, other: "Ledger") -> None:
        """Union ``other`` into this ledger (idempotent and independent of order)."""
        for key, osrc in other.sources.items():
            src = self.sources.setdefault(key, {"seen": osrc["seen"], "slots": {}})
            src["seen"] = max(src["seen"], osrc["seen"])
            for minute, oslot in osrc["slots"].items():
                slot = src["slots"].get(minute)
                if slot is None:
                    slot = src["slots"][minute] = {}
                    self.slots += 1
                for k, (items, mask, f, la) in oslot.items():
                    entry = slot.get(k)
                    if entry is None:
                        entry = slot[k] = [[], 0, f, la]
                    for item in items:
                        _add_item(entry[0], item)
                    entry[1] |= mask
                    entry[2], entry[3] = min(entry[2], f), max(entry[3], la)
            if len(src["slots"]) > MAX_SLOTS_PER_SOURCE:
                self._trim_source(src)
        self.trim()

    def to_json(self) -> dict:
        """The stored form. Client evidence goes under ``clients`` (only when there is
        some), and its minutes stay in ``sources``, empty when they hold nothing else."""
        sources, clients = {}, {}
        for key, src in sorted(self.sources.items()):
            slots, held = {}, {}
            for m, slot in sorted(src["slots"].items()):
                slots[str(m)] = {k: v for k, v in slot.items() if k != CLIENT_KEY}
                if CLIENT_KEY in slot:
                    held[str(m)] = slot[CLIENT_KEY]
            sources[key] = {"seen": src["seen"], "slots": slots}
            if held:
                clients[key] = held
        out: dict = {"version": 1, "sources": sources}
        if clients:
            out["clients"] = clients
        return out

    @classmethod
    def from_json(cls, raw: object) -> "Ledger":
        """A ledger from its stored form; raises ValueError on anything out of shape."""
        if not isinstance(raw, dict) or raw.get("version") != 1 \
                or not isinstance(raw.get("sources"), dict):
            raise ValueError("not a ledger")
        out = cls()
        if len(raw["sources"]) > MAX_SOURCES:
            raise ValueError("too many sources")
        for key, src in raw["sources"].items():
            if source_key(key) != key or not isinstance(src, dict) \
                    or not _int(src.get("seen")) or not isinstance(src.get("slots"), dict) \
                    or len(src["slots"]) > MAX_SLOTS_PER_SOURCE:
                raise ValueError("bad source")
            slots = {}
            for minute, slot in src["slots"].items():
                if not minute.isdigit() or len(minute) > 10 or not isinstance(slot, dict) \
                        or not set(slot) <= set(_KEY.values()):
                    raise ValueError("bad slot")
                for entry in slot.values():
                    _check_entry(entry)
                slots[int(minute)] = slot
            out.sources[key] = {"seen": src["seen"], "slots": slots}
            out.slots += len(slots)
        if out.slots > MAX_TOTAL_SLOTS:
            raise ValueError("too many slots")
        clients = raw.get("clients", {})
        if not isinstance(clients, dict):
            raise ValueError("bad clients")
        for key, held in clients.items():
            src = out.sources.get(key)
            if src is None or not isinstance(held, dict):
                raise ValueError("bad clients")
            for minute, entry in held.items():
                slot = src["slots"].get(int(minute)) if isinstance(minute, str) \
                    and minute.isdigit() and len(minute) <= 10 else None
                if slot is None:
                    raise ValueError("bad clients")
                _check_entry(entry)
                slot[CLIENT_KEY] = entry
        return out


def _check_entry(entry: object) -> None:
    """Refuse an entry out of shape; sort and deduplicate its items."""
    if not (isinstance(entry, list) and len(entry) == 4
            and isinstance(entry[0], list) and len(entry[0]) <= ITEMS_PER_SLOT
            and all(_int(i) for i in entry[0]) and _int(entry[1])
            and _int(entry[2]) and _int(entry[3])
            and 0 <= entry[2] <= entry[3] < SLOT_SECONDS):
        raise ValueError("bad entry")
    entry[0] = sorted(set(entry[0]))


def _int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 1 << 40


def load(path: os.PathLike | str) -> Ledger:
    """The stored ledger. A missing file is an empty ledger; an oversized, unreadable or
    malformed one is an empty ledger and is logged. Never raises."""
    path = Path(path)
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return Ledger()
    except OSError as exc:
        log.warning("chain ledger %s unreadable (%s): starting empty", path, type(exc).__name__)
        return Ledger()
    if size > MAX_FILE_BYTES:
        log.warning("chain ledger %s is %d bytes, over %d: starting empty", path, size,
                    MAX_FILE_BYTES)
        return Ledger()
    try:
        return Ledger.from_json(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError, AttributeError, RecursionError) as exc:
        log.warning("chain ledger %s unreadable (%s): starting empty", path,
                    type(exc).__name__)
        return Ledger()


def save(ledger: Ledger, path: os.PathLike | str) -> None:
    """Write the ledger atomically (a temporary file, then a rename)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".chain-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(ledger.to_json(), f, separators=(",", ":"))
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

