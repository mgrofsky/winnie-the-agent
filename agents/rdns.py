"""Forward-confirmed reverse DNS of a campaign's source address, off by default.

With ``[rdns] enabled = true``, triage asks the system resolver for one PTR name of each
record's source address, then resolves that name forward. The name is kept only when the
forward answer holds the same address (whoever controls an address controls its PTR
record; the forward lookup shows the name's owner agrees). The confirmed name is stored on
the record (``src_geo.rdns``) and matched by ``rdns`` indicators.

Bounds: a timeout per query, a cap on queries per run, private and reserved addresses
never looked up, names validated as host names of at most 253 characters, and a cache in
the state directory (``rdns_cache.json``) with a time to live and a size cap. A cache file
that does not load is treated as empty and logged. A failed query is an empty answer and
never an error for triage.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import logging
import os
import socket
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable, Optional

from agents.indicators import host_name

log = logging.getLogger("agents.rdns")

CACHE_FILE = "rdns_cache.json"
CACHE_VERSION = 1
DEFAULT_TIMEOUT = 3.0
MAX_TIMEOUT = 10.0
DEFAULT_LOOKUPS = 100
MAX_LOOKUPS = 10_000
DEFAULT_CACHE_HOURS = 24.0
DEFAULT_CACHE_ENTRIES = 20_000
MAX_CACHE_ENTRIES = 200_000
MAX_CACHE_BYTES = 32 << 20
MAX_FORWARD = 64             # forward answers looked at per name


def _call(fn: Callable, timeout: float):
    """``fn()`` in a daemon thread; its value, or None on timeout or any exception. A
    query still running after ``timeout`` is abandoned (it cannot hold the process)."""
    box: list = []

    def run() -> None:
        try:
            box.append(fn())
        except Exception:  # noqa: BLE001 - any resolver failure is an empty answer
            return

    t = threading.Thread(target=run, name="rdns", daemon=True)
    t.start()
    t.join(timeout)
    return box[0] if box else None


class SystemResolver:
    """The standard library resolver calls, each bounded by ``timeout`` seconds."""

    def __init__(self, timeout: float = DEFAULT_TIMEOUT):
        self.timeout = timeout

    def ptr(self, address: str) -> Optional[str]:
        found = _call(lambda: socket.gethostbyaddr(address), self.timeout)
        return found[0] if found else None

    def forward(self, name: str) -> list[str]:
        found = _call(lambda: socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP),
                      self.timeout)
        return [info[4][0] for info in (found or [])[:MAX_FORWARD]]


def _canonical(value) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(str(value).split("%", 1)[0]))
    except ValueError:
        return None


def lookup_address(value: str) -> Optional[str]:
    """``value`` in canonical form when it is one public address (not a network, not a
    private, loopback, link-local, multicast or reserved address); else None."""
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return None
    if not addr.is_global or addr.is_multicast:
        return None
    return str(addr)


class PtrLookup:
    """Forward-confirmed PTR names with a bounded cache. ``lookup`` never raises."""

    def __init__(self, cache_path: Optional[Path], resolver=None, *,
                 max_lookups: int = DEFAULT_LOOKUPS,
                 ttl_seconds: float = DEFAULT_CACHE_HOURS * 3600,
                 max_entries: int = DEFAULT_CACHE_ENTRIES,
                 clock: Callable[[], float] = time.time):
        self.cache_path = Path(cache_path) if cache_path else None
        self.resolver = resolver or SystemResolver()
        self.max_lookups = max_lookups
        self.ttl = ttl_seconds
        self.max_entries = max_entries
        self.clock = clock
        self.lookups = 0
        self.dirty = False
        self.cache: dict[str, list] = self._load()

    # ---- cache -----------------------------------------------------------------------

    def _load(self) -> dict[str, list]:
        path = self.cache_path
        if path is None or not path.is_file():
            return {}
        try:
            if path.stat().st_size > MAX_CACHE_BYTES:
                raise ValueError("file too large")
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict) or raw.get("version") != CACHE_VERSION \
                    or not isinstance(raw.get("entries"), dict):
                raise ValueError("not a cache file")
        except (OSError, ValueError, RecursionError) as exc:
            log.warning("reverse-DNS cache %s not used (%s); starting empty", path.name,
                        str(exc)[:100])
            return {}
        out: dict[str, list] = {}
        for ip, entry in raw["entries"].items():
            if len(out) >= self.max_entries:
                break
            if not (isinstance(entry, list) and len(entry) == 2
                    and isinstance(entry[0], str)
                    and isinstance(entry[1], (int, float)) and not isinstance(entry[1], bool)):
                continue
            key = lookup_address(ip) if isinstance(ip, str) else None
            name = host_name(entry[0]) if entry[0] else ""
            if key is None or name is None:
                continue
            out[key] = [name, float(entry[1])]
        return out

    def save(self) -> None:
        """Write the cache atomically (expired entries dropped, newest kept up to the cap).
        Nothing is written when nothing changed. Never raises."""
        if self.cache_path is None or not self.dirty:
            return
        now = self.clock()
        live = sorted(((ip, e) for ip, e in self.cache.items() if e[1] > now),
                      key=lambda item: -item[1][1])[:self.max_entries]
        body = json.dumps({"version": CACHE_VERSION, "entries": dict(live)})
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=self.cache_path.parent, prefix=".rdns-")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(body)
                os.replace(tmp, self.cache_path)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(tmp)
                raise
            self.dirty = False
        except OSError as exc:
            log.warning("reverse-DNS cache not saved: %s", type(exc).__name__)

    # ---- lookup ----------------------------------------------------------------------

    def lookup(self, value: str) -> Optional[str]:
        """The confirmed host name of ``value``, or None (not a public address, no name,
        unconfirmed, a failed query, or the per-run cap reached)."""
        address = lookup_address(value) if isinstance(value, str) else None
        if address is None:
            return None
        now = self.clock()
        hit = self.cache.get(address)
        if hit is not None and hit[1] > now:
            return hit[0] or None
        if self.lookups >= self.max_lookups:
            return None
        self.lookups += 1
        name = self._confirmed(address)
        self.cache[address] = [name or "", now + self.ttl]
        self.dirty = True
        if len(self.cache) > self.max_entries:
            oldest = min(self.cache, key=lambda ip: self.cache[ip][1])
            del self.cache[oldest]
        return name

    def _confirmed(self, address: str) -> Optional[str]:
        try:
            name = host_name(self.resolver.ptr(address))
            if name is None:
                return None
            forward = self.resolver.forward(name) or []
            if address in {_canonical(a) for a in list(forward)[:MAX_FORWARD]}:
                return name
        except Exception:  # noqa: BLE001 - a failed query is an empty answer
            return None
        return None


def _on(value) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _number(section, key: str, default: float, low: float, high: float) -> float:
    try:
        value = float(section.get(key, default))
    except (TypeError, ValueError):
        log.warning("[rdns] %s is not a number; using %s", key, default)
        return default
    return min(high, max(low, value))


def from_config(cp, state_dir: Optional[Path], resolver=None,
                force: bool = False) -> Optional[PtrLookup]:
    """The ``[rdns]`` lookup, or None when ``enabled`` is off (the default) and ``force``
    is not set. With no ``state_dir`` the cache is kept in memory only."""
    section = cp["rdns"] if "rdns" in cp else {}
    if not force and not _on(section.get("enabled", "false")):
        return None
    timeout = _number(section, "timeout_seconds", DEFAULT_TIMEOUT, 0.1, MAX_TIMEOUT)
    lookups = int(_number(section, "max_lookups_per_run", DEFAULT_LOOKUPS, 0, MAX_LOOKUPS))
    hours = _number(section, "cache_hours", DEFAULT_CACHE_HOURS, 0, 24 * 30)
    entries = int(_number(section, "cache_entries", DEFAULT_CACHE_ENTRIES, 1,
                          MAX_CACHE_ENTRIES))
    return PtrLookup(Path(state_dir) / CACHE_FILE if state_dir else None,
                     resolver or SystemResolver(timeout),
                     max_lookups=lookups, ttl_seconds=hours * 3600, max_entries=entries)
