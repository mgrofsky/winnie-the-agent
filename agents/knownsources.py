"""Known sources: addresses the operator owns, such as their own vulnerability scanner.

``[known_sources]`` holds named entries, each a comma-separated list of IPv4 or IPv6
addresses and CIDR ranges::

    [known_sources]
    scanner = 192.0.2.10, 198.51.100.0/28
    monitor = 2001:db8:5::/48

The traps answer a known source as they answer anyone and log its events. Every stage that
judges, responds, learns or shares asks this module which entry, if any, holds an address
and leaves a known source out. No stage parses the section itself.

An IPv4-mapped IPv6 address (``::ffff:192.0.2.10``) matches its IPv4 entry. A range wider
than /8 (IPv4) or /16 (IPv6) is refused as a likely mistake. Error messages name the key,
never the configured value.
"""

from __future__ import annotations

import ipaddress
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Iterable, Optional, Union

SECTION = "known_sources"
MAX_ENTRIES = 64                 # named entries in the section
MAX_NETWORKS = 256               # addresses and ranges in one entry
MAX_VALUE_CHARS = 8192           # one entry's raw value
MAX_ADDRESS_CHARS = 64           # one address or range as written
MIN_PREFIX = {4: 8, 6: 16}       # the widest range accepted, per IP version
_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
_CACHE_MAX = 4096                # addresses remembered by ``entry_for``
_MISS = object()

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


class ConfigError(ValueError):
    """``[known_sources]`` is malformed. Messages never include configured values."""


def valid_name(name: object) -> bool:
    """True for an entry name: a short id of lowercase letters, digits, ``-`` and ``_``."""
    return isinstance(name, str) and _NAME.fullmatch(name) is not None


def _unmapped(net: Network) -> Network:
    """An IPv4-mapped IPv6 range (``::ffff:0:0/96`` or narrower) as its IPv4 range."""
    if net.version == 6 and net.prefixlen >= 96 and \
            net.network_address.ipv4_mapped is not None:
        return ipaddress.ip_network(
            f"{net.network_address.ipv4_mapped}/{net.prefixlen - 96}")
    return net


def _parse_network(text: str, key: str) -> Network:
    where = f"[{SECTION}] {key}"
    if len(text) > MAX_ADDRESS_CHARS:
        raise ConfigError(f"{where}: an address or range is longer than "
                          f"{MAX_ADDRESS_CHARS} characters")
    try:
        net = ipaddress.ip_network(text, strict=True)
    except ValueError as exc:
        if "host bits set" in str(exc):
            raise ConfigError(f"{where}: a range has host bits set (give the network "
                              "address, such as 192.0.2.0/24)") from None
        raise ConfigError(f"{where}: an item is not an IPv4 or IPv6 address or CIDR "
                          "range") from None
    net = _unmapped(net)
    if net.prefixlen < MIN_PREFIX[net.version]:
        raise ConfigError(f"{where}: a range is wider than /{MIN_PREFIX[net.version]} "
                          f"(IPv{net.version}), which is refused as a likely mistake")
    return net


def parse_entry(key: str, value: object) -> tuple[Network, ...]:
    """The networks of one entry. Raises ConfigError naming ``key``, never the value."""
    where = f"[{SECTION}] {key}"
    if not isinstance(value, str):
        raise ConfigError(f"{where}: the value is not text")
    if len(value) > MAX_VALUE_CHARS:
        raise ConfigError(f"{where}: the value is longer than {MAX_VALUE_CHARS} characters")
    items = [part.strip() for part in value.split(",")]
    if any(not part for part in items):
        raise ConfigError(f"{where}: an empty item (a value is a comma-separated list of "
                          "addresses and ranges)")
    if len(items) > MAX_NETWORKS:
        raise ConfigError(f"{where}: more than {MAX_NETWORKS} addresses and ranges")
    nets: list[Network] = []
    for part in items:
        net = _parse_network(part, key)
        if net not in nets:
            nets.append(net)
    return tuple(nets)


def _tables(entries) -> dict[int, tuple[tuple[int, int, dict[int, int]], ...]]:
    """Per IP version, one table per prefix length in use: ``(prefix length, mask,
    {network as an integer: index of the first entry holding it})``, shortest first. A
    lookup probes one dict per prefix length (at most 25 for IPv4, 113 for IPv6), whatever
    the number of networks."""
    by_len: dict[int, dict[int, dict[int, int]]] = {4: {}, 6: {}}
    for index, (_name, nets) in enumerate(entries):
        for net in nets:
            table = by_len[net.version].setdefault(net.prefixlen, {})
            table.setdefault(int(net.network_address), index)
    out = {}
    for version, bits in ((4, 32), (6, 128)):
        out[version] = tuple(
            (plen, ((1 << bits) - 1) ^ ((1 << (bits - plen)) - 1), table)
            for plen, table in sorted(by_len[version].items()))
    return out


@dataclass(frozen=True)
class KnownSources:
    """The named entries of ``[known_sources]``, in file order. Empty when unset. Safe to
    share between threads: the tables are read only and the lookup cache is locked."""

    entries: tuple[tuple[str, tuple[Network, ...]], ...] = ()
    _cache: OrderedDict = field(default_factory=OrderedDict, compare=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, compare=False, repr=False)
    _table: dict = field(default_factory=dict, compare=False, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "_table", _tables(self.entries))

    def __bool__(self) -> bool:
        return bool(self.entries)

    def names(self) -> list[str]:
        return [name for name, _ in self.entries]

    def entry_for(self, address: object) -> Optional[str]:
        """The name of the first entry that holds ``address``, or None. ``address`` is an
        IPv4 or IPv6 address (a zone suffix is ignored, a mapped IPv4 address matches its
        IPv4 entry) or a network, which matches when an entry holds all of it (a campaign
        grouped by IPv6 /64). Anything else matches nothing. Never raises."""
        if not self.entries or not isinstance(address, str) or not address \
                or len(address) > MAX_ADDRESS_CHARS + 16:
            return None
        with self._lock:
            hit = self._cache.get(address, _MISS)
            if hit is not _MISS:
                self._cache.move_to_end(address)
                return hit
        try:
            name = self._lookup(address)
        except Exception:  # noqa: BLE001 - a lookup never raises; nothing matches
            name = None
        with self._lock:
            self._cache[address] = name
            while len(self._cache) > _CACHE_MAX:
                self._cache.popitem(last=False)      # the least recently used, one at a time
        return name

    def holds(self, address: object) -> bool:
        return self.entry_for(address) is not None

    def entry_overlapping(self, target: object) -> Optional[str]:
        """The name of the first entry that holds ``target`` or shares any address with it,
        or None: how an action target (an address, or an IPv6 /64 that holds a known
        address) is matched, as ``never_act_on`` matches it. Never raises."""
        name = self.entry_for(target)
        if name is not None or not isinstance(target, str) or "/" not in target \
                or len(target) > MAX_ADDRESS_CHARS + 16:
            return name
        try:
            net = _unmapped(ipaddress.ip_network(target.strip(), strict=False))
        except ValueError:
            return None
        for entry, nets in self.entries:
            if any(n.version == net.version and n.overlaps(net) for n in nets):
                return entry
        return None

    def _lookup(self, address: str) -> Optional[str]:
        text = address.strip().strip("[]").split("%", 1)[0]
        try:
            if "/" in text:
                net = _unmapped(ipaddress.ip_network(text, strict=False))
                value, version, longest = int(net.network_address), net.version, net.prefixlen
            else:
                ip = ipaddress.ip_address(text)
                if ip.version == 6 and ip.ipv4_mapped is not None:
                    ip = ip.ipv4_mapped
                value, version, longest = int(ip), ip.version, ip.max_prefixlen
        except ValueError:
            return None
        best = None
        for plen, mask, table in self._table[version]:
            if plen > longest:
                break                            # an entry narrower than the query
            index = table.get(value & mask)
            if index is not None and (best is None or index < best):
                best = index
        return None if best is None else self.entries[best][0]

    def networks(self) -> list[Network]:
        """Every entry's networks, for the exclusion lists of the stages that share (STIX,
        OTX, InternetDB, MalwareBazaar)."""
        return [n for _, nets in self.entries for n in nets]

    def summary(self) -> list[dict]:
        """Each entry's name and how many addresses and ranges it holds (no values)."""
        return [{"name": name, "networks": len(nets)} for name, nets in self.entries]


NONE = KnownSources()


def from_entries(pairs: Iterable[tuple[str, object]]) -> KnownSources:
    """Entries from ``(name, value)`` pairs. Raises ConfigError."""
    entries: list[tuple[str, tuple[Network, ...]]] = []
    seen: set[str] = set()
    for key, value in pairs:
        if not valid_name(key):
            raise ConfigError(f"[{SECTION}] an entry name is not a short id (lowercase "
                              "letters, digits, - and _, up to 32 characters, starting with "
                              "a letter or digit)")
        if key in seen:
            raise ConfigError(f"[{SECTION}] {key}: named twice")
        seen.add(key)
        if len(entries) >= MAX_ENTRIES:
            raise ConfigError(f"[{SECTION}] more than {MAX_ENTRIES} entries")
        entries.append((key, parse_entry(key, value)))
    return KnownSources(tuple(entries))


def from_config(config) -> KnownSources:
    """``[known_sources]`` of a ConfigParser (empty without the section). Keys inherited
    from ``[DEFAULT]`` are not entries. Raises ConfigError."""
    if config is None or not hasattr(config, "has_section") \
            or not config.has_section(SECTION):
        return NONE
    defaults = config.defaults()
    section = config[SECTION]
    pairs = []
    for key in section:
        raw = config.get(SECTION, key, raw=True)
        if key in defaults and raw == defaults[key]:
            continue
        pairs.append((key, raw))
    return from_entries(pairs)


def load(config) -> tuple[KnownSources, Optional[str]]:
    """``(known, error)``: the entries, or the empty set and the error message when the
    section is malformed. For processes that must keep running (the traps)."""
    try:
        return from_config(config), None
    except ConfigError as exc:
        return NONE, str(exc)
