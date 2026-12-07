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

The console's Settings screen keeps its own entries in ``<state dir>/known_sources.toml``
(``CONSOLE_FILE``), with the same names, syntax and counts and a narrower widest range
(/16 for IPv4, /48 for IPv6). ``union`` gives both lists together, and every stage reads
the entries through it. A malformed file is a configuration error, as a malformed section
is. A file that is there but cannot be read this time is a ``ReadError``: no reader takes it
as empty. A name used in ``config.ini`` is not used again in the file.

The traps cannot see the state folder: each pipeline run publishes the console entries
(only those) beside the overlay as ``known_sources.json`` (``PUBLISHED_FILE``), and the
traps read it through ``LiveKnown``, which re-reads a file when it changes.

An agents process that does not share the console's state folder (an exporter with its own
state) takes the console entries from the published file instead, when
``WINNIE_KNOWN_PUBLISHED`` names it: ``union`` then reads that file in place of a console
file, and the process never publishes or withdraws. A console file in its own state folder
is refused at start (``reader_conflict``), and so is the console (``READER_NO_CONSOLE``). A
list a pipeline run withdrew (``"withdrawn": true``) is an empty list to the traps and a
refusal to such a process (``WITHDRAWN``).
"""

from __future__ import annotations

import configparser
import contextlib
import errno
import fcntl
import ipaddress
import json
import logging
import os
import re
import stat
import tempfile
import threading
import tomllib
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Optional, Union

from agents.localfile import NotRegularFile, read_regular

log = logging.getLogger("agents.knownsources")

SECTION = "known_sources"
MAX_ENTRIES = 64                 # named entries, config.ini and the console together
MAX_NETWORKS = 256               # addresses and ranges in one entry
MAX_VALUE_CHARS = 8192           # one entry's raw value
MAX_ADDRESS_CHARS = 64           # one address or range as written
MIN_PREFIX = {4: 8, 6: 16}       # the widest range accepted, per IP version
CONSOLE_MIN_PREFIX = {4: 16, 6: 48}  # the widest range of a console entry
CONSOLE_FILE = "known_sources.toml"
PUBLISHED_FILE = "known_sources.json"
PUBLISHED_VERSION = 1
# The largest console file or published file: every entry at its largest, with room.
MAX_FILE_BYTES = 2 * 1024 * 1024
_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
_CACHE_MAX = 4096                # addresses remembered by ``entry_for``
_MISS = object()
_NOT_A_FILE = ("is a link", "is not a regular file")   # what ``target_refused`` says

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
Entries = tuple  # ((name, (network, ...)), ...)


class ConfigError(ValueError):
    """``[known_sources]`` or the console file is malformed. Messages never include
    configured values."""


class ReadError(ConfigError):
    """A known sources file is there but could not be read this time (too many open files,
    an I/O error, a permission change): not a statement about its content. A reader keeps
    the entries it last read and tries again; a writer changes nothing. A link or anything
    but a regular file in the file's place is refused content, not a read error."""


def valid_name(name: object) -> bool:
    """True for an entry name: a short id of lowercase letters, digits, ``-`` and ``_``."""
    return isinstance(name, str) and _NAME.fullmatch(name) is not None


NAME_RULE = ("an entry name is not a short id (lowercase letters, digits, - and _, up to "
             "32 characters, starting with a letter or digit)")


def _unmapped(net: Network) -> Network:
    """An IPv4-mapped IPv6 range (``::ffff:0:0/96`` or narrower) as its IPv4 range."""
    if net.version == 6 and net.prefixlen >= 96 and \
            net.network_address.ipv4_mapped is not None:
        return ipaddress.ip_network(
            f"{net.network_address.ipv4_mapped}/{net.prefixlen - 96}")
    return net


def _parse_network(text: str, key: str, console: bool = False) -> Network:
    """One address or range. ``console``: the console's narrower widest range applies,
    checked after an IPv4-mapped range is unmapped."""
    where = f"[{SECTION}] {key}"
    if not isinstance(text, str):
        raise ConfigError(f"{where}: an item is not text")
    if len(text) > MAX_ADDRESS_CHARS:
        raise ConfigError(f"{where}: an address or range is longer than "
                          f"{MAX_ADDRESS_CHARS} characters")
    if "%" in text:
        raise ConfigError(f"{where}: an item holds an IPv6 zone id (%), which is refused; "
                          "give the address without it")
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
    if console and net.prefixlen < CONSOLE_MIN_PREFIX[net.version]:
        raise ConfigError(f"{where}: a range is wider than "
                          f"/{CONSOLE_MIN_PREFIX[net.version]} (IPv{net.version}), the widest "
                          "the console takes; put a wider range in [known_sources] in "
                          "config.ini")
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
    return _networks(key, items, console=False)


def _networks(key: str, items: list, console: bool) -> tuple[Network, ...]:
    where = f"[{SECTION}] {key}"
    if not items:
        raise ConfigError(f"{where}: no address or range")
    if len(items) > MAX_NETWORKS:
        raise ConfigError(f"{where}: more than {MAX_NETWORKS} addresses and ranges")
    nets: list[Network] = []
    seen: set = set()
    for part in items:
        net = _parse_network(part, key, console)
        if net not in seen:
            seen.add(net)
            nets.append(net)
    return tuple(nets)


def split_items(text: object) -> list[str]:
    """The addresses and ranges of a console form field: one per line or comma separated;
    blank items are left out. Raises ConfigError for text that is too long."""
    if not isinstance(text, str):
        raise ConfigError(f"[{SECTION}] the addresses and ranges are not text")
    if len(text) > MAX_NETWORKS * (MAX_ADDRESS_CHARS + 2):
        raise ConfigError(f"[{SECTION}] more than {MAX_NETWORKS} addresses and ranges")
    return [p.strip() for p in re.split(r"[,\r\n]", text) if p.strip()]


def console_entry(name: object, items: list) -> tuple[str, tuple[Network, ...]]:
    """One console entry from its name and its items: the rules of ``[known_sources]`` with
    the console's widest range. Raises ConfigError naming the entry, never a value."""
    if not valid_name(name):
        raise ConfigError(f"[{SECTION}] {NAME_RULE}")
    if not isinstance(items, list):
        raise ConfigError(f"[{SECTION}] {name}: the value is not a list of addresses and "
                          "ranges")
    return name, _networks(name, items, console=True)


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
            raise ConfigError(f"[{SECTION}] {NAME_RULE}")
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


def config_summary(config) -> dict:
    """``[known_sources]`` alone, for the Settings screen's list of ``config.ini``: each
    entry's name and count, or the error (which names no value)."""
    known, error = load(config)
    return {"entries": known.summary()[:MAX_ENTRIES], "error": error}


def config_reader(path) -> Callable[[], Optional[KnownSources]]:
    """A function that reads ``[known_sources]`` from the config file at ``path`` as it is
    now, for the console's Settings screen, which shows a name added there after the console
    started as a clash. It answers None when the file cannot be read or parsed or the
    section is malformed; the caller then keeps the copy it read at start."""
    target = Path(path)

    def read() -> Optional[KnownSources]:
        cp = configparser.ConfigParser()
        try:
            with open(target, encoding="utf-8") as handle:
                cp.read_file(handle, source=str(target))
            return from_config(cp)
        except (OSError, UnicodeDecodeError, configparser.Error, ConfigError):
            return None

    return read


# ---- the console file ------------------------------------------------------------------------

def console_path(state_dir) -> Path:
    return Path(state_dir) / CONSOLE_FILE


def _console_entries(doc: object) -> Entries:
    if not isinstance(doc, dict) or set(doc) - {SECTION}:
        raise ConfigError(f"the file holds only [{SECTION}]")
    table = doc.get(SECTION, {})
    if not isinstance(table, dict):
        raise ConfigError(f"[{SECTION}] is not a table of name = [addresses and ranges]")
    if len(table) > MAX_ENTRIES:
        raise ConfigError(f"[{SECTION}] more than {MAX_ENTRIES} entries")
    return tuple(console_entry(name, items) for name, items in table.items())


def parse_console(raw: bytes) -> Entries:
    """The entries of the console file's bytes. Raises ConfigError (no value quoted)."""
    if len(raw) > MAX_FILE_BYTES:
        raise ConfigError(f"the file is larger than {MAX_FILE_BYTES} bytes")
    try:
        doc = tomllib.loads(raw.decode("utf-8"))
    except UnicodeDecodeError:
        raise ConfigError("the file is not UTF-8") from None
    # ValueError covers TOMLDecodeError and the parser's own limits.
    except (ValueError, RecursionError) as exc:
        raise ConfigError(f"the file is not valid TOML ({type(exc).__name__})") from None
    return _console_entries(doc)


def _read_file(path: Path, what: str, parse: Callable[[bytes], Entries]) -> Entries:
    """The entries of ``path`` (a regular file, never through a link); none when there is
    no file. Raises ConfigError naming ``what``, never a value: ReadError when the file
    could not be read, ConfigError when what is there is refused."""
    try:
        raw = read_regular(path, MAX_FILE_BYTES)
    except FileNotFoundError:
        return ()
    except OSError as exc:
        message = f"{what} cannot be read ({type(exc).__name__})"
        if isinstance(exc, NotRegularFile) or exc.errno == errno.ELOOP \
                or target_refused(path) in _NOT_A_FILE:
            raise ConfigError(message) from None       # a link or not a regular file
        raise ReadError(message) from None
    try:
        return parse(raw)
    except ConfigError as exc:
        raise ConfigError(f"{what}: {exc}") from None


def read_console(state_dir) -> Entries:
    """The console entries in ``<state dir>/known_sources.toml``; none without the file.
    Raises ConfigError naming the file."""
    return _read_file(console_path(state_dir), f"{CONSOLE_FILE} in the state folder",
                      parse_console)


def console_text(entries: Entries) -> str:
    lines = ["# Known sources added in the console's Settings screen. Each entry is a list",
             "# of addresses and ranges (/16 or narrower for IPv4, /48 for IPv6). Entries",
             "# in config.ini are not listed here. Read with [known_sources] in config.ini.",
             "", f"[{SECTION}]"]
    for name, nets in entries:
        lines.append(f"{name} = [{', '.join(json.dumps(str(n)) for n in nets)}]")
    return "\n".join(lines) + "\n"


def target_refused(path: Path) -> Optional[str]:
    """Why ``path`` cannot be replaced: something other than a regular file is there (a
    link is never followed or replaced). None when it is a regular file or absent."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"cannot be checked ({type(exc).__name__})"
    if stat.S_ISLNK(st.st_mode):
        return _NOT_A_FILE[0]
    if not stat.S_ISREG(st.st_mode):
        return _NOT_A_FILE[1]
    return None


def _write_atomic(path: Path, body: str) -> None:
    """Replace the console file or the published file with ``body`` (``_replace_synced``),
    then sync its folder. The file is in place once the rename is done, so a folder that
    cannot be synced after it is logged, not raised: the change was made."""
    _replace_synced(path, body)
    try:
        _sync_folder(path.parent)
    except OSError as exc:
        log.warning("known sources: the folder of %s could not be synced (%s); the file is "
                    "written", path.name, type(exc).__name__)


def write_record(path: Path, payload: dict) -> None:
    """Write one audit record as JSON, as the console file is written: owner-only, synced,
    renamed into place, and the folder synced, so the record is on disk before the change
    it describes. Raises OSError, also when the folder cannot be synced; the record is then
    taken away again, as the change it describes is not made."""
    path = Path(path)
    _replace_synced(path, json.dumps(payload, indent=2))
    try:
        _sync_folder(path.parent)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(path)
        raise


def _sync_folder(folder: Path) -> None:
    fd = os.open(str(folder), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _replace_synced(path: Path, body: str) -> None:
    """Replace ``path`` atomically (owner-only, 0600): a temporary file in its folder,
    flushed and synced, then renamed over it. The caller syncs the folder."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(body)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def console_body(state_dir, entries: Entries) -> str:
    """The console file's full text for ``entries``, read back and checked, and the target
    checked, without writing anything. Raises ConfigError for entries that would be refused
    or a target that is not a regular file."""
    body = console_text(entries)
    if parse_console(body.encode("utf-8")) != tuple(entries):
        raise ConfigError(f"{CONSOLE_FILE}: the entries do not survive being written")
    refused = target_refused(console_path(state_dir))
    if refused:
        raise ConfigError(f"{CONSOLE_FILE} {refused}")
    return body


def write_console_body(state_dir, body: str) -> None:
    """Replace the console file with ``body`` from ``console_body``. Raises OSError."""
    _write_atomic(console_path(state_dir), body)


def write_console(state_dir, entries: Entries) -> None:
    """Replace the console file with ``entries``. The text is read back before the swap,
    so a file that would be refused is never written. Raises ConfigError for entries that
    are refused or a target that is not a regular file, OSError when writing fails."""
    write_console_body(state_dir, console_body(state_dir, entries))


@contextlib.contextmanager
def console_lock(state_dir):
    """An exclusive lock beside the console file (``known_sources.toml.lock``), opened
    without following a link, so two consoles never interleave a change."""
    path = console_path(state_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path.with_name(path.name + ".lock")),
                 os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


# ---- the union -------------------------------------------------------------------------------

def combine(config_known: KnownSources, console: Entries,
            what: str = CONSOLE_FILE) -> KnownSources:
    """``config.ini``'s entries, then the console's (read from ``what``). Raises
    ConfigError when a console entry reuses a ``config.ini`` name or the two pass
    ``MAX_ENTRIES`` together."""
    names = set(config_known.names())
    for name, _nets in console:
        if name in names:
            raise ConfigError(f"{what}: [{SECTION}] {name}: the name is used in "
                              "config.ini; remove one of the two entries")
    if len(config_known.entries) + len(console) > MAX_ENTRIES:
        raise ConfigError(f"[{SECTION}] more than {MAX_ENTRIES} entries in config.ini and "
                          "the console together")
    if not console:
        return config_known
    return KnownSources(tuple(config_known.entries) + tuple(console))


def union(config, state_dir) -> KnownSources:
    """Every known source: ``[known_sources]`` and the console entries in ``state_dir``,
    or, with ``WINNIE_KNOWN_PUBLISHED`` set, the console entries of the published file it
    names (``state_dir`` is then not read for a console file). The one way the agents read
    them. Raises ConfigError for a malformed section or file, ReadError for a file that
    could not be read this time."""
    published = published_reader()
    if published is None:
        return combine(from_config(config), read_console(state_dir))
    conflict = reader_conflict(state_dir)
    if conflict:
        raise ConfigError(conflict)
    return combine(from_config(config), _published_entries(published), PUBLISHED_FILE)


# ---- a reader of the published file (a process without the console file) --------------------

_ABSENT_LOGGED: set = set()
READER_NO_CONSOLE = ("WINNIE_KNOWN_PUBLISHED is set: this process reads the published known "
                     "sources and does not run the console; edit them in the console of the "
                     "process that owns them")


def published_reader() -> Optional[Path]:
    """The published file this process reads in place of a console file
    (``WINNIE_KNOWN_PUBLISHED``), or None. Such a process never publishes or withdraws."""
    from agents import runtime

    return runtime.known_published()


def reader_conflict(state_dir) -> Optional[str]:
    """Why this process is refused at start: ``WINNIE_KNOWN_PUBLISHED`` is set and a
    console file is in its own state folder (whatever the file holds). None otherwise."""
    from agents import runtime

    if published_reader() is None or _signature(console_path(state_dir)) is None:
        return None
    return (f"{runtime.KNOWN_PUBLISHED_ENV} is set and {CONSOLE_FILE} is in the state "
            "folder: a process either keeps the console's file or reads the published one; "
            "unset the variable or give this process a state folder of its own")


def _published_entries(path: Path) -> Entries:
    """The entries of the published file at ``path``; none, said once at info level, when
    no file is there (no pipeline run has published one)."""
    entries = _read_file(path, PUBLISHED_FILE, _parse_withdrawn_refused)
    if not entries and _signature(path) is None and str(path) not in _ABSENT_LOGGED:
        _ABSENT_LOGGED.add(str(path))
        log.info("known sources: no %s published yet; [%s] in config.ini alone applies",
                 PUBLISHED_FILE, SECTION)
    return entries


@dataclass(frozen=True)
class Parts:
    """Both lists apart, each with its problem, for the console. Never raises."""
    config: KnownSources
    console: Entries
    config_error: Optional[str]
    console_error: Optional[str]


def parts(config, state_dir) -> Parts:
    cfg, cfg_error = load(config)
    try:
        console = read_console(state_dir)
        combine(cfg, console)
        console_error = None
    except ConfigError as exc:
        console, console_error = (), str(exc)[:300]
        try:
            console = read_console(state_dir)
        except ConfigError:
            pass
    return Parts(cfg, console, cfg_error, console_error)


# ---- the published file (the traps) ----------------------------------------------------------

def published_path(config, base_dir=None, override=None) -> Optional[Path]:
    """Where the console entries are published for the traps: ``known_sources.json``
    beside the overlay file, when an overlay is configured (``--overlay``,
    ``WINNIE_OVERLAY`` or ``[scenario] overlay``); None otherwise."""
    from agents import runtime

    if not runtime.overlay_configured(config, override):
        return None
    return runtime.overlay_path(config, base_dir, override).parent / PUBLISHED_FILE


def published_text(console: Entries, withdrawn: bool = False) -> str:
    """The published file's text. ``withdrawn``: an empty list written because the
    console's file was refused, marked ``"withdrawn": true``."""
    doc: dict = {"version": PUBLISHED_VERSION,
                 "entries": [{"name": name, "networks": [str(n) for n in nets]}
                             for name, nets in console]}
    if withdrawn:
        if console:
            raise ConfigError("a withdrawn list holds no entries")
        doc["withdrawn"] = True
    return json.dumps(doc, indent=1) + "\n"


WITHDRAWN = (f"the console's known sources were withdrawn by the pipeline because its "
             f"[{SECTION}] in config.ini or {CONSOLE_FILE} in its state folder is refused "
             "(malformed, or an entry reuses a config.ini name); fix it there, and the next "
             "pipeline run publishes the entries again")


def parse_published(raw: bytes) -> Entries:
    """The entries of a published file's bytes; a withdrawn list holds none. Raises
    ConfigError (no value quoted)."""
    return _parse_published(raw)[0]


def _parse_withdrawn_refused(raw: bytes) -> Entries:
    """As ``parse_published``, for a process that reads the file to decide what to leave
    out of an export: a withdrawn list is refused (``WITHDRAWN``), not taken as empty."""
    entries, withdrawn = _parse_published(raw)
    if withdrawn:
        raise ConfigError(WITHDRAWN)
    return entries


def _parse_published(raw: bytes) -> tuple[Entries, bool]:
    if len(raw) > MAX_FILE_BYTES:
        raise ConfigError(f"the file is larger than {MAX_FILE_BYTES} bytes")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ConfigError("the file is not JSON") from None
    if not isinstance(doc, dict) or doc.get("version") != PUBLISHED_VERSION \
            or set(doc) - {"withdrawn"} != {"version", "entries"} \
            or not isinstance(doc["entries"], list):
        raise ConfigError("the file is not in the expected form")
    withdrawn = "withdrawn" in doc
    if withdrawn and (doc["withdrawn"] is not True or doc["entries"]):
        raise ConfigError("the file is not in the expected form")
    if len(doc["entries"]) > MAX_ENTRIES:
        raise ConfigError(f"more than {MAX_ENTRIES} entries")
    out = []
    seen: set = set()
    for item in doc["entries"]:
        if not isinstance(item, dict) or set(item) != {"name", "networks"}:
            raise ConfigError("an entry is not in the expected form")
        name, nets = console_entry(item["name"], item["networks"])
        if name in seen:
            raise ConfigError(f"[{SECTION}] {name}: named twice")
        seen.add(name)
        out.append((name, nets))
    return tuple(out), withdrawn


def read_published(path) -> Entries:
    """The entries of a published file, as the traps read it: a withdrawn list holds none,
    as an empty one does. Raises ConfigError (no value quoted); a missing file holds none."""
    return _read_file(Path(path), PUBLISHED_FILE, parse_published)


def publish(path: Path, console: Entries, withdrawn: bool = False) -> bool:
    """Write the console entries (only those) to ``path`` for the traps, an empty list
    when there are none, marked when ``withdrawn``. Nothing is written when the file
    already says the same. True when the file was written. Raises ConfigError for a target
    that is not a regular file, OSError when writing fails."""
    body = published_text(console, withdrawn)
    if _parse_published(body.encode("utf-8")) != (tuple(console), withdrawn):
        raise ConfigError("the entries do not survive being written")
    refused = target_refused(path)
    if refused:
        raise ConfigError(f"{PUBLISHED_FILE} {refused}")
    try:
        if read_regular(path, MAX_FILE_BYTES) == body.encode("utf-8"):
            return False
    except OSError:
        pass
    _write_atomic(path, body)
    return True


def publish_console(config, state_dir, base_dir=None, override=None) -> Optional[dict]:
    """One pipeline run's publication: the console entries in ``state_dir`` written beside
    the configured overlay. ``{"status": ...}`` or ``{"error": ...}`` (no value quoted);
    None when there is nothing to do: no overlay configured, or neither a console file nor
    a published file (an empty list then keeps nothing alive), or a process that reads the
    published file (``published_reader``)."""
    path = published_path(config, base_dir, override)
    if path is None or published_reader() is not None:
        return None
    if _signature(console_path(state_dir)) is None and _signature(path) is None:
        return None
    try:
        console = read_console(state_dir)
        combine(from_config(config), console)
        written = publish(path, console)
    except ConfigError as exc:
        return {"error": str(exc)[:300]}
    except OSError as exc:
        return {"error": f"{PUBLISHED_FILE} could not be written ({type(exc).__name__})"}
    return {"status": "written" if written else "unchanged", "entries": len(console)}


def withdraw_console(config, state_dir, base_dir=None, override=None) -> Optional[dict]:
    """For a run that refuses because the union cannot be built (a console file whose
    content is refused, or a console entry with a name ``config.ini`` uses; never a file
    that could not be read this time, ``ReadError``): publish an empty list marked
    withdrawn, so the traps stop honoring entries the operator may have meant to remove and
    a reader of the published file (``WINNIE_KNOWN_PUBLISHED``) refuses its pass rather
    than take the list as empty. None when there
    is nothing to withdraw: no overlay configured, neither a console file nor a published
    file, or a process that reads the published file (``published_reader``)."""
    path = published_path(config, base_dir, override)
    if path is None or published_reader() is not None:
        return None
    if _signature(console_path(state_dir)) is None and _signature(path) is None:
        return None
    try:
        written = publish(path, (), withdrawn=True)
    except ConfigError as exc:
        return {"error": str(exc)[:300]}
    except OSError as exc:
        return {"error": f"{PUBLISHED_FILE} could not be written ({type(exc).__name__})"}
    return {"status": "withdrawn" if written else "unchanged", "entries": 0}


# ---- a live view -----------------------------------------------------------------------------

def _signature(path: Optional[Path]) -> Optional[tuple]:
    if path is None:
        return None
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return st.st_mtime_ns, st.st_size, st.st_ino, st.st_mode


class LiveKnown:
    """``config.ini``'s entries and the entries of one file, re-read by ``refresh`` when
    the file changes (its mtime, size, inode or type). The console reads its own file this
    way and the traps the published file. A missing file holds no entries. A file that is
    refused or malformed leaves ``config.ini``'s entries alone in force, with ``error``
    set and logged once per change, without values. A file that cannot be read this time
    (``ReadError``) leaves the entries in force as they were, logs one error, and is read
    again at the next check. Looks up as ``KnownSources`` does and is safe to share
    between threads."""

    live = True

    def __init__(self, base: KnownSources, path: Optional[Path],
                 reader: Callable[[Path], Entries], *, what: str = CONSOLE_FILE) -> None:
        self.base = base
        self.path = Path(path) if path is not None else None
        self.reader = reader
        self.what = what
        self.generation = 0
        self.error: Optional[str] = None
        self.file_entries: Entries = ()
        self._current = base
        self._sig: object = _MISS
        self._lock = threading.Lock()
        self.refresh()

    def refresh(self) -> bool:
        """Read the file again when it changed. True when the entries in force changed."""
        if self.path is None:
            return False
        with self._lock:
            sig = _signature(self.path)
            if sig == self._sig:
                return False
            error = None
            entries: Entries = ()
            try:
                entries = self.reader(self.path)     # a missing file holds none
                combine(self.base, entries)
            except ReadError as exc:
                # Nothing is known about the content: the entries in force stay, and the
                # signature stays unset, so the next check reads the file again.
                self._sig = _MISS
                error = str(exc)[:300]
                if error != self.error:
                    log.error("known sources: %s; the entries last read stay in force",
                              error)
                self.error = error
                return False
            except ConfigError as exc:
                error, entries = str(exc)[:300], ()
            self._sig = sig
            if error != self.error:
                if error:
                    log.error("known sources: %s; only [%s] in config.ini is in force",
                              error, SECTION)
                elif self.error:
                    log.info("known sources: %s is read again", self.what)
            self.error = error
            new = combine(self.base, entries) if entries else self.base
            changed = new.entries != self._current.entries
            self.file_entries = entries
            self._current = new
            if changed:
                self.generation += 1
            return changed

    @property
    def current(self) -> KnownSources:
        return self._current

    @property
    def entries(self):
        return self._current.entries

    def __bool__(self) -> bool:
        return bool(self._current)

    def names(self) -> list[str]:
        return self._current.names()

    def entry_for(self, address: object) -> Optional[str]:
        return self._current.entry_for(address)

    def holds(self, address: object) -> bool:
        return self._current.holds(address)

    def entry_overlapping(self, target: object) -> Optional[str]:
        return self._current.entry_overlapping(target)

    def networks(self) -> list[Network]:
        return self._current.networks()

    def summary(self) -> list[dict]:
        return self._current.summary()


def console_view(base: KnownSources, state_dir) -> LiveKnown:
    """``base`` and the console file in ``state_dir``, re-read on change."""
    return LiveKnown(base, console_path(state_dir),
                     lambda p: _read_file(p, f"{CONSOLE_FILE} in the state folder",
                                          parse_console))


def for_console(config, state_dir) -> LiveKnown:
    """The console's view: ``[known_sources]`` and its own file, re-read on change. A
    malformed section leaves no entry from it (``_run`` refuses one before the console
    starts)."""
    cfg, _error = load(config)
    return console_view(cfg, state_dir)


def for_traps(config, base_dir=None) -> LiveKnown:
    """The traps' view: ``[known_sources]`` and the published file, re-read on change. A
    malformed section is logged and leaves its entries out; the published entries still
    apply. Without a configured overlay only ``config.ini``'s entries apply. A published
    file that is not there holds no entries (no console entry was ever published); one
    that is there and malformed is logged once."""
    cfg, error = load(config)
    if error:
        log.error("%s; no source of [%s] is treated as known", error, SECTION)
    path = published_path(config, base_dir)
    return LiveKnown(cfg, path, read_published, what=PUBLISHED_FILE)
