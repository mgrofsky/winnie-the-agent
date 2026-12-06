"""SQLite store of threat feed entries, its refresh and its lookups.

One file (by default ``<state-dir>/feeds.sqlite``) holds every enabled feed:

- ``feeds``: one row per feed with its name, kind, fetch time, entry count, last error and
  expiry. ``num`` is a small integer that the entry tables use in place of the text id.
- ``feed_nets``: address entries as networks keyed for exact lookup: family (4 or 6),
  prefix length and network value. IPv4 values are the 32-bit network address; IPv6 values
  are the upper 64 bits of the network address stored as a signed 64-bit integer (the
  unsigned value minus 2**64 when the top bit is set). IPv4 prefixes run from /8 to /32 and
  IPv6 prefixes from /19 to /64.
- ``feed_values``: exact-match keys for hashes (the 32 raw bytes of a SHA-256), domains and
  URLs (their UTF-8 bytes).

A row of kind ``stix`` (a STIX rule source's simple indicators, ``agents.stixmatch``) holds
entries of several kinds, given as ``(kind, value)`` pairs; each goes to the table of its
own kind, and a lookup answers with that kind.

Both entry tables are ``WITHOUT ROWID`` with the lookup key as primary key, so the table is
its own index. A lookup for one address asks for that address's network at every allowed
prefix length in one query: 25 (IPv4) or 46 (IPv6) primary key probes.

A refresh builds a new file beside the old one, copies the other feeds' rows across, and
puts it in place with ``os.replace``, so a reader sees the old store or the new one. A
reader opens the file read-only and reopens it when its inode, size or time changes.
"""

from __future__ import annotations

import contextlib
import datetime
import fcntl
import ipaddress
import os
import re
import secrets
import sqlite3
import threading
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator, Optional, Sequence, Union

from agents.addresses import is_public
from agents import feedparse

SCHEMA_VERSION = 1
MAX_MATCHES_PER_LOOKUP = 8
MAX_NAME_LEN = 120
MAX_ERROR_LEN = 300
MAX_FEEDS = 500
FEED_ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,47}")
# "stix": a STIX rule source's simple indicators (``agents.stixmatch``), entries of every
# other kind in one row, written as (kind, value) pairs.
MIXED_KIND = "stix"
ENTRY_KINDS = ("address", "hash", "domain", "url")
KINDS = ENTRY_KINDS + (MIXED_KIND,)
_VALUE_KIND_CODES = {"hash": 1, "domain": 2, "url": 3}
READER_BUSY_TIMEOUT = 0.2
WRITER_BUSY_TIMEOUT = 5.0
_INSERT_BATCH = 50_000

V4_PREFIXES = tuple(range(feedparse.MIN_IPV4_PREFIX, 33))
V6_PREFIXES = tuple(range(feedparse.MIN_IPV6_PREFIX, feedparse.IPV6_KEY_PREFIX + 1))

_SCHEMA = (
    "CREATE TABLE feeds (id TEXT PRIMARY KEY, num INTEGER NOT NULL UNIQUE, name TEXT NOT NULL,"
    " kind TEXT NOT NULL, fetched_at INTEGER, entry_count INTEGER NOT NULL DEFAULT 0,"
    " last_error TEXT, expires_at INTEGER)",
    "CREATE TABLE feed_nets (family INTEGER NOT NULL, prefix INTEGER NOT NULL,"
    " value INTEGER NOT NULL, fnum INTEGER NOT NULL,"
    " PRIMARY KEY (family, prefix, value, fnum)) WITHOUT ROWID",
    "CREATE TABLE feed_values (kind INTEGER NOT NULL, key BLOB NOT NULL, fnum INTEGER NOT NULL,"
    " PRIMARY KEY (kind, key, fnum)) WITHOUT ROWID",
)

# The lookup statements are constant; only the bound values change.
_NET_LOOKUP_V4 = (
    "WITH q(p, v) AS (VALUES " + ", ".join(["(?, ?)"] * len(V4_PREFIXES)) + ") "
    "SELECT f.id, f.name, f.kind, n.family, n.prefix, n.value, f.fetched_at "
    "FROM q CROSS JOIN feed_nets n ON n.family = 4 AND n.prefix = q.p AND n.value = q.v "
    "JOIN feeds f ON f.num = n.fnum "
    "WHERE (f.expires_at IS NULL OR f.expires_at > ?) "
    "ORDER BY n.prefix DESC, f.id LIMIT ?")
_NET_LOOKUP_V6 = (
    "WITH q(p, v) AS (VALUES " + ", ".join(["(?, ?)"] * len(V6_PREFIXES)) + ") "
    "SELECT f.id, f.name, f.kind, n.family, n.prefix, n.value, f.fetched_at "
    "FROM q CROSS JOIN feed_nets n ON n.family = 6 AND n.prefix = q.p AND n.value = q.v "
    "JOIN feeds f ON f.num = n.fnum "
    "WHERE (f.expires_at IS NULL OR f.expires_at > ?) "
    "ORDER BY n.prefix DESC, f.id LIMIT ?")
_VALUE_LOOKUP = (
    "SELECT f.id, f.name, f.kind, f.fetched_at FROM feed_values v "
    "JOIN feeds f ON f.num = v.fnum "
    "WHERE v.kind = ? AND v.key = ? AND (f.expires_at IS NULL OR f.expires_at > ?) "
    "ORDER BY f.id LIMIT ?")


class FeedStoreError(Exception):
    """A store write that cannot be done. The message holds no feed content."""


@dataclass(frozen=True)
class FeedMeta:
    """What a refresh records about one feed. Times are timezone-aware datetimes."""
    id: str
    name: str
    kind: str
    fetched_at: datetime.datetime
    expires_at: Optional[datetime.datetime] = None


@dataclass(frozen=True)
class FeedMatch:
    feed_id: str
    feed_name: str
    kind: str
    value: str          # the network in CIDR form, or the hash, domain or URL
    feed_date: str      # the feed's fetched_at, ISO 8601 UTC to the second


@dataclass(frozen=True)
class FeedStatus:
    feed_id: str
    name: str
    kind: str
    entry_count: int
    fetched_at: Optional[str]
    expires_at: Optional[str]
    last_error: Optional[str]
    stale: bool


# ---- shared helpers ------------------------------------------------------------------------

def _epoch(dt: Optional[datetime.datetime]) -> Optional[int]:
    if dt is None:
        return None
    if not isinstance(dt, datetime.datetime) or dt.tzinfo is None:
        raise FeedStoreError("times must be timezone-aware datetimes")
    return int(dt.timestamp())


def _iso(epoch: Optional[int]) -> Optional[str]:
    if epoch is None:
        return None
    try:
        return datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc) \
            .isoformat(timespec="seconds").replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError, TypeError):
        return None


def _now_epoch(now: Optional[datetime.datetime]) -> int:
    if now is None:
        return int(datetime.datetime.now(datetime.timezone.utc).timestamp())
    return int(now.timestamp())


def _to_signed64(u: int) -> int:
    return u - (1 << 64) if u >= (1 << 63) else u


def _to_unsigned64(s: int) -> int:
    return s + (1 << 64) if s < 0 else s


def v6_key(upper64: int) -> int:
    """The stored form of an unsigned upper-64-bit IPv6 value (a signed 64-bit integer)."""
    if not 0 <= upper64 < (1 << 64):
        raise ValueError("upper64 out of range")
    return _to_signed64(upper64)


def _net_row(net) -> tuple[int, int, int]:
    """(family, prefix, value) for a network, after checking the store's width rules."""
    if isinstance(net, ipaddress.IPv4Network):
        if not feedparse.MIN_IPV4_PREFIX <= net.prefixlen <= 32:
            raise FeedStoreError("IPv4 network outside the allowed prefix lengths")
        return 4, net.prefixlen, int(net.network_address)
    if isinstance(net, ipaddress.IPv6Network):
        if not feedparse.MIN_IPV6_PREFIX <= net.prefixlen <= feedparse.IPV6_KEY_PREFIX:
            raise FeedStoreError("IPv6 network outside the allowed prefix lengths")
        return 6, net.prefixlen, _to_signed64(int(net.network_address) >> 64)
    raise FeedStoreError("address entries must be networks")


def _value_key(kind: str, value: str) -> Optional[bytes]:
    """The stored key for a hash, domain or URL entry, or None when it does not normalize."""
    norm = feedparse.normalize_value(kind, value)
    if norm is None:
        return None
    if kind == "hash":
        return bytes.fromhex(norm)
    return norm.encode("utf-8")


def _check_id(feed_id: object) -> str:
    if not isinstance(feed_id, str) or not FEED_ID_RE.fullmatch(feed_id):
        raise FeedStoreError("feed id must match [a-z0-9][a-z0-9_-]{0,47}")
    return feed_id


def _clean_text(text: object, limit: int) -> str:
    """Printable text, control characters replaced, cut to ``limit`` characters."""
    s = str(text)[: limit * 2]
    s = "".join(ch if ch.isprintable() else " " for ch in s)
    return s[:limit]


def _check_meta(meta: FeedMeta) -> FeedMeta:
    _check_id(meta.id)
    if meta.kind not in KINDS:
        raise FeedStoreError("unknown feed kind")
    if not isinstance(meta.name, str) or not meta.name.strip() or len(meta.name) > MAX_NAME_LEN:
        raise FeedStoreError("feed name must be 1 to %d characters" % MAX_NAME_LEN)
    _epoch(meta.fetched_at)
    _epoch(meta.expires_at)
    return meta


def _ro_uri(path: Path) -> str:
    return "file:" + urllib.parse.quote(str(path.resolve())) + "?mode=ro"


@contextlib.contextmanager
def _writer_lock(path: Path) -> Iterator[None]:
    """One writer at a time per store; released when the lock file closes."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path) + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _unlink_quietly(*paths: str) -> None:
    for p in paths:
        with contextlib.suppress(OSError):
            os.unlink(p)


def _fsync_dir(directory: Path) -> None:
    with contextlib.suppress(OSError):
        fd = os.open(str(directory), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _old_usable(path: Path) -> bool:
    """Whether the current store can be carried over into a rebuild.

    A store that is missing, corrupt (not a database, malformed, failing ``quick_check``) or
    of another schema version gives False: the new file then holds only the feed being
    written. Any other failure (busy, permissions, I/O) raises, so a transient problem never
    drops the other feeds.
    """
    if not path.exists():
        return False
    try:
        con = sqlite3.connect(_ro_uri(path), uri=True, timeout=WRITER_BUSY_TIMEOUT)
    except sqlite3.OperationalError as exc:
        raise FeedStoreError("the current store cannot be opened") from exc
    try:
        if con.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
            return False
        if con.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            return False
        con.execute("SELECT count(*) FROM feeds").fetchone()
        return True
    except sqlite3.OperationalError as exc:
        raise FeedStoreError("the current store is busy or cannot be read") from exc
    except sqlite3.DatabaseError:
        return False
    finally:
        con.close()


def _rebuild(path: Path, *, drop_id: str, meta: Optional[FeedMeta],
             entries: Optional[Iterable], allow_empty: bool = False,
             only_if_missing: bool = False) -> int:
    """Write a new store with every feed except ``drop_id`` carried over, plus ``meta`` and
    its entries when given, then put it in place. Returns the new feed's entry count.
    With ``only_if_missing`` a store that exists once the writer lock is held is left as
    it is."""
    path = Path(path)
    tmp = str(path.parent / (".%s.%s.tmp" % (path.name, secrets.token_hex(6))))
    with _writer_lock(path):
        if only_if_missing and path.exists():
            return 0
        carry = _old_usable(path)
        fd = os.open(tmp, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        con: Optional[sqlite3.Connection] = None
        try:
            con = sqlite3.connect("file:" + urllib.parse.quote(tmp), uri=True,
                                  isolation_level=None)
            con.execute("PRAGMA journal_mode = OFF")
            con.execute("PRAGMA synchronous = OFF")
            con.execute("PRAGMA user_version = %d" % SCHEMA_VERSION)
            for stmt in _SCHEMA:
                con.execute(stmt)
            if carry:
                _carry_over(con, path, drop_id)
            con.execute("BEGIN")
            count = 0
            if meta is not None:
                count = _insert_feed(con, meta, entries or (), allow_empty=allow_empty)
            con.execute("COMMIT")
            if carry:
                con.execute("DETACH DATABASE old")
            con.close()
            con = None
            fd = os.open(tmp, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
            _fsync_dir(path.parent)
            return count
        except BaseException:
            if con is not None:
                with contextlib.suppress(Exception):
                    con.close()
            _unlink_quietly(tmp, tmp + "-journal")
            raise


def _carry_over(new: sqlite3.Connection, old_path: Path, drop_id: str) -> None:
    """Copy every feed but ``drop_id`` from the current store (attached read-only)."""
    try:
        new.execute("ATTACH DATABASE ? AS old", (_ro_uri(old_path),))
        new.execute("INSERT INTO main.feeds SELECT id, num, name, kind, fetched_at, entry_count,"
                    " last_error, expires_at FROM old.feeds WHERE id != ?", (drop_id,))
        new.execute("INSERT INTO main.feed_nets SELECT family, prefix, value, fnum"
                    " FROM old.feed_nets WHERE fnum IN (SELECT num FROM main.feeds)")
        new.execute("INSERT INTO main.feed_values SELECT kind, key, fnum"
                    " FROM old.feed_values WHERE fnum IN (SELECT num FROM main.feeds)")
    except sqlite3.Error as exc:
        raise FeedStoreError("the current store cannot be carried over") from exc


def _insert_feed(con: sqlite3.Connection, meta: FeedMeta, entries: Iterable, *,
                 allow_empty: bool = False) -> int:
    row = con.execute("SELECT coalesce(max(num), 0) + 1, count(*) FROM feeds").fetchone()
    num, nfeeds = row
    if nfeeds >= MAX_FEEDS:
        raise FeedStoreError("too many feeds in the store")
    if meta.kind == MIXED_KIND:
        count = _insert_mixed(con, num, entries)
    elif meta.kind == "address":
        rows = sorted({(*_net_row(net), num) for net in entries})
        for i in range(0, len(rows), _INSERT_BATCH):
            con.executemany("INSERT INTO feed_nets VALUES (?, ?, ?, ?)",
                            rows[i:i + _INSERT_BATCH])
        count = len(rows)
    else:
        # One sorted list of keys is the only copy held; duplicates sit side by side and
        # are skipped as the rows are written, so no set and no list of rows is built.
        keys = sorted(_entry_key(meta.kind, value) for value in entries)
        code = _VALUE_KIND_CODES[meta.kind]
        written = [0]

        def value_rows() -> Iterator[tuple]:
            last = None
            for key in keys:
                if key != last:
                    written[0] += 1
                    last = key
                    yield (code, key, num)

        con.executemany("INSERT INTO feed_values VALUES (?, ?, ?)", value_rows())
        count = written[0]
    if not count and not allow_empty:
        raise FeedStoreError("a feed needs at least one entry")
    con.execute("INSERT INTO feeds VALUES (?, ?, ?, ?, ?, ?, NULL, ?)",
                (meta.id, num, meta.name, meta.kind, _epoch(meta.fetched_at), count,
                 _epoch(meta.expires_at)))
    return count


def _insert_mixed(con: sqlite3.Connection, num: int, entries: Iterable) -> int:
    """A mixed row's entries: (kind, value) pairs, addresses as networks or their text."""
    nets: set = set()
    values: set = set()
    for item in entries:
        if not (isinstance(item, tuple) and len(item) == 2 and item[0] in ENTRY_KINDS):
            raise FeedStoreError("an entry does not fit the feed's kind")
        kind, value = item
        if kind == "address":
            net = value if isinstance(value, (ipaddress.IPv4Network, ipaddress.IPv6Network)) \
                else None
            if net is None:
                found, _reason = feedparse.normalize_address(str(value))
                if len(found) != 1:
                    raise FeedStoreError("an entry does not fit the feed's kind")
                net = found[0]
            nets.add((*_net_row(net), num))
        else:
            values.add((_VALUE_KIND_CODES[kind], _entry_key(kind, value), num))
    con.executemany("INSERT INTO feed_nets VALUES (?, ?, ?, ?)", sorted(nets))
    con.executemany("INSERT INTO feed_values VALUES (?, ?, ?)", sorted(values))
    return len(nets) + len(values)


def _entry_key(kind: str, value: object) -> bytes:
    """The stored key of one hash, domain or URL entry: a string of the feed's kind, or for
    a hash feed also its 32 raw bytes (``feedparse.parse_feed(compact=True)``)."""
    if kind == "hash" and isinstance(value, bytes) and len(value) == 32:
        return value
    key = _value_key(kind, value) if isinstance(value, str) else None
    if key is None:
        raise FeedStoreError("an entry does not fit the feed's kind")
    return key


# ---- writers -------------------------------------------------------------------------------

def replace_feed(path: Union[str, Path], meta: FeedMeta, entries: Iterable, *,
                 allow_empty: bool = False) -> int:
    """Replace one feed's entries and clear its last error. Every other feed is carried
    over unchanged. ``entries`` are networks for an address feed and strings otherwise
    (``ParseResult.entries``); a hash feed also takes each SHA-256 as its 32 raw bytes
    (``parse_feed(compact=True)``). No entries raises, unless ``allow_empty``: the feed is then
    kept as a row with ``entry_count`` 0 and its old rows are removed. Returns the number
    of entries stored."""
    _check_meta(meta)
    return _rebuild(Path(path), drop_id=meta.id, meta=meta, entries=entries,
                    allow_empty=allow_empty)


def touch_feed(path: Union[str, Path], feed_id: str, *, fetched_at: datetime.datetime,
               expires_at: Optional[datetime.datetime]) -> None:
    """Set a feed's fetch and expiry times and clear its last error, in place, keeping its
    entries (a not-modified answer). A missing store or feed raises ``FeedStoreError``."""
    _check_id(feed_id)
    fetched, expires = _epoch(fetched_at), _epoch(expires_at)
    if fetched is None:
        raise FeedStoreError("fetched_at is required")
    path = Path(path)
    if not path.exists():
        raise FeedStoreError("the store does not exist")
    with _writer_lock(path):
        try:
            con = sqlite3.connect(str(path), timeout=WRITER_BUSY_TIMEOUT, isolation_level=None)
        except sqlite3.Error as exc:
            raise FeedStoreError("the store cannot be opened") from exc
        try:
            if con.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
                raise FeedStoreError("the store has another schema version")
            cur = con.execute("UPDATE feeds SET fetched_at = ?, expires_at = ?, last_error = NULL"
                              " WHERE id = ?", (fetched, expires, feed_id))
            if cur.rowcount == 0:
                raise FeedStoreError("the feed is not in the store")
        except sqlite3.Error as exc:
            raise FeedStoreError("the store cannot be updated") from exc
        finally:
            con.close()


def remove_feed(path: Union[str, Path], feed_id: str) -> None:
    """Drop one feed and its entries. A missing store or feed is not an error."""
    _check_id(feed_id)
    path = Path(path)
    if not path.exists():
        return
    _rebuild(path, drop_id=feed_id, meta=None, entries=None)


def record_error(path: Union[str, Path], feed_id: str, message: str, *,
                 name: str = "", kind: str = "") -> None:
    """Store the last error of a feed and keep its last good rows. A feed not yet in the
    store gets a row with no entries (``name`` and ``kind`` describe it); a missing store
    is created. The error text is bounded and stripped of control characters."""
    _check_id(feed_id)
    text = _clean_text(message, MAX_ERROR_LEN)
    name = _clean_text(name or feed_id, MAX_NAME_LEN)
    kind = kind if kind in KINDS else "address"
    path = Path(path)
    if not path.exists():
        # Another writer may store this feed before the lock is held; never drop its rows.
        _rebuild(path, drop_id="", meta=None, entries=None, only_if_missing=True)
    with _writer_lock(path):
        try:
            con = sqlite3.connect(str(path), timeout=WRITER_BUSY_TIMEOUT, isolation_level=None)
        except sqlite3.Error as exc:
            raise FeedStoreError("the store cannot be opened") from exc
        try:
            if con.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
                raise FeedStoreError("the store has another schema version")
            con.execute("BEGIN IMMEDIATE")
            cur = con.execute("UPDATE feeds SET last_error = ? WHERE id = ?", (text, feed_id))
            if cur.rowcount == 0:
                num, nfeeds = con.execute(
                    "SELECT coalesce(max(num), 0) + 1, count(*) FROM feeds").fetchone()
                if nfeeds >= MAX_FEEDS:
                    raise FeedStoreError("too many feeds in the store")
                con.execute("INSERT INTO feeds (id, num, name, kind, entry_count, last_error) "
                            "VALUES (?, ?, ?, ?, 0, ?)", (feed_id, num, name, kind, text))
            con.execute("COMMIT")
        except sqlite3.Error as exc:
            with contextlib.suppress(sqlite3.Error):
                con.execute("ROLLBACK")
            raise FeedStoreError("the store cannot be updated") from exc
        finally:
            con.close()


# ---- reader --------------------------------------------------------------------------------

def _parse_excludes(exclude: Sequence) -> list:
    nets = []
    for item in exclude or ():
        try:
            net = ipaddress.ip_network(str(item).split("%", 1)[0], strict=False)
        except ValueError:
            continue
        if net.version == 6 and net.network_address.ipv4_mapped is not None \
                and net.prefixlen >= 96:
            net = ipaddress.IPv4Network((net.network_address.ipv4_mapped, net.prefixlen - 96))
        nets.append(net)
    return nets


class FeedReader:
    """Read-only lookups for triage and the console. Never raises; a missing, corrupt or
    busy store answers with no matches. Reopened when the file's inode, size or time
    changes, so a refresh is picked up on the next lookup."""

    def __init__(self, path: Union[str, Path]) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._signature: Optional[tuple] = None
        self._con: Optional[sqlite3.Connection] = None

    def close(self) -> None:
        with self._lock:
            self._drop()

    def _drop(self) -> None:
        if self._con is not None:
            with contextlib.suppress(Exception):
                self._con.close()
        self._con = None

    def _connection(self) -> Optional[sqlite3.Connection]:
        """The open connection for the current file, under ``self._lock``."""
        try:
            st = os.stat(self.path)
            signature = (st.st_ino, st.st_size, st.st_mtime_ns)
        except OSError:
            self._drop()
            self._signature = None
            return None
        if signature != self._signature or self._con is None:
            # The signature is kept only once the file opens and has the right schema, so
            # a failed or busy open is retried on the next lookup.
            self._drop()
            self._signature = None
            try:
                con = sqlite3.connect(_ro_uri(self.path), uri=True,
                                      timeout=READER_BUSY_TIMEOUT, check_same_thread=False)
            except Exception:  # noqa: BLE001 - a bad file answers with no matches
                return None
            try:
                if con.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
                    con.close()
                    return None
            except Exception:  # noqa: BLE001 - a bad file answers with no matches
                con.close()
                return None
            self._con, self._signature = con, signature
        return self._con

    def _query(self, sql: str, params: Sequence) -> list:
        with self._lock:
            con = self._connection()
            if con is None:
                return []
            try:
                return con.execute(sql, params).fetchall()
            except Exception:  # noqa: BLE001 - a busy or corrupt file answers with no matches
                # Reopen on the next lookup rather than waiting for the file to change.
                self._drop()
                self._signature = None
                return []

    def lookup_address(self, value: object, *, now: Optional[datetime.datetime] = None,
                       exclude: Sequence = (),
                       only: Optional[Iterable[str]] = None) -> list[FeedMatch]:
        """The feeds whose networks hold ``value``, most specific first, then by feed id;
        at most ``MAX_MATCHES_PER_LOOKUP``. A non-public or excluded address matches none.
        With ``only``, feeds whose id is not in it do not match, and the cap counts the
        rest."""
        try:
            ip = ipaddress.ip_address(str(value).split("%", 1)[0].strip())
            if ip.version == 6 and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            if not is_public(str(ip)):
                return []
            if any(ip.version == n.version and ip in n for n in _parse_excludes(exclude)):
                return []
            n = int(ip)
            if ip.version == 4:
                params: list = []
                for p in V4_PREFIXES:
                    params += [p, (n >> (32 - p)) << (32 - p)]
                sql = _NET_LOOKUP_V4
            else:
                upper = n >> 64
                params = []
                for p in V6_PREFIXES:
                    params += [p, _to_signed64((upper >> (64 - p)) << (64 - p))]
                sql = _NET_LOOKUP_V6
            params.append(_now_epoch(now))
            if only is not None:
                ids = sorted({i for i in only if isinstance(i, str)})[:MAX_FEEDS]
                if not ids:
                    return []
                sql = sql.replace("ORDER BY", "AND f.id IN (%s) ORDER BY"
                                  % ", ".join("?" * len(ids)))
                params += ids
            params.append(MAX_MATCHES_PER_LOOKUP)
            out = []
            # The match's kind is the entry's: an address, also in a mixed (STIX) row.
            for fid, name, _kind, family, prefix, val, fetched in self._query(sql, params):
                if family == 4:
                    net = ipaddress.IPv4Network((val, prefix))
                else:
                    net = ipaddress.IPv6Network((_to_unsigned64(val) << 64, prefix))
                out.append(FeedMatch(fid, name, "address", str(net), _iso(fetched) or ""))
            return out
        except Exception:  # noqa: BLE001 - never raises into a caller
            return []

    def lookup_value(self, kind: str, key: object, *,
                     now: Optional[datetime.datetime] = None,
                     only: Optional[Iterable[str]] = None) -> list[FeedMatch]:
        """The feeds holding a hash, domain or URL exactly, by feed id; capped. With
        ``only``, feeds whose id is not in it do not match."""
        try:
            if kind not in _VALUE_KIND_CODES or not isinstance(key, str):
                return []
            stored = _value_key(kind, key)
            if stored is None:
                return []
            shown = feedparse.normalize_value(kind, key) or ""
            sql, params = _VALUE_LOOKUP, [_VALUE_KIND_CODES[kind], stored, _now_epoch(now)]
            if only is not None:
                ids = sorted({i for i in only if isinstance(i, str)})[:MAX_FEEDS]
                if not ids:
                    return []
                sql = sql.replace("ORDER BY", "AND f.id IN (%s) ORDER BY"
                                  % ", ".join("?" * len(ids)))
                params += ids
            rows = self._query(sql, params + [MAX_MATCHES_PER_LOOKUP])
            # The match's kind is the entry's, also in a mixed (STIX) row.
            return [FeedMatch(fid, name, kind, shown, _iso(fetched) or "")
                    for fid, name, _fkind, fetched in rows]
        except Exception:  # noqa: BLE001 - never raises into a caller
            return []

    def lookup_hash(self, sha256: object, *, now: Optional[datetime.datetime] = None,
                    only: Optional[Iterable[str]] = None) -> list[FeedMatch]:
        """The hash feeds holding a SHA-256 (64 hex characters, any case); with ``only``,
        among those feed ids only."""
        return self.lookup_value("hash", sha256, now=now, only=only)  # type: ignore[arg-type]

    def feeds_status(self, now: Optional[datetime.datetime] = None) -> list[FeedStatus]:
        """Per feed, by id: entry count, times, last error and whether it is stale (past
        its expiry). Empty when the store is missing or unreadable."""
        try:
            at = _now_epoch(now)
            rows = self._query("SELECT id, name, kind, entry_count, fetched_at, expires_at, "
                               "last_error FROM feeds ORDER BY id", ())
            return [FeedStatus(fid, name, kind, int(count or 0), _iso(fetched), _iso(expires),
                               err, expires is not None and expires <= at)
                    for fid, name, kind, count, fetched, expires, err in rows]
        except Exception:  # noqa: BLE001 - never raises into a caller
            return []
