"""Feed store: refresh, carry-over, lookup, expiry and the large-store speed (agents/feedstore.py)."""

import contextlib
import datetime
import hashlib
import ipaddress
import os
import sqlite3
import statistics
import stat
import threading
import time

import pytest

from agents import feedstore
from agents.addresses import public_for_tests
from agents.feedstore import FeedMeta, FeedReader, FeedStoreError, record_error, remove_feed, \
    replace_feed, touch_feed

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
DOC = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")


@pytest.fixture(autouse=True)
def documentation_is_public():
    with public_for_tests(*DOC):
        yield


@pytest.fixture
def store(tmp_path):
    return tmp_path / "feeds.sqlite"


def net(text):
    return ipaddress.ip_network(text)


def sha(n):
    return hashlib.sha256(b"synthetic-%d" % n).hexdigest()


def meta(fid, kind="address", *, name=None, fetched=NOW, expires=None):
    return FeedMeta(fid, name or "Feed " + fid, kind, fetched, expires)


def ids(matches):
    return [m.feed_id for m in matches]


# ---- write and read -------------------------------------------------------------------------

def test_replace_and_lookup(store):
    assert replace_feed(store, meta("a"), [net("192.0.2.0/24"), net("2001:db8:1::/48")]) == 2
    r = FeedReader(store)
    [m] = r.lookup_address("192.0.2.77", now=NOW)
    assert (m.feed_id, m.feed_name, m.kind, m.value, m.feed_date) == \
        ("a", "Feed a", "address", "192.0.2.0/24", "2026-12-05T12:00:00Z")
    assert r.lookup_address("2001:db8:1:5::9", now=NOW)[0].value == "2001:db8:1::/48"
    assert r.lookup_address("::ffff:192.0.2.1", now=NOW)[0].feed_id == "a"
    assert r.lookup_address("198.51.100.1", now=NOW) == []
    assert r.lookup_address("not an address", now=NOW) == []
    assert r.lookup_address(None, now=NOW) == []


def test_hash_domain_and_url_lookups(store):
    replace_feed(store, meta("h", "hash"), [sha(1), sha(2).upper()])
    replace_feed(store, meta("d", "domain"), ["bad.example"])
    replace_feed(store, meta("u", "url"), ["http://bad.example/x"])
    r = FeedReader(store)
    assert ids(r.lookup_hash(sha(2), now=NOW)) == ["h"]
    assert r.lookup_hash(sha(1).upper(), now=NOW)[0].value == sha(1)
    assert r.lookup_hash(sha(3), now=NOW) == []
    assert r.lookup_hash("abc", now=NOW) == [] and r.lookup_hash(7, now=NOW) == []
    assert ids(r.lookup_value("domain", "BAD.example.", now=NOW)) == ["d"]
    assert ids(r.lookup_value("url", "http://bad.example/x", now=NOW)) == ["u"]
    assert r.lookup_value("address", "192.0.2.1", now=NOW) == []
    assert r.lookup_value("nope", "x", now=NOW) == []


def test_replace_keeps_other_feeds_and_replaces_own_rows(store):
    replace_feed(store, meta("a"), [net("192.0.2.1/32")])
    replace_feed(store, meta("b"), [net("192.0.2.1/32"), net("198.51.100.0/24")])
    replace_feed(store, meta("h", "hash"), [sha(1)])
    replace_feed(store, meta("a"), [net("203.0.113.5/32")])
    r = FeedReader(store)
    assert ids(r.lookup_address("192.0.2.1", now=NOW)) == ["b"]
    assert ids(r.lookup_address("203.0.113.5", now=NOW)) == ["a"]
    assert ids(r.lookup_address("198.51.100.9", now=NOW)) == ["b"]
    assert ids(r.lookup_hash(sha(1), now=NOW)) == ["h"]
    counts = {s.feed_id: s.entry_count for s in r.feeds_status(NOW)}
    assert counts == {"a": 1, "b": 2, "h": 1}


def test_remove_feed(store):
    replace_feed(store, meta("a"), [net("192.0.2.1/32")])
    replace_feed(store, meta("b"), [net("192.0.2.1/32")])
    remove_feed(store, "a")
    r = FeedReader(store)
    assert ids(r.lookup_address("192.0.2.1", now=NOW)) == ["b"]
    assert [s.feed_id for s in r.feeds_status(NOW)] == ["b"]
    remove_feed(store, "zz")                       # not present: no error
    remove_feed(store.parent / "none.sqlite", "a")  # no store: no error
    assert not (store.parent / "none.sqlite").exists()


def test_dedupe_within_a_feed(store):
    assert replace_feed(store, meta("a"), [net("192.0.2.1/32")] * 3) == 1
    assert replace_feed(store, meta("h", "hash"), [sha(1), sha(1).upper()]) == 1


def test_a_hash_feed_takes_raw_32_byte_keys_as_well_as_hex(store):
    raw = [bytes.fromhex(sha(n)) for n in (3, 1, 2, 1)]
    assert replace_feed(store, meta("h", "hash"), raw + [sha(2), sha(4)]) == 4
    r = FeedReader(store)
    for n in (1, 2, 3, 4):
        [m] = r.lookup_hash(sha(n), now=NOW)
        assert (m.feed_id, m.value) == ("h", sha(n))
    assert r.feeds_status(NOW)[0].entry_count == 4
    for bad in ([bytes.fromhex(sha(1))[:31]], [bytes.fromhex(sha(1)) + b"\x00"],
                [sha(1).encode()], [bytearray(32)]):
        with pytest.raises(FeedStoreError):
            replace_feed(store, meta("h2", "hash"), bad)
    # Raw keys are for hash feeds only.
    for kind in ("domain", "url"):
        with pytest.raises(FeedStoreError):
            replace_feed(store, meta("x", kind), [b"x" * 32])
    assert [s.feed_id for s in r.feeds_status(NOW)] == ["h"]


def test_file_mode_is_0600_and_path_with_space(tmp_path):
    path = tmp_path / "a dir" / "feeds store.sqlite"
    replace_feed(path, meta("a"), [net("192.0.2.1/32")])
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert ids(FeedReader(path).lookup_address("192.0.2.1", now=NOW)) == ["a"]


def test_schema_is_without_rowid(store):
    replace_feed(store, meta("a"), [net("192.0.2.1/32")])
    con = sqlite3.connect(store)
    sql = dict(con.execute("SELECT name, sql FROM sqlite_master WHERE type = 'table'"))
    assert "WITHOUT ROWID" in sql["feed_nets"] and "WITHOUT ROWID" in sql["feed_values"]


# ---- atomic refresh -------------------------------------------------------------------------

def test_reader_open_before_refresh_sees_old_then_new(store, monkeypatch):
    replace_feed(store, meta("a"), [net("192.0.2.1/32")])
    r = FeedReader(store)
    assert ids(r.lookup_address("192.0.2.1", now=NOW)) == ["a"]
    seen_during = []
    real_insert = feedstore._insert_feed

    def insert_and_look(con, m, entries, **kw):
        count = real_insert(con, m, entries, **kw)
        # The new file is written but not yet in place: the reader still sees the old one.
        seen_during.append((ids(r.lookup_address("192.0.2.1", now=NOW)),
                            ids(r.lookup_address("192.0.2.2", now=NOW))))
        return count

    monkeypatch.setattr(feedstore, "_insert_feed", insert_and_look)
    replace_feed(store, meta("a"), [net("192.0.2.2/32")])
    assert seen_during == [(["a"], [])]
    assert r.lookup_address("192.0.2.1", now=NOW) == []
    assert ids(r.lookup_address("192.0.2.2", now=NOW)) == ["a"]


def test_failed_build_leaves_old_store_and_no_temp_files(store, monkeypatch):
    replace_feed(store, meta("a"), [net("192.0.2.1/32")])
    before = store.read_bytes()
    with pytest.raises(FeedStoreError):
        replace_feed(store, meta("b"), ["192.0.2.2"])      # strings in an address feed
    with pytest.raises(FeedStoreError):
        replace_feed(store, meta("b"), [])                 # no entries
    with pytest.raises(FeedStoreError):
        replace_feed(store, meta("b"), [net("192.0.0.0/7")])

    def boom(*a, **k):
        raise RuntimeError("disk full")

    monkeypatch.setattr(feedstore, "_insert_feed", boom)
    with pytest.raises(RuntimeError):
        replace_feed(store, meta("b"), [net("192.0.2.2/32")])
    assert store.read_bytes() == before
    assert sorted(p.name for p in store.parent.iterdir()) == ["feeds.sqlite", "feeds.sqlite.lock"]


def test_concurrent_writers_keep_both_feeds(store):
    replace_feed(store, meta("seed"), [net("203.0.113.1/32")])
    errors = []

    def write(fid, address):
        try:
            for _ in range(5):
                replace_feed(store, meta(fid), [net(address)])
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=write, args=("a", "192.0.2.1/32")),
               threading.Thread(target=write, args=("b", "198.51.100.1/32"))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert [s.feed_id for s in FeedReader(store).feeds_status(NOW)] == ["a", "b", "seed"]


def test_busy_store_is_not_treated_as_corrupt(store, monkeypatch):
    replace_feed(store, meta("a"), [net("192.0.2.1/32")])
    monkeypatch.setattr(feedstore, "WRITER_BUSY_TIMEOUT", 0.05)
    holder = sqlite3.connect(store, isolation_level=None)
    holder.execute("BEGIN EXCLUSIVE")
    try:
        with pytest.raises(FeedStoreError, match="busy|cannot"):
            replace_feed(store, meta("b"), [net("198.51.100.1/32")])
    finally:
        holder.execute("ROLLBACK")
        holder.close()
    replace_feed(store, meta("b"), [net("198.51.100.1/32")])
    assert [s.feed_id for s in FeedReader(store).feeds_status(NOW)] == ["a", "b"]


def test_reader_recovers_after_a_failed_open(store, monkeypatch):
    replace_feed(store, meta("a"), [net("192.0.2.1/32")])
    r = FeedReader(store)
    real_connect = sqlite3.connect
    calls = []

    def flaky(*a, **k):
        calls.append(1)
        if len(calls) == 1:
            raise sqlite3.OperationalError("unable to open database file")
        return real_connect(*a, **k)

    monkeypatch.setattr(feedstore.sqlite3, "connect", flaky)
    assert r.lookup_address("192.0.2.1", now=NOW) == []
    assert ids(r.lookup_address("192.0.2.1", now=NOW)) == ["a"]


def test_reader_recovers_after_a_busy_store(store):
    replace_feed(store, meta("a"), [net("192.0.2.1/32")])
    r = FeedReader(store)
    holder = sqlite3.connect(store, isolation_level=None)
    holder.execute("BEGIN EXCLUSIVE")
    try:
        assert r.lookup_address("192.0.2.1", now=NOW) == []
    finally:
        holder.execute("ROLLBACK")
        holder.close()
    assert ids(r.lookup_address("192.0.2.1", now=NOW)) == ["a"]


def test_unreadable_store_is_not_discarded(store, monkeypatch):
    replace_feed(store, meta("a"), [net("192.0.2.1/32")])
    real_connect = sqlite3.connect

    def refuse(*a, **k):
        con = real_connect(*a, **k)
        if "mode=ro" in str(a[0]):
            con.close()
            raise sqlite3.OperationalError("disk I/O error")
        return con

    monkeypatch.setattr(feedstore.sqlite3, "connect", refuse)
    with pytest.raises(FeedStoreError):
        replace_feed(store, meta("b"), [net("198.51.100.1/32")])
    monkeypatch.undo()
    assert [s.feed_id for s in FeedReader(store).feeds_status(NOW)] == ["a"]


# ---- missing and corrupt --------------------------------------------------------------------

def test_missing_store_answers_nothing(store):
    r = FeedReader(store)
    assert r.lookup_address("192.0.2.1", now=NOW) == []
    assert r.lookup_hash(sha(1), now=NOW) == []
    assert r.feeds_status(NOW) == []
    replace_feed(store, meta("a"), [net("192.0.2.1/32")])
    assert ids(r.lookup_address("192.0.2.1", now=NOW)) == ["a"]
    store.unlink()
    assert r.lookup_address("192.0.2.1", now=NOW) == []


@pytest.mark.parametrize("damage", ["garbage", "truncate", "zero", "other_schema"])
def test_corrupt_store_answers_nothing_and_rebuild_starts_fresh(store, damage):
    replace_feed(store, meta("a"), [net("192.0.2.0/24")])
    replace_feed(store, meta("h", "hash"), [sha(n) for n in range(2000)])
    data = store.read_bytes()
    if damage == "garbage":
        store.write_bytes(b"not a database at all" * 100)
    elif damage == "truncate":
        store.write_bytes(data[: len(data) // 3])
    elif damage == "zero":
        store.write_bytes(data[:100] + b"\x00" * (len(data) - 100))
    else:
        con = sqlite3.connect(store)
        con.execute("PRAGMA user_version = 99")
        con.commit()
        con.close()
    r = FeedReader(store)
    assert r.lookup_address("192.0.2.1", now=NOW) == []
    assert r.lookup_hash(sha(5), now=NOW) == []
    assert r.feeds_status(NOW) == []
    # A refresh onto a corrupt store builds a new one holding just that feed.
    replace_feed(store, meta("b"), [net("198.51.100.0/24")])
    assert [s.feed_id for s in r.feeds_status(NOW)] == ["b"]
    assert ids(r.lookup_address("198.51.100.1", now=NOW)) == ["b"]


# ---- expiry, exclusions, ordering and caps --------------------------------------------------

def test_expired_feed_does_not_match_and_is_stale(store):
    expires = NOW + datetime.timedelta(hours=6)
    replace_feed(store, meta("a", expires=expires), [net("192.0.2.1/32")])
    replace_feed(store, meta("h", "hash", expires=expires), [sha(1)])
    r = FeedReader(store)
    assert ids(r.lookup_address("192.0.2.1", now=NOW)) == ["a"]
    later = expires + datetime.timedelta(seconds=1)
    assert r.lookup_address("192.0.2.1", now=later) == []
    assert r.lookup_hash(sha(1), now=later) == []
    assert r.lookup_address("192.0.2.1", now=expires) == []   # expiry instant is expired
    status = {s.feed_id: s for s in r.feeds_status(later)}
    assert status["a"].stale and status["h"].stale
    assert status["a"].expires_at == "2026-12-05T18:00:00Z"
    assert not any(s.stale for s in r.feeds_status(NOW))


def test_exclude_and_non_public_lookups(store):
    replace_feed(store, meta("a"), [net("192.0.2.0/24"), net("2001:db8::/32")])
    # A private network written straight to the store still never matches.
    replace_feed(store, meta("p"), [net("10.0.0.0/8")])
    r = FeedReader(store)
    assert r.lookup_address("192.0.2.5", now=NOW, exclude=["192.0.2.5"]) == []
    assert r.lookup_address("192.0.2.5", now=NOW, exclude=["192.0.2.0/28"]) == []
    assert ids(r.lookup_address("192.0.2.200", now=NOW, exclude=["192.0.2.0/28"])) == ["a"]
    assert r.lookup_address("2001:db8::7", now=NOW, exclude=["2001:db8::/64"]) == []
    assert r.lookup_address("192.0.2.5", now=NOW, exclude=["::ffff:192.0.2.5"]) == []
    assert ids(r.lookup_address("192.0.2.5", now=NOW, exclude=["junk", ""])) == ["a"]
    assert r.lookup_address("10.1.2.3", now=NOW) == []
    assert r.lookup_address("127.0.0.1", now=NOW) == []


def test_overlapping_ranges_from_two_feeds_most_specific_first(store):
    replace_feed(store, meta("b"), [net("192.0.2.0/24"), net("192.0.2.7/32")])
    replace_feed(store, meta("a"), [net("192.0.2.0/24"), net("192.0.2.0/29"),
                                    net("192.0.0.0/22")])
    r = FeedReader(store)
    got = [(m.feed_id, m.value) for m in r.lookup_address("192.0.2.7", now=NOW)]
    assert got == [("b", "192.0.2.7/32"), ("a", "192.0.2.0/29"), ("a", "192.0.2.0/24"),
                   ("b", "192.0.2.0/24"), ("a", "192.0.0.0/22")]


def test_match_cap_is_applied_after_expiry_filter(store):
    for i in range(6):
        replace_feed(store, meta("a%d" % i, expires=NOW), [net("192.0.2.1/32")])
    for i in range(12):
        replace_feed(store, meta("z%02d" % i), [net("192.0.2.1/32")])
    got = FeedReader(store).lookup_address("192.0.2.1", now=NOW)
    assert len(got) == feedstore.MAX_MATCHES_PER_LOOKUP == 8
    assert ids(got) == ["z%02d" % i for i in range(8)]


def test_ipv4_boundaries(store):
    edges = ("0.0.0.0/8", "255.255.255.0/24")
    with public_for_tests(*edges):
        replace_feed(store, meta("a"), [net("0.0.0.0/8"), net("255.255.255.255/32"),
                                        net("192.0.2.255/32")])
        r = FeedReader(store)
        assert r.lookup_address("0.0.0.0", now=NOW)[0].value == "0.0.0.0/8"
        assert r.lookup_address("0.255.255.255", now=NOW)[0].value == "0.0.0.0/8"
        assert r.lookup_address("255.255.255.255", now=NOW)[0].value == "255.255.255.255/32"
        assert r.lookup_address("255.255.255.254", now=NOW) == []
        assert r.lookup_address("192.0.2.255", now=NOW)[0].value == "192.0.2.255/32"
        assert r.lookup_address("192.0.2.254", now=NOW) == []
    with pytest.raises(FeedStoreError):
        replace_feed(store, meta("b"), [net("192.0.0.0/7")])


def test_v6_key_boundaries():
    assert feedstore.v6_key(0) == 0
    assert feedstore.v6_key(2**63 - 1) == 2**63 - 1
    assert feedstore.v6_key(2**63) == -(2**63)
    assert feedstore.v6_key(2**64 - 1) == -1
    for bad in (-1, 2**64):
        with pytest.raises(ValueError):
            feedstore.v6_key(bad)


def test_ipv6_boundaries_through_lookup(store):
    nets = ["::/32", "7fff:ffff:ffff:ffff::/64", "8000::/64", "ffff:ffff:ffff:ffff::/64",
            "ffff:ffff::/32", "4000::/19"]
    with public_for_tests(*nets):
        replace_feed(store, meta("a"), [net(n) for n in nets])
        r = FeedReader(store)
        cases = {"::1:2:3": "::/32",
                 "4000:1fff:ffff::1": "4000::/19",
                 "7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff": "7fff:ffff:ffff:ffff::/64",
                 "8000::1": "8000::/64",
                 "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff": "ffff:ffff:ffff:ffff::/64",
                 "ffff:ffff:1::": "ffff:ffff::/32"}
        for address, want in cases.items():
            assert r.lookup_address(address, now=NOW)[0].value == want, address
        got = [m.value for m in r.lookup_address("ffff:ffff:ffff:ffff::9", now=NOW)]
        assert got == ["ffff:ffff:ffff:ffff::/64", "ffff:ffff::/32"]
        assert r.lookup_address("7fff:ffff:ffff:fffe::1", now=NOW) == []
        assert r.lookup_address("8000:0:0:1::", now=NOW) == []
        assert r.lookup_address("4000:2000::1", now=NOW) == []
    with pytest.raises(FeedStoreError):
        replace_feed(store, meta("b"), [net("2001::/18")])
    with pytest.raises(FeedStoreError):
        replace_feed(store, meta("b"), [net("2001:db8::/80")])


# ---- errors ---------------------------------------------------------------------------------

def test_record_error_keeps_last_good_rows(store):
    replace_feed(store, meta("a"), [net("192.0.2.1/32")])
    record_error(store, "a", "HTTP 503\x1b[31m from host\n" + "x" * 1000)
    r = FeedReader(store)
    assert ids(r.lookup_address("192.0.2.1", now=NOW)) == ["a"]
    [s] = r.feeds_status(NOW)
    assert s.entry_count == 1 and len(s.last_error) == feedstore.MAX_ERROR_LEN
    assert s.last_error.startswith("HTTP 503 [31m from host ")
    assert s.last_error.isprintable()
    replace_feed(store, meta("a"), [net("192.0.2.2/32")])
    assert r.feeds_status(NOW)[0].last_error is None


def test_record_error_for_new_feed_and_missing_store(store):
    record_error(store, "new", "timed out", name="New feed", kind="hash")
    assert stat.S_IMODE(os.stat(store).st_mode) == 0o600
    replace_feed(store, meta("a"), [net("192.0.2.1/32")])
    record_error(store, "other", "refused")
    status = {s.feed_id: s for s in FeedReader(store).feeds_status(NOW)}
    assert status["new"].last_error == "timed out" and status["new"].entry_count == 0
    assert status["new"].kind == "hash" and status["new"].name == "New feed"
    assert status["new"].fetched_at is None and not status["new"].stale
    assert status["other"].name == "other"
    assert ids(FeedReader(store).lookup_address("192.0.2.1", now=NOW)) == ["a"]


def test_record_error_with_reader_open(store):
    replace_feed(store, meta("a"), [net("192.0.2.1/32")])
    r = FeedReader(store)
    assert ids(r.lookup_address("192.0.2.1", now=NOW)) == ["a"]
    record_error(store, "a", "parse failed")
    assert ids(r.lookup_address("192.0.2.1", now=NOW)) == ["a"]
    assert r.feeds_status(NOW)[0].last_error == "parse failed"


def test_record_error_on_corrupt_store_raises_typed_error(store):
    store.write_bytes(b"garbage" * 200)
    with pytest.raises(FeedStoreError):
        record_error(store, "a", "x")


# ---- empty feeds and not-modified answers ---------------------------------------------------

def test_replace_with_allow_empty_keeps_a_row_and_removes_old_rows(store):
    replace_feed(store, meta("a"), [net("192.0.2.1/32")])
    replace_feed(store, meta("h", "hash"), [sha(1)])
    replace_feed(store, meta("b"), [net("192.0.2.1/32")])
    record_error(store, "a", "earlier failure")
    later = NOW + datetime.timedelta(hours=1)
    assert replace_feed(store, meta("a", fetched=later), [], allow_empty=True) == 0
    assert replace_feed(store, meta("h", "hash", fetched=later), [], allow_empty=True) == 0
    r = FeedReader(store)
    assert ids(r.lookup_address("192.0.2.1", now=later)) == ["b"]
    assert r.lookup_hash(sha(1), now=later) == []
    status = {s.feed_id: s for s in r.feeds_status(later)}
    assert status["a"].entry_count == 0 and status["a"].last_error is None
    assert status["a"].fetched_at == "2026-12-05T13:00:00Z"
    assert status["h"].entry_count == 0 and status["b"].entry_count == 1
    con = sqlite3.connect(store)
    assert con.execute("SELECT count(*) FROM feed_nets").fetchone()[0] == 1
    assert con.execute("SELECT count(*) FROM feed_values").fetchone()[0] == 0


def test_replace_empty_without_allow_empty_still_raises(store):
    replace_feed(store, meta("a"), [net("192.0.2.1/32")])
    with pytest.raises(FeedStoreError):
        replace_feed(store, meta("a"), [])
    assert ids(FeedReader(store).lookup_address("192.0.2.1", now=NOW)) == ["a"]


def test_allow_empty_on_a_new_store(store):
    assert replace_feed(store, meta("a"), [], allow_empty=True) == 0
    [s] = FeedReader(store).feeds_status(NOW)
    assert (s.feed_id, s.entry_count) == ("a", 0)


def test_touch_feed_updates_times_clears_error_keeps_entries(store):
    expires = NOW + datetime.timedelta(hours=2)
    replace_feed(store, meta("a", expires=expires), [net("192.0.2.1/32")])
    replace_feed(store, meta("b"), [net("192.0.2.1/32")])
    record_error(store, "a", "HTTP 503")
    r = FeedReader(store)
    later = NOW + datetime.timedelta(hours=3)
    assert ids(r.lookup_address("192.0.2.1", now=later)) == ["b"]     # a has expired
    touch_feed(store, "a", fetched_at=later, expires_at=later + datetime.timedelta(hours=2))
    status = {s.feed_id: s for s in r.feeds_status(later)}
    assert status["a"].fetched_at == "2026-12-05T15:00:00Z"
    assert status["a"].expires_at == "2026-12-05T17:00:00Z"
    assert status["a"].last_error is None and not status["a"].stale
    assert status["a"].entry_count == 1
    assert status["b"].fetched_at == "2026-12-05T12:00:00Z"
    assert ids(r.lookup_address("192.0.2.1", now=later)) == ["a", "b"]
    touch_feed(store, "a", fetched_at=later, expires_at=None)
    assert r.feeds_status(later)[0].expires_at is None


def test_touch_feed_refuses_missing_store_feed_and_bad_input(store, tmp_path):
    with pytest.raises(FeedStoreError):
        touch_feed(store, "a", fetched_at=NOW, expires_at=None)
    assert not store.exists()
    replace_feed(store, meta("a"), [net("192.0.2.1/32")])
    with pytest.raises(FeedStoreError, match="not in the store"):
        touch_feed(store, "zz", fetched_at=NOW, expires_at=None)
    with pytest.raises(FeedStoreError):
        touch_feed(store, "A B", fetched_at=NOW, expires_at=None)
    with pytest.raises(FeedStoreError):
        touch_feed(store, "a", fetched_at=datetime.datetime(2026, 1, 1), expires_at=None)
    with pytest.raises(FeedStoreError):
        touch_feed(store, "a", fetched_at=None, expires_at=None)
    bad = tmp_path / "bad.sqlite"
    bad.write_bytes(b"garbage" * 200)
    with pytest.raises(FeedStoreError):
        touch_feed(bad, "a", fetched_at=NOW, expires_at=None)


# ---- input bounds ---------------------------------------------------------------------------

@pytest.mark.parametrize("fid", ["", "A", "-a", "a b", "a" * 49, "a/b", "a.b", 7, None])
def test_feed_id_is_bounded(store, fid):
    with pytest.raises(FeedStoreError):
        replace_feed(store, FeedMeta(fid, "n", "address", NOW), [net("192.0.2.1/32")])
    with pytest.raises(FeedStoreError):
        record_error(store, fid, "x")
    with pytest.raises(FeedStoreError):
        remove_feed(store, fid)


def test_meta_is_checked(store):
    entries = [net("192.0.2.1/32")]
    for bad in (FeedMeta("a", "", "address", NOW), FeedMeta("a", "n" * 121, "address", NOW),
                FeedMeta("a", "n", "ip", NOW),
                FeedMeta("a", "n", "address", datetime.datetime(2026, 1, 1))):
        with pytest.raises(FeedStoreError):
            replace_feed(store, bad, entries)
    with pytest.raises(FeedStoreError):
        replace_feed(store, meta("h", "hash"), ["nothex"])
    assert not store.exists()


def test_many_feeds_that_are_off_do_not_hide_one_that_is_on(store):
    """The id filter is part of the query, so rows of feeds that are off take no place."""
    for i in range(40):
        replace_feed(store, meta("off%02d" % i), [net("192.0.2.9/32")])
    replace_feed(store, meta("zz-on"), [net("192.0.2.0/24")])
    with public_for_tests("192.0.2.0/24"):
        r = FeedReader(store)
        assert [m.feed_id for m in r.lookup_address("192.0.2.9", only=["zz-on"])] == ["zz-on"]
        assert r.lookup_address("192.0.2.9", only=[]) == []
        assert len(r.lookup_address("192.0.2.9")) == feedstore.MAX_MATCHES_PER_LOOKUP


# ---- speed ----------------------------------------------------------------------------------

@pytest.mark.slow
def test_five_million_entries_lookup_under_10ms(tmp_path):
    """5,000,000 synthetic entries: IPv4 singles and /24s in 240.0.0.0/4 and IPv6 /64s and
    /48s in 2001:db8::/32 (both treated as public here), plus SHA-256 values of a counter."""
    path = tmp_path / "feeds.sqlite"
    base4 = 240 << 24
    n4, n4r, n6, n6r, nh = 2_400_000, 50_000, 500_000, 50_000, 2_000_000
    assert n4 + n4r + n6 + n6r + nh == 5_000_000
    v4 = ipaddress.IPv4Network
    v6 = ipaddress.IPv6Network
    doc6 = int(ipaddress.IPv6Address("2001:db8::")) >> 64

    t0 = time.perf_counter()
    addresses = [v4((base4 + i * 37, 32)) for i in range(n4)]
    addresses += [v4((base4 + (1 << 26) + (i << 8), 24)) for i in range(n4r)]
    addresses += [v6(((doc6 + i * 3) << 64, 64)) for i in range(n6)]
    addresses += [v6(((doc6 + (1 << 30) + (i << 16)) << 64, 48)) for i in range(n6r)]
    hashes = [hashlib.sha256(b"synthetic-%d" % i).hexdigest() for i in range(nh)]
    t1 = time.perf_counter()
    replace_feed(path, meta("big"), addresses)
    replace_feed(path, meta("bighash", "hash"), hashes)
    t2 = time.perf_counter()
    del addresses
    size_mb = os.path.getsize(path) / 1e6

    with public_for_tests("240.0.0.0/4"):
        r = FeedReader(path)
        rng_hits4 = [str(ipaddress.IPv4Address(base4 + i * 37)) for i in range(0, n4, 9973)]
        rng_miss4 = [str(ipaddress.IPv4Address(base4 + i * 37 + 1)) for i in range(0, n4, 9973)]
        hits6 = [str(ipaddress.IPv6Address(((doc6 + i * 3) << 64) + 5)) for i in
                 range(0, n6, 2003)]
        range4 = [str(ipaddress.IPv4Address(base4 + (1 << 26) + (i << 8) + 9)) for i in
                  range(0, n4r, 251)]
        probes = rng_hits4[:100] + rng_miss4[:100] + hits6[:100] + range4[:100]
        r.lookup_address(probes[0])  # open the file
        addr_times = []
        hit_count = 0
        for p in probes:
            s = time.perf_counter()
            got = r.lookup_address(p)
            addr_times.append(time.perf_counter() - s)
            hit_count += bool(got)
        hash_probes = [hashes[i] for i in range(0, nh, 9973)][:200] + \
            [hashlib.sha256(b"absent-%d" % i).hexdigest() for i in range(200)]
        hash_times = []
        hash_hits = 0
        for h in hash_probes:
            s = time.perf_counter()
            got = r.lookup_hash(h)
            hash_times.append(time.perf_counter() - s)
            hash_hits += bool(got)

    addr_ms = statistics.median(addr_times) * 1000
    hash_ms = statistics.median(hash_times) * 1000
    import resource
    import sys
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    peak_mb = peak / 1e6 if sys.platform == "darwin" else peak / 1e3
    print("\nfeed store 5M: peak RSS %.0f MB" % peak_mb)
    print("feed store 5M: generate %.1fs, build %.1fs, file %.0f MB, "
          "lookup_address median %.3f ms (p95 %.3f), lookup_hash median %.3f ms (p95 %.3f)"
          % (t1 - t0, t2 - t1, size_mb, addr_ms,
             sorted(addr_times)[int(len(addr_times) * 0.95)] * 1000, hash_ms,
             sorted(hash_times)[int(len(hash_times) * 0.95)] * 1000))
    assert hit_count == 300          # the 100 misses are the only empty answers
    assert hash_hits == 200
    assert addr_ms < 10
    assert hash_ms < 10


def test_record_error_keeps_a_feed_stored_while_it_waited_for_the_lock(store, monkeypatch):
    """A refresh that lands between the missing-store check and the writer lock keeps its
    rows: the store is created only when it is still missing under the lock."""
    real_lock = feedstore._writer_lock
    raced = []

    @contextlib.contextmanager
    def racing_lock(path):
        if not raced:
            raced.append(True)
            replace_feed(store, meta("a"), [net("192.0.2.7/32")])
        with real_lock(path):
            yield

    monkeypatch.setattr(feedstore, "_writer_lock", racing_lock)
    record_error(store, "a", "timed out")
    assert [m.feed_id for m in FeedReader(store).lookup_address("192.0.2.7", now=NOW)] == ["a"]
    status = FeedReader(store).feeds_status()
    assert status[0].entry_count == 1 and status[0].last_error == "timed out"
