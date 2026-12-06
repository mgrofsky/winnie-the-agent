"""Threat feed matches on the triage record (``TriageRecord.feed_matches``,
``agents.feeds.FeedMatcher``).

Synthetic data only: documentation address ranges made public for the test, a feed store
built in the test's own folder, and no network.
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json

import pytest

from agent_fakes import T0, trap_event, write_log
from agents import feeds, feedstore, otx, stix
from agents.addresses import public_for_tests
from agents.feedstore import FeedMatch, FeedMeta
from agents.triage import (
    FEED_MATCHES_MAX,
    FILE_FEED_MATCHES_MAX,
    FILES_KEPT,
    FeedMatchInfo,
    FileEntry,
    TriageRecord,
    digest,
    findings_lines,
    load_records,
    run_triage,
    with_feeds,
    write_record,
)

UTC = datetime.timezone.utc
LATER = T0 + datetime.timedelta(days=1)
SRC = "198.51.100.34"
OTHER = "198.51.100.35"
V6_KEY = "2001:db8:1:2::/64"
H1 = hashlib.sha256(b"synthetic-upload-1").hexdigest()
H2 = hashlib.sha256(b"synthetic-upload-2").hexdigest()
H3 = hashlib.sha256(b"synthetic-upload-3").hexdigest()


@pytest.fixture(autouse=True)
def _public():
    with public_for_tests("198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"):
        yield


def wall() -> datetime.datetime:
    return datetime.datetime.now(UTC).replace(microsecond=0)


def add_feed(store, feed_id="test-drop", name="Test drop list", nets=("198.51.100.0/24",),
             fetched=None, expires=None):
    fetched = fetched or wall()
    expires = expires if expires is not None else fetched + datetime.timedelta(days=1)
    feedstore.replace_feed(store, FeedMeta(feed_id, name, "address", fetched, expires),
                           [ipaddress.ip_network(n) for n in nets])


CATALOG_ENTRY = """
[[feed]]
id = "%s"
name = "Test list %s"
url = "https://feeds.example.com/%s.txt"
format = "lines"
kind = "address"
interval_minutes = 120
needs_key = false
terms_url = "https://feeds.example.com/terms"
expires_hours = 48
"""


def feeds_on(catalog, operator_file, on=("test-drop",), known=("test-drop", "second")):
    """A catalog holding ``known`` and an operator file that turns ``on`` on."""
    catalog.parent.mkdir(parents=True, exist_ok=True)
    operator_file.parent.mkdir(parents=True, exist_ok=True)
    known = tuple(dict.fromkeys((*known, *on)))
    catalog.write_text("".join(CATALOG_ENTRY % (i, i, i) for i in known))
    operator_file.write_text("".join(f"[catalog.{i}]\nenabled = true\n" for i in on))


def add_hash_feed(store, feed_id="test-hashes", name="Test hash list", hashes=(H1,),
                  fetched=None, expires=None):
    fetched = fetched or wall()
    expires = expires if expires is not None else fetched + datetime.timedelta(days=1)
    feedstore.replace_feed(store, FeedMeta(feed_id, name, "hash", fetched, expires),
                           list(hashes))


def ftp_upload(ip=SRC, sha=H1, name="/up/x.bin", minutes=0.2, task="ftp-1"):
    """A captured FTP upload: a login, then a STOR whose bytes the quarantine kept whole."""
    return [trap_event("ftp", "auth_attempt", ip, task, minutes=minutes - 0.1,
                       username="anonymous", password="x", success=True),
            trap_event("ftp", "command", ip, task, minutes, dst_port=21,
                       data={"cmd": "STOR", "path": name, "filename": name.rsplit("/", 1)[1],
                             "size": 40, "stored": True, "sha256": sha, "high_signal": True,
                             "signal": "ftp_upload"})]


def files_of(sha_list):
    return [FileEntry(at=T0.isoformat(), op="write", name=f"/up/{i}.bin", size=4,
                      service="ftp", sha256=s) for i, s in enumerate(sha_list)]


def redis_takeover(ip=SRC):
    """A campaign that triage judges malicious without a model: a fake login and a
    high-signal Redis command."""
    return [trap_event("redis", "auth_attempt", ip, "r1", minutes=0, username="default",
                       password="redis", success=True),
            trap_event("redis", "command", ip, "r1", minutes=0.1,
                       data={"input": "CONFIG SET dir /root/.ssh", "high_signal": True,
                             "signal": "redis_takeover"})]


def triage(tmp_path, events, matcher=None, name="reports", bazaar=None, rule_matches=None):
    log = write_log(tmp_path / f"{name}.jsonl", events)
    reports = tmp_path / name
    run_triage(log, reports, None, now=LATER, state_dir=tmp_path / f"{name}-state",
               feeds=matcher, bazaar=bazaar, rule_matches=rule_matches)
    return reports


def rec(ip=SRC, **kw):
    return TriageRecord(kind="campaign", id=f"campaign-redis-{ip.replace('.', '_')}",
                        protocol="redis", src_ip=ip, last_seen=T0.isoformat(),
                        intent="SERVICE_TAKEOVER", stage="PERSISTENCE", skill="AUTOMATED",
                        judgement="MALICIOUS", narrative="x", **kw)


# ---- the matcher ---------------------------------------------------------------------------

def test_a_source_in_an_enabled_feed_gets_a_match(tmp_path):
    store = tmp_path / "feeds.sqlite"
    fetched = wall()
    add_feed(store, fetched=fetched)
    reports = triage(tmp_path, redis_takeover(), feeds.FeedMatcher(store))
    (record,) = load_records(reports)
    assert [m.model_dump() for m in record.feed_matches] == [{
        "feed_id": "test-drop", "feed_name": "Test drop list", "kind": "address",
        "value": "198.51.100.0/24",
        "feed_date": fetched.isoformat().replace("+00:00", "Z")}]
    raw = json.loads(next((reports / "campaigns").glob("*.json")).read_text())
    assert list(raw)[-1] == "feed_matches"


def test_expired_excluded_and_unlisted_sources_get_none(tmp_path):
    store = tmp_path / "feeds.sqlite"
    add_feed(store, "stale", nets=("198.51.100.0/24",),
             fetched=wall() - datetime.timedelta(days=3),
             expires=wall() - datetime.timedelta(hours=1))
    add_feed(store, "fresh", nets=(f"{SRC}/32",))
    m = feeds.FeedMatcher(store)
    assert [x.feed_id for x in m(SRC)] == ["fresh"]
    assert m(OTHER) == []                                   # only in the expired feed
    assert m("203.0.113.9") == []                           # in no feed
    assert feeds.FeedMatcher(store, [ipaddress.ip_network(f"{SRC}/32")])(SRC) == []
    assert feeds.FeedMatcher(store, ["198.51.100.0/25"])(SRC) == []
    assert feeds.FeedMatcher(store, ["not a network", "203.0.113.0/24"])(SRC) != []
    for bad in ("", "unverified", "198.51.100.0/24", "10.0.0.1", "not an address", None):
        assert m(bad) == []


def test_feeds_off_and_a_missing_store_cost_nothing(tmp_path):
    store = tmp_path / "feeds.sqlite"
    off = feeds.FeedsSettings(catalog=tmp_path / "c.toml", store=store,
                              operator_file=tmp_path / "f.toml", enabled=False)
    on = feeds.FeedsSettings(catalog=tmp_path / "c.toml", store=store,
                             operator_file=tmp_path / "f.toml", enabled=True)
    assert feeds.matcher(on) is None                        # no store yet
    add_feed(store)
    feeds_on(on.catalog, on.operator_file)
    assert feeds.matcher(off) is None
    assert isinstance(feeds.matcher(on), feeds.FeedMatcher)
    # A store that goes away answers with no matches.
    m = feeds.FeedMatcher(store)
    store.unlink()
    assert m(SRC) == []
    assert feeds.FeedMatcher(tmp_path / "missing.sqlite")(SRC) == []
    reports = triage(tmp_path, redis_takeover(), None)
    raw = next((reports / "campaigns").glob("*.json")).read_text()
    assert "feed_matches" not in raw and load_records(reports)[0].feed_matches == []


def test_matches_are_capped(tmp_path):
    store = tmp_path / "feeds.sqlite"
    for i in range(FEED_MATCHES_MAX + 4):
        add_feed(store, f"feed-{i:02d}", f"Feed {i:02d}", nets=(f"{SRC}/32",))
    found = feeds.FeedMatcher(store)(SRC)
    assert len(found) == feedstore.MAX_MATCHES_PER_LOOKUP == FEED_MATCHES_MAX
    many = [FeedMatch(f"f{i}", f"F {i}", "address", f"{SRC}/32", "") for i in range(30)]
    assert len(with_feeds(rec(), lambda s: many).feed_matches) == FEED_MATCHES_MAX
    with pytest.raises(ValueError):
        rec(feed_matches=[FeedMatchInfo(feed_id=f"f{i}", feed_name="F", kind="address",
                                        value=f"{SRC}/32") for i in range(30)])


def test_an_ipv6_campaign_matches_by_its_64_and_never_act_on_inside_it_excludes(tmp_path):
    store = tmp_path / "feeds.sqlite"
    add_feed(store, "v6-list", nets=("2001:db8::/32",))
    m = feeds.FeedMatcher(store)
    assert [x.value for x in m(V6_KEY)] == ["2001:db8::/32"]
    assert [x.value for x in m("2001:db8:1:2::77")] == ["2001:db8::/32"]
    assert feeds.FeedMatcher(store, ["2001:db8:1:2::5"])(V6_KEY) == []
    assert feeds.FeedMatcher(store, ["2001:db8:1:2::/64"])("2001:db8:1:2::77") == []
    assert m("2001:db8:1::/48") == []                       # not a source key
    record = rec(ip=V6_KEY).model_copy(update={"id": "campaign-redis-v6"})
    assert [x.value for x in with_feeds(record, m).feed_matches] == ["2001:db8::/32"]


# ---- hash matches on a record's files ------------------------------------------------------

def test_a_captured_upload_in_a_hash_feed_gets_a_match_on_its_file(tmp_path):
    store = tmp_path / "feeds.sqlite"
    fetched = wall()
    add_hash_feed(store, hashes=(H1,), fetched=fetched)
    events = ftp_upload(sha=H1) + ftp_upload(sha=H2, name="/up/y.bin", minutes=0.4)
    reports = triage(tmp_path, events, feeds.FeedMatcher(store))
    (record,) = load_records(reports)
    assert [(f.sha256, [m.model_dump() for m in f.feed_matches]) for f in record.files] == [
        (H1, [{"feed_id": "test-hashes", "feed_name": "Test hash list", "kind": "hash",
               "value": H1, "feed_date": fetched.isoformat().replace("+00:00", "Z")}]),
        (H2, [])]
    assert record.feed_matches == []                        # the address is in no feed
    raw = json.loads(next((reports / "campaigns").glob("*.json")).read_text())
    assert list(raw["files"][0])[-1] == "feed_matches"
    assert "feed_matches" not in raw["files"][1] and "feed_matches" not in raw


def test_each_distinct_hash_is_looked_up_once_and_capped(tmp_path):
    store = tmp_path / "feeds.sqlite"
    for i in range(FILE_FEED_MATCHES_MAX + 3):
        add_hash_feed(store, f"hashes-{i:02d}", f"Hashes {i:02d}", hashes=(H1, H3))
    matcher = feeds.FeedMatcher(store)
    asked = []
    real = matcher.reader.lookup_hash

    def counting(sha, **kw):
        asked.append(sha)
        return real(sha, **kw)

    matcher.reader.lookup_hash = counting
    record = rec(files=files_of([H1, H2, H1, "", H3, H1]))
    out = with_feeds(record, matcher).files
    assert asked == [H1, H2, H3]
    assert [len(f.feed_matches) for f in out] == [FILE_FEED_MATCHES_MAX, 0, 4, 0, 4, 4]
    assert [m.feed_id for m in out[0].feed_matches] == [f"hashes-{i:02d}" for i in range(4)]
    # Lookups stop at FILES_KEPT distinct hashes per record.
    many = [hashlib.sha256(b"synthetic-%d" % i).hexdigest() for i in range(FILES_KEPT + 20)]
    asked.clear()
    big = rec().model_copy(update={"files": files_of(many)})
    with_feeds(big, matcher)
    assert len(asked) == FILES_KEPT


def test_file_matches_keep_only_hash_matches_of_the_files_own_hash():
    good = FeedMatch("test-hashes", "<b>x</b>\x00\x1b[2J", "hash", H1, "2026-12-01T06:00:00Z")

    class Matcher:
        def __call__(self, source):
            return []

        def lookup_hash(self, sha):
            return [FeedMatch("other", "Other", "hash", H2, ""),         # another hash
                    FeedMatch("addr", "Addr", "address", "198.51.100.0/24", ""),
                    FeedMatch("Bad Id", "n", "hash", H1, ""),
                    FeedMatch("short", "n", "hash", H1[:10], ""),
                    "not a match", good]

    out = with_feeds(rec(files=files_of([H1])), Matcher())
    [m] = out.files[0].feed_matches
    assert (m.feed_id, m.value, m.kind) == ("test-hashes", H1, "hash")
    assert m.feed_name.startswith("<b>x</b>") and all(c.isprintable() for c in m.feed_name)

    class Broken(Matcher):
        def lookup_hash(self, sha):
            raise RuntimeError("store gone")

    assert with_feeds(rec(files=files_of([H1])), Broken()).files[0].feed_matches == []
    # A plain callable has no hash lookup; files are left as they are.
    assert with_feeds(rec(files=files_of([H1])), lambda s: []).files[0].feed_matches == []
    # An unverified source still has its captured files looked up (they came over TCP).
    spoofable = rec(files=files_of([H1])).model_copy(update={"unverified_source": True})
    assert with_feeds(spoofable, Matcher()).files[0].feed_matches[0].value == H1


def test_a_hash_feed_turned_off_does_not_match(tmp_path):
    store = tmp_path / "feeds.sqlite"
    add_hash_feed(store, "on-hashes", "On hashes", hashes=(H1,))
    add_hash_feed(store, "off-hashes", "Off hashes", hashes=(H1, H2))
    record = rec(files=files_of([H1, H2]))
    out = with_feeds(record, feeds.FeedMatcher(store, only={"on-hashes"})).files
    assert [[m.feed_id for m in f.feed_matches] for f in out] == [["on-hashes"], []]
    assert with_feeds(record, feeds.FeedMatcher(store, only=())) is record
    everything = with_feeds(record, feeds.FeedMatcher(store)).files
    assert [[m.feed_id for m in f.feed_matches] for f in everything] == [
        ["off-hashes", "on-hashes"], ["off-hashes"]]


def test_an_expired_hash_feed_and_feeds_off_match_no_file(tmp_path):
    store = tmp_path / "feeds.sqlite"
    add_hash_feed(store, fetched=wall() - datetime.timedelta(days=3),
                  expires=wall() - datetime.timedelta(hours=1))
    record = rec(files=files_of([H1]))
    assert with_feeds(record, feeds.FeedMatcher(store)) is record
    assert with_feeds(record, None) is record


@pytest.mark.parametrize("match", [
    {"feed_id": "x", "feed_name": "ok", "kind": "hash", "value": H2},          # another hash
    {"feed_id": "x", "feed_name": "ok", "kind": "address", "value": "198.51.100.0/24"},
    {"feed_id": "x", "feed_name": "ok", "kind": "hash", "value": H1.upper()},
    {"feed_id": "x", "feed_name": "<b>\u0007", "kind": "hash", "value": H1},
    {"feed_id": "x", "feed_name": "ok", "kind": "hash", "value": H1, "extra": 1},
])
def test_a_tampered_stored_file_match_is_refused_on_read(tmp_path, match):
    write_record(rec(files=files_of([H1])), tmp_path)
    path = next((tmp_path / "campaigns").glob("*.json"))
    raw = json.loads(path.read_text())
    raw["files"][0]["feed_matches"] = [match]
    path.write_text(json.dumps(raw))
    assert load_records(tmp_path) == []


def test_too_many_stored_file_matches_or_one_on_a_file_without_a_hash_are_refused(tmp_path):
    entry = {"feed_id": "x", "feed_name": "ok", "kind": "hash", "value": H1}
    for files, matches in ((files_of([H1]), [dict(entry, feed_id=f"x{i}") for i in range(5)]),
                           (files_of([""]), [entry])):
        write_record(rec(files=files), tmp_path)
        path = next((tmp_path / "campaigns").glob("*.json"))
        raw = json.loads(path.read_text())
        raw["files"][0]["feed_matches"] = matches
        path.write_text(json.dumps(raw))
        assert load_records(tmp_path) == []


def test_file_entries_without_a_match_are_stored_as_before(tmp_path):
    plain = rec(files=files_of([H1, H2]))
    write_record(plain, tmp_path / "a")
    write_record(with_feeds(plain, feeds.FeedMatcher(tmp_path / "none.sqlite")), tmp_path / "b")
    texts = [next((tmp_path / d / "campaigns").glob("*.json")).read_text() for d in "ab"]
    assert texts[0] == texts[1] and "feed_matches" not in texts[0]
    match = FeedMatch("test-hashes", "Test hash list", "hash", H2, "2026-12-01T06:00:00Z")

    class Matcher:
        def __call__(self, source):
            return []

        def lookup_hash(self, sha):
            return [match] if sha == H2 else []

    write_record(with_feeds(plain, Matcher()), tmp_path / "c")
    stored = json.loads(next((tmp_path / "c" / "campaigns").glob("*.json")).read_text())
    assert stored["files"][1].pop("feed_matches") == [{
        "feed_id": "test-hashes", "feed_name": "Test hash list", "kind": "hash", "value": H2,
        "feed_date": "2026-12-01T06:00:00Z"}]
    assert stored == json.loads(texts[0])
    [back] = load_records(tmp_path / "c")
    assert back.files[1].feed_matches[0].feed_id == "test-hashes"


# ---- what is kept on the record ------------------------------------------------------------

def test_with_feeds_keeps_only_valid_bounded_text_and_never_raises():
    hostile = "<script>alert(1)</script>\x00\x1b[31m‮" + "x" * 500
    good = FeedMatch("test-drop", hostile, "address", "198.51.100.0/24", "2026-12-01T06:00:00Z")
    bad = [FeedMatch("Bad Id!", "n", "address", "198.51.100.0/24", ""),
           FeedMatch("ok", "n", "address", "198.51.100.7/24", ""),    # not normalized
           FeedMatch("ok", "n", "address", "not a net", ""),
           FeedMatch("ok", "n", "colour", "198.51.100.0/24", ""),
           FeedMatch("ok", "n", "address", "198.51.100.0/24", "yesterday"),
           FeedMatch("ok", "\x00\x01", "address", "198.51.100.0/24", ""),
           "not a match"]
    out = with_feeds(rec(), lambda s: bad + [good]).feed_matches
    assert len(out) == 1
    name = out[0].feed_name
    assert len(name) <= feedstore.MAX_NAME_LEN and all(c.isprintable() for c in name)
    assert name.startswith("<script>alert(1)</script>")      # kept as text, never markup
    assert with_feeds(rec(), lambda s: bad).feed_matches == []

    def boom(source):
        raise RuntimeError("store gone")

    assert with_feeds(rec(), boom).feed_matches == []
    assert with_feeds(rec(), None).feed_matches == []
    unverified = rec().model_copy(update={"src_ip": "unverified"})
    assert with_feeds(unverified, lambda s: pytest.fail("looked up")).feed_matches == []
    spoofable = rec().model_copy(update={"unverified_source": True})
    assert with_feeds(spoofable, lambda s: pytest.fail("looked up")).feed_matches == []


@pytest.mark.parametrize("entry", [
    {"feed_id": "x", "feed_name": "<b>" * 100, "kind": "address", "value": "198.51.100.0/24"},
    {"feed_id": "x", "feed_name": "ok\u0007", "kind": "address", "value": "198.51.100.0/24"},
    {"feed_id": "x", "feed_name": "ok", "kind": "address", "value": "198.51.100.1/24"},
    {"feed_id": "x", "feed_name": "ok", "kind": "address", "value": "198.51.100.0/24",
     "feed_date": "<img>"},
    {"feed_id": "../x", "feed_name": "ok", "kind": "address", "value": "198.51.100.0/24"},
    {"feed_id": "x", "feed_name": "ok", "kind": "hash", "value": "ABC"},
    {"feed_id": "x", "feed_name": "ok", "kind": "address", "value": "198.51.100.0/24",
     "extra": 1},
])
def test_a_tampered_stored_match_is_refused_on_read(tmp_path, entry):
    write_record(rec(), tmp_path)
    path = next((tmp_path / "campaigns").glob("*.json"))
    raw = json.loads(path.read_text())
    raw["feed_matches"] = [entry]
    path.write_text(json.dumps(raw))
    assert load_records(tmp_path) == []


def test_old_records_read_back_and_files_without_a_match_are_unchanged(tmp_path):
    write_record(rec(), tmp_path / "a")
    write_record(with_feeds(rec(), lambda s: []), tmp_path / "b")
    files = [next((tmp_path / d / "campaigns").glob("*.json")).read_text() for d in "ab"]
    assert files[0] == files[1] and "feed_matches" not in files[0]
    assert load_records(tmp_path / "a")[0].feed_matches == []
    match = FeedMatch("test-drop", "Test drop list", "address", f"{SRC}/32",
                      "2026-12-01T06:00:00Z")
    write_record(with_feeds(rec(), lambda s: [match]), tmp_path / "c")
    text = next((tmp_path / "c" / "campaigns").glob("*.json")).read_text()
    without = json.loads(text)
    stored = without.pop("feed_matches")
    assert stored == [{"feed_id": "test-drop", "feed_name": "Test drop list",
                       "kind": "address", "value": f"{SRC}/32",
                       "feed_date": "2026-12-01T06:00:00Z"}]
    assert without == json.loads(files[0])                  # the other keys, in order
    assert list(without) == list(json.loads(files[0]))
    assert load_records(tmp_path / "c")[0].feed_matches[0].feed_id == "test-drop"


def test_the_digest_lists_the_match(tmp_path):
    match = FeedMatch("test-drop", "Test drop list", "address", f"{SRC}/32",
                      "2026-12-01T06:00:00Z")
    record = with_feeds(rec(), lambda s: [match])
    assert findings_lines(record) == ["feed Test drop list: 198.51.100.34/32, feed of 2026-12-01"]
    structured = record.model_copy(update={"headline": "Redis takeover",
                                           "actions": ["set the dump dir"]})
    write_record(structured, tmp_path)
    text = digest(tmp_path, day=T0.date().isoformat(), dry_run=True)
    text = text if isinstance(text, str) else json.dumps(text)
    assert "feed Test drop list: 198.51.100.34/32" in text


# ---- the command line ----------------------------------------------------------------------

def _cli_triage(tmp_path, config: str, events, on=("test-drop",)) -> list[TriageRecord]:
    from agents.__main__ import run as cli_run

    tmp_path.mkdir(parents=True, exist_ok=True)
    feeds_on(tmp_path / "detections" / "feeds" / "catalog.toml",
             tmp_path / "state" / "feeds.toml", on)
    log = write_log(tmp_path / "events.jsonl", events)
    store = tmp_path / "feeds.sqlite"
    if not store.exists():
        add_feed(store, nets=("198.51.100.0/24",))
    cfg = tmp_path / "config.ini"
    cfg.write_text(config.replace("STORE", str(store)))
    out = cli_run(["triage", "--config", str(cfg), "--reports-dir", str(tmp_path / "reports"),
                   "--state-dir", str(tmp_path / "state"), "--log", str(log),
                   "--data-dir", str(tmp_path / "data"),
                   "--detections-dir", str(tmp_path / "detections"), "--no-llm"])
    assert "error" not in out["triage"], out
    return sorted(load_records(tmp_path / "reports"), key=lambda r: r.src_ip)


def test_cli_triage_matches_and_leaves_out_never_act_on_and_the_sensor(tmp_path):
    third = "198.51.100.36"
    records = _cli_triage(
        tmp_path,
        "[feeds]\nenabled = true\nstore = STORE\n"
        f"[respond]\nnever_act_on = {OTHER}\n[listeners]\nftp_pasv_address = {third}\n",
        redis_takeover(SRC) + redis_takeover(OTHER) + redis_takeover(third))
    found = {r.src_ip: [m.feed_id for m in r.feed_matches] for r in records}
    assert found == {SRC: ["test-drop"], OTHER: [], third: []}


def test_a_feed_turned_off_stops_matching_while_its_entries_are_still_stored(tmp_path):
    """The store keeps a feed's entries until the next fetch removes them; triage matches
    only the feeds that are on, and the cap counts only those."""
    store = tmp_path / "feeds.sqlite"
    add_feed(store, "test-drop", nets=(f"{SRC}/32",))
    add_feed(store, "second", nets=("198.51.100.0/24",))
    settings = feeds.FeedsSettings(catalog=tmp_path / "c.toml", store=store,
                                   operator_file=tmp_path / "f.toml", enabled=True)
    feeds_on(settings.catalog, settings.operator_file, on=("test-drop", "second"))
    assert [m.feed_id for m in feeds.matcher(settings)(SRC)] == ["test-drop", "second"]
    feeds_on(settings.catalog, settings.operator_file, on=("second",))
    assert [m.feed_id for m in feeds.matcher(settings)(SRC)] == ["second"]
    feeds_on(settings.catalog, settings.operator_file, on=())
    assert feeds.matcher(settings)(SRC) == []
    # Ten stored feeds hold the source and only the last two are on: both still match.
    for i in range(10):
        add_feed(store, f"f{i:02d}", nets=(f"{SRC}/32",))
    known = tuple(f"f{i:02d}" for i in range(10))
    feeds_on(settings.catalog, settings.operator_file, on=known[-2:], known=known)
    assert [m.feed_id for m in feeds.matcher(settings)(SRC)] == ["f08", "f09"]
    records = _cli_triage(tmp_path / "cli", "[feeds]\nenabled = true\nstore = STORE\n",
                          redis_takeover(), on=())
    assert [r.feed_matches for r in records] == [[]]


def test_cli_triage_with_feeds_off_or_a_bad_never_act_on_looks_nothing_up(tmp_path):
    off = _cli_triage(tmp_path / "off", "[feeds]\nenabled = false\nstore = STORE\n",
                      redis_takeover())
    assert [r.feed_matches for r in off] == [[]]
    bad = _cli_triage(tmp_path / "bad", "[feeds]\nenabled = true\nstore = STORE\n"
                                        "[respond]\nnever_act_on = not-a-network\n",
                      redis_takeover())
    assert [r.feed_matches for r in bad] == [[]]
    broken = _cli_triage(tmp_path / "broken", "[feeds]\nenabled = maybe\nstore = STORE\n",
                         redis_takeover())
    assert [r.feed_matches for r in broken] == [[]]


def test_cli_triage_matches_a_captured_upload_against_a_hash_feed(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    add_hash_feed(tmp_path / "feeds.sqlite", hashes=(H1,))
    records = _cli_triage(tmp_path, "[feeds]\nenabled = true\nstore = STORE\n",
                          ftp_upload(sha=H1) + ftp_upload(OTHER, sha=H2, task="ftp-2"),
                          on=("test-hashes",))
    found = {r.src_ip: [[m.feed_id for m in f.feed_matches] for f in r.files] for r in records}
    assert found == {SRC: [["test-hashes"]], OTHER: [[]]}


def test_cli_triage_opens_the_store_once_for_every_record(tmp_path, monkeypatch):
    opened = []
    real = feedstore.FeedReader

    class Counting(real):
        def __init__(self, path):
            opened.append(path)
            super().__init__(path)

    monkeypatch.setattr(feedstore, "FeedReader", Counting)
    records = _cli_triage(tmp_path, "[feeds]\nenabled = true\nstore = STORE\n",
                          redis_takeover(SRC) + redis_takeover(OTHER))
    assert len(records) == 2 and all(r.feed_matches for r in records)
    assert len(opened) == 1


@pytest.mark.parametrize("error", [RuntimeError("boom"), PermissionError("denied")])
def test_cli_triage_still_writes_records_when_the_matcher_cannot_start(tmp_path, monkeypatch,
                                                                      error):
    def refuse(*a, **k):
        raise error

    monkeypatch.setattr(feeds, "matcher", refuse)
    records = _cli_triage(tmp_path, "[feeds]\nenabled = true\nstore = STORE\n",
                          redis_takeover())
    assert [r.feed_matches for r in records] == [[]]


def test_run_all_with_fetch_off_only_matches(tmp_path, monkeypatch):
    """[feeds] fetch = false: run-all with feeds on sends nothing, records no error, leaves
    the store and the fetch state as they were, exits clean and still writes matches."""
    from agents import __main__ as cli

    def no_request(*a, **k):
        raise AssertionError("no request may be made with fetch off")

    monkeypatch.setattr(feeds, "download", no_request)
    monkeypatch.setattr(feeds, "run_fetch", no_request)
    feeds_on(tmp_path / "detections" / "feeds" / "catalog.toml",
             tmp_path / "state" / "feeds.toml", ("test-drop",))
    store = tmp_path / "feeds.sqlite"
    add_feed(store, nets=("198.51.100.0/24",))
    settings = feeds.FeedsSettings(catalog=tmp_path / "c.toml", store=store,
                                   operator_file=tmp_path / "f.toml")
    state_file = settings.state_file
    state_file.write_text('{"version": 1, "feeds": {}}')
    before = (state_file.read_bytes(), state_file.stat().st_mtime_ns,
              store.read_bytes(), store.stat().st_mtime_ns)
    log = write_log(tmp_path / "events.jsonl", redis_takeover())
    cfg = tmp_path / "config.ini"
    cfg.write_text(f"[feeds]\nenabled = true\nfetch = false\nstore = {store}\n")
    argv = ["run-all", "--config", str(cfg), "--reports-dir", str(tmp_path / "reports"),
            "--state-dir", str(tmp_path / "state"), "--log", str(log),
            "--data-dir", str(tmp_path / "data"),
            "--detections-dir", str(tmp_path / "detections"), "--no-llm"]
    assert cli.main(argv) == 0
    assert (state_file.read_bytes(), state_file.stat().st_mtime_ns,
            store.read_bytes(), store.stat().st_mtime_ns) == before
    assert not (tmp_path / "state" / "ship_events.jsonl").exists()
    assert [[m.feed_id for m in r.feed_matches]
            for r in load_records(tmp_path / "reports")] == [["test-drop"]]
    assert [s.last_error for s in feedstore.FeedReader(store).feeds_status()] == [None]


def test_fetch_off_refuses_the_fetch_command_but_not_test_or_status(tmp_path, monkeypatch):
    from agents import __main__ as cli

    monkeypatch.setattr(feeds, "download", lambda *a, **k: feeds.Download("ok", b"x"))
    monkeypatch.setattr(feeds, "parse", lambda *a, **k: feedparse_result())
    feeds_on(tmp_path / "detections" / "feeds" / "catalog.toml",
             tmp_path / "state" / "feeds.toml", ("test-drop",))
    cfg = tmp_path / "config.ini"
    cfg.write_text("[feeds]\nenabled = true\nfetch = false\n")
    base = ["--config", str(cfg), "--state-dir", str(tmp_path / "state"),
            "--detections-dir", str(tmp_path / "detections")]
    out = cli._run(["feeds", "fetch", *base])["feeds"]
    assert out["status"] == "fetch off" and "fetch is off" in out["error"]
    assert cli.main(["feeds", "fetch", "--force", *base]) == 2
    out = cli._run(["feeds", "test", "test-drop", *base])["feeds"]
    assert "error" not in out and out["entries"] == 1
    out = cli._run(["feeds", "status", *base])["feeds"]
    assert "error" not in out and out["fetch"] is False
    assert "fetching is off in this process" in out["text"]
    assert feeds.run_fetch(feeds.FeedsSettings.from_config(
        _config("[feeds]\nenabled = true\nfetch = false\n"), tmp_path / "state",
        tmp_path / "detections"), tmp_path / "state") == {"status": "fetch off"}


@pytest.mark.parametrize("text, fetch", [("", True), ("fetch = true\n", True),
                                         ("fetch = false\n", False), ("fetch = off\n", False)])
def test_fetch_setting_defaults_to_on(tmp_path, text, fetch):
    settings = feeds.FeedsSettings.from_config(_config("[feeds]\nenabled = true\n" + text),
                                               tmp_path, tmp_path)
    assert settings.fetch is fetch


def test_a_bad_fetch_setting_is_refused(tmp_path):
    with pytest.raises(feeds.ConfigError):
        feeds.FeedsSettings.from_config(_config("[feeds]\nfetch = maybe\n"), tmp_path, tmp_path)


def _config(text: str):
    from configparser import ConfigParser

    cp = ConfigParser()
    cp.read_string(text)
    return cp


def feedparse_result():
    from agents import feedparse

    return feedparse.ParseResult("address", (ipaddress.ip_network("198.51.100.0/24"),), 0)


# ---- display only --------------------------------------------------------------------------

def _outputs(tmp_path, name, matcher, events=None, bazaar=None, rule_matches=None,
             rule_triggers=True):
    """Triage the same campaigns, then run the response engine, approve its queued
    blocklist entry, and write the STIX bundle and OTX candidates, all at fixed times.
    ``rule_triggers`` false leaves out the shipped playbooks that ask for a rule match; true
    turns them on (they ship off)."""
    from agents.playbooks import Playbook, load_playbooks
    from agents.respond import approve, list_queue, run_respond
    from test_respond import SEED, FakeConnectors

    reports = triage(tmp_path, events or redis_takeover(), matcher, name, bazaar, rule_matches)
    state = tmp_path / f"{name}-state"
    shipped, errors = load_playbooks()
    assert errors == []
    if not rule_triggers:
        shipped = [p for p in shipped if not p.when.rule_trigger()]
    else:
        shipped = [p.model_copy(update={"enabled": True}) if p.when.rule_trigger() else p
                   for p in shipped]
    block = Playbook.model_validate({"name": "test_block", "when": {"signals": ["redis_takeover"]},
                                     "steps": [{"action": "export_blocklist"}]})
    conn = FakeConnectors()
    responded = run_respond(reports, state, tmp_path / f"{name}-det",
                            tmp_path / f"{name}-ss.json", connectors=conn,
                            playbooks=shipped + [block], seed=SEED, now=LATER,
                            queue_enforce=True)
    queue = list_queue(state, now=LATER)
    item = next(a for a in queue if a["action"] == "export_blocklist")
    approve(item["id"], state, reports, tmp_path / f"{name}-det", connectors=conn, by="owner",
            now=LATER + datetime.timedelta(minutes=5), blocklist_format="plain")
    records = load_records(reports)
    stix_out = stix.run_export(stix.StixSettings(enabled=True), records, reports, state, [],
                               now=LATER)
    candidates = tmp_path / f"{name}-otx.json"
    otx_out = otx.write_candidates(otx.OtxSettings(enabled=True), records, [], candidates,
                                   now=LATER)
    blocklists = {p.name: p.read_bytes() for p in sorted((reports / "blocklist").glob("*"))
                  if p.is_file()}
    # Approval ids are random per queued item; everything else is compared as it is.
    text = json.dumps({"responded": responded, "queue": queue}, sort_keys=True, default=str)
    for n, entry in enumerate(queue):
        text = text.replace(entry["id"], f"approval-{n}")
    shown = json.loads(text)
    return {"records": records, "responded": shown["responded"], "queue": shown["queue"],
            "calls": conn.calls,
            "stix": (reports / "stix" / "bundle.json").read_bytes(), "stix_out": stix_out,
            "otx": candidates.read_bytes(), "otx_out": otx_out, "blocklists": blocklists}


def test_a_feed_match_changes_nothing_but_the_new_field(tmp_path):
    store = tmp_path / "feeds.sqlite"
    add_feed(store)
    plain = _outputs(tmp_path, "plain", None)
    matched = _outputs(tmp_path, "matched", feeds.FeedMatcher(store))
    (a,), (b,) = plain["records"], matched["records"]
    assert a.feed_matches == [] and [m.feed_id for m in b.feed_matches] == ["test-drop"]
    assert a == b.model_copy(update={"feed_matches": []})
    assert a.judgement.value == "MALICIOUS"
    # Not vacuous: the campaign ran playbooks, queued and approved a blocklist entry and
    # reached the STIX bundle and the OTX candidates.
    assert plain["responded"]["runs"] and plain["calls"]
    assert any(SRC in body.decode() for body in plain["blocklists"].values())
    assert SRC in plain["stix"].decode() and SRC in plain["otx"].decode()
    for key in ("responded", "queue", "calls", "stix", "stix_out", "otx", "otx_out",
                "blocklists"):
        assert plain[key] == matched[key], key


def test_a_file_hash_match_changes_nothing_but_the_files_new_field(tmp_path):
    store = tmp_path / "feeds.sqlite"
    add_hash_feed(store, hashes=(H1,))
    events = redis_takeover() + ftp_upload(sha=H1)
    plain = _outputs(tmp_path, "plain", None, events)
    matched = _outputs(tmp_path, "matched", feeds.FeedMatcher(store), events)
    by_proto = [{r.protocol: r for r in out["records"]} for out in (plain, matched)]
    a, b = by_proto[0]["ftp"], by_proto[1]["ftp"]
    assert a.files[0].feed_matches == [] and \
        [m.feed_id for m in b.files[0].feed_matches] == ["test-hashes"]
    assert a == b.model_copy(update={"files": [f.model_copy(update={"feed_matches": []})
                                               for f in b.files]})
    assert by_proto[0]["redis"] == by_proto[1]["redis"]
    # Not vacuous: the upload reached the OTX candidates and the redis campaign the rest.
    assert H1 in plain["otx"].decode() or SRC in plain["otx"].decode()
    assert plain["responded"]["runs"] and plain["calls"]
    assert any(SRC in body.decode() for body in plain["blocklists"].values())
    for key in ("responded", "queue", "calls", "stix", "stix_out", "otx", "otx_out",
                "blocklists"):
        assert plain[key] == matched[key], key


def test_a_malwarebazaar_answer_changes_nothing_but_the_files_new_fields(tmp_path):
    answer = {"family": "Examplebot", "first_seen": "2026-11-30", "file_type": "elf"}
    events = redis_takeover() + ftp_upload(sha=H1)
    plain = _outputs(tmp_path, "plain", None, events)
    known = _outputs(tmp_path, "known", None, events,
                     bazaar=lambda sha: answer if sha == H1 else None)
    by_proto = [{r.protocol: r for r in out["records"]} for out in (plain, known)]
    a, b = by_proto[0]["ftp"], by_proto[1]["ftp"]
    assert (b.files[0].family, b.files[0].first_seen, b.files[0].file_type) == (
        "Examplebot", "2026-11-30", "elf")
    blank = {"family": "", "first_seen": "", "file_type": ""}
    assert a == b.model_copy(update={"files": [f.model_copy(update=blank) for f in b.files]})
    assert by_proto[0]["redis"] == by_proto[1]["redis"]
    assert plain["responded"]["runs"] and plain["calls"]
    for key in ("responded", "queue", "calls", "stix", "stix_out", "otx", "otx_out",
                "blocklists"):
        assert plain[key] == known[key], key
