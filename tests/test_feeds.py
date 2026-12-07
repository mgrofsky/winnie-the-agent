"""Threat feeds: catalog, operator file, settings, fetch, URL rules, keys and the command.

No network: a fake transport answers every request, a fake resolver answers every lookup,
and every address is from a documentation range treated as public with
``public_for_tests``."""

from __future__ import annotations

import configparser
import datetime
import gzip
import hashlib
import json
import logging
import os
import socket
import stat
import tracemalloc
from pathlib import Path

import pytest

from agents import feedparse, feeds, feedstore
from agents.addresses import public_for_tests
from agents.connectors.http import DeadlineExceeded, ResponseTooLarge, UrlTransport

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime.datetime(2026, 11, 20, 12, 0, tzinfo=datetime.timezone.utc)
KEY = "WINNIE-MARKER-KEY-7f3a9c"
SERVER = "198.51.100.34"


@pytest.fixture(autouse=True)
def _doc_ranges_public():
    with public_for_tests("198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"):
        yield


# ---- fakes ---------------------------------------------------------------------------------

class FakeTransport:
    """Answers ``fetch`` from a queue of (status, headers, body) or exceptions."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls: list[dict] = []

    def fetch(self, method, url, headers, body, timeout, address, max_bytes=64 * 1024):
        self.calls.append({"method": method, "url": url, "headers": dict(headers),
                           "timeout": timeout, "address": address, "max_bytes": max_bytes})
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, BaseException):
            raise answer
        return answer


def ok(body: bytes, **headers):
    return 200, {k.replace("_", "-"): v for k, v in headers.items()}, body


def resolver_for(*addresses):
    calls = []

    def resolve(host, port, proto=0):
        calls.append(host)
        return [(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, proto,
                 "", (a, port)) for a in addresses]

    resolve.calls = calls
    return resolve


PUBLIC = resolver_for(SERVER)
BODY = b"# test list\n203.0.113.5\n203.0.113.6\n203.0.113.0/28\n"


def feed_table(**over) -> dict:
    base = {"id": "test-list", "name": "Test list", "url": "https://feeds.example.com/list.txt",
            "format": "lines", "kind": "address", "interval_minutes": 60, "needs_key": False,
            "terms_url": "https://feeds.example.com/terms", "expires_hours": 24}
    base.update(over)
    return {k: v for k, v in base.items() if v is not None}


def toml_of(tables: list[dict], array: str = "feed") -> str:
    out = []
    for t in tables:
        out.append(f"[[{array}]]")
        for k, v in t.items():
            out.append(f"{k} = {json.dumps(v) if isinstance(v, list) else feeds._toml_value(v)}")
        out.append("")
    return "\n".join(out)


def make_settings(tmp_path, catalog: list[dict] | None = None, operator: str | None = None,
                  **over) -> feeds.FeedsSettings:
    cat = tmp_path / "catalog.toml"
    cat.write_text(toml_of(catalog if catalog is not None else [feed_table()]))
    op = tmp_path / "state" / "feeds.toml"
    op.parent.mkdir(exist_ok=True)
    if operator is not None:
        op.write_text(operator)
    kw = dict(catalog=cat, store=tmp_path / "state" / "feeds.sqlite", operator_file=op,
              enabled=True)
    kw.update(over)
    return feeds.FeedsSettings(**kw)


ON = '[catalog.test-list]\nenabled = true\n'


def run(settings, transport, *, now=NOW, resolver=PUBLIC, **kw):
    return feeds.run_fetch(settings, settings.store.parent, transport=transport,
                           resolver=resolver, now=now, **kw)


def stored(settings):
    reader = feedstore.FeedReader(settings.store)
    try:
        return {s.feed_id: s for s in reader.feeds_status(now=NOW)}
    finally:
        reader.close()


# ---- catalog -------------------------------------------------------------------------------

def test_shipped_catalog_loads_with_every_feed_off():
    catalog = feeds.load_catalog(ROOT / "detections" / "feeds" / "catalog.toml")
    ids = {f.id for f in catalog}
    assert ids == {"feodo-recommended", "spamhaus-drop-v4", "spamhaus-drop-v6",
                   "et-compromised", "blocklist-de-all", "sigmahq-core"}
    resolved, unknown = feeds.resolve(catalog, feeds.OperatorFeeds())
    assert not any(f.enabled for f in resolved) and unknown == []
    by_id = {f.id: f for f in catalog}
    assert by_id["spamhaus-drop-v4"].interval_minutes >= 1440
    assert by_id["spamhaus-drop-v4"].format == "jsonl"
    assert by_id["spamhaus-drop-v4"].value_path == "cidr"
    assert by_id["feodo-recommended"].allow_empty
    assert all(f.interval_minutes >= 60 and f.terms_url for f in catalog)
    assert all(not f.needs_key for f in catalog)


def test_dockerfile_copies_the_catalog():
    assert "COPY detections/feeds ./detections/feeds" in (ROOT / "Dockerfile").read_text()


def test_settings_default_catalog_is_the_shipped_one(tmp_path):
    s = feeds.FeedsSettings.from_config(configparser.ConfigParser(), tmp_path,
                                        ROOT / "detections")
    assert len(feeds.load_catalog(s.catalog)) == 6


BAD_ENTRIES = [
    ({"extra": 1}, "unknown field"),
    ({"id": "Bad Id"}, "id must match"),
    ({"id": None}, "id must match"),
    ({"name": "x" * 121}, "name"),
    ({"name": ""}, "name"),
    ({"name": None}, "name is required"),
    ({"url": "http://feeds.example.com/a"}, "https"),
    ({"url": "https://feeds.example.com:8443/a"}, "port 443"),
    ({"url": "https://feeds.example.com:0/a"}, "port 443"),
    ({"url": "https://user:pw@feeds.example.com/a"}, "credentials"),
    ({"url": "https://feeds.example.com/a?token=abc"}, "query"),
    ({"url": "https://feeds.example.com/a#frag"}, "fragment"),
    ({"url": "https://feeds.example.com/a b"}, "spaces"),
    ({"url": "https://feeds.example.com\\@evil/a"}, "backslash"),
    ({"url": "https://10.0.0.1/a"}, "not public"),
    ({"url": 5}, "ASCII"),
    ({"format": "xml"}, "format"),
    ({"kind": "ip"}, "kind"),
    ({"interval_minutes": 4}, "interval_minutes"),
    ({"interval_minutes": "60"}, "interval_minutes"),
    ({"interval_minutes": True}, "interval_minutes"),
    ({"expires_hours": 0}, "expires_hours"),
    ({"interval_minutes": 1440, "expires_hours": 24}, "two intervals"),
    ({"needs_key": "no"}, "needs_key"),
    ({"needs_key": True}, "key_header"),
    ({"needs_key": True, "key_header": "Host"}, "sets itself"),
    ({"needs_key": True, "key_header": "Bad Header"}, "key_header"),
    ({"needs_key": True, "key_header": "X-Key", "key_prefix": "\tB"}, "key_prefix"),
    ({"key_header": "X-Key"}, "keyed feeds only"),
    ({"terms_url": None}, "terms_url is required"),
    ({"terms_url": "http://x.example.com"}, "terms_url"),
    ({"allow_empty": "yes"}, "allow_empty"),
    ({"max_bytes": 10}, "max_bytes"),
    ({"max_entries": 0}, "max_entries"),
    ({"column": 1}, "not used by format lines"),
    ({"format": "csv"}, "csv needs column"),
    ({"format": "csv", "column": "ip"}, "has_header"),
    ({"format": "csv", "column": 5000}, "column number"),
    ({"format": "jsonl"}, "jsonl needs value_path"),
    ({"format": "json", "value_path": "a..b"}, "dotted path"),
    ({"attribution": "x" * 201}, "attribution"),
]


@pytest.mark.parametrize("over,why", BAD_ENTRIES)
def test_bad_catalog_entry_refuses_the_whole_catalog(tmp_path, over, why):
    good = feed_table(id="good-one")
    path = tmp_path / "c.toml"
    path.write_text(toml_of([good, feed_table(**over)]))
    with pytest.raises(feeds.CatalogError) as err:
        feeds.load_catalog(path)
    assert why in str(err.value)


def test_catalog_errors_do_not_echo_url_values(tmp_path):
    path = tmp_path / "c.toml"
    path.write_text(toml_of([feed_table(url="https://u:SECRETVALUE@feeds.example.com/")]))
    with pytest.raises(feeds.CatalogError) as err:
        feeds.load_catalog(path)
    assert "SECRETVALUE" not in str(err.value)


def test_catalog_accepts_each_format_and_a_stated_query(tmp_path):
    path = tmp_path / "c.toml"
    path.write_text(toml_of([
        feed_table(id="a", url="https://feeds.example.com/a?format=txt", allow_query=True),
        feed_table(id="b", format="csv", column="ip", has_header=True),
        feed_table(id="c", format="csv", column=2),
        feed_table(id="d", format="json", list_path="data.items", value_path="ip"),
        feed_table(id="e", format="jsonl", value_path="cidr"),
        feed_table(id="f", kind="hash", needs_key=True, key_header="Auth-Key",
                   key_prefix="Bearer ", interval_minutes=5, expires_hours=1),
    ]))
    loaded = feeds.load_catalog(path)
    assert [f.id for f in loaded] == list("abcdef")
    assert loaded[5].key_prefix == "Bearer " and loaded[5].interval_minutes == 5


def test_catalog_duplicate_ids_size_count_and_shape(tmp_path):
    path = tmp_path / "c.toml"
    path.write_text(toml_of([feed_table(), feed_table()]))
    with pytest.raises(feeds.CatalogError, match="used twice"):
        feeds.load_catalog(path)
    path.write_text("x" * (feeds.MAX_CATALOG_BYTES + 1))
    with pytest.raises(feeds.CatalogError, match="larger"):
        feeds.load_catalog(path)
    path.write_text(toml_of([feed_table(id=f"f{i}") for i in range(feeds.MAX_CATALOG_FEEDS + 1)]))
    with pytest.raises(feeds.CatalogError, match="more than"):
        feeds.load_catalog(path)
    path.write_text("version = 1\n")
    with pytest.raises(feeds.CatalogError, match="only"):
        feeds.load_catalog(path)
    path.write_text("[[feed]\n")
    with pytest.raises(feeds.CatalogError, match="not valid TOML"):
        feeds.load_catalog(path)
    with pytest.raises(feeds.CatalogError, match="missing"):
        feeds.load_catalog(tmp_path / "nope.toml")


# ---- operator file -------------------------------------------------------------------------

def test_missing_operator_file_means_nothing_on(tmp_path):
    assert feeds.load_operator(tmp_path / "none.toml") == feeds.OperatorFeeds()


def _sample_operator() -> feeds.OperatorFeeds:
    keyed = feeds._feed_def(feed_table(id="mine-keyed", format="jsonl", value_path="v.ip",
                                       needs_key=True, key_header="X-Api-Key",
                                       key_prefix="Bearer ", terms_url=None,
                                       url="https://feeds.example.com/a?x=1",
                                       allow_query=True, max_entries=1000,
                                       name='Name with "quotes" and \\ slash'),
                            "t", custom=True)
    csvf = feeds._feed_def(feed_table(id="mine-csv", format="csv", column="addr",
                                      has_header=True, interval_minutes=120,
                                      expires_hours=48, attribution="Example data"),
                           "t", custom=True)
    return feeds.OperatorFeeds(
        catalog={"spamhaus-drop-v4": feeds.FeedChoice(True),
                 "keyed-one": feeds.FeedChoice(True, secret_env="WINNIE_FEED_KEY"),
                 "other": feeds.FeedChoice(False, secret_file="/run/secrets/feed key")},
        custom=(feeds.CustomFeed(keyed, True, secret_env="MY_FEED_KEY"),
                feeds.CustomFeed(csvf, False)))


def test_operator_file_round_trip_and_mode(tmp_path):
    op = _sample_operator()
    path = tmp_path / "state" / "feeds.toml"
    feeds.write_operator(path, op)
    assert feeds.load_operator(path) == op
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    # Writing again replaces the file in place.
    feeds.write_operator(path, feeds.OperatorFeeds())
    assert feeds.load_operator(path) == feeds.OperatorFeeds()
    assert [p.name for p in path.parent.iterdir()] == ["feeds.toml"]


BAD_OPERATOR = [
    ('[catalog.a]\nenabled = true\nkey = "abc123"\n', "unknown field"),
    ('[catalog.a]\nsecret_env = "sk live 123"\n', "environment variable name"),
    ('[catalog.a]\nsecret_env = "abc=def"\n', "environment variable name"),
    ('[catalog.a]\nsecret_env = 5\n', "environment variable name"),
    ('[catalog.a]\nsecret_file = "relative/key"\n', "absolute"),
    ('[catalog.a]\nsecret_env = "A"\nsecret_file = "/k"\n', "not both"),
    ('[catalog.a]\nenabled = "yes"\n', "enabled"),
    ('[catalog."Bad Id"]\nenabled = true\n', "id must match"),
    ('enabled = ["a"]\n', "only"),
    ('catalog = 5\n', "table"),
    ('[[custom]]\n' + "\n".join(f"{k} = {feeds._toml_value(v)}" for k, v in
                                feed_table(interval_minutes=59).items()), "interval_minutes"),
    ('[[custom]]\n' + "\n".join(f"{k} = {feeds._toml_value(v)}" for k, v in
                                feed_table(needs_key=True, key_header="X-K").items()),
     "needs secret_env"),
    ('[[custom]]\nsecret_env = "K"\n' + "\n".join(
        f"{k} = {feeds._toml_value(v)}" for k, v in feed_table().items()), "needs no key"),
    ('[[custom]]\napi_key = "abc"\n' + "\n".join(
        f"{k} = {feeds._toml_value(v)}" for k, v in feed_table().items()), "unknown field"),
]


@pytest.mark.parametrize("text,why", BAD_OPERATOR)
def test_operator_file_refusals(text, why):
    with pytest.raises(feeds.OperatorError) as err:
        feeds.parse_operator(text)
    assert why in str(err.value)
    for value in ("sk live 123", "abc=def", "abc123", "relative/key"):
        assert value not in str(err.value)


def test_custom_feed_at_the_floor_is_accepted_and_clamped():
    text = "[[custom]]\n" + "\n".join(f"{k} = {feeds._toml_value(v)}"
                                      for k, v in feed_table(interval_minutes=60).items())
    op = feeds.parse_operator(text)
    assert op.custom[0].feed.interval_minutes == 60
    # Even a definition that got under the floor some other way is fetched at the floor.
    low = feeds.ActiveFeed(feeds.replace(op.custom[0].feed, interval_minutes=10), True, True)
    assert low.interval_minutes == feeds.MIN_INTERVAL_MINUTES
    catalog_low = feeds.ActiveFeed(feeds.replace(op.custom[0].feed, interval_minutes=10),
                                   True, False)
    assert catalog_low.interval_minutes == 10


def test_operator_size_and_count_caps(tmp_path):
    with pytest.raises(feeds.OperatorError, match="larger"):
        feeds.parse_operator("#" * (feeds.MAX_OPERATOR_BYTES + 1))
    path = tmp_path / "feeds.toml"
    path.write_text("#" * (feeds.MAX_OPERATOR_BYTES + 1))
    with pytest.raises(feeds.OperatorError, match="larger"):
        feeds.load_operator(path)
    many = "".join("[[custom]]\n" + "\n".join(
        f"{k} = {feeds._toml_value(v)}" for k, v in feed_table(id=f"c{i}").items()) + "\n"
        for i in range(feeds.MAX_CUSTOM_FEEDS + 1))
    with pytest.raises(feeds.OperatorError, match="more than"):
        feeds.parse_operator(many)
    tables = "".join(f"[catalog.f{i}]\n" for i in range(feeds.MAX_OPERATOR_TABLES + 1))
    with pytest.raises(feeds.OperatorError, match="more than"):
        feeds.parse_operator(tables)


def test_resolve_rules():
    keyed = feeds._feed_def(feed_table(id="keyed", needs_key=True, key_header="X-Key"),
                            "t", custom=False)
    plain = feeds._feed_def(feed_table(id="plain"), "t", custom=False)
    with pytest.raises(feeds.OperatorError, match="needs secret_env"):
        feeds.resolve((keyed,), feeds.OperatorFeeds(catalog={"keyed": feeds.FeedChoice(True)}))
    with pytest.raises(feeds.OperatorError, match="needs no key"):
        feeds.resolve((plain,), feeds.OperatorFeeds(
            catalog={"plain": feeds.FeedChoice(True, secret_env="K")}))
    clash = feeds.CustomFeed(feeds._feed_def(feed_table(id="plain"), "t", custom=True))
    with pytest.raises(feeds.OperatorError, match="catalog feed's id"):
        feeds.resolve((plain,), feeds.OperatorFeeds(custom=(clash,)))
    out, unknown = feeds.resolve((plain,), feeds.OperatorFeeds(
        catalog={"gone": feeds.FeedChoice(True)}))
    assert unknown == ["gone"] and not out[0].enabled


# ---- settings ------------------------------------------------------------------------------

def _cp(**values) -> configparser.ConfigParser:
    cp = configparser.ConfigParser()
    cp["feeds"] = values
    return cp


def test_settings_defaults_and_values(tmp_path):
    s = feeds.FeedsSettings.from_config(configparser.ConfigParser(), tmp_path, tmp_path / "d")
    assert not s.enabled
    assert s.store == tmp_path / "feeds.sqlite"
    assert s.operator_file == tmp_path / "feeds.toml"
    # No catalog under the detections folder (compose's drafts folder): the shipped one.
    assert s.catalog == feeds.SHIPPED_CATALOG == ROOT / "detections" / "feeds" / "catalog.toml"
    assert s.state_file == tmp_path / "feeds_fetch_state.json"
    local = tmp_path / "d" / "feeds" / "catalog.toml"
    local.parent.mkdir(parents=True)
    local.write_text("", encoding="utf-8")
    s = feeds.FeedsSettings.from_config(configparser.ConfigParser(), tmp_path, tmp_path / "d")
    assert s.catalog == local
    assert (s.max_entries, s.max_feeds) == (500_000, 50)
    raised = feeds.FeedsSettings.from_config(_cp(max_entries="5000000"), tmp_path, tmp_path)
    assert raised.max_entries == 5_000_000
    s = feeds.FeedsSettings.from_config(_cp(enabled="true", store="/x/f.sqlite",
                                            max_bytes="2048", timeout_seconds="5"),
                                        tmp_path, tmp_path)
    assert s.enabled and s.store == Path("/x/f.sqlite") and s.max_bytes == 2048


@pytest.mark.parametrize("values,why", [
    ({"enabled": "maybe"}, "enabled"),
    ({"store": "relative.sqlite"}, "absolute"),
    ({"max_bytes": "lots"}, "number"),
    ({"max_bytes": "10"}, "between"),
    ({"max_entries": "99999999"}, "between"),
    ({"max_feeds": "501"}, "between"),
    ({"timeout_seconds": "0"}, "between"),
])
def test_settings_refusals(tmp_path, values, why):
    with pytest.raises(feeds.ConfigError, match=why):
        feeds.FeedsSettings.from_config(_cp(**values), tmp_path, tmp_path)


# ---- fetch ---------------------------------------------------------------------------------

def test_fetch_stores_the_feed_and_saves_validators(tmp_path):
    s = make_settings(tmp_path, operator=ON)
    t = FakeTransport(ok(BODY, etag='W/"abc"', last_modified="Fri, 20 Nov 2026 10:00:00 GMT"))
    out = run(s, t)
    assert out["feeds"]["test-list"] == {"status": "fetched", "entries": 3, "dropped": 0}
    assert "error" not in out
    call = t.calls[0]
    assert call["address"] == SERVER and call["headers"]["Accept-Encoding"] == "gzip"
    assert "If-None-Match" not in call["headers"]
    st = stored(s)["test-list"]
    assert st.entry_count == 3 and st.expires_at == "2026-11-21T12:00:00Z"
    reader = feedstore.FeedReader(s.store)
    assert reader.lookup_address("203.0.113.5", now=NOW)[0].feed_id == "test-list"
    reader.close()
    state = json.loads(s.state_file.read_text())["feeds"]["test-list"]
    assert state["etag"] == 'W/"abc"' and state["next_run"] == "2026-11-20T13:00:00Z"
    assert stat.S_IMODE(s.state_file.stat().st_mode) == 0o600


def test_not_modified_moves_the_times_and_keeps_entries(tmp_path):
    s = make_settings(tmp_path, operator=ON)
    run(s, FakeTransport(ok(BODY, etag='"v1"', last_modified="Fri, 20 Nov 2026 10:00:00 GMT")))
    later = NOW + datetime.timedelta(hours=2)
    t = FakeTransport((304, {}, b""))
    out = run(s, t, now=later)
    assert out["feeds"]["test-list"]["status"] == "not modified"
    assert t.calls[0]["headers"]["If-None-Match"] == '"v1"'
    assert t.calls[0]["headers"]["If-Modified-Since"] == "Fri, 20 Nov 2026 10:00:00 GMT"
    st = stored(s)["test-list"]
    assert st.entry_count == 3 and st.fetched_at == "2026-11-20T14:00:00Z"
    state = json.loads(s.state_file.read_text())["feeds"]["test-list"]
    assert state["etag"] == '"v1"' and state["next_run"] == "2026-11-20T15:00:00Z"


def test_unrequested_not_modified_is_an_error(tmp_path):
    s = make_settings(tmp_path, operator=ON)
    out = run(s, FakeTransport((304, {}, b"")))
    assert out["feeds"]["test-list"]["status"] == "error"
    assert "error" in out


def test_validators_reset_when_the_url_changes(tmp_path):
    s = make_settings(tmp_path, operator=ON)
    run(s, FakeTransport(ok(BODY, etag='"v1"')))
    s2 = make_settings(tmp_path, catalog=[feed_table(url="https://feeds.example.com/new.txt")],
                       operator=ON)
    t = FakeTransport(ok(BODY))
    run(s2, t, force=True)
    assert "If-None-Match" not in t.calls[0]["headers"]


def test_gzip_body_is_decompressed(tmp_path):
    s = make_settings(tmp_path, operator=ON)
    out = run(s, FakeTransport(ok(gzip.compress(BODY), content_encoding="gzip")))
    assert out["feeds"]["test-list"]["entries"] == 3


def test_gzip_bomb_fails_at_the_cap(tmp_path):
    s = make_settings(tmp_path, operator=ON, max_bytes=1024 * 1024)
    bomb = gzip.compress(b"0" * (64 * 1024 * 1024), compresslevel=9)
    assert len(bomb) < 1024 * 1024
    tracemalloc.start()
    out = run(s, FakeTransport(ok(bomb, content_encoding="gzip")))
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert "once decompressed" in out["feeds"]["test-list"]["error"]
    assert peak < 16 * 1024 * 1024


def test_gunzip_edges():
    data = gzip.compress(b"a" * 1000) + gzip.compress(b"b" * 10)
    assert feeds.gunzip(data, 2000) == b"a" * 1000 + b"b" * 10
    assert feeds.gunzip(gzip.compress(b"x" * 100), 100) == b"x" * 100
    with pytest.raises(feeds.FeedFetchError, match="once decompressed"):
        feeds.gunzip(gzip.compress(b"x" * 101), 100)
    with pytest.raises(feeds.FeedFetchError, match="cut short"):
        feeds.gunzip(gzip.compress(b"x" * 1000)[:-12], 5000)
    with pytest.raises(feeds.FeedFetchError, match="does not decompress"):
        feeds.gunzip(b"not gzip at all", 5000)


def test_other_content_encoding_is_refused(tmp_path):
    s = make_settings(tmp_path, operator=ON)
    out = run(s, FakeTransport(ok(b"xx", content_encoding="br")))
    assert "encoding" in out["feeds"]["test-list"]["error"]


def test_over_the_byte_cap(tmp_path):
    s = make_settings(tmp_path, operator=ON, max_bytes=2048)
    t = FakeTransport(ResponseTooLarge())
    out = run(s, t)
    assert "larger than 2048 bytes" in out["feeds"]["test-list"]["error"]
    assert t.calls[0]["max_bytes"] == 2048
    out = run(s, FakeTransport(ok(b"203.0.113.9\n" * 1000)), force=True)
    assert "larger than 2048 bytes" in out["feeds"]["test-list"]["error"]


def test_feed_cap_is_never_above_the_global_cap(tmp_path):
    s = make_settings(tmp_path, catalog=[feed_table(max_bytes=10 ** 8, max_entries=2)],
                      operator=ON, max_bytes=4096)
    t = FakeTransport(ok(BODY))
    out = run(s, t)
    assert t.calls[0]["max_bytes"] == 4096
    assert "over 2 entries" in out["feeds"]["test-list"]["error"]


def test_over_the_entry_cap(tmp_path):
    s = make_settings(tmp_path, operator=ON, max_entries=2)
    out = run(s, FakeTransport(ok(BODY)))
    assert "over 2 entries" in out["feeds"]["test-list"]["error"]


def test_malformed_body_keeps_the_last_good_copy(tmp_path):
    s = make_settings(tmp_path, operator=ON)
    run(s, FakeTransport(ok(BODY)))
    out = run(s, FakeTransport(ok(b"<html>not a list</html>\n")), force=True)
    assert out["feeds"]["test-list"]["status"] == "error" and "1 feed(s) failed" in out["error"]
    st = stored(s)["test-list"]
    assert st.entry_count == 3 and "no usable entries" in st.last_error
    events = [json.loads(line) for line in
              (s.store.parent / "ship_events.jsonl").read_text().splitlines()]
    assert events[-1]["event"] == "feed_fetch_failed" and events[-1]["feed"] == "test-list"
    # The event holds the fixed error text, not the body.
    assert "html" not in json.dumps(events)


def test_deadline_and_transport_errors_are_recorded(tmp_path):
    s = make_settings(tmp_path, operator=ON)
    out = run(s, FakeTransport(DeadlineExceeded()))
    assert "longer than 60 seconds" in out["feeds"]["test-list"]["error"]
    out = run(s, FakeTransport(ConnectionResetError("boom")), force=True)
    assert out["feeds"]["test-list"]["error"] == "the request failed (ConnectionResetError)"
    assert stored(s)["test-list"].last_error == "the request failed (ConnectionResetError)"


def test_empty_feed_needs_allow_empty(tmp_path):
    s = make_settings(tmp_path, operator=ON)
    assert run(s, FakeTransport(ok(b"# nothing\n")))["feeds"]["test-list"]["status"] == "error"
    s = make_settings(tmp_path, catalog=[feed_table(allow_empty=True)], operator=ON)
    out = run(s, FakeTransport(ok(b"# nothing\n")), force=True)
    assert out["feeds"]["test-list"] == {"status": "fetched", "entries": 0, "dropped": 0}


def test_interval_gate_and_force(tmp_path):
    s = make_settings(tmp_path, operator=ON)
    t = FakeTransport(ok(BODY))
    run(s, t)
    out = run(s, t, now=NOW + datetime.timedelta(minutes=59))
    assert out["feeds"]["test-list"]["status"] == "not due" and len(t.calls) == 1
    out = run(s, t, now=NOW + datetime.timedelta(minutes=59), force=True)
    assert out["feeds"]["test-list"]["status"] == "fetched" and len(t.calls) == 2
    out = run(s, t, now=NOW + datetime.timedelta(minutes=120))
    assert out["feeds"]["test-list"]["status"] == "fetched" and len(t.calls) == 3
    # A next run far in the future (a clock that jumped back) does not stop the feed.
    out = run(s, t, now=NOW - datetime.timedelta(days=30))
    assert out["feeds"]["test-list"]["status"] == "fetched"


def test_custom_feed_interval_floor(tmp_path):
    custom = "[[custom]]\n" + "\n".join(f"{k} = {feeds._toml_value(v)}" for k, v in
                                        feed_table(id="mine", interval_minutes=60).items())
    s = make_settings(tmp_path, catalog=[feed_table(id="other")], operator=custom)
    t = FakeTransport(ok(BODY))
    run(s, t)
    out = run(s, t, now=NOW + datetime.timedelta(minutes=30))
    assert out["feeds"]["mine"]["status"] == "not due"


def test_back_off_never_retries_sooner_than_the_interval(tmp_path):
    s = make_settings(tmp_path, operator=ON)
    t = FakeTransport((503, {}, b""))
    now, waits = NOW, []
    for _ in range(8):
        out = run(s, t, now=now)
        nxt = datetime.datetime.fromisoformat(out["feeds"]["test-list"]["next_try"])
        waits.append(int((nxt - now).total_seconds() // 60))
        now = nxt
    assert waits == [60, 60, 60, 120, 240, 480, 960, 1440]
    state = json.loads(s.state_file.read_text())["feeds"]["test-list"]
    assert state["failures"] == 8
    t.answers = [ok(BODY)]
    run(s, t, now=now)
    state = json.loads(s.state_file.read_text())["feeds"]["test-list"]
    assert state["failures"] == 0 and state["backoff_minutes"] == 0


def test_daily_feed_back_off_stays_daily(tmp_path):
    s = make_settings(tmp_path, catalog=[feed_table(interval_minutes=1440, expires_hours=96)],
                      operator=ON)
    out = run(s, FakeTransport((429, {}, b"")))
    assert out["feeds"]["test-list"]["next_try"] == "2026-11-21T12:00:00Z"


def test_turned_off_feed_leaves_the_store(tmp_path):
    s = make_settings(tmp_path, operator=ON)
    run(s, FakeTransport(ok(BODY)))
    s.operator_file.write_text("[catalog.test-list]\nenabled = false\n")
    out = run(s, FakeTransport(ok(BODY)))
    assert out["removed"] == ["test-list"] and stored(s) == {}


def test_bad_operator_file_fetches_and_removes_nothing(tmp_path):
    s = make_settings(tmp_path, operator=ON)
    run(s, FakeTransport(ok(BODY)))
    s.operator_file.write_text("[catalog.test-list]\nenabled = maybe\n")
    t = FakeTransport(ok(BODY))
    out = run(s, t, force=True)
    assert out["status"] == "error" and t.calls == []
    assert stored(s)["test-list"].entry_count == 3


def test_disabled_and_dry_run_and_only(tmp_path):
    s = make_settings(tmp_path, operator=ON, enabled=False)
    assert run(s, FakeTransport(ok(BODY))) == {"status": "disabled"}
    s = make_settings(tmp_path, operator=ON)
    t = FakeTransport(ok(BODY))
    out = run(s, t, dry_run=True)
    assert out["feeds"]["test-list"]["status"] == "due" and t.calls == []
    assert not s.store.exists() and not s.state_file.exists()
    assert "error" in run(s, t, only="nope")


def test_max_feeds_cap(tmp_path):
    s = make_settings(tmp_path, catalog=[feed_table(id="a"), feed_table(id="b")],
                      operator="[catalog.a]\nenabled = true\n[catalog.b]\nenabled = true\n",
                      max_feeds=1)
    out = run(s, FakeTransport(ok(BODY)))
    assert out["status"] == "error" and "max_feeds" in out["error"]


def test_malformed_state_file_means_a_plain_fetch(tmp_path):
    s = make_settings(tmp_path, operator=ON)
    s.state_file.parent.mkdir(parents=True, exist_ok=True)
    s.state_file.write_text('{"version": 1, "feeds": {"test-list": {"etag": 5}}}')
    assert feeds.load_state(s.state_file) == {}
    s.state_file.write_text("{" * 100000)
    assert feeds.load_state(s.state_file) == {}
    assert run(s, FakeTransport(ok(BODY)))["feeds"]["test-list"]["status"] == "fetched"


def test_bad_validators_are_not_saved(tmp_path):
    s = make_settings(tmp_path, operator=ON)
    run(s, FakeTransport(ok(BODY, etag="no quotes\r\nX: y", last_modified="yesterday")))
    state = json.loads(s.state_file.read_text())["feeds"]["test-list"]
    assert state["etag"] is None and state["last_modified"] is None


def test_range_lines_are_capped(monkeypatch):
    monkeypatch.setattr(feedparse, "MAX_RANGE_VALUES", 3)
    body = b"".join(b"203.0.113.%d-203.0.113.%d\n" % (i, i + 1) for i in range(0, 10, 2))
    with pytest.raises(feedparse.FeedParseError, match="address ranges"):
        feedparse.parse_feed(body, fmt="lines", kind="address", max_entries=100,
                             max_line_bytes=100)
    body = b"\n".join(json.dumps({"r": "203.0.113.%d-203.0.113.%d" % (i, i + 1)}).encode()
                      for i in range(0, 10, 2))
    with pytest.raises(feedparse.FeedParseError, match="address ranges"):
        feedparse.parse_feed(body, fmt="jsonl", kind="address", value_path="r",
                             max_entries=100, max_line_bytes=100)
    ok_body = b"203.0.113.0-203.0.113.1\n203.0.113.4-203.0.113.5\n203.0.113.9\n"
    assert len(feedparse.parse_feed(ok_body, fmt="lines", kind="address", max_entries=100,
                                    max_line_bytes=100).entries) == 3


def test_range_cap_default():
    assert feedparse.MAX_RANGE_VALUES == 50_000
    assert feedparse.MAX_RANGE_NETWORKS == 500_000


def test_networks_from_ranges_are_capped(monkeypatch):
    monkeypatch.setattr(feedparse, "MAX_RANGE_NETWORKS", 10)
    # 203.0.113.1-203.0.113.254 splits into 14 networks.
    with pytest.raises(feedparse.FeedParseError, match="over 10 networks"):
        feedparse.parse_feed(b"203.0.113.1-203.0.113.254\n", fmt="lines", kind="address",
                             max_entries=100, max_line_bytes=100)
    # Single addresses and CIDRs do not count against it.
    body = b"".join(b"203.0.113.%d\n" % i for i in range(1, 30)) + b"203.0.113.0/28\n"
    assert len(feedparse.parse_feed(body, fmt="lines", kind="address", max_entries=100,
                                    max_line_bytes=100).entries) == 30
    with public_for_tests("4000::/16"):
        with pytest.raises(feedparse.FeedParseError, match="networks"):
            feedparse.parse_feed(b"4000::1-4000:1fff:ffff:ffff:ffff:ffff:ffff:fffe\n",
                                 fmt="lines", kind="address", max_entries=1000,
                                 max_line_bytes=100)


# ---- URL rules -----------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "http://feeds.example.com/a", "https://feeds.example.com:8443/a",
    "https://feeds.example.com:0/a", "https://feeds.example.com:/a",
    "https://feeds.example.com:99999/a", "https://u@feeds.example.com/a",
    "https://u:p@feeds.example.com/a", "https://127.0.0.1/a", "https://[::1]/a",
    "https://10.1.2.3/a", "ftp://feeds.example.com/a", "https:///a",
])
def test_check_url_refusals(url):
    with pytest.raises(feeds.FeedFetchError):
        feeds.check_url(url)


def test_check_url_accepts_plain_and_443():
    assert feeds.check_url("https://feeds.example.com/a")
    assert feeds.check_url("https://feeds.example.com:443/a")
    assert feeds.check_url("https://203.0.113.10/a")


@pytest.mark.parametrize("answers", [
    ("10.1.2.3",), ("127.0.0.1",), ("169.254.169.254",), ("100.64.0.1",), ("::1",),
    ("fe80::1",), (SERVER, "10.1.2.3"), ("10.1.2.3", SERVER),
])
def test_non_public_answers_are_refused_before_any_request(tmp_path, answers):
    s = make_settings(tmp_path, operator=ON)
    t = FakeTransport(ok(BODY))
    out = run(s, t, resolver=resolver_for(*answers))
    assert out["feeds"]["test-list"]["status"] == "error" and t.calls == []
    assert "non-public" in out["feeds"]["test-list"]["error"]


def test_redirects_are_refused_and_not_followed(tmp_path):
    s = make_settings(tmp_path, operator=ON)
    t = FakeTransport((301, {"location": "https://other.example.com/"}, b""))
    out = run(s, t)
    assert out["feeds"]["test-list"]["error"] == "redirect refused (HTTP 301)"
    assert len(t.calls) == 1


def test_the_checked_address_is_the_one_connected(tmp_path):
    answers = iter([[SERVER], ["10.9.9.9"]])
    calls = []

    def rebinding(host, port, proto=0):
        calls.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, proto, "", (a, port))
                for a in next(answers)]

    s = make_settings(tmp_path, operator=ON)
    t = FakeTransport(ok(BODY))
    out = run(s, t, resolver=rebinding)
    assert out["feeds"]["test-list"]["status"] == "fetched"
    assert calls == ["feeds.example.com"] and t.calls[0]["address"] == SERVER


def test_url_transport_connects_to_the_pinned_address(tmp_path):
    seen = {}

    class Resp:
        status = 200

        def __init__(self):
            self.data = [gzip.compress(BODY)]

        def getheaders(self):
            return [("Content-Encoding", "gzip"), ("ETag", '"e1"')]

        def read(self, n):
            return self.data.pop(0) if self.data else b""

    class Conn:
        def __init__(self, host, port, address, timeout, context):
            seen.update(host=host, port=port, address=address)

        def request(self, method, target, body=None, headers=None):
            seen.update(target=target, headers=headers)

        def getresponse(self):
            return Resp()

        def close(self):
            pass

    s = make_settings(tmp_path, operator=ON)
    out = run(s, UrlTransport(connection_factory=Conn, context_factory=lambda: None))
    assert out["feeds"]["test-list"]["entries"] == 3
    assert seen["address"] == SERVER and seen["host"] == "feeds.example.com"
    assert seen["port"] == 443 and seen["target"] == "/list.txt"
    assert json.loads(s.state_file.read_text())["feeds"]["test-list"]["etag"] == '"e1"'


# ---- keys ----------------------------------------------------------------------------------

KEYED = feed_table(needs_key=True, key_header="X-Feed-Key", key_prefix="Bearer ",
                   url="https://feeds.example.com/list.txt?fmt=txt", allow_query=True)
KEYED_ON = '[catalog.test-list]\nenabled = true\nsecret_env = "WINNIE_TEST_FEED_KEY"\n'


def _all_bytes(directory: Path) -> bytes:
    return b"".join(p.read_bytes() for p in directory.rglob("*") if p.is_file())


def test_key_reaches_only_its_header(tmp_path, monkeypatch, caplog):
    monkeypatch.setenv("WINNIE_TEST_FEED_KEY", KEY)
    caplog.set_level(logging.DEBUG)
    s = make_settings(tmp_path, catalog=[KEYED], operator=KEYED_ON)
    texts = []
    t = FakeTransport(ok(BODY, etag='"k1"'))
    texts.append(json.dumps(run(s, t)))
    assert t.calls[0]["headers"]["X-Feed-Key"] == f"Bearer {KEY}"
    assert [k for k, v in t.calls[0]["headers"].items() if KEY in v] == ["X-Feed-Key"]
    assert KEY not in t.calls[0]["url"]
    # Failure paths, including a transport error whose message holds the headers.
    for answer in [(500, {}, b""), ValueError(f"bad header {t.calls[0]['headers']}"),
                   ok(b"garbage only\n"), (302, {"location": KEY}, b""), (304, {}, b"")]:
        texts.append(json.dumps(run(s, FakeTransport(answer), force=True)))
    texts.append(json.dumps(feeds.status(s, NOW)))
    texts.append(json.dumps(feeds.try_feed(s, "test-list", transport=FakeTransport(ok(BODY)),
                                           resolver=PUBLIC)))
    texts.append(json.dumps(feeds.try_feed(s, "test-list",
                                           transport=FakeTransport(ValueError(KEY)),
                                           resolver=PUBLIC)))
    for action, fid in (("status", None), ("test", "test-list"), ("fetch", None)):
        texts.append(json.dumps(feeds.command(s, action, fid, s.store.parent, force=True,
                                              transport=FakeTransport(ok(BODY)),
                                              resolver=PUBLIC, now=NOW)))
    assert all(KEY not in text for text in texts)
    assert KEY not in caplog.text
    assert KEY.encode() not in _all_bytes(tmp_path)
    # Neither the key nor the URL's query string reaches the failure events.
    events = (s.store.parent / "ship_events.jsonl").read_bytes()
    assert events.count(b"feed_fetch_failed") >= 4 and b"fmt=txt" not in events


def test_key_from_a_file(tmp_path):
    keyfile = tmp_path / "key"
    keyfile.write_text(KEY + "\n")
    op = f'[catalog.test-list]\nenabled = true\nsecret_file = "{keyfile}"\n'
    s = make_settings(tmp_path, catalog=[KEYED], operator=op)
    t = FakeTransport(ok(BODY))
    run(s, t)
    assert t.calls[0]["headers"]["X-Feed-Key"] == f"Bearer {KEY}"


@pytest.mark.parametrize("value,why", [
    (None, "missing"), ("has space", "not valid"), ("café", "not valid"),
    ("x" * 5000, "not valid"),
])
def test_bad_or_missing_key_sends_nothing(tmp_path, monkeypatch, value, why):
    if value is None:
        monkeypatch.delenv("WINNIE_TEST_FEED_KEY", raising=False)
    else:
        monkeypatch.setenv("WINNIE_TEST_FEED_KEY", value)
    s = make_settings(tmp_path, catalog=[KEYED], operator=KEYED_ON)
    t = FakeTransport(ok(BODY))
    out = run(s, t)
    assert why in out["feeds"]["test-list"]["error"] and t.calls == []
    if value:
        assert value not in json.dumps(out)


# ---- the command ---------------------------------------------------------------------------

def test_command_fetch_status_test(tmp_path):
    s = make_settings(tmp_path, operator=ON)
    out = feeds.command(s, "fetch", None, s.store.parent, transport=FakeTransport(ok(BODY)),
                        resolver=PUBLIC, now=NOW)
    assert "test-list: fetched (3 entries, 0 dropped)" in out["text"] and "error" not in out
    out = feeds.command(s, "status", None, s.store.parent, now=NOW)
    assert "on  test-list" in out["text"] and out["feeds"][0]["entries"] == 3
    out = feeds.command(s, "test", "test-list", s.store.parent,
                        transport=FakeTransport(ok(BODY + b"not-an-address\n")),
                        resolver=PUBLIC)
    assert out["entries"] == 3 and out["dropped"] == 1 and len(out["samples"]) == 3
    assert "203.0.113.5/32" in out["text"]
    # test saves nothing
    assert stored(s)["test-list"].fetched_at == "2026-11-20T12:00:00Z"
    assert "error" in feeds.command(s, "test", None, s.store.parent)
    assert "error" in feeds.command(s, "test", "nope", s.store.parent)
    assert "error" in feeds.command(s, "frobnicate", None, s.store.parent)
    off = make_settings(tmp_path, operator=ON, enabled=False)
    assert "error" in feeds.command(off, "fetch", None, s.store.parent)
    out = feeds.command(s, "fetch", None, s.store.parent,
                        transport=FakeTransport((500, {}, b"")), resolver=PUBLIC,
                        now=NOW, force=True)
    assert "error" in out and "HTTP 500" in out["text"]


def test_test_works_for_a_feed_that_is_off(tmp_path):
    s = make_settings(tmp_path, operator=None)
    out = feeds.try_feed(s, "test-list", transport=FakeTransport(ok(BODY)), resolver=PUBLIC)
    assert out["entries"] == 3 and not s.store.exists()


def test_a_hash_feed_is_stored_from_raw_keys_and_tested_as_hex(tmp_path):
    hashes = [hashlib.sha256(b"synthetic-%d" % n).hexdigest() for n in range(4)]
    body = ("# hashes\n" + "\n".join(hashes + [hashes[0].upper(), "nothex"]) + "\n").encode()
    s = make_settings(tmp_path, catalog=[feed_table(kind="hash")], operator=ON)
    out = run(s, FakeTransport(ok(body)))
    assert out["feeds"]["test-list"] == {"status": "fetched", "entries": 4, "dropped": 1}
    reader = feedstore.FeedReader(s.store)
    assert [m.value for m in reader.lookup_hash(hashes[2].upper(), now=NOW)] == [hashes[2]]
    tried = feeds.try_feed(s, "test-list", transport=FakeTransport(ok(body)), resolver=PUBLIC)
    assert tried["entries"] == 4 and tried["samples"] == hashes


@pytest.mark.parametrize("argv", [
    ["feeds", "fetch", "--force", "test-list"],
    ["feeds", "fetch", "test-list", "--force"],
    ["--force", "feeds", "fetch", "test-list"],
])
def test_cli_passes_the_id_and_force(monkeypatch, tmp_path, argv):
    from agents import __main__ as cli

    seen = {}

    def fake_command(settings, action, feed_id, state_dir, **kw):
        seen.update(action=action, feed_id=feed_id, force=kw["force"])
        return {"text": "ok"}

    monkeypatch.setattr(feeds, "command", fake_command)
    out = cli._run(argv + ["--state-dir", str(tmp_path), "--config", str(tmp_path / "none")])
    assert seen == {"action": "fetch", "feed_id": "test-list", "force": True}
    assert out["feeds"] == {"text": "ok"}


@pytest.mark.parametrize("argv", [
    ["wordlists", "verify", "extra"],
    ["unblock", "198.51.100.7", "198.51.100.8"],
    ["queue", "first", "second"],
    ["netclass", "--force"],
    ["wordlists", "verify", "--force"],
])
def test_other_commands_refuse_a_second_positional_or_force(tmp_path, capsys, argv):
    from agents import __main__ as cli

    with pytest.raises(SystemExit) as stop:
        cli._run(argv + ["--state-dir", str(tmp_path), "--config", str(tmp_path / "none")])
    assert stop.value.code == 2
    assert "unrecognized arguments" in capsys.readouterr().err


def test_other_commands_keep_their_one_positional(monkeypatch, tmp_path):
    from agents import __main__ as cli

    seen = {}
    monkeypatch.setattr(cli, "_wordlists",
                        lambda cp, action, **kw: seen.setdefault("action", action) and {})
    cli._run(["wordlists", "verify", "--state-dir", str(tmp_path),
              "--config", str(tmp_path / "none")])
    assert seen == {"action": "verify"}


def test_cli_exit_code_and_text(monkeypatch, tmp_path, capsys):
    from agents import __main__ as cli

    cfg = tmp_path / "config.ini"
    cfg.write_text("[feeds]\nenabled = true\n")
    code = cli.main(["feeds", "test", "no-such-feed", "--state-dir", str(tmp_path),
                     "--config", str(cfg)])
    assert code == 2
    code = cli.main(["feeds", "status", "--state-dir", str(tmp_path), "--config", str(cfg)])
    assert code == 0 and "feodo-recommended" in capsys.readouterr().out


def test_exchange_stage_runs_the_fetch_when_enabled(monkeypatch, tmp_path):
    from agents import __main__ as cli

    calls = []
    monkeypatch.setattr(feeds, "run_fetch",
                        lambda settings, state, **kw: calls.append(kw) or {"status": "done"})
    cfg = tmp_path / "config.ini"
    cfg.write_text("[feeds]\nenabled = true\n")
    log = tmp_path / "log.jsonl"
    log.write_text("")
    out = cli._run(["ship", "--state-dir", str(tmp_path / "s"), "--config", str(cfg),
                    "--reports-dir", str(tmp_path / "r"), "--log", str(log), "--dry-run"])
    assert out["feeds"] == {"status": "done"} and calls == [{"dry_run": True}]
    cfg.write_text("[feeds]\nenabled = false\n")
    calls.clear()
    out = cli._run(["ship", "--state-dir", str(tmp_path / "s"), "--config", str(cfg),
                    "--reports-dir", str(tmp_path / "r"), "--log", str(log), "--dry-run"])
    assert "feeds" not in out and calls == []


# ---- rule sources --------------------------------------------------------------------------

RULE_MARKER = "RULE-TEXT-MARKER-9b2d71"
SIGMA_RULE = f"""\
title: Synthetic rule
id: 00000000-0000-4000-8000-0000000000b1
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|contains: {RULE_MARKER}
  condition: selection
level: low
"""
YARA_RULE = f'rule synthetic {{ strings: $a = "{RULE_MARKER}" condition: $a }}\n'


def rule_zip(*entries) -> bytes:
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries or (("rules/a.yml", SIGMA_RULE),
                                      ("rules/b.yml", SIGMA_RULE.replace("low", "high")),
                                      (f"rules/{RULE_MARKER}.md", RULE_MARKER)):
            zf.writestr(name, data)
    return buf.getvalue()


def rule_table(**over) -> dict:
    base = {"id": "rules-src", "name": "Rule source", "url": "https://rules.example.com/r.zip",
            "format": "archive", "kind": "sigma", "interval_minutes": 1440,
            "needs_key": False, "terms_url": "https://rules.example.com/terms",
            "expires_hours": 72}
    base.update(over)
    return {k: v for k, v in base.items() if v is not None}


RULES_ON = '[catalog.rules-src]\nenabled = true\n'
REDIRECT_HOSTS = ["downloads.example.net", "assets.example.net"]
ASSET = "https://assets.example.net/r.zip?sig=SIGNEDQUERY123&exp=1"


def rule_settings(tmp_path, catalog=None, operator=RULES_ON, **over):
    return make_settings(tmp_path, catalog=catalog or [rule_table()], operator=operator, **over)


def rules_root(settings):
    return settings.rules_root


@pytest.mark.parametrize("kind,fmt", [("sigma", "lines"), ("yara", "csv"), ("stix", "jsonl"),
                                      ("address", "archive"), ("hash", "file"),
                                      ("url", "folder")])
def test_a_crossed_kind_and_format_is_refused_everywhere(tmp_path, kind, fmt):
    table = rule_table(kind=kind, format=fmt)
    if fmt == "folder":
        table.pop("url")
        table["path"] = "/srv/rules"
    with pytest.raises(feeds.CatalogError, match="format must be one of"):
        feeds.load_catalog(_write(tmp_path / "c.toml", toml_of([table])))
    custom = {k: v for k, v in table.items() if k != "terms_url"}
    with pytest.raises(feeds.OperatorError, match="format must be one of"):
        feeds.parse_operator(toml_of([custom], "custom"))


def _write(path, text):
    path.write_text(text)
    return path


@pytest.mark.parametrize("kind,fmt", [("sigma", "file"), ("yara", "archive"),
                                      ("stix", "file"), ("sigma", "archive")])
def test_rule_kinds_take_the_rule_formats(tmp_path, kind, fmt):
    feed = feeds.load_catalog(_write(tmp_path / "c.toml",
                                     toml_of([rule_table(kind=kind, format=fmt)])))[0]
    assert feeds.is_rule(feed) and feed.kind == kind and feed.format == fmt


def test_a_folder_source_takes_a_path_and_no_url(tmp_path):
    table = rule_table(format="folder", url=None, path="/srv/winnie-rules/mine")
    feed = feeds.load_catalog(_write(tmp_path / "c.toml", toml_of([table])))[0]
    assert feed.path == "/srv/winnie-rules/mine" and feed.url == ""
    bad = [(rule_table(format="folder", path="/srv/r"), "url is not used by format folder"),
           (rule_table(format="folder", url=None), "path is required"),
           (rule_table(format="folder", url=None, path="relative"), "absolute"),
           (rule_table(format="folder", url=None, path="/srv/../etc"), r"\.\."),
           (rule_table(path="/srv/r"), "path is used by format folder only"),
           (rule_table(format="folder", url=None, path="/srv/r", needs_key=True,
                       key_header="X-K"), "a folder needs no key"),
           (rule_table(max_entries=10), "max_entries is for list feeds")]
    for t, why in bad:
        with pytest.raises(feeds.CatalogError, match=why):
            feeds.load_catalog(_write(tmp_path / "c.toml", toml_of([t])))
    custom = {k: v for k, v in table.items() if k != "terms_url"}
    op = feeds.parse_operator(toml_of([custom], "custom"))
    text = feeds.operator_text(op)
    assert "url =" not in text and 'path = "/srv/winnie-rules/mine"' in text
    assert feeds.parse_operator(text) == op


def test_redirect_hosts_are_for_catalog_entries_only(tmp_path):
    feed = feeds.load_catalog(_write(tmp_path / "c.toml",
                                     toml_of([rule_table(redirect_hosts=REDIRECT_HOSTS)])))[0]
    assert feed.redirect_hosts == tuple(REDIRECT_HOSTS)
    custom = {k: v for k, v in rule_table(redirect_hosts=REDIRECT_HOSTS).items()
              if k != "terms_url"}
    with pytest.raises(feeds.OperatorError, match="redirect_hosts is for catalog feeds only"):
        feeds.parse_operator(toml_of([custom], "custom"))
    for hosts in ([], ["UPPER.example.net"], ["a.example.net"] * 5, ["10.0.0.1"], "x.net",
                  ["https://a.example.net"]):
        text = toml_of([rule_table()]) + f"redirect_hosts = {json.dumps(hosts)}\n"
        with pytest.raises(feeds.CatalogError, match="redirect_hosts"):
            feeds.load_catalog(_write(tmp_path / "c.toml", text))


def test_the_shipped_rule_source_is_off_and_names_its_redirect_hosts():
    catalog = feeds.load_catalog(ROOT / "detections" / "feeds" / "catalog.toml")
    sigma = {f.id: f for f in catalog}["sigmahq-core"]
    assert sigma.kind == "sigma" and sigma.format == "archive" and not sigma.needs_key
    assert sigma.url.startswith("https://github.com/SigmaHQ/sigma/releases/download/r")
    assert sigma.url.endswith("/sigma_core.zip") and "/latest/" not in sigma.url
    assert sigma.redirect_hosts and all(h.endswith(".githubusercontent.com")
                                        for h in sigma.redirect_hosts)
    assert sigma.interval_minutes == 1440 and sigma.terms_url and sigma.attribution


def test_rule_settings_parse_and_bound(tmp_path):
    cp = configparser.ConfigParser()
    s = feeds.FeedsSettings.from_config(cp, tmp_path, ROOT / "detections")
    assert s.rule_max_bytes == feeds.DEFAULT_RULE_MAX_BYTES and s.rules_dir is None
    assert s.rules_root == tmp_path / "rules"
    cp.read_string("[feeds]\nrule_max_bytes = 2048\nrules_dir = /srv/winnie-rules\n")
    s = feeds.FeedsSettings.from_config(cp, tmp_path, ROOT / "detections")
    assert s.rule_max_bytes == 2048 and s.rules_dir == Path("/srv/winnie-rules")
    for bad in ("rule_max_bytes = 10", "rule_max_bytes = 9" + "9" * 11, "rules_dir = rel"):
        cp = configparser.ConfigParser()
        cp.read_string(f"[feeds]\n{bad}\n")
        with pytest.raises(feeds.ConfigError):
            feeds.FeedsSettings.from_config(cp, tmp_path, ROOT / "detections")


def test_a_rule_source_is_fetched_into_the_rule_store(tmp_path):
    s = rule_settings(tmp_path)
    t = FakeTransport(ok(rule_zip(), etag='"r1"'))
    out = run(s, t)
    assert out["feeds"]["rules-src"] == {"status": "fetched", "files": 2, "left_out": 1}
    assert t.calls[0]["max_bytes"] == feeds.DEFAULT_RULE_MAX_BYTES
    info = feeds.rulestore.source_info(rules_root(s), "rules-src", NOW)
    assert info.file_count == 2 and info.kind == "sigma" and not info.stale
    files = list(feeds.rule_files(s, "rules-src", now=NOW))
    assert len(files) == 2 and all(RULE_MARKER.encode() in d for _, d in files)
    assert [i.source_id for i in feeds.rule_sources(s, "sigma", now=NOW)] == ["rules-src"]
    # Nothing went to the list store.
    assert "rules-src" not in stored(s)
    # The next fetch is conditional; a 304 renews the copy.
    later = NOW + datetime.timedelta(days=2)
    t2 = FakeTransport((304, {}, b""))
    assert run(s, t2, now=later)["feeds"]["rules-src"]["status"] == "not modified"
    assert t2.calls[0]["headers"]["If-None-Match"] == '"r1"'
    assert feeds.rulestore.source_info(rules_root(s), "rules-src", later).fetched_at == \
        "2026-11-22T12:00:00Z"


def test_a_failed_rule_fetch_keeps_the_last_good_copy(tmp_path):
    s = rule_settings(tmp_path)
    run(s, FakeTransport(ok(rule_zip())))
    later = NOW + datetime.timedelta(days=2)
    for answer in [(500, {}, b""), ok(b"not an archive"), ok(rule_zip(("x.md", "x")))]:
        out = run(s, FakeTransport(answer), now=later, force=True)
        assert out["feeds"]["rules-src"]["status"] == "error"
        assert len(list(feeds.rule_files(s, "rules-src", now=later))) == 2
    info = feeds.rulestore.source_info(rules_root(s), "rules-src", later)
    assert info.last_error and "no rule file was kept" in info.last_error
    report = feeds.status(s, later)
    row = [f for f in report["feeds"] if f["id"] == "rules-src"][0]
    assert row["rule"] and row["files"] == 2 and row["last_error"] == info.last_error


def test_an_expired_rule_source_is_stale_and_yields_no_rules(tmp_path):
    s = rule_settings(tmp_path)
    run(s, FakeTransport(ok(rule_zip())))
    after = NOW + datetime.timedelta(hours=73)
    assert list(feeds.rule_files(s, "rules-src", now=after)) == []
    row = [f for f in feeds.status(s, after)["feeds"] if f["id"] == "rules-src"][0]
    assert row["stale"] is True
    assert "stale" in feeds.command(s, "status", None, s.store.parent, now=after)["text"]


def test_a_rule_source_that_is_off_yields_nothing_and_is_removed(tmp_path):
    s = rule_settings(tmp_path)
    run(s, FakeTransport(ok(rule_zip())))
    s.operator_file.write_text("[catalog.rules-src]\nenabled = false\n")
    assert list(feeds.rule_files(s, "rules-src", now=NOW)) == []
    assert feeds.rule_sources(s, now=NOW) == []
    out = run(s, FakeTransport(ok(BODY)))
    assert out["removed"] == ["rules-src"]
    assert feeds.rulestore.stored_ids(rules_root(s)) == []
    off = feeds.FeedsSettings(**{**s.__dict__, "enabled": False})
    assert feeds.rule_sources_on(off) == frozenset()


def test_fetch_off_neither_fetches_nor_reads_rule_sources(tmp_path):
    s = rule_settings(tmp_path, fetch=False)
    t = FakeTransport(ok(rule_zip()))
    assert run(s, t) == {"status": "fetch off"} and t.calls == []
    assert feeds.rulestore.stored_ids(rules_root(s)) == []


def test_a_process_with_fetch_off_reads_what_another_process_stored(tmp_path):
    fetcher = rule_settings(tmp_path)
    run(fetcher, FakeTransport(ok(rule_zip())))
    reader = feeds.FeedsSettings(**{**fetcher.__dict__, "fetch": False})
    assert len(list(feeds.rule_files(reader, "rules-src", now=NOW))) == 2
    assert [i.source_id for i in feeds.rule_sources(reader, "sigma", now=NOW)] == ["rules-src"]


def test_an_id_that_moves_between_a_list_kind_and_a_rule_kind_leaves_no_old_copy(tmp_path):
    s = make_settings(tmp_path, operator=ON)
    run(s, FakeTransport(ok(BODY)))
    assert "test-list" in stored(s)
    s = rule_settings(tmp_path, catalog=[rule_table(id="test-list")], operator=ON)
    out = run(s, FakeTransport(ok(rule_zip())), force=True)
    assert out["removed"] == ["test-list"] and "test-list" not in stored(s)
    assert len(list(feeds.rule_files(s, "test-list", now=NOW))) == 2
    s = make_settings(tmp_path, operator=ON)
    out = run(s, FakeTransport(ok(BODY)), force=True)
    assert out["removed"] == ["test-list"]
    assert feeds.rulestore.stored_ids(rules_root(s)) == [] and "test-list" in stored(s)


def test_a_folder_source_is_read_at_its_interval_without_a_request(tmp_path):
    folder = tmp_path / "my-rules"
    folder.mkdir()
    (folder / "a.yar").write_text(YARA_RULE)
    (folder / "b.txt").write_text("x")
    table = rule_table(id="local-yara", kind="yara", format="folder", url=None,
                       path=str(folder))
    s = rule_settings(tmp_path, catalog=[table],
                      operator="[catalog.local-yara]\nenabled = true\n")
    t = FakeTransport(ok(b""))
    out = run(s, t)
    assert out["feeds"]["local-yara"] == {"status": "read", "files": 1, "left_out": 1}
    assert t.calls == []
    assert [d for _, d in feeds.rule_files(s, "local-yara", now=NOW)] == [YARA_RULE.encode()]
    test = feeds.command(s, "test", "local-yara", s.store.parent, transport=t)
    assert "1 yara rule files kept" in test["text"] and "extension not kept: 1" in test["text"]


def test_the_rule_byte_cap_applies_to_rule_sources_only(tmp_path):
    s = rule_settings(tmp_path, rule_max_bytes=4096)
    t = FakeTransport(ResponseTooLarge())
    out = run(s, t)
    assert "larger than 4096 bytes" in out["feeds"]["rules-src"]["error"]
    assert t.calls[0]["max_bytes"] == 4096
    s = make_settings(tmp_path, operator=ON, rule_max_bytes=4096)
    t = FakeTransport(ok(BODY))
    run(s, t)
    assert t.calls[0]["max_bytes"] == feeds.DEFAULT_MAX_BYTES


def test_feeds_test_on_a_rule_source_reports_counts_and_names_only(tmp_path):
    s = rule_settings(tmp_path)
    out = feeds.command(s, "test", "rules-src", s.store.parent,
                        transport=FakeTransport(ok(rule_zip())), resolver=PUBLIC)
    assert out["files"] == 2 and out["left_out"] == {"extension not kept": 1}
    assert len(out["kept"]) == 2 and all(len(k["name"]) == 36 for k in out["kept"])
    text = out["text"]
    assert "2 sigma rule files kept" in text and "left out: extension not kept: 1" in text
    assert text.count("  kept: ") == 2
    assert RULE_MARKER not in json.dumps(out)
    assert feeds.rulestore.stored_ids(rules_root(s)) == []      # a test stores nothing


def test_feeds_status_lists_rule_sources_with_files_and_stale(tmp_path):
    s = rule_settings(tmp_path, catalog=[feed_table(), rule_table()],
                      operator=ON + RULES_ON)
    run(s, FakeTransport(ok(rule_zip())))
    out = feeds.command(s, "status", None, s.store.parent, now=NOW)
    line = [x for x in out["text"].splitlines() if "rules-src" in x][0]
    assert "2 files" in line and "sigma rules" in line and "stale" not in line


def _redirect_settings(tmp_path, **over):
    table = rule_table(redirect_hosts=REDIRECT_HOSTS, needs_key=True, key_header="X-Rule-Key",
                       **over)
    return rule_settings(tmp_path, catalog=[table],
                         operator=RULES_ON + 'secret_env = "WINNIE_TEST_RULE_KEY"\n')


def test_a_listed_redirect_is_followed_once_without_the_key(tmp_path, monkeypatch, caplog):
    monkeypatch.setenv("WINNIE_TEST_RULE_KEY", KEY)
    caplog.set_level(logging.DEBUG)
    s = _redirect_settings(tmp_path)
    resolver = resolver_for(SERVER)
    t = FakeTransport((302, {"location": ASSET}, b""), ok(rule_zip(), etag='"a1"'))
    out = run(s, t, resolver=resolver)
    assert out["feeds"]["rules-src"]["status"] == "fetched"
    assert [c["url"] for c in t.calls] == ["https://rules.example.com/r.zip", ASSET]
    assert t.calls[0]["headers"]["X-Rule-Key"] == KEY
    assert all(KEY not in v for v in t.calls[1]["headers"].values())
    assert "X-Rule-Key" not in t.calls[1]["headers"]
    assert resolver.calls == ["rules.example.com", "assets.example.net"]
    assert t.calls[1]["address"] == SERVER
    texts = json.dumps(out) + caplog.text + json.dumps(feeds.status(s, NOW))
    assert "SIGNEDQUERY123" not in texts
    assert b"SIGNEDQUERY123" not in _all_bytes(tmp_path)


@pytest.mark.parametrize("location,why", [
    ("https://evil.example.org/r.zip", "does not list"),
    ("https://assets.example.net.evil.example.org/r.zip", "does not list"),
    ("http://assets.example.net/r.zip", "https"),
    ("https://assets.example.net:8443/r.zip", "port 443"),
    ("/relative/r.zip", "https"),
    ("https://user@assets.example.net/r.zip", "credentials"),
    ("https://198.51.100.200/r.zip", "does not list"),
    ("https://10.0.0.5/r.zip", "not public"),
    ("", "without a location"),
    ("https://assets.example.net/" + "a" * 5000, "too long"),
])
def test_a_redirect_outside_the_rules_is_refused(tmp_path, monkeypatch, location, why):
    monkeypatch.setenv("WINNIE_TEST_RULE_KEY", KEY)
    s = _redirect_settings(tmp_path)
    headers = {"location": location[:UrlTransport.MAX_LOCATION_VALUE]} if location else {}
    t = FakeTransport((301, headers, b""), ok(rule_zip()))
    out = run(s, t)
    err = out["feeds"]["rules-src"]["error"]
    assert why in err and len(t.calls) == 1
    assert location[8:] not in err or not location


def test_one_deadline_covers_the_redirect_and_its_target(tmp_path, monkeypatch):
    monkeypatch.setenv("WINNIE_TEST_RULE_KEY", KEY)
    s = _redirect_settings(tmp_path)
    clock = iter([100.0, 100.0 + s.timeout_seconds * 0.75])
    monkeypatch.setattr(feeds.time, "monotonic", lambda: next(clock))
    t = FakeTransport((302, {"location": ASSET}, b""), ok(rule_zip()))
    run(s, t)
    assert t.calls[0]["timeout"] == s.timeout_seconds
    assert t.calls[1]["timeout"] == pytest.approx(s.timeout_seconds * 0.25)
    # Nothing is left: the target is not asked.
    clock = iter([100.0, 100.0 + s.timeout_seconds + 1])
    t = FakeTransport((302, {"location": ASSET}, b""), ok(rule_zip()))
    out = feeds.try_feed(s, "rules-src", transport=t, resolver=resolver_for(SERVER))
    assert len(t.calls) == 1 and "took longer" in str(out)


def test_a_second_redirect_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("WINNIE_TEST_RULE_KEY", KEY)
    s = _redirect_settings(tmp_path)
    t = FakeTransport((302, {"location": ASSET}, b""),
                      (302, {"location": "https://downloads.example.net/r.zip"}, b""),
                      ok(rule_zip()))
    out = run(s, t)
    assert "second redirect" in out["feeds"]["rules-src"]["error"] and len(t.calls) == 2


def test_a_redirect_to_a_host_resolving_private_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("WINNIE_TEST_RULE_KEY", KEY)
    s = _redirect_settings(tmp_path)

    def resolver(host, port, proto=0):
        addr = "10.1.2.3" if host == "assets.example.net" else SERVER
        return [(socket.AF_INET, socket.SOCK_STREAM, proto, "", (addr, port))]

    t = FakeTransport((302, {"location": ASSET}, b""), ok(rule_zip()))
    out = run(s, t, resolver=resolver)
    assert out["feeds"]["rules-src"]["status"] == "error" and len(t.calls) == 1


def test_a_feed_without_redirect_hosts_still_refuses_every_redirect(tmp_path):
    s = rule_settings(tmp_path)
    t = FakeTransport((302, {"location": ASSET}, b""), ok(rule_zip()))
    out = run(s, t)
    assert "redirect refused (HTTP 302)" in out["feeds"]["rules-src"]["error"]
    assert len(t.calls) == 1


def test_the_transport_keeps_a_long_location_whole():
    class Resp:
        status = 302

        def getheaders(self):
            return [("Location", "https://assets.example.net/" + "q" * 3000),
                    ("X-Other", "v" * 3000)]

        def read(self, n):
            return b""

    class Conn:
        def __init__(self, *a, **kw):
            pass

        def request(self, *a, **kw):
            pass

        def getresponse(self):
            return Resp()

        def close(self):
            pass

    status, headers, _ = UrlTransport(connection_factory=Conn,
                                      context_factory=lambda: None).fetch(
        "GET", "https://rules.example.com/r.zip", {}, None, 5, SERVER)
    assert status == 302 and len(headers["location"]) == 3027
    assert len(headers["x-other"]) == UrlTransport.MAX_HEADER_VALUE


def test_rule_text_never_reaches_status_test_events_logs_or_errors(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    s = rule_settings(tmp_path)
    texts = [json.dumps(run(s, FakeTransport(ok(rule_zip()))))]
    later = NOW + datetime.timedelta(days=2)
    hostile = [ok(rule_zip((f"../{RULE_MARKER}.yml", SIGMA_RULE))),
               ok(RULE_MARKER.encode()), ok(b"PK\x03\x04" + RULE_MARKER.encode()),
               ok(b"\x1f\x8b" + RULE_MARKER.encode()), (500, {}, RULE_MARKER.encode())]
    for answer in hostile:
        texts.append(json.dumps(run(s, FakeTransport(answer), now=later, force=True)))
        texts.append(json.dumps(feeds.try_feed(s, "rules-src", transport=FakeTransport(answer),
                                               resolver=PUBLIC)))
    for action in ("status", "test", "fetch"):
        texts.append(json.dumps(feeds.command(s, action, "rules-src" if action == "test"
                                              else None, s.store.parent, force=True,
                                              transport=FakeTransport(ok(rule_zip())),
                                              resolver=PUBLIC, now=later)))
    assert all(RULE_MARKER not in text for text in texts)
    assert RULE_MARKER not in caplog.text
    events = (s.store.parent / "ship_events.jsonl").read_text()
    assert "feed_fetch_failed" in events and RULE_MARKER not in events
    assert RULE_MARKER.encode() not in s.state_file.read_bytes()
    manifest = (rules_root(s) / "rules-src" / "manifest.json").read_text()
    assert RULE_MARKER not in manifest
