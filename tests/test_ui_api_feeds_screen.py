"""The console's Feeds screen API: the view, switching a feed, adding, removing and testing
custom feeds, the server-side checks on every field, the shell's refusals, concurrent
writes, the test action's limits and keys kept by reference only.

No network: a fake transport answers every test and a fake resolver every name lookup.
Every address is from a documentation range treated as public with ``public_for_tests``."""

from __future__ import annotations

import datetime
import http.client
import json
import logging
import secrets
import socket
import stat
import threading
import urllib.parse

import pytest

from console_lab import LabFeedTransport, lab_feed_settings
from ui_fixture import SCRIPT, build_tree

from agents import feeds, feedstore
from agents.addresses import public_for_tests
from agents.connectors.http import DeadlineExceeded
from agents.ui import feedscreen
from agents.ui.api import Api
from agents.ui.server import UiSettings, build_server

OPERATOR = "night shift"
KEY = "WINNIE-MARKER-KEY-5d1e0b"
NOW = datetime.datetime(2026, 11, 20, 12, 0, tzinfo=datetime.timezone.utc)
SERVER = "198.51.100.34"


@pytest.fixture(autouse=True)
def _doc_ranges_public():
    with public_for_tests("198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"):
        yield


def resolver_for(*addresses):
    def resolve(host, port, proto=0):
        resolve.calls.append(host)
        return [(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, proto,
                 "", (a, port)) for a in addresses]

    resolve.calls = []
    return resolve


class FakeTransport:
    """Answers ``fetch`` from a list of (status, headers, body) or exceptions."""

    def __init__(self, *answers):
        self.answers = list(answers) or [(200, {}, b"203.0.113.5\n203.0.113.6\nbad\n")]
        self.calls: list[dict] = []

    def fetch(self, method, url, headers, body, timeout, address, max_bytes=64 * 1024):
        self.calls.append({"url": url, "headers": dict(headers), "address": address})
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, BaseException):
            raise answer
        return answer


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture
def tree(tmp_path):
    return build_tree(tmp_path / "tree")


def make_api(tree, *, enabled=True, transport=None, resolver=None, clock=None, **over):
    settings = lab_feed_settings(tree, enabled)
    if over:
        settings = feeds.FeedsSettings(**{**settings.__dict__, **over})
    kw = {}
    if clock is not None:
        kw["clock"] = clock
    return Api(tree.api_paths(), cache_seconds=0, operator=OPERATOR, now=lambda: NOW,
               feed_settings=settings, feed_transport=transport or FakeTransport(),
               feed_resolver=resolver or resolver_for(SERVER), **kw)


def view(api) -> dict:
    status, body = api.get("/api/feeds", {})
    assert status == 200, body
    return body


def by_id(api) -> dict:
    return {f["id"]: f for f in view(api)["feeds"]}


def op_file(api):
    return api.feed_settings.operator_file


def audit(tree) -> list[dict]:
    # The test clock is fixed, so records share a stamp; order them by when they landed.
    paths = sorted((tree.reports / "response").glob("*-feed-*.json"),
                   key=lambda p: p.stat().st_mtime_ns)
    return [json.loads(p.read_text()) for p in paths]


def custom(**over) -> dict:
    body = {"id": "my-list", "name": "My list", "url": "https://lists.example.com/a.txt",
            "format": "lines", "kind": "address", "interval_minutes": 120,
            "expires_hours": 48}
    body.update(over)
    return {k: v for k, v in body.items() if v is not None}


def snapshot(root) -> dict:
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*"))
            if p.is_file()}


# ---- the view ------------------------------------------------------------------------------

def test_the_view_lists_the_catalog_all_off_with_terms_credit_and_key_need(tree):
    api = make_api(tree)
    body = view(api)
    assert body["enabled"] is True and body["available"] is True and body["writable"] is True
    assert "error" not in body
    feeds_ = {f["id"]: f for f in body["feeds"]}
    assert list(feeds_) == ["lab-drop", "lab-keyed", "lab-sigma"]
    drop = feeds_["lab-drop"]
    assert drop["on"] is False and drop["custom"] is False and drop["needs_key"] is False
    assert drop["terms_url"] == "https://feeds.example.com/terms"
    assert drop["attribution"] == "Example Lab Feeds, synthetic data"
    assert drop["url"] == "https://feeds.example.com/drop.txt"
    assert drop["interval_minutes"] == 60 and drop["format"] == "lines"
    assert drop["last_fetch"] is None and drop["entries"] == 0 and drop["stale"] is False
    assert drop["next_run"] is None and drop["last_error"] is None
    assert feeds_["lab-keyed"]["needs_key"] is True
    assert feeds_["lab-keyed"]["key_header"] == "X-Lab-Key"
    assert feeds_["lab-keyed"]["secret_env"] is None
    assert body["limits"]["max_custom"] == 100 and body["limits"]["custom"] == 0
    assert body["formats"] == ["lines", "csv", "json", "jsonl", "file", "archive", "folder",
                               "taxii"]
    assert body["list_formats"] == ["lines", "csv", "json", "jsonl"]
    assert body["rule_kinds"] == ["sigma", "yara", "stix"]
    assert body["rule_formats"] == ["file", "archive", "folder", "taxii"]
    assert body["rule_folders"] is False


def test_the_view_shows_the_store_and_the_fetch_state(tree):
    api = make_api(tree)
    s = api.feed_settings
    assert api.post("/api/feeds/switch", {"id": "lab-drop", "on": True})[0] == 200
    feedstore.replace_feed(s.store, feedstore.FeedMeta(
        "lab-drop", "Lab drop list", "address", fetched_at=NOW - datetime.timedelta(hours=30),
        expires_at=NOW - datetime.timedelta(hours=6)),
        [feedstore_entry("203.0.113.5"), feedstore_entry("203.0.113.6")])
    feedstore.record_error(s.store, "lab-drop", "HTTP 503", name="Lab drop list",
                           kind="address")
    fp = feeds.fingerprint(feeds.load_catalog(s.catalog)[0])
    feeds.save_state(s.state_file, {"lab-drop": feeds.FetchState(
        fingerprint=fp, next_run=NOW + datetime.timedelta(minutes=45), failures=2)})
    drop = by_id(api)["lab-drop"]
    assert drop["on"] is True and drop["entries"] == 2
    assert drop["last_fetch"] == "2026-11-19T06:00:00Z"
    assert drop["stale"] is True and drop["last_error"] == "HTTP 503"
    assert drop["next_run"] == "2026-11-20T12:45:00Z" and drop["failures"] == 2


def feedstore_entry(value):
    import ipaddress

    return ipaddress.ip_network(value)


def test_the_view_never_writes(tree):
    api = make_api(tree)
    before = snapshot(tree.root)
    view(api)
    assert snapshot(tree.root) == before
    assert not op_file(api).exists()
    assert not op_file(api).with_name("feeds.toml.lock").exists()


def test_a_refused_feed_file_shows_every_feed_off_and_refuses_changes(tree):
    api = make_api(tree)
    op_file(api).write_text("[catalog.lab-drop]\nenabled = maybe\n")
    body = view(api)
    assert body["writable"] is False and body["error"].startswith("the feed file is refused")
    assert [f["on"] for f in body["feeds"]] == [False, False, False]
    before = op_file(api).read_bytes()
    status, answer = api.post("/api/feeds/switch", {"id": "lab-drop", "on": True})
    assert (status, answer) == feedscreen.FILE_REFUSED
    assert op_file(api).read_bytes() == before


def test_without_feed_settings_the_view_says_so(tree):
    api = Api(tree.api_paths(), cache_seconds=0, feed_settings_error="[feeds] enabled must be "
              "true or false")
    body = view(api)
    assert body["available"] is False and body["enabled"] is False and body["feeds"] == []
    assert body["error"] == "[feeds] enabled must be true or false"
    assert api.post("/api/feeds/switch", {"id": "lab-drop", "on": True}) == \
        feedscreen.NO_SETTINGS


# ---- switch --------------------------------------------------------------------------------

def test_switching_a_catalog_feed_writes_the_file_atomically_and_audits(tree):
    api = make_api(tree)
    status, body = api.post("/api/feeds/switch", {"id": "lab-drop", "on": True})
    assert (status, body) == (200, {"ok": True, "id": "lab-drop", "on": True, "changed": True})
    path = op_file(api)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    op = feeds.load_operator(path)
    assert op.catalog["lab-drop"].enabled is True
    feeds.load_feeds(api.feed_settings)      # the fetcher takes the file as written
    assert by_id(api)["lab-drop"]["on"] is True
    [record] = audit(tree)
    assert record["feed"] == {"action": "on", "id": "lab-drop", "custom": False,
                              "by": "ui:" + OPERATOR}
    assert record["timestamp"] == NOW.isoformat(timespec="seconds")
    # The same switch again changes nothing and records nothing.
    assert api.post("/api/feeds/switch", {"id": "lab-drop", "on": True})[1]["changed"] is False
    assert len(audit(tree)) == 1
    assert api.post("/api/feeds/switch", {"id": "lab-drop", "on": False})[0] == 200
    assert len(audit(tree)) == 2
    assert feeds.load_operator(path).catalog["lab-drop"].enabled is False
    assert sorted(r["feed"]["action"] for r in audit(tree)) == ["off", "on"]


def test_a_keyed_catalog_feed_needs_a_secret_name_and_keeps_it_when_turned_off(tree, tmp_path):
    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    api = make_api(tree, secret_dir=secrets_dir)
    status, body = api.post("/api/feeds/switch", {"id": "lab-keyed", "on": True})
    assert status == 400 and body["field"] == "secret_env"
    assert not op_file(api).exists()
    status, body = api.post("/api/feeds/switch", {"id": "lab-keyed", "on": True,
                                                  "secret_env": "WINNIE_FEED_LAB_KEY"})
    assert status == 200, body
    assert by_id(api)["lab-keyed"]["secret_env"] == "WINNIE_FEED_LAB_KEY"
    assert api.post("/api/feeds/switch", {"id": "lab-keyed", "on": False})[0] == 200
    choice = feeds.load_operator(op_file(api)).catalog["lab-keyed"]
    assert choice.enabled is False and choice.secret_env == "WINNIE_FEED_LAB_KEY"
    # A file path replaces the variable name.
    key_file = str(secrets_dir / "lab-key")
    assert api.post("/api/feeds/switch", {"id": "lab-keyed", "on": True,
                                          "secret_file": key_file})[0] == 200
    choice = feeds.load_operator(op_file(api)).catalog["lab-keyed"]
    assert (choice.secret_env, choice.secret_file) == (None, key_file)
    assert [r["feed"].get("secret_file") for r in audit(tree)].count(key_file) == 1


@pytest.mark.parametrize("over", [
    {"secret_env": "not a name"}, {"secret_env": KEY.lower()},
    {"secret_file": "relative/path"}, {"secret_env": "A_KEY", "secret_file": "/run/k"},
    {"secret_env": "X" * 3000}])
def test_a_bad_secret_name_is_refused_without_echo(tree, over):
    api = make_api(tree)
    status, body = api.post("/api/feeds/switch", {"id": "lab-keyed", "on": True, **over})
    assert status == 400 and body["field"] in ("secret_env", "secret_file")
    for value in over.values():
        assert value not in json.dumps(body)
    assert not op_file(api).exists()


def test_a_secret_name_for_a_feed_that_needs_no_key_is_refused(tree):
    api = make_api(tree)
    status, body = api.post("/api/feeds/switch", {"id": "lab-drop", "on": True,
                                                  "secret_env": "WINNIE_FEED_LAB_KEY"})
    assert (status, body["field"]) == (400, "secret_env")


@pytest.mark.parametrize("payload, expected", [
    ({"id": "nope", "on": True}, 404), ({"id": "../x", "on": True}, 404),
    ({"id": "lab-drop", "on": "yes"}, 400), ({"id": "lab-drop"}, 400),
    ({"id": 5, "on": True}, 400), ({"id": "lab-drop", "on": True, "url": "x"}, 400)])
def test_switch_refuses_bad_requests(tree, payload, expected):
    api = make_api(tree)
    assert api.post("/api/feeds/switch", payload)[0] == expected
    assert not op_file(api).exists() and audit(tree) == []


def test_turning_on_more_feeds_than_max_feeds_is_refused(tree):
    api = make_api(tree, max_feeds=1)
    assert api.post("/api/feeds/switch", {"id": "lab-drop", "on": True})[0] == 200
    before = op_file(api).read_bytes()
    status, body = api.post("/api/feeds/switch", {"id": "lab-keyed", "on": True,
                                                  "secret_env": "WINNIE_FEED_LAB_KEY"})
    assert status == 400 and "max_feeds" in body["error"]
    assert op_file(api).read_bytes() == before


def test_changes_are_refused_while_feeds_are_off(tree):
    transport = FakeTransport()
    api = make_api(tree, enabled=False, transport=transport)
    body = view(api)
    assert body["enabled"] is False and body["writable"] is False and len(body["feeds"]) == 3
    for path, payload in (("/api/feeds/switch", {"id": "lab-drop", "on": True}),
                          ("/api/feeds/add", custom()),
                          ("/api/feeds/remove", {"id": "my-list"}),
                          ("/api/feeds/test", {"id": "lab-drop"})):
        assert api.post(path, payload) == feedscreen.FEEDS_OFF
    assert not op_file(api).exists() and transport.calls == []


# ---- add and remove ------------------------------------------------------------------------

def test_adding_a_custom_feed_lists_it_and_the_fetcher_takes_the_file(tree):
    api = make_api(tree)
    status, body = api.post("/api/feeds/add", custom(enabled=True))
    assert (status, body) == (200, {"ok": True, "id": "my-list", "on": True})
    item = by_id(api)["my-list"]
    assert item["custom"] is True and item["on"] is True and item["name"] == "My list"
    assert item["url"] == "https://lists.example.com/a.txt" and item["terms_url"] is None
    active, _ = feeds.load_feeds(api.feed_settings)
    assert [f.feed.id for f in active if f.custom] == ["my-list"]
    assert audit(tree)[-1]["feed"]["action"] == "add"
    # Off unless asked, the id from the name when none is given, csv with a column.
    status, body = api.post("/api/feeds/add", custom(id=None, name="Second List!", format="csv",
                                                     column=2, has_header=True))
    assert (status, body["id"], body["on"]) == (200, "second-list", False)
    assert by_id(api)["second-list"]["column"] == 2


def test_a_keyed_custom_feed_takes_its_header_prefix_and_secret_name(tree):
    api = make_api(tree)
    status, body = api.post("/api/feeds/add", custom(key_header="X-Api-Key",
                                                     key_prefix="Bearer ",
                                                     secret_env="WINNIE_FEED_MY_KEY"))
    assert status == 200, body
    [item] = feeds.load_operator(op_file(api)).custom
    assert item.feed.needs_key and item.feed.key_header == "X-Api-Key"
    assert item.feed.key_prefix == "Bearer " and item.secret_env == "WINNIE_FEED_MY_KEY"
    status, body = api.post("/api/feeds/add", custom(id="no-secret", key_header="X-Api-Key"))
    assert (status, body["field"]) == (400, "secret_env")


@pytest.mark.parametrize("over, field", [
    ({"name": "n" * 121}, "name"), ({"name": "tab\there"}, "name"),
    ({"url": "https://lists.example.com/" + "a" * 3000}, "url"),
    ({"format": "xml"}, "format"), ({"kind": "ip"}, "kind"),
    ({"interval_minutes": "soon"}, "interval_minutes"), ({"interval_minutes": 30}, "interval_minutes"),
    ({"interval_minutes": True}, "interval_minutes"), ({"expires_hours": 1}, "expires_hours"),
    ({"column": 2}, "column"), ({"format": "csv"}, "column"),
    ({"format": "jsonl"}, "value_path"), ({"format": "json", "list_path": "a..b"}, "list_path"),
    ({"key_header": "Accept"}, "key_header"), ({"key_prefix": "Bearer "}, "key_prefix"),
    ({"id": "Bad Id"}, "id"), ({"id": "x" * 49}, "id"), ({"name": None}, "name"),
    ({"url": None}, "url"), ({"has_header": "yes"}, "has_header")])
def test_bad_or_overlong_fields_are_refused_inline_and_nothing_is_written(tree, over, field):
    api = make_api(tree)
    status, body = api.post("/api/feeds/add", custom(**over))
    assert status == 400, body
    assert body.get("field") == field, body
    for key, value in over.items():
        if key not in ("format", "kind") and isinstance(value, str) and len(value) > 3:
            assert value not in json.dumps(body)
    assert not op_file(api).exists() and audit(tree) == []


@pytest.mark.parametrize("url", [
    "http://lists.example.com/a.txt", "https://lists.example.com:8443/a.txt",
    "https://user:pw@lists.example.com/a.txt", "https://user@lists.example.com/a.txt",
    "https://10.0.0.1/a.txt", "https://192.168.1.10/a.txt", "https://127.0.0.1/a.txt",
    "https://169.254.169.254/latest", "https://[::1]/a.txt", "https://[fe80::1]/a.txt",
    "https://[fd00::1]/a.txt", "https://lists.example.com/a.txt?key=1",
    "https://lists.example.com/a.txt#part", "ftp://lists.example.com/a.txt",
    "https://lists.example.com\\@evil.example/", "https:///a.txt"])
def test_custom_url_rules_are_applied_at_save(tree, url):
    api = make_api(tree)
    status, body = api.post("/api/feeds/add", custom(url=url))
    assert (status, body.get("field")) == (400, "url"), body
    assert url not in json.dumps(body)
    assert not op_file(api).exists()


@pytest.mark.parametrize("address", ["10.1.2.3", "127.0.0.1", "169.254.169.254", "::1",
                                     "fd00::5"])
def test_a_host_that_resolves_to_a_private_address_is_refused(tree, address):
    resolver = resolver_for(SERVER, address)
    api = make_api(tree, resolver=resolver)
    status, body = api.post("/api/feeds/add", custom())
    assert (status, body["field"]) == (400, "url")
    assert "not public" in body["error"] and resolver.calls == ["lists.example.com"]
    assert not op_file(api).exists()


def test_a_host_that_does_not_resolve_here_is_left_to_the_fetch(tree):
    def fails(host, port, proto=0):
        raise socket.gaierror("no name")

    api = make_api(tree, resolver=fails)
    assert api.post("/api/feeds/add", custom())[0] == 200


@pytest.mark.parametrize("body", [
    {"allow_query": True}, {"api_key": KEY}, {"key": KEY}, {"secret": KEY},
    {"needs_key": True}, {"terms_url": "https://lists.example.com/t"}, {SCRIPT: 1}])
def test_unknown_fields_and_key_shaped_fields_are_refused(tree, body):
    api = make_api(tree)
    status, answer = api.post("/api/feeds/add", custom(**body))
    assert (status, answer) == feedscreen.UNKNOWN_FIELD
    assert KEY not in json.dumps(answer) and not op_file(api).exists()
    for path, base in (("/api/feeds/switch", {"id": "lab-drop", "on": True}),
                       ("/api/feeds/remove", {"id": "my-list"}),
                       ("/api/feeds/test", {"id": "lab-drop"})):
        assert api.post(path, {**base, **body}) == feedscreen.UNKNOWN_FIELD


def test_an_id_that_collides_with_the_catalog_or_a_custom_feed_is_refused(tree):
    api = make_api(tree)
    status, body = api.post("/api/feeds/add", custom(id="lab-drop"))
    assert (status, body["field"]) == (400, "id") and "catalog" in body["error"]
    assert api.post("/api/feeds/add", custom())[0] == 200
    status, body = api.post("/api/feeds/add", custom(name="Other"))
    assert (status, body["field"]) == (400, "id") and "custom feed" in body["error"]
    assert len(feeds.load_operator(op_file(api)).custom) == 1


def test_the_hundred_custom_feed_cap(tree):
    api = make_api(tree)
    items = tuple(feeds.custom_feed({**custom(id=f"f{i}"), "needs_key": False,
                                     "enabled": False})
                  for i in range(feeds.MAX_CUSTOM_FEEDS - 1))
    feeds.write_operator(op_file(api), feeds.OperatorFeeds(custom=items))
    assert api.post("/api/feeds/add", custom(id="last"))[0] == 200
    status, body = api.post("/api/feeds/add", custom(id="one-more"))
    assert status == 400 and "at most 100" in body["error"]
    assert len(feeds.load_operator(op_file(api)).custom) == feeds.MAX_CUSTOM_FEEDS


def test_removing_a_custom_feed(tree):
    api = make_api(tree)
    assert api.post("/api/feeds/add", custom())[0] == 200
    assert api.post("/api/feeds/remove", {"id": "my-list"}) == (200, {"ok": True,
                                                                      "id": "my-list"})
    assert "my-list" not in by_id(api)
    assert feeds.load_operator(op_file(api)).custom == ()
    assert api.post("/api/feeds/remove", {"id": "my-list"})[0] == 404
    status, body = api.post("/api/feeds/remove", {"id": "lab-drop"})
    assert status == 400 and "catalog" in body["error"]
    assert sorted(r["feed"]["action"] for r in audit(tree)) == ["add", "remove"]


def test_a_custom_feed_switches_like_a_catalog_feed(tree):
    api = make_api(tree)
    assert api.post("/api/feeds/add", custom())[0] == 200
    assert api.post("/api/feeds/switch", {"id": "my-list", "on": True})[0] == 200
    assert feeds.load_operator(op_file(api)).custom[0].enabled is True


def test_concurrent_writes_keep_every_change(tree):
    api = make_api(tree)
    results = []
    barrier = threading.Barrier(12)

    def add(i):
        barrier.wait()
        results.append(api.post("/api/feeds/add", custom(id=f"c{i}", name=f"Feed {i}"))[0])

    def switch():
        barrier.wait()
        results.append(api.post("/api/feeds/switch", {"id": "lab-drop", "on": True})[0])

    threads = [threading.Thread(target=add, args=(i,)) for i in range(11)]
    threads.append(threading.Thread(target=switch))
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results == [200] * 12
    op = feeds.load_operator(op_file(api))
    assert {c.feed.id for c in op.custom} == {f"c{i}" for i in range(11)}
    assert op.catalog["lab-drop"].enabled is True
    assert len(audit(tree)) == 12


def test_a_second_console_on_the_same_file_does_not_lose_a_change(tree):
    first, second = make_api(tree), make_api(tree)
    barrier = threading.Barrier(2)
    out = []

    def run(api, fid):
        barrier.wait()
        out.append(api.post("/api/feeds/add", custom(id=fid))[0])

    threads = [threading.Thread(target=run, args=(first, "from-a")),
               threading.Thread(target=run, args=(second, "from-b"))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert out == [200, 200]
    assert {c.feed.id for c in feeds.load_operator(op_file(first)).custom} == {"from-a",
                                                                              "from-b"}


def test_hostile_values_never_come_back(tree):
    api = make_api(tree)
    # A name may hold markup (the screen shows it as text); every other field refuses it.
    for field in ("url", "format", "kind", "list_path", "value_path", "key_header",
                  "secret_env", "secret_file", "id"):
        status, body = api.post("/api/feeds/add", custom(**{field: SCRIPT}))
        assert status == 400 and SCRIPT not in json.dumps(body), field
        assert "<" not in body["error"]


# ---- test ----------------------------------------------------------------------------------

def test_testing_a_catalog_feed_returns_counts_and_samples_and_saves_nothing(tree):
    transport = FakeTransport((200, {}, b"203.0.113.5\n203.0.113.6\nnot-an-address\n"
                                        + b"".join(b"203.0.113.%d\n" % i for i in range(10, 20))))
    api = make_api(tree, transport=transport)
    before = snapshot(tree.root)
    status, body = api.post("/api/feeds/test", {"id": "lab-drop"})
    assert status == 200 and body["ok"] is True
    assert body["entries"] == 12 and body["dropped"] == 1
    assert body["samples"] == ["203.0.113.5/32", "203.0.113.6/32", "203.0.113.10/32",
                               "203.0.113.11/32", "203.0.113.12/32"]
    assert set(body) == {"ok", "entries", "dropped", "samples"}    # no parse reasons
    assert transport.calls[0]["url"] == "https://feeds.example.com/drop.txt"
    assert transport.calls[0]["address"] == SERVER
    assert snapshot(tree.root) == before


def test_testing_an_unsaved_definition(tree):
    transport = FakeTransport()
    api = make_api(tree, transport=transport)
    status, body = api.post("/api/feeds/test", {"feed": custom(id=None)})
    assert (status, body["ok"], body["entries"], body["dropped"]) == (200, True, 2, 1)
    assert transport.calls[0]["url"] == "https://lists.example.com/a.txt"
    assert not op_file(api).exists()
    # The definition is checked as a save would check it, before anything is sent.
    status, body = api.post("/api/feeds/test", {"feed": custom(url="https://10.0.0.1/x")})
    assert (status, body["field"]) == (400, "url") and len(transport.calls) == 1
    assert api.post("/api/feeds/test", {"feed": "x"})[0] == 400
    assert api.post("/api/feeds/test", {"feed": {"bogus": 1}}) == feedscreen.UNKNOWN_FIELD
    assert api.post("/api/feeds/test", {})[0] == 400
    assert api.post("/api/feeds/test", {"id": "nope"})[0] == 404


@pytest.mark.parametrize("answer, text", [
    ((500, {}, b""), "HTTP 500"), ((302, {"location": "https://x/"}, b""), "redirect refused"),
    (DeadlineExceeded("slow"), "took longer than"), (OSError("refused: " + SCRIPT),
                                                     "the request failed (OSError)"),
    ((200, {}, b"<html>" + SCRIPT.encode() + b"</html>\n"), "the feed is refused")])
def test_a_failed_test_answers_with_fixed_text(tree, answer, text):
    api = make_api(tree, transport=FakeTransport(answer))
    status, body = api.post("/api/feeds/test", {"id": "lab-drop"})
    assert status == 200 and body["ok"] is False and text in body["error"]
    assert SCRIPT not in json.dumps(body)


def test_a_csv_column_name_is_not_echoed_by_a_test(tree):
    api = make_api(tree, transport=FakeTransport((200, {}, b"a,b\n203.0.113.5,x\n")))
    status, body = api.post("/api/feeds/test", {"feed": custom(
        format="csv", column="Secret-Column-Name", has_header=True)})
    assert status == 200 and body["ok"] is False
    assert "Secret-Column-Name" not in json.dumps(body)


def test_the_test_action_is_limited_per_minute(tree):
    clock = Clock()
    transport = FakeTransport()
    api = make_api(tree, transport=transport, clock=clock)
    for _ in range(feedscreen.TEST_PER_MINUTE):
        assert api.post("/api/feeds/test", {"id": "lab-drop"})[1]["ok"] is True
    assert api.post("/api/feeds/test", {"id": "lab-drop"}) == feedscreen.TEST_LIMIT
    assert len(transport.calls) == feedscreen.TEST_PER_MINUTE
    clock.t += feedscreen.TEST_WINDOW_SECONDS
    assert api.post("/api/feeds/test", {"id": "lab-drop"})[1]["ok"] is True


def test_one_test_at_a_time(tree):
    entered, release = threading.Event(), threading.Event()

    class Slow(FakeTransport):
        def fetch(self, *args, **kw):
            entered.set()
            release.wait(10)
            return super().fetch(*args, **kw)

    api = make_api(tree, transport=Slow())
    out = []
    t = threading.Thread(target=lambda: out.append(api.post("/api/feeds/test",
                                                            {"id": "lab-drop"})))
    t.start()
    assert entered.wait(10)
    assert api.post("/api/feeds/test", {"id": "lab-drop"}) == feedscreen.TEST_BUSY
    release.set()
    t.join()
    assert out[0][1]["ok"] is True


def test_a_marker_key_in_a_secret_file_never_appears_in_an_answer(tree, tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    (tmp_path / "secrets").mkdir()
    secret = tmp_path / "secrets" / "lab-key"
    secret.write_text(KEY + "\n")
    secret.chmod(0o600)
    transport = FakeTransport((200, {}, b"203.0.113.5\n"))
    api = make_api(tree, transport=transport, secret_dir=tmp_path / "secrets")
    answers = [api.post("/api/feeds/switch", {"id": "lab-keyed", "on": True,
                                              "secret_file": str(secret)}),
               api.post("/api/feeds/test", {"id": "lab-keyed"}),
               api.post("/api/feeds/add", custom(key_header="X-Api-Key",
                                                 secret_file=str(secret))),
               api.post("/api/feeds/test", {"id": "my-list"}),
               api.post("/api/feeds/test", {"feed": custom(id="unsaved", key_header="X-K",
                                                           secret_file=str(secret))}),
               api.get("/api/feeds", {})]
    assert [a[0] for a in answers] == [200] * 6, answers
    # The key went where it belongs, the feed's header, and nowhere else.
    assert transport.calls[0]["headers"]["X-Lab-Key"] == KEY
    text = json.dumps(answers) + op_file(api).read_text() + caplog.text + json.dumps(
        audit(tree))
    assert KEY not in text
    assert answers[-1][1]["feeds"][1]["secret_file"] == str(secret)
    # A failing key read is fixed text too.
    secret.write_text("bad key with spaces " + KEY)
    status, body = api.post("/api/feeds/test", {"id": "lab-keyed"})
    assert body == {"ok": False, "error": "the feed's key is not valid"}


def test_a_host_that_resolves_private_at_test_time_is_refused_before_sending(tree):
    transport = FakeTransport()
    api = make_api(tree, transport=transport)
    assert api.post("/api/feeds/add", custom())[0] == 200
    api._feeds.resolver = resolver_for("10.0.0.5")       # the name now points inside
    status, body = api.post("/api/feeds/test", {"id": "my-list"})
    assert status == 200 and body["ok"] is False and "non-public" in body["error"]
    assert transport.calls == []


def test_an_unsaved_test_looks_nothing_up_once_the_limit_is_reached(tree):
    clock, resolver = Clock(), resolver_for(SERVER)
    api = make_api(tree, clock=clock, resolver=resolver)
    for _ in range(feedscreen.TEST_PER_MINUTE):
        assert api.post("/api/feeds/test", {"id": "lab-drop"})[1]["ok"] is True
    before = len(resolver.calls)
    assert api.post("/api/feeds/test", {"feed": custom()}) == feedscreen.TEST_LIMIT
    assert len(resolver.calls) == before


def test_the_view_never_writes_with_a_store_and_state_present(tree):
    api = make_api(tree)
    s = api.feed_settings
    assert api.post("/api/feeds/switch", {"id": "lab-drop", "on": True})[0] == 200
    feedstore.replace_feed(s.store, feedstore.FeedMeta(
        "lab-drop", "Lab drop list", "address", fetched_at=NOW,
        expires_at=NOW + datetime.timedelta(hours=24)), [feedstore_entry("203.0.113.5")])
    feeds.save_state(s.state_file, {"lab-drop": feeds.FetchState(
        fingerprint="0" * 64, next_run=NOW + datetime.timedelta(minutes=30))})
    before = snapshot(tree.root)
    names = sorted(p.name for p in s.store.parent.iterdir())
    assert by_id(api)["lab-drop"]["entries"] == 1
    assert snapshot(tree.root) == before
    assert sorted(p.name for p in s.store.parent.iterdir()) == names


# ---- secret names set from the console -----------------------------------------------------

KEYED_CUSTOM = {"key_header": "X-Api-Key"}


def secret_routes(api, secret: dict):
    """The three routes that may set a secret name, each with ``secret``."""
    return {
        "switch": api.post("/api/feeds/switch", {"id": "lab-keyed", "on": True, **secret}),
        "add": api.post("/api/feeds/add", custom(**KEYED_CUSTOM, **secret)),
        "test": api.post("/api/feeds/test", {"feed": custom(id="draft", **KEYED_CUSTOM,
                                                            **secret)}),
    }


@pytest.mark.parametrize("name", ["PATH", "AWS_SECRET_ACCESS_KEY", "ANTHROPIC_API_KEY",
                                  "WINNIE_FEED_", "WINNIE_FEEDX", "WINNIE_UI_TOKEN",
                                  "WINNIE_FEED_" + "A" * 65])
def test_only_winnie_feed_variables_are_set_from_the_console(tree, name):
    transport = FakeTransport()
    api = make_api(tree, transport=transport)
    for route, (status, body) in secret_routes(api, {"secret_env": name}).items():
        assert (status, body.get("field")) == (400, "secret_env"), route
        if name != "WINNIE_FEED_":          # that prefix is part of the fixed rule text
            assert name not in json.dumps(body), route
    assert transport.calls == [] and not op_file(api).exists() and audit(tree) == []


def test_a_winnie_feed_variable_is_accepted_on_every_route(tree):
    api = make_api(tree)
    answers = secret_routes(api, {"secret_env": "WINNIE_FEED_EXAMPLE_KEY"})
    assert answers["switch"][0] == 200 and answers["add"][0] == 200
    assert answers["test"][0] == 200       # sent; the key is missing here, so ok is false
    assert answers["test"][1] == {"ok": False, "error": "the feed's key is missing"}


def test_a_key_file_is_refused_from_the_console_without_secret_dir(tree, tmp_path):
    transport = FakeTransport()
    api = make_api(tree, transport=transport)
    for route, (status, body) in secret_routes(api, {"secret_file": str(tmp_path / "k")}).items():
        assert (status, body) == (400, {"error": feedscreen.NO_SECRET_DIR,
                                        "field": "secret_file"}), route
    assert transport.calls == [] and not op_file(api).exists()


def test_a_key_file_must_be_inside_secret_dir_once_symlinks_are_followed(tree, tmp_path):
    inside = tmp_path / "secrets"
    inside.mkdir()
    (inside / "key").write_text("x\n")
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "key").write_text("x\n")
    (inside / "escape").symlink_to(outside / "key")
    (inside / "escape-dir").symlink_to(outside)
    api = make_api(tree, transport=FakeTransport(), secret_dir=inside)
    refused = [str(outside / "key"), str(inside / "escape"), str(inside / "escape-dir" / "key"),
               str(inside / ".." / "elsewhere" / "key"), str(inside / "sub" / ".." / "key"),
               str(inside), "/etc/passwd"]
    for path in refused:
        for route, (status, body) in secret_routes(api, {"secret_file": path}).items():
            assert (status, body.get("field")) == (400, "secret_file"), (path, route)
            assert path not in json.dumps(body)
    assert not op_file(api).exists()
    # Inside it, and not yet created, is accepted; so is a secret_dir that is itself a link.
    answers = secret_routes(api, {"secret_file": str(inside / "key")})
    assert [a[0] for a in answers.values()] == [200, 200, 200]
    linked = tmp_path / "linked"
    linked.symlink_to(inside)
    other = make_api(tree, secret_dir=linked)
    assert other.post("/api/feeds/switch", {"id": "lab-keyed", "on": True,
                                            "secret_file": str(inside / "new-key")})[0] == 200


def test_names_written_by_hand_are_kept_and_shown(tree):
    api = make_api(tree)
    op_file(api).write_text('[catalog.lab-keyed]\nenabled = true\n'
                            'secret_env = "AWS_SECRET_ACCESS_KEY"\n')
    assert by_id(api)["lab-keyed"]["secret_env"] == "AWS_SECRET_ACCESS_KEY"
    # Changes that name no secret keep it as it is.
    assert api.post("/api/feeds/switch", {"id": "lab-drop", "on": True})[0] == 200
    assert api.post("/api/feeds/switch", {"id": "lab-keyed", "on": False})[0] == 200
    assert api.post("/api/feeds/add", custom())[0] == 200
    choice = feeds.load_operator(op_file(api)).catalog["lab-keyed"]
    assert (choice.enabled, choice.secret_env) == (False, "AWS_SECRET_ACCESS_KEY")
    # Replacing it with another name outside the rule is refused.
    status, body = api.post("/api/feeds/switch", {"id": "lab-keyed", "on": True,
                                                  "secret_env": "ANTHROPIC_API_KEY"})
    assert (status, body["field"]) == (400, "secret_env")


def test_secret_dir_is_read_from_config():
    import configparser

    cp = configparser.ConfigParser()
    cp.read_string("[feeds]\nsecret_dir = /run/secrets/winnie-feeds\n")
    s = feeds.FeedsSettings.from_config(cp, "/state", "/detections")
    assert str(s.secret_dir) == "/run/secrets/winnie-feeds"
    assert feeds.FeedsSettings.from_config(None, "/state", "/detections").secret_dir is None
    cp.read_string("[feeds]\nsecret_dir = relative/dir\n")
    with pytest.raises(feeds.ConfigError, match="secret_dir must be an absolute path"):
        feeds.FeedsSettings.from_config(cp, "/state", "/detections")


# ---- through the server --------------------------------------------------------------------

class Client:
    def __init__(self, srv):
        self.srv = srv
        self.port = srv.server_address[1]
        self.host = f"127.0.0.1:{self.port}"
        self.cookie = ""

    def request(self, method, target, headers=None, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            hdrs = {"Host": self.host, **(headers or {})}
            if self.cookie:
                hdrs["Cookie"] = self.cookie
            conn.request(method, target, body=body, headers=hdrs)
            resp = conn.getresponse()
            return resp.status, dict(resp.getheaders()), resp.read()
        finally:
            conn.close()

    def sign_in(self):
        status, headers, _ = self.request(
            "GET", "/?token=" + urllib.parse.quote(self.srv.token, safe=""))
        assert status == 303
        self.cookie = headers["Set-Cookie"].split(";")[0]

    def csrf(self):
        return json.loads(self.request("GET", "/api/session")[2])["csrf"]

    def post(self, target, payload, *, csrf=True, cookie=True):
        headers = {"Origin": f"http://{self.host}", "Content-Type": "application/json"}
        if csrf:
            headers["X-Winnie-CSRF"] = self.csrf()
        saved = self.cookie
        if not cookie:
            self.cookie = ""
        try:
            status, _, raw = self.request("POST", target, headers=headers,
                                          body=json.dumps(payload).encode())
        finally:
            self.cookie = saved
        return status, json.loads(raw)


@pytest.fixture
def serve():
    servers = []

    def _start(api, actions=True):
        srv = build_server(UiSettings(port=0, token=secrets.token_urlsafe(32), actions=actions,
                                      operator=OPERATOR), api)
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05},
                         daemon=True).start()
        servers.append(srv)
        c = Client(srv)
        c.sign_in()
        return c

    yield _start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


WRITES = (("/api/feeds/switch", {"id": "lab-drop", "on": True}),
          ("/api/feeds/add", custom()),
          ("/api/feeds/remove", {"id": "my-list"}),
          ("/api/feeds/test", {"id": "lab-drop"}),
          ("/api/feeds/titles", {"id": "lab-sigma", "show_titles": False}))


def test_every_write_is_refused_by_a_read_only_server(tree, serve):
    transport = FakeTransport()
    api = make_api(tree, transport=transport)
    c = serve(api, actions=False)
    before = snapshot(tree.root)
    for target, payload in WRITES:
        assert c.post(target, payload) == (403, {"error": "read-only"})
    assert snapshot(tree.root) == before and transport.calls == []


def test_every_write_needs_the_cookie_and_the_csrf_header(tree, serve):
    transport = FakeTransport()
    api = make_api(tree, transport=transport)
    c = serve(api)
    before = snapshot(tree.root)
    for target, payload in WRITES:
        assert c.post(target, payload, cookie=False) == (401, {"error": "not signed in"})
        assert c.post(target, payload, csrf=False) == (403, {"error": "bad csrf token"})
    assert snapshot(tree.root) == before and transport.calls == []
    # With both, the same requests go through.
    assert c.post(*WRITES[0])[0] == 200
    assert c.post(*WRITES[3])[1]["ok"] is True


def test_the_feeds_route_has_the_same_response_headers_as_the_others(tree, serve):
    c = serve(make_api(tree))
    _, feeds_headers, _ = c.request("GET", "/api/feeds")
    _, other_headers, _ = c.request("GET", "/api/overview")
    skip = {"Date", "Content-Length"}
    assert {k: v for k, v in feeds_headers.items() if k not in skip} == \
        {k: v for k, v in other_headers.items() if k not in skip}
    status, post_headers, _ = c.request(
        "POST", "/api/feeds/switch", body=json.dumps({"id": "lab-drop", "on": True}).encode(),
        headers={"Origin": f"http://{c.host}", "Content-Type": "application/json",
                 "X-Winnie-CSRF": c.csrf()})
    assert status == 200
    assert {k: v for k, v in post_headers.items() if k not in skip} == \
        {k: v for k, v in other_headers.items() if k not in skip}


# ---- rule sources --------------------------------------------------------------------------

RULE_MARKER = "RULE-TEXT-MARKER-3e8a50"
RULE = f"""\
title: Synthetic console rule
id: 00000000-0000-4000-8000-0000000000c1
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|contains: {RULE_MARKER}
  condition: selection
level: low
"""


def rule_zip() -> bytes:
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("rules/a.yml", RULE)
        zf.writestr(f"rules/{RULE_MARKER}.yml", RULE.replace("low", "high"))
        zf.writestr(f"{RULE_MARKER}.txt", RULE_MARKER)
        zf.writestr(f"../{RULE_MARKER}.yml", RULE)
    return buf.getvalue()


def rule_custom(**over) -> dict:
    body = {"id": "my-rules", "name": "My rules", "url": "https://rules.example.com/r.zip",
            "format": "archive", "kind": "sigma", "interval_minutes": 1440,
            "expires_hours": 72}
    body.update(over)
    return {k: v for k, v in body.items() if v is not None}


def test_the_view_lists_a_rule_source_with_its_kind_and_file_counts(tree):
    api = make_api(tree)
    item = by_id(api)["lab-sigma"]
    assert item["rule"] is True and item["kind"] == "sigma" and item["format"] == "archive"
    assert item["files"] == 0 and item["left_out"] == {} and item["last_fetch"] is None
    assert by_id(api)["lab-drop"]["rule"] is False
    s = api.feed_settings
    feeds.rulestore.build(s.rules_root, "lab-sigma", "sigma", "archive", body=rule_zip(),
                          fetched_at=NOW, expires_at=NOW + datetime.timedelta(hours=72))
    item = by_id(api)["lab-sigma"]
    assert item["files"] == 2 and item["entries"] == 2 and item["stale"] is False
    assert item["left_out"] == {"extension not kept": 1, "unsafe path": 1}
    assert item["last_fetch"] == "2026-11-20T12:00:00Z"
    assert RULE_MARKER not in json.dumps(view(api))


def test_testing_a_rule_source_shows_counts_and_winnie_names_only(tree):
    transport = FakeTransport((200, {}, rule_zip()))
    api = make_api(tree, transport=transport)
    before = snapshot(tree.root)
    status, body = api.post("/api/feeds/test", {"id": "lab-sigma"})
    assert status == 200 and body["ok"] is True and body["rule"] is True
    assert body["files"] == 2
    assert body["left_out"] == {"extension not kept": 1, "unsafe path": 1}
    assert len(body["kept"]) == 2
    assert all(len(k["name"]) == 36 and k["name"].endswith(".yml") for k in body["kept"])
    assert set(body) == {"ok", "rule", "files", "left_out", "kept"}
    assert RULE_MARKER not in json.dumps(body)
    assert snapshot(tree.root) == before


def test_adding_a_rule_source_from_the_console(tree):
    api = make_api(tree)
    status, body = api.post("/api/feeds/add", rule_custom(enabled=True))
    assert (status, body) == (200, {"ok": True, "id": "my-rules", "on": True})
    item = by_id(api)["my-rules"]
    assert item["rule"] is True and item["kind"] == "sigma" and item["format"] == "archive"
    [c] = feeds.load_operator(op_file(api)).custom
    assert c.feed.kind == "sigma" and c.feed.redirect_hosts == ()
    assert audit(tree)[-1]["feed"]["kind"] == "sigma"


@pytest.mark.parametrize("over, field", [
    ({"kind": "sigma", "format": "lines"}, "format"), ({"kind": "address", "format": "archive"},
                                                      "format"),
    ({"kind": "yara", "format": "csv", "column": 1}, "format"),
    ({"format": "folder", "url": None}, "path"),
    ({"path": "/srv/rules"}, "path")])
def test_a_crossed_or_incomplete_rule_source_is_refused_inline(tree, over, field):
    api = make_api(tree)
    status, body = api.post("/api/feeds/add", rule_custom(**over))
    assert status == 400 and body.get("field") == field, body
    assert not op_file(api).exists()


def test_redirect_hosts_cannot_be_set_from_the_console(tree):
    api = make_api(tree)
    assert api.post("/api/feeds/add", rule_custom(redirect_hosts=["x.example.net"])) == \
        feedscreen.UNKNOWN_FIELD
    assert api.post("/api/feeds/test", {"feed": rule_custom(
        redirect_hosts=["x.example.net"])}) == feedscreen.UNKNOWN_FIELD
    assert not op_file(api).exists()


def test_a_folder_source_needs_rules_dir_and_stays_inside_it(tree, tmp_path):
    folder = lambda p: rule_custom(id="mine", format="folder", url=None, path=str(p))  # noqa: E731
    base = tmp_path / "rules-dir"
    (base / "mine").mkdir(parents=True)
    (base / "mine" / "a.yml").write_text(RULE)
    outside = tmp_path / "outside"
    outside.mkdir()
    os_link = base / "escape"
    os_link.symlink_to(outside)
    api = make_api(tree)
    status, body = api.post("/api/feeds/add", folder(base / "mine"))
    assert (status, body["field"]) == (400, "path") and "rules_dir" in body["error"]
    api = make_api(tree, rules_dir=base)
    assert view(api)["rule_folders"] is True
    for bad in (outside, base / "escape", base / "mine" / ".." / "mine", base, "/etc"):
        status, body = api.post("/api/feeds/add", folder(bad))
        assert (status, body["field"]) == (400, "path"), bad
        assert str(bad) not in json.dumps(body)
        status, body = api.post("/api/feeds/test", {"feed": folder(bad)})
        assert (status, body.get("field")) == (400, "path"), bad
    assert not op_file(api).exists()
    status, body = api.post("/api/feeds/add", folder(base / "mine"))
    assert status == 200, body
    assert by_id(api)["mine"]["path"] == str(base / "mine")
    assert audit(tree)[-1]["feed"]["path"] == str(base / "mine")
    status, body = api.post("/api/feeds/test", {"id": "mine"})
    assert body["ok"] is True and body["files"] == 1


def test_rule_text_never_reaches_a_console_answer_the_file_or_the_audit(tree, caplog):
    caplog.set_level(logging.DEBUG)
    answers = [(200, {}, rule_zip()), (200, {}, RULE_MARKER.encode()),
               (200, {}, b"PK\x03\x04" + RULE_MARKER.encode()), (500, {}, RULE_MARKER.encode())]
    texts = []
    for answer in answers:
        api = make_api(tree, transport=FakeTransport(answer))
        texts.append(json.dumps(api.post("/api/feeds/test", {"id": "lab-sigma"})))
        texts.append(json.dumps(api.post("/api/feeds/test", {"feed": rule_custom()})))
    api = make_api(tree)
    feeds.rulestore.build(api.feed_settings.rules_root, "lab-sigma", "sigma", "archive",
                          body=rule_zip(), fetched_at=NOW,
                          expires_at=NOW + datetime.timedelta(hours=72))
    texts.append(json.dumps(view(api)))
    texts.append(json.dumps(api.post("/api/feeds/switch", {"id": "lab-sigma", "on": True})))
    assert all(RULE_MARKER not in t for t in texts)
    assert RULE_MARKER not in caplog.text
    assert all(RULE_MARKER not in json.dumps(a) for a in audit(tree))
    assert RULE_MARKER not in op_file(api).read_text()


# ---- show_titles ---------------------------------------------------------------------------

def test_a_rule_source_shows_its_titles_by_default_and_the_switch_hides_them(tree):
    api = make_api(tree)
    assert by_id(api)["lab-sigma"]["show_titles"] is True
    assert "show_titles" not in by_id(api)["lab-drop"]
    status, body = api.post("/api/feeds/titles", {"id": "lab-sigma", "show_titles": False})
    assert (status, body) == (200, {"ok": True, "id": "lab-sigma", "show_titles": False,
                                    "changed": True})
    assert feeds.load_operator(op_file(api)).catalog["lab-sigma"].show_titles is False
    feeds.load_feeds(api.feed_settings)      # the fetcher takes the file as written
    assert by_id(api)["lab-sigma"]["show_titles"] is False
    assert feeds.titles_hidden(api.feed_settings) == {"lab-sigma"}
    [record] = audit(tree)
    assert record["feed"] == {"action": "titles hidden", "id": "lab-sigma", "custom": False,
                              "show_titles": False, "by": "ui:" + OPERATOR}
    # The same again changes nothing and records nothing; back on is audited.
    assert api.post("/api/feeds/titles", {"id": "lab-sigma", "show_titles": False}
                    )[1]["changed"] is False
    assert len(audit(tree)) == 1
    assert api.post("/api/feeds/titles", {"id": "lab-sigma", "show_titles": True})[0] == 200
    assert [r["feed"]["action"] for r in audit(tree)] == ["titles hidden", "titles shown"]
    assert feeds.titles_hidden(api.feed_settings) == frozenset()


def test_a_custom_rule_source_takes_show_titles_when_added_and_switched(tree):
    api = make_api(tree)
    assert api.post("/api/feeds/add", rule_custom(show_titles=False))[0] == 200
    assert by_id(api)["my-rules"]["show_titles"] is False
    assert api.post("/api/feeds/titles", {"id": "my-rules", "show_titles": True})[0] == 200
    assert by_id(api)["my-rules"]["show_titles"] is True
    assert audit(tree)[-1]["feed"]["custom"] is True


@pytest.mark.parametrize("payload,expected", [
    ({"id": "lab-drop", "show_titles": False}, 400),         # a list feed has no titles
    ({"id": "lab-sigma", "show_titles": "no"}, 400),
    ({"id": "lab-sigma"}, 400),
    ({"id": "nope", "show_titles": False}, 404),
    ({"id": "../x", "show_titles": False}, 404),
    ({"id": "lab-sigma", "show_titles": False, "on": True}, 400),
])
def test_the_titles_switch_refuses_bad_requests(tree, payload, expected):
    api = make_api(tree)
    assert api.post("/api/feeds/titles", payload)[0] == expected
    assert not op_file(api).exists() and audit(tree) == []


def test_show_titles_on_a_list_feed_is_refused_when_added(tree):
    api = make_api(tree)
    status, body = api.post("/api/feeds/add", custom(show_titles=False))
    assert status == 400 and "rule sources" in body["error"]


def _catalog_without_lab_sigma(api) -> None:
    from console_lab import LAB_CATALOG

    kept = LAB_CATALOG.split('[[feed]]\nid = "lab-sigma"')[0]
    assert "lab-sigma" not in kept and "lab-drop" in kept
    api.feed_settings.catalog.write_text(kept, encoding="utf-8")


def test_a_removed_custom_source_keeps_its_titles_hidden(tree):
    api = make_api(tree)
    assert api.post("/api/feeds/add", rule_custom(show_titles=False))[0] == 200
    assert feeds.titles_hidden(api.feed_settings) == {"my-rules"}
    assert api.post("/api/feeds/remove", {"id": "my-rules"})[0] == 200
    op = feeds.load_operator(op_file(api))
    assert op.custom == () and op.hidden_titles == ("my-rules",)
    assert feeds.titles_hidden(api.feed_settings) == {"my-rules"}
    feeds.load_feeds(api.feed_settings)                # the fetcher takes the file


def test_a_hidden_catalog_source_that_leaves_the_catalog_stays_hidden(tree):
    api = make_api(tree)
    assert api.post("/api/feeds/titles", {"id": "lab-sigma", "show_titles": False})[0] == 200
    assert feeds.load_operator(op_file(api)).hidden_titles == ("lab-sigma",)
    _catalog_without_lab_sigma(api)
    assert feeds.titles_hidden(api.feed_settings) == {"lab-sigma"}
    # Hidden by its own leftover [catalog.lab-sigma] table too, even without the list.
    op_file(api).write_text("[catalog.lab-sigma]\nshow_titles = false\n", encoding="utf-8")
    assert feeds.titles_hidden(api.feed_settings) == {"lab-sigma"}


def test_a_source_hidden_by_the_catalog_itself_is_kept_from_the_next_change(tree):
    from console_lab import LAB_CATALOG

    api = make_api(tree)
    api.feed_settings.catalog.write_text(
        LAB_CATALOG.replace('kind = "sigma"\n', 'kind = "sigma"\nshow_titles = false\n'),
        encoding="utf-8")
    assert feeds.titles_hidden(api.feed_settings) == {"lab-sigma"}
    assert api.post("/api/feeds/switch", {"id": "lab-drop", "on": True})[0] == 200
    assert feeds.load_operator(op_file(api)).hidden_titles == ("lab-sigma",)
    _catalog_without_lab_sigma(api)
    assert feeds.titles_hidden(api.feed_settings) == {"lab-sigma"}


def test_titles_turned_back_on_leave_the_hidden_list(tree):
    api = make_api(tree)
    api.post("/api/feeds/titles", {"id": "lab-sigma", "show_titles": False})
    assert api.post("/api/feeds/titles", {"id": "lab-sigma", "show_titles": True})[0] == 200
    assert feeds.load_operator(op_file(api)).hidden_titles == ()
    _catalog_without_lab_sigma(api)
    assert feeds.titles_hidden(api.feed_settings) == frozenset()


def test_a_listed_id_does_not_hide_a_source_that_exists_and_shows_titles(tree):
    api = make_api(tree)
    op_file(api).parent.mkdir(parents=True, exist_ok=True)
    op_file(api).write_text('[titles]\nhidden = ["lab-sigma", "gone-rules"]\n',
                            encoding="utf-8")
    assert feeds.titles_hidden(api.feed_settings) == {"gone-rules"}


def test_the_titles_switch_is_refused_while_feeds_are_off_or_unreadable(tree):
    api = make_api(tree, enabled=False)
    assert api.post("/api/feeds/titles", {"id": "lab-sigma", "show_titles": False})[0] == 409
    api = make_api(tree)
    op_file(api).parent.mkdir(parents=True, exist_ok=True)
    op_file(api).write_text("[catalog.lab-sigma]\nshow_titles = 3\n")
    assert api.post("/api/feeds/titles", {"id": "lab-sigma", "show_titles": False})[0] == 409


# ---- why the add form cannot be used ----------------------------------------------------------

def notice_api(tree, *, actions=True, enabled=True, unreadable=False, catalog=None,
               feed_file=None):
    """The console as the add-form cases need it: ``catalog`` text replaces the catalog
    (``""`` removes the file), ``feed_file`` is written as feeds.toml."""
    if unreadable:
        return Api(tree.api_paths(), cache_seconds=0, actions=actions,
                   feed_settings_error="[feeds] enabled must be true or false")
    settings = lab_feed_settings(tree, enabled)
    if catalog == "":
        settings.catalog.unlink()
    elif catalog is not None:
        settings.catalog.write_text(catalog, encoding="utf-8")
    if feed_file is not None:
        settings.operator_file.parent.mkdir(parents=True, exist_ok=True)
        settings.operator_file.write_text(feed_file, encoding="utf-8")
    return Api(tree.api_paths(), cache_seconds=0, now=lambda: NOW, actions=actions,
               feed_settings=settings, feed_transport=FakeTransport(),
               feed_resolver=resolver_for(SERVER))


@pytest.mark.parametrize("case,reasons", [
    ({}, []),
    ({"actions": False}, ["actions_off"]),
    ({"enabled": False}, ["feeds_off"]),
    ({"unreadable": True}, ["feeds_unreadable"]),
    ({"catalog": ""}, ["catalog_missing"]),
    ({"catalog": "[[feed]]\nid = 7\n"}, ["catalog_refused"]),
    ({"feed_file": "[catalog.lab-drop]\nenabled = maybe\n"}, ["feed_file_refused"]),
    ({"actions": False, "enabled": False, "catalog": ""},
     ["actions_off", "feeds_off", "catalog_missing"]),
    ({"actions": False, "unreadable": True}, ["actions_off", "feeds_unreadable"]),
])
def test_the_add_form_names_every_reason_it_cannot_be_used(tree, case, reasons):
    body = view(notice_api(tree, **case))
    assert body["add_form"] == {"usable": not reasons, "reasons": reasons}
    assert set(reasons) <= set(feedscreen.ADD_FORM_REASONS)
    # The form is usable exactly when the console has actions on and the file can change.
    assert body["add_form"]["usable"] is (case.get("actions", True) and body["writable"])


def test_the_add_form_answer_keeps_every_other_key_as_before(tree):
    body = view(notice_api(tree, actions=False))
    assert body["writable"] is True and body["enabled"] is True and "error" not in body
    missing = view(notice_api(tree, catalog=""))
    assert missing["writable"] is False and missing["error"] == \
        "the catalog is refused: the catalog file is missing"
