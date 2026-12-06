"""MalwareBazaar lookups of captured uploads (agents/bazaar.py).

No real network: the HTTP layer is a fake, the resolver answers a documentation address
treated as public, and the time is injected. Hashes are of synthetic strings and the family
names are invented.
"""

from __future__ import annotations

import configparser
import datetime
import hashlib
import ipaddress
import json
import logging
import os
import socket
import stat
import urllib.parse

import pytest

from agents import bazaar
from agents.addresses import public_for_tests
from agents.connectors.http import DeadlineExceeded, ResponseTooLarge
from agents.ship import EVENTS_FILE
from agents.triage import FileEntry, TriageRecord, load_records, with_bazaar, write_record

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
EDGE = "203.0.113.80"
SRC, OWN, OTHER = "198.51.100.7", "198.51.100.8", "198.51.100.9"
H = [hashlib.sha256(b"synthetic-bazaar-%d" % i).hexdigest() for i in range(40)]
KEY_ENV = "WINNIE_TEST_BAZAAR_KEY"
KEY = "WINNIE-MARKER-BAZAAR-KEY-4c1d"


@pytest.fixture(autouse=True)
def _public():
    with public_for_tests("198.51.100.0/24", "203.0.113.0/24"):
        yield


@pytest.fixture
def key(monkeypatch):
    monkeypatch.setenv(KEY_ENV, KEY)


def resolver(host, port, proto=0):
    assert host == bazaar.HOST and port == 443
    return [(socket.AF_INET, socket.SOCK_STREAM, proto, "", (EDGE, port))]


class FakeTransport:
    """Answers ``request`` from a list of (status, body) or exceptions, or a function of
    the hash asked for."""

    def __init__(self, *answers, by_hash=None):
        self.answers = list(answers)
        self.by_hash = by_hash
        self.calls: list[dict] = []

    def request(self, method, url, headers, body, timeout, address, max_bytes=64 * 1024):
        form = dict(urllib.parse.parse_qsl(body.decode()))
        self.calls.append({"method": method, "url": url, "headers": dict(headers),
                           "form": form, "timeout": timeout, "address": address,
                           "max_bytes": max_bytes})
        if self.by_hash is not None:
            answer = self.by_hash(form["hash"])
        else:
            answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, BaseException):
            raise answer
        return answer


def found(sha, family="ExampleBot", **over):
    item = {"sha256_hash": sha, "signature": family, "first_seen": "2026-11-30 08:15:00",
            "file_type": "elf", "tags": ["examplebot", "example-tag"], **over}
    return 200, json.dumps({"query_status": "ok", "data": [item]}).encode()


NOT_FOUND = (200, b'{"query_status": "hash_not_found"}')


def settings(**over):
    kw = dict(enabled=True, secret_env=KEY_ENV)
    kw.update(over)
    return bazaar.BazaarSettings(**kw)


def lookup(tmp_path, hashes, transport, *, now=NOW, s=None, **kw):
    return bazaar.run_lookup(s or settings(), tmp_path, hashes, transport=transport,
                             resolver=resolver, now=now, **kw)


def cache(tmp_path):
    return bazaar.load_cache(tmp_path / bazaar.CACHE_FILE)


# ---- settings ------------------------------------------------------------------------------

def cfg(text: str) -> configparser.ConfigParser:
    cp = configparser.ConfigParser()
    cp.read_string(text)
    return cp


def test_settings_are_off_by_default_and_checked():
    assert bazaar.BazaarSettings.from_config(None).enabled is False
    assert bazaar.BazaarSettings.from_config(cfg("[connector.malwarebazaar]\n")).enabled is False
    s = bazaar.BazaarSettings.from_config(cfg(
        "[connector.malwarebazaar]\nenabled = true\nsecret_env = X_KEY\nmax_per_run = 5\n"
        "max_per_day = 50\nrecheck_days = 3\ntimeout_seconds = 9\n"))
    assert (s.enabled, s.secret_env, s.max_per_run, s.max_per_day, s.recheck_days,
            s.timeout_seconds) == (True, "X_KEY", 5, 50, 3, 9.0)
    s = bazaar.BazaarSettings.from_config(cfg(
        "[connector.malwarebazaar]\nenabled = true\nsecret_file = /run/k\n"))
    assert (s.secret_file, s.max_per_run, s.max_per_day, s.recheck_days) == \
        ("/run/k", 20, 200, 7)
    for bad in ("enabled = maybe", "enabled = true",                  # no key named
                "enabled = true\nsecret_env = A\nsecret_file = /k",
                "enabled = true\nsecret_file = relative/k",
                "enabled = true\nsecret_env = A\nmax_per_run = 0",
                "enabled = true\nsecret_env = A\nmax_per_day = lots",
                "enabled = true\nsecret_env = A\nrecheck_days = 91",
                "enabled = true\nsecret_env = A\nurl = https://evil.example/",
                "enabled = false\nhost = evil.example"):
        with pytest.raises(bazaar.ConfigError):
            bazaar.BazaarSettings.from_config(cfg("[connector.malwarebazaar]\n" + bad + "\n"))
    with pytest.raises(bazaar.ConfigError) as err:
        bazaar.BazaarSettings.from_config(cfg(
            f"[connector.malwarebazaar]\nenabled = true\nsecret_env = {KEY} with space\n"))
    assert KEY not in str(err.value)


# ---- answers -------------------------------------------------------------------------------

def test_a_found_hash_is_kept_and_read_back(tmp_path, key):
    t = FakeTransport(found(H[0]))
    out = lookup(tmp_path, [H[0]], t)
    assert out["status"] == "done" and (out["looked_up"], out["found"]) == (1, 1)
    [call] = t.calls
    assert call["method"] == "POST" and call["url"] == "https://mb-api.abuse.ch/api/v1/"
    assert call["form"] == {"query": "get_info", "hash": H[0]}
    assert call["headers"]["Auth-Key"] == KEY
    assert call["headers"]["Content-Type"] == "application/x-www-form-urlencoded"
    assert call["address"] == EDGE and call["max_bytes"] == 64 * 1024
    e = cache(tmp_path)["entries"][H[0]]
    assert (e["status"], e["family"], e["first_seen"], e["file_type"], e["tags"]) == \
        ("found", "ExampleBot", "2026-11-30", "elf", ["examplebot", "example-tag"])
    assert e["due_at"] == NOW + datetime.timedelta(days=7)
    path = tmp_path / bazaar.CACHE_FILE
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    reader = bazaar.BazaarReader(path)
    assert reader(H[0]) == {"family": "ExampleBot", "first_seen": "2026-11-30",
                            "file_type": "elf"}
    assert reader(H[1]) is None and reader("nothex") is None and reader(None) is None


def test_a_found_hash_with_null_fields_keeps_only_what_was_said(tmp_path, key):
    lookup(tmp_path, [H[0], H[1]], FakeTransport(by_hash=lambda sha: found(
        sha, None, first_seen=None, file_type=None, tags=None) if sha == H[0]
        else found(sha, None, file_type="exe", first_seen="2026-10-01")))
    reader = bazaar.BazaarReader(tmp_path / bazaar.CACHE_FILE)
    assert cache(tmp_path)["entries"][H[0]]["status"] == "found"
    assert reader(H[0]) is None                              # nothing to show
    assert reader(H[1]) == {"first_seen": "2026-10-01", "file_type": "exe"}


def test_a_hash_not_found_is_kept_as_not_found(tmp_path, key):
    out = lookup(tmp_path, [H[0]], FakeTransport(NOT_FOUND))
    assert out["not_found"] == 1
    e = cache(tmp_path)["entries"][H[0]]
    assert e["status"] == "not_found" and e["due_at"] == NOW + datetime.timedelta(days=7)
    assert bazaar.BazaarReader(tmp_path / bazaar.CACHE_FILE)(H[0]) is None


HOSTILE = [
    b"not json", b"\xff\xfe", b"[]", b'"ok"', b'{"query_status": "illegal_hash"}',
    b'{"query_status": "no_hash_provided"}', b'{"query_status": "<script>"}',
    b'{"query_status": "ok"}', b'{"query_status": "ok", "data": []}',
    b'{"query_status": "ok", "data": ["x"]}', b'{"query_status": "ok", "data": {}}',
    b"[" * 5000 + b"]" * 5000,
]


@pytest.mark.parametrize("answer", HOSTILE + [
    found(H[0], "<img src=x onerror=alert(1)>")[1],
    found(H[0], "Example\x1b[31mBot")[1],
    found(H[0], "Example‮Bot")[1],
    found(H[0], "Example\nBot")[1],
    found(H[0], "x" * 65)[1],
    found(H[0], 7)[1],
    found(H[0], ["ExampleBot"])[1],
    found(H[0], first_seen="yesterday")[1],
    found(H[0], first_seen="2026-13-45 00:00:00")[1],
    found(H[0], first_seen=20261130)[1],
    found(H[0], file_type="e" * 33)[1],
    found(H[0], file_type="<b>elf</b>")[1],
    found(H[0], tags="examplebot")[1],
    found(H[0], tags=["ok", 5])[1],
    found(H[0], tags=["t"] * 101)[1],
    found(H[1])[1],                                          # an answer about another hash
    found(H[0].upper())[1],
], ids=lambda a: repr(a[:30]))
def test_a_refused_answer_is_not_kept_and_is_retried_later(tmp_path, key, answer, caplog):
    caplog.set_level(logging.WARNING)
    out = lookup(tmp_path, [H[0], H[1]], FakeTransport(by_hash=lambda sha: (
        (200, answer) if sha == H[0] else NOT_FOUND)))
    assert (out["refused"], out["not_found"], out["status"]) == (1, 1, "done")
    e = cache(tmp_path)["entries"][H[0]]
    assert (e["status"], e["failures"], e["due_at"]) == \
        ("failed", 1, NOW + datetime.timedelta(hours=1))
    assert bazaar.BazaarReader(tmp_path / bazaar.CACHE_FILE)(H[0]) is None
    text = (tmp_path / bazaar.CACHE_FILE).read_text()
    for marker in ("<", "\x1b", "‮", "\\u202e", "yesterday", "onerror"):
        assert marker not in text
    assert "onerror" not in caplog.text and "\x1b" not in caplog.text
    # Not due again for an hour; then tried again, and a second failure waits two hours.
    again = lookup(tmp_path, [H[0]], FakeTransport((200, answer)),
                   now=NOW + datetime.timedelta(minutes=30))
    assert again["status"] == "nothing due"
    later = NOW + datetime.timedelta(hours=1)
    lookup(tmp_path, [H[0]], FakeTransport((200, answer)), now=later)
    e = cache(tmp_path)["entries"][H[0]]
    assert (e["failures"], e["due_at"]) == (2, later + datetime.timedelta(hours=2))
    # A good answer replaces the failure.
    lookup(tmp_path, [H[0]], FakeTransport(found(H[0])), now=later, force=True)
    assert cache(tmp_path)["entries"][H[0]]["status"] == "found"


def test_retry_waits_stop_at_recheck_days(tmp_path, key):
    s = settings(recheck_days=1)
    when = NOW
    for _ in range(8):
        lookup(tmp_path, [H[0]], FakeTransport((200, b"bad")), now=when, s=s, force=True)
        when += datetime.timedelta(minutes=1)
    e = cache(tmp_path)["entries"][H[0]]
    assert e["failures"] == 8 and e["due_at"] - e["checked_at"] == datetime.timedelta(days=1)


def test_tags_of_another_shape_are_left_out_and_capped(tmp_path, key):
    tags = ["ok-1", "<b>", "x" * 33, "ok-1", "ok 2", "\x07"] + [f"t{i}" for i in range(20)]
    lookup(tmp_path, [H[0]], FakeTransport(found(H[0], tags=tags)))
    assert cache(tmp_path)["entries"][H[0]]["tags"] == \
        ["ok-1", "ok 2", "t0", "t1", "t2", "t3", "t4", "t5"]


def test_first_seen_keeps_the_date(tmp_path, key):
    for n, value in enumerate(("2026-11-30 08:15:00", "2026-11-30", "2026-11-30T08:15:00",
                               "2026-11-30 08:15:00 UTC")):
        lookup(tmp_path, [H[n]], FakeTransport(found(H[n], first_seen=value)))
        assert cache(tmp_path)["entries"][H[n]]["first_seen"] == "2026-11-30"


# ---- failures of the request ---------------------------------------------------------------

@pytest.mark.parametrize("answer,stopped", [
    ((500, b"oops"), "HTTP 500"), ((429, b""), "HTTP 429"), ((401, b""), "HTTP 401"),
    ((302, b""), "redirect refused (HTTP 302)"), ((301, b""), "redirect refused (HTTP 301)"),
    (DeadlineExceeded(), "the request took longer than 15 seconds"),
    (ResponseTooLarge(), "the answer is larger than 65536 bytes"),
    (ConnectionResetError("peer reset"), "request failed (ConnectionResetError)"),
])
def test_a_failed_request_stops_the_run_and_backs_off(tmp_path, key, answer, stopped):
    t = FakeTransport(answer)
    out = lookup(tmp_path, H[:3], t)
    assert (out["status"], out["stopped"], out["backoff_minutes"]) == ("stopped", stopped, 15)
    assert len(t.calls) == 1                                 # the rest wait
    c = cache(tmp_path)
    assert c["entries"] == {} and c["day_count"] == 1        # counted, nothing kept
    assert c["backoff_until"] == NOW + datetime.timedelta(minutes=15)
    t2 = FakeTransport(found(H[0]))
    assert lookup(tmp_path, H[:3], t2, now=NOW + datetime.timedelta(minutes=5))["status"] == \
        "backing off"
    assert t2.calls == []
    # The next failure doubles the wait; a success clears it.
    after = NOW + datetime.timedelta(minutes=16)
    lookup(tmp_path, H[:3], FakeTransport(answer), now=after)
    assert cache(tmp_path)["backoff_minutes"] == 30
    done = lookup(tmp_path, H[:3], FakeTransport(by_hash=found), now=after, force=True)
    assert done["found"] == 3 and cache(tmp_path)["backoff_until"] is None


def test_redirect_is_never_followed(tmp_path, key):
    t = FakeTransport((302, b""))
    lookup(tmp_path, [H[0]], t)
    assert [c["url"] for c in t.calls] == ["https://mb-api.abuse.ch/api/v1/"]


def test_a_private_or_unresolvable_host_address_stops_the_run(tmp_path, key):
    def private(host, port, proto=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, proto, "", ("10.0.0.5", port))]

    t = FakeTransport(found(H[0]))
    out = bazaar.run_lookup(settings(), tmp_path, [H[0]], transport=t, resolver=private,
                            now=NOW)
    assert out["status"] == "stopped" and t.calls == []


# ---- caps and timing -----------------------------------------------------------------------

def test_per_run_and_per_day_caps(tmp_path, key):
    s = settings(max_per_run=3, max_per_day=5)
    t = FakeTransport(by_hash=lambda sha: NOT_FOUND)
    first = lookup(tmp_path, H[:10], t, s=s)
    assert (first["looked_up"], first["due"]) == (3, 10)
    assert [c["form"]["hash"] for c in t.calls] == H[:3]     # in the order given
    second = lookup(tmp_path, H[:10], t, s=s)
    assert second["looked_up"] == 2 and cache(tmp_path)["day_count"] == 5
    third = lookup(tmp_path, H[:10], t, s=s)
    assert third["status"] == "daily cap reached" and len(t.calls) == 5
    # A new UTC day starts the count again.
    nxt = lookup(tmp_path, H[:10], t, s=s, now=NOW + datetime.timedelta(days=1))
    assert nxt["looked_up"] == 3


def test_a_second_lookup_waits_out_while_one_holds_the_answer_file(tmp_path, key):
    t = FakeTransport(by_hash=lambda sha: NOT_FOUND)
    with bazaar._lookup_lock(tmp_path / bazaar.CACHE_FILE) as held:
        assert held
        busy = lookup(tmp_path, H[:3], t)
        assert busy["status"] == "busy" and busy["looked_up"] == 0
        assert t.calls == [] and not (tmp_path / bazaar.CACHE_FILE).exists()
        # A dry run sends nothing and writes nothing, so it needs no turn.
        assert lookup(tmp_path, H[:3], t, dry_run=True)["status"] == "would look up"
    after = lookup(tmp_path, H[:3], t)
    assert after["looked_up"] == 3 and cache(tmp_path)["day_count"] == 3


def test_a_lock_that_is_a_symlink_is_refused_as_an_error(tmp_path, key):
    target = tmp_path / "elsewhere"
    (tmp_path / (bazaar.CACHE_FILE + ".lock")).symlink_to(target)
    t = FakeTransport(by_hash=lambda sha: NOT_FOUND)
    out = lookup(tmp_path, H[:2], t)
    assert out["status"] == "error" and "lookup lock" in out["error"]
    assert t.calls == [] and not target.exists()


def test_answers_are_rechecked_after_recheck_days_or_with_force(tmp_path, key):
    s = settings(recheck_days=3)
    t = FakeTransport(by_hash=lambda sha: NOT_FOUND)
    lookup(tmp_path, [H[0]], t, s=s)
    assert lookup(tmp_path, [H[0]], t, s=s, now=NOW + datetime.timedelta(days=2, hours=23)
                  )["status"] == "nothing due"
    assert lookup(tmp_path, [H[0]], t, s=s, force=True)["looked_up"] == 1
    assert lookup(tmp_path, [H[0]], t, s=s, now=NOW + datetime.timedelta(days=3)
                  )["looked_up"] == 1
    # A due time further off than recheck_days (a clock that went back) counts as due.
    assert lookup(tmp_path, [H[0]], t, s=s, now=NOW - datetime.timedelta(days=30)
                  )["looked_up"] == 1


def test_dry_run_sends_and_writes_nothing(tmp_path, key):
    t = FakeTransport(found(H[0]))
    out = lookup(tmp_path, H[:2], t, dry_run=True)
    assert (out["status"], out["would_look_up"]) == ("would look up", 2)
    assert t.calls == [] and not (tmp_path / bazaar.CACHE_FILE).exists()


def test_a_missing_or_bad_key_sends_nothing(tmp_path, monkeypatch):
    t = FakeTransport(found(H[0]))
    monkeypatch.delenv(KEY_ENV, raising=False)
    assert lookup(tmp_path, [H[0]], t)["error"] == "API key missing; nothing looked up"
    for bad in ("has space", "café", "x" * 300):
        monkeypatch.setenv(KEY_ENV, bad)
        assert lookup(tmp_path, [H[0]], t)["error"] == "API key not a valid key; nothing looked up"
    assert t.calls == []


# ---- the answer file -----------------------------------------------------------------------

@pytest.mark.parametrize("body", [
    b"garbage", b"\xff", b"[]", b'{"version": 2, "entries": {}}', b"{" * 10000,
    b'{"version": 1, "entries": []}',
])
def test_a_corrupt_answer_file_starts_empty(tmp_path, key, body, caplog):
    path = tmp_path / bazaar.CACHE_FILE
    path.write_bytes(body)
    assert cache(tmp_path)["entries"] == {}
    assert bazaar.BazaarReader(path)(H[0]) is None
    out = lookup(tmp_path, [H[0]], FakeTransport(found(H[0])))
    assert out["found"] == 1 and cache(tmp_path)["entries"][H[0]]["family"] == "ExampleBot"


def test_malformed_entries_are_dropped_on_read(tmp_path, key):
    lookup(tmp_path, H[:2], FakeTransport(by_hash=found))
    path = tmp_path / bazaar.CACHE_FILE
    doc = json.loads(path.read_text())
    good = doc["entries"][H[0]]
    doc["entries"].update({
        H[1]: {**good, "family": "<script>alert(1)</script>"},
        H[2]: {**good, "first_seen": "soon"},
        H[3]: {**good, "status": "maybe"},
        H[4]: {**good, "checked_at": "never"},
        H[5]: {**good, "tags": "x"},
        H[6]: {"status": "failed", "checked_at": good["checked_at"],
               "due_at": good["due_at"], "failures": -1},
        "NOTAHASH": good, H[7].upper(): good})
    path.write_text(json.dumps(doc))
    assert list(cache(tmp_path)["entries"]) == [H[0]]
    assert bazaar.BazaarReader(path)(H[1]) is None


def test_an_oversized_answer_file_is_refused(tmp_path, key):
    path = tmp_path / bazaar.CACHE_FILE
    path.write_bytes(b'{"version": 1, "entries": {}}' + b" " * bazaar.MAX_FILE_BYTES)
    assert cache(tmp_path)["entries"] == {}


def test_the_answer_file_is_bounded_oldest_dropped(tmp_path, key, monkeypatch):
    monkeypatch.setattr(bazaar, "MAX_ENTRIES", 5)
    t = FakeTransport(by_hash=found)
    for n in range(8):
        lookup(tmp_path, [H[n]], t, now=NOW + datetime.timedelta(minutes=n))
    assert sorted(cache(tmp_path)["entries"]) == sorted(H[3:8])
    # And by size: the oldest go first until the file fits.
    monkeypatch.setattr(bazaar, "MAX_ENTRIES", 1000)
    monkeypatch.setattr(bazaar, "MAX_FILE_BYTES", 1500)
    for n in range(8, 20):
        lookup(tmp_path, [H[n]], t, now=NOW + datetime.timedelta(minutes=n))
    path = tmp_path / bazaar.CACHE_FILE
    assert path.stat().st_size <= 1500
    kept = cache(tmp_path)["entries"]
    assert H[19] in kept and H[3] not in kept and len(kept) >= 3


# ---- which hashes --------------------------------------------------------------------------

def sidecar(directory, sha, src, *, size=40, minutes=0, name=None):
    directory.mkdir(parents=True, exist_ok=True)
    stored = NOW - datetime.timedelta(hours=1) + datetime.timedelta(minutes=minutes)
    path = directory / f"{name or sha[:16]}.bin.json"
    path.write_text(json.dumps({"sha256": sha, "size": size, "src": src,
                                "stored_at": stored.isoformat()}))


def test_uploads_are_taken_newest_first_and_never_from_excluded_sources(tmp_path, key):
    q = tmp_path / "quarantine"
    sidecar(q, H[0], SRC, minutes=1)
    sidecar(q, H[1], SRC, minutes=5)
    sidecar(q, H[2], OWN, minutes=6)                         # never_act_on
    sidecar(q, H[3], OTHER, minutes=3, size=1000)            # at the cap: may be cut
    sidecar(q, H[1], OTHER, minutes=2, name="dup")           # the same file again
    sidecar(q, "not a hash", SRC, minutes=7)
    (q / "junk.bin.json").write_text("{")
    t = FakeTransport(by_hash=lambda sha: NOT_FOUND)
    out = bazaar.run(settings(), tmp_path / "state", q, 1000,
                     [ipaddress.ip_network(f"{OWN}/32")], transport=t, resolver=resolver,
                     now=NOW)
    assert out["looked_up"] == 2
    assert [c["form"]["hash"] for c in t.calls] == [H[1], H[0]]
    # One named hash, any case; anything else is refused before a lookup.
    one = bazaar.run(settings(), tmp_path / "state", q, 1000, [], only=H[9].upper(),
                     transport=t, resolver=resolver, now=NOW)
    assert one["looked_up"] == 1 and t.calls[-1]["form"]["hash"] == H[9]
    bad = bazaar.run(settings(), tmp_path / "state", q, 1000, [], only="abc",
                     transport=t, resolver=resolver, now=NOW)
    assert "error" in bad and len(t.calls) == 3
    assert bazaar.run(bazaar.BazaarSettings(), tmp_path, q, 1000, []) == {"status": "disabled"}


# ---- the key never leaks -------------------------------------------------------------------

def _all_bytes(directory) -> bytes:
    return b"".join(p.read_bytes() for p in directory.rglob("*") if p.is_file())


def test_the_key_reaches_only_its_header(tmp_path, key, caplog):
    caplog.set_level(logging.DEBUG)
    state = tmp_path / "state"
    q = tmp_path / "quarantine"
    sidecar(q, H[0], SRC)
    texts = []
    t = FakeTransport(found(H[0]))
    texts.append(json.dumps(bazaar.run(settings(), state, q, 1000, [], transport=t,
                                       resolver=resolver, now=NOW), default=str))
    assert t.calls[0]["headers"]["Auth-Key"] == KEY
    assert [k for k, v in t.calls[0]["headers"].items() if KEY in v] == ["Auth-Key"]
    assert KEY not in t.calls[0]["url"] and KEY not in json.dumps(t.calls[0]["form"])
    headers = t.calls[0]["headers"]
    for answer in [(500, KEY.encode()), ValueError(f"bad header {headers}"),
                   RuntimeError(KEY), (200, b'{"query_status": "' + KEY.encode() + b'"}'),
                   found(H[0], KEY), found(H[0], tags=[KEY]), found(H[0], file_type=KEY),
                   found(H[0], KEY * 3), found(H[0], file_type=KEY + "!"), (302, KEY.encode()), DeadlineExceeded(KEY)]:
        for action, item in (("lookup", H[0]), ("lookup", None), ("status", None)):
            texts.append(json.dumps(bazaar.command(
                settings(), action, item, state, q, 1000, [], force=True,
                transport=FakeTransport(answer), resolver=resolver, now=NOW), default=str))
    assert all(KEY not in text for text in texts)
    assert KEY not in caplog.text
    assert KEY.encode() not in _all_bytes(tmp_path)
    events = (state / EVENTS_FILE).read_bytes()
    assert events.count(b"bazaar_lookup") >= 7


def test_an_answer_that_repeats_the_key_is_refused_wherever_it_sits():
    secret = "winnie_marker_key"
    for body in (found(H[0], f"Bot {secret}")[1], found(H[0], tags=["x", secret])[1],
                 found(H[0], file_type=secret)[1],
                 found(H[0], first_seen=f"2026-11-30 {secret}")[1],
                 b'{"query_status": "' + secret.encode() + b'"}',
                 found(H[0], "Bot \\u0077innie_marker_key")[1].replace(b"\\\\u", b"\\u")):
        with pytest.raises(bazaar.BadAnswer) as err:
            bazaar.parse_answer(body, H[0], secret)
        assert secret not in str(err.value)
    assert bazaar.parse_answer(found(H[0])[1], H[0], secret)["family"] == "ExampleBot"


# ---- the command line ----------------------------------------------------------------------

def _cli(tmp_path, *argv, config="[connector.malwarebazaar]\nenabled = true\n"
         f"secret_env = {KEY_ENV}\n"):
    from agents.__main__ import run as cli_run

    path = tmp_path / "config.ini"
    path.write_text(config)
    return cli_run(["bazaar", *argv, "--config", str(path), "--state-dir",
                    str(tmp_path / "state"), "--reports-dir", str(tmp_path / "reports"),
                    "--data-dir", str(tmp_path / "data")])


def test_cli_status_and_lookup_without_a_key(tmp_path, monkeypatch):
    monkeypatch.delenv(KEY_ENV, raising=False)
    sidecar(tmp_path / "data" / "quarantine", H[0], SRC)
    out = _cli(tmp_path, "status")["bazaar"]
    assert out["answers"] == {"found": 0, "not_found": 0, "failed": 0} and "error" not in out
    out = _cli(tmp_path, "lookup")["bazaar"]
    assert out["error"] == "API key missing; nothing looked up"
    out = _cli(tmp_path, "lookup", "--force", "nothex")["bazaar"]
    assert "64 hexadecimal" in out["error"]
    out = _cli(tmp_path, "lookup", config="")["bazaar"]
    assert "enabled is off" in out["error"]
    out = _cli(tmp_path, "lookup", config="[connector.malwarebazaar]\nenabled = true\n"
               f"secret_env = {KEY_ENV}\n[respond]\nnever_act_on = not-a-net\n")["bazaar"]
    assert out["error"].startswith("[respond]")
    assert "error" in _cli(tmp_path, "frobnicate")["bazaar"]
    assert "error" in _cli(tmp_path, "status", H[0])["bazaar"]


def test_cli_status_shows_the_families(tmp_path, key):
    lookup(tmp_path / "state", H[:3], FakeTransport(by_hash=lambda sha: found(
        sha, "ExampleBot" if sha != H[2] else "OtherKit")))
    out = _cli(tmp_path, "status")["bazaar"]
    assert out["answers"]["found"] == 3 and out["families"] == {"ExampleBot": 2, "OtherKit": 1}
    assert "ExampleBot: 2" in out["text"]


def test_other_commands_still_refuse_a_second_positional(tmp_path):
    from agents.__main__ import run as cli_run

    with pytest.raises(SystemExit):
        cli_run(["wordlists", "verify", H[0]])
    with pytest.raises(SystemExit):
        cli_run(["queue", "--force"])


def test_the_exchange_stage_runs_the_lookup_only_when_enabled(tmp_path, monkeypatch):
    from agents import __main__ as cli

    called = []
    monkeypatch.setattr(bazaar, "run", lambda *a, **k: called.append(k) or {"status": "done"})
    path = tmp_path / "config.ini"
    base = ["ship", "--config", str(path), "--state-dir", str(tmp_path / "state"),
            "--reports-dir", str(tmp_path / "reports"), "--data-dir", str(tmp_path / "data")]
    path.write_text("[connector.malwarebazaar]\nenabled = false\n")
    assert "bazaar" not in cli.run(base)
    path.write_text(f"[connector.malwarebazaar]\nenabled = true\nsecret_env = {KEY_ENV}\n")
    assert cli.run(base)["bazaar"] == {"status": "done"} and len(called) == 1
    path.write_text("[connector.malwarebazaar]\nenabled = true\n")      # no key named
    assert "error" in cli.run(base)["bazaar"] and len(called) == 1
    path.write_text("[connector.malwarebazaar]\nenabled = true\nlookup = false\n")
    assert "bazaar" not in cli.run(base) and len(called) == 1


@pytest.mark.parametrize("text, lookup", [("", True), ("lookup = true\n", True),
                                          ("lookup = false\n", False)])
def test_lookup_setting_defaults_to_on_and_off_needs_no_key(text, lookup):
    from configparser import ConfigParser

    cp = ConfigParser()
    key = "" if not lookup else f"secret_env = {KEY_ENV}\n"
    cp.read_string("[connector.malwarebazaar]\nenabled = true\n" + key + text)
    settings = bazaar.BazaarSettings.from_config(cp)
    assert settings.enabled and settings.lookup is lookup
    cp.read_string("[connector.malwarebazaar]\nlookup = maybe\n")
    with pytest.raises(bazaar.ConfigError):
        bazaar.BazaarSettings.from_config(cp)


def test_lookup_off_refuses_the_lookup_command_but_not_status(tmp_path, monkeypatch):
    monkeypatch.delenv(KEY_ENV, raising=False)
    config = "[connector.malwarebazaar]\nenabled = true\nlookup = false\n"
    out = _cli(tmp_path, "lookup", config=config)["bazaar"]
    assert out["status"] == "lookup off" and "lookup is off" in out["error"]
    out = _cli(tmp_path, "status", config=config)["bazaar"]
    assert "error" not in out and out["lookup"] is False
    assert "lookups are off in this process" in out["text"]
    settings = bazaar.BazaarSettings(enabled=True, lookup=False)
    assert bazaar.run(settings, tmp_path, None, 0, []) == {"status": "lookup off"}


def test_run_all_with_lookup_off_only_reads_the_answers(tmp_path, key, monkeypatch):
    """lookup = false: run-all sends nothing, needs no key, leaves bazaar.json as it was,
    exits clean and still shows the family on the file."""
    from agent_fakes import trap_event, write_log
    from agents import __main__ as cli

    state = tmp_path / "state"
    lookup(state, [H[0]], FakeTransport(found(H[0])))
    answers = state / bazaar.CACHE_FILE
    before = (answers.read_bytes(), answers.stat().st_mtime_ns)
    monkeypatch.delenv(KEY_ENV, raising=False)

    def no_request(*a, **k):
        raise AssertionError("no lookup may be made with lookup off")

    monkeypatch.setattr(bazaar, "run_lookup", no_request)
    monkeypatch.setattr(bazaar, "run", no_request)
    sidecar(tmp_path / "data" / "quarantine", H[0], SRC)
    events = [trap_event("ftp", "auth_attempt", SRC, "ftp-1", minutes=0,
                         username="anonymous", password="x", success=True),
              trap_event("ftp", "command", SRC, "ftp-1", 0.1, dst_port=21,
                         data={"cmd": "STOR", "path": "/up/x.bin", "filename": "x.bin",
                               "size": 40, "stored": True, "sha256": H[0],
                               "high_signal": True, "signal": "ftp_upload"})]
    log = write_log(tmp_path / "events.jsonl", events)
    path = tmp_path / "config.ini"
    path.write_text("[connector.malwarebazaar]\nenabled = true\nlookup = false\n")
    code = cli.main(["run-all", "--config", str(path), "--reports-dir", str(tmp_path / "reports"),
                     "--state-dir", str(state), "--log", str(log), "--data-dir",
                     str(tmp_path / "data"), "--detections-dir", str(tmp_path / "detections"),
                     "--no-llm"])
    assert code == 0
    assert (answers.read_bytes(), answers.stat().st_mtime_ns) == before
    [record] = load_records(tmp_path / "reports")
    assert record.files[0].family == "ExampleBot"


# ---- on the record -------------------------------------------------------------------------

def rec(files, **kw):
    return TriageRecord(kind="campaign", id="campaign-ftp-198_51_100_7", protocol="ftp",
                        src_ip=SRC, last_seen=NOW.isoformat(), intent="RECONNAISSANCE",
                        stage="DISCOVERY", skill="AUTOMATED", judgement="SUSPICIOUS",
                        narrative="x", files=files, **kw)


def entries(shas):
    return [FileEntry(at=NOW.isoformat(), op="write", name=f"/up/{i}.bin", size=4,
                      service="ftp", sha256=s) for i, s in enumerate(shas)]


def test_triage_adds_the_answer_to_each_file_once(tmp_path, key):
    lookup(tmp_path, H[:2], FakeTransport(by_hash=lambda sha: found(sha) if sha == H[0]
                                          else NOT_FOUND))
    reader = bazaar.BazaarReader(tmp_path / bazaar.CACHE_FILE)
    asked = []

    def counting(sha):
        asked.append(sha)
        return reader(sha)

    out = with_bazaar(rec(entries([H[0], H[1], H[0], ""])), counting)
    assert asked == [H[0], H[1]]
    assert [(f.family, f.first_seen, f.file_type) for f in out.files] == [
        ("ExampleBot", "2026-11-30", "elf"), ("", "", ""), ("ExampleBot", "2026-11-30", "elf"),
        ("", "", "")]
    write_record(out, tmp_path / "reports")
    raw = json.loads(next((tmp_path / "reports" / "campaigns").glob("*.json")).read_text())
    assert raw["files"][0]["family"] == "ExampleBot" and list(raw["files"][0])[-3:] == \
        ["family", "first_seen", "file_type"]
    assert not {"family", "first_seen", "file_type", "feed_matches"} & set(raw["files"][1])
    assert load_records(tmp_path / "reports")[0].files[0].family == "ExampleBot"


def test_triage_refuses_a_bad_answer_and_never_raises():
    bad = [{"family": "<b>x</b>"}, {"first_seen": "2026-02-30"}, {"file_type": "x" * 40},
           {"family": 7}, "not a dict", None]
    for answer in bad:
        out = with_bazaar(rec(entries([H[0]])), lambda sha, a=answer: a)
        assert (out.files[0].family, out.files[0].first_seen, out.files[0].file_type) == \
            ("", "", ""), answer

    def boom(sha):
        raise RuntimeError("gone")

    assert with_bazaar(rec(entries([H[0]])), boom).files[0].family == ""
    record = rec(entries([H[0]]))
    assert with_bazaar(record, None) is record
    assert with_bazaar(record, lambda sha: None) is record


@pytest.mark.parametrize("over", [
    {"family": "<script>"}, {"family": "x\u0007"}, {"family": "x" * 65},
    {"first_seen": "2026-11-31"}, {"first_seen": "soon"}, {"file_type": "<b>"},
    {"sha256": "", "family": "ExampleBot"},
])
def test_a_tampered_stored_answer_is_refused_on_read(tmp_path, over):
    write_record(rec(entries([H[0]])), tmp_path)
    path = next((tmp_path / "campaigns").glob("*.json"))
    raw = json.loads(path.read_text())
    raw["files"][0].update(over)
    path.write_text(json.dumps(raw))
    assert load_records(tmp_path) == []


def test_cli_triage_reads_the_answer_file(tmp_path, key):
    from agent_fakes import trap_event, write_log
    from agents.__main__ import run as cli_run

    state = tmp_path / "state"
    lookup(state, [H[0]], FakeTransport(found(H[0])))
    events = [trap_event("ftp", "auth_attempt", SRC, "ftp-1", minutes=0,
                         username="anonymous", password="x", success=True),
              trap_event("ftp", "command", SRC, "ftp-1", 0.1, dst_port=21,
                         data={"cmd": "STOR", "path": "/up/x.bin", "filename": "x.bin",
                               "size": 40, "stored": True, "sha256": H[0],
                               "high_signal": True, "signal": "ftp_upload"})]
    log = write_log(tmp_path / "events.jsonl", events)
    path = tmp_path / "config.ini"
    path.write_text(f"[connector.malwarebazaar]\nenabled = true\nsecret_env = {KEY_ENV}\n")
    out = cli_run(["triage", "--config", str(path), "--reports-dir", str(tmp_path / "reports"),
                   "--state-dir", str(state), "--log", str(log), "--data-dir",
                   str(tmp_path / "data"), "--no-llm"])
    assert "error" not in out["triage"], out
    [record] = load_records(tmp_path / "reports")
    assert record.files[0].family == "ExampleBot"
