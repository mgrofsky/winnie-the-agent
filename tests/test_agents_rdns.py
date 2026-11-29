"""Forward-confirmed reverse DNS: confirmation, bounds, cache and hostile names."""

import json
import time
from configparser import ConfigParser

from agents.rdns import CACHE_FILE, PtrLookup, SystemResolver, from_config, lookup_address

PUBLIC = "198.51.100.7"     # documentation range: is_global is False, so tests patch it
NAME = "probe.scan.example"


class FakeResolver:
    def __init__(self, ptr=None, forward=None, raises=False):
        self.ptr_map = ptr or {}
        self.fwd_map = forward or {}
        self.raises = raises
        self.calls = []

    def ptr(self, address):
        self.calls.append(("ptr", address))
        if self.raises:
            raise OSError("boom")
        return self.ptr_map.get(address)

    def forward(self, name):
        self.calls.append(("fwd", name))
        return self.fwd_map.get(name, [])


def _public(monkeypatch):
    # Documentation addresses are not global; treat them as public for these tests.
    import agents.rdns as rdns
    real = rdns.lookup_address
    monkeypatch.setattr(rdns, "lookup_address",
                        lambda v: v if v.startswith(("198.51.100.", "2001:db8:")) else real(v))


def _lookup(tmp_path, resolver, **kw):
    return PtrLookup(tmp_path / CACHE_FILE, resolver, **kw)


def test_a_confirmed_name_is_returned(tmp_path, monkeypatch):
    _public(monkeypatch)
    r = FakeResolver({PUBLIC: NAME + "."}, {NAME: ["192.0.2.1", PUBLIC]})
    assert _lookup(tmp_path, r).lookup(PUBLIC) == NAME


def test_an_unconfirmed_name_is_discarded(tmp_path, monkeypatch):
    _public(monkeypatch)
    r = FakeResolver({PUBLIC: NAME}, {NAME: ["192.0.2.1"]})
    assert _lookup(tmp_path, r).lookup(PUBLIC) is None


def test_a_failing_resolver_is_an_empty_answer(tmp_path, monkeypatch):
    _public(monkeypatch)
    assert _lookup(tmp_path, FakeResolver(raises=True)).lookup(PUBLIC) is None


def test_the_system_resolver_times_out(monkeypatch):
    import agents.rdns as rdns
    monkeypatch.setattr(rdns.socket, "gethostbyaddr", lambda a: time.sleep(5))
    started = time.monotonic()
    assert SystemResolver(timeout=0.2).ptr(PUBLIC) is None
    assert time.monotonic() - started < 2


def test_lookups_per_run_are_capped(tmp_path, monkeypatch):
    _public(monkeypatch)
    r = FakeResolver()
    lk = _lookup(tmp_path, r, max_lookups=2)
    for i in range(5):
        lk.lookup(f"198.51.100.{i + 10}")
    assert len([c for c in r.calls if c[0] == "ptr"]) == 2


def test_a_cache_hit_asks_nothing_and_survives_a_save(tmp_path, monkeypatch):
    _public(monkeypatch)
    r = FakeResolver({PUBLIC: NAME}, {NAME: [PUBLIC]})
    lk = _lookup(tmp_path, r)
    assert lk.lookup(PUBLIC) == NAME
    lk.save()
    r2 = FakeResolver()
    again = _lookup(tmp_path, r2)
    assert again.lookup(PUBLIC) == NAME and r2.calls == []


def test_negative_answers_are_cached_and_expire(tmp_path, monkeypatch):
    _public(monkeypatch)
    now = [1000.0]
    r = FakeResolver()
    lk = _lookup(tmp_path, r, ttl_seconds=60, clock=lambda: now[0])
    lk.lookup(PUBLIC)
    lk.lookup(PUBLIC)
    assert len(r.calls) == 1
    now[0] += 61
    lk.lookup(PUBLIC)
    assert len(r.calls) == 2


def test_the_cache_is_capped(tmp_path, monkeypatch):
    _public(monkeypatch)
    lk = _lookup(tmp_path, FakeResolver(), max_entries=3)
    for i in range(6):
        lk.lookup(f"198.51.100.{i + 10}")
    lk.save()
    raw = json.loads((tmp_path / CACHE_FILE).read_text())
    assert len(raw["entries"]) <= 3


def test_a_bad_cache_file_means_an_empty_cache(tmp_path, monkeypatch, caplog):
    _public(monkeypatch)
    for body in ("{not json", json.dumps([1, 2]), json.dumps({"version": 9, "entries": {}}),
                 json.dumps({"version": 1, "entries": {PUBLIC: ["bad name", 9e12],
                                                       "10.0.0.1": [NAME, 9e12]}})):
        (tmp_path / CACHE_FILE).write_text(body)
        r = FakeResolver()
        lk = _lookup(tmp_path, r)
        assert lk.cache == {}
        lk.lookup(PUBLIC)
        assert r.calls  # asked again rather than trusting the file
    assert "not used" in caplog.text


def test_private_and_reserved_addresses_are_never_looked_up(tmp_path):
    r = FakeResolver()
    lk = _lookup(tmp_path, r)
    for addr in ("10.0.0.1", "127.0.0.1", "169.254.1.1", "192.168.1.1", "::1", "fe80::1",
                 "224.0.0.1", "0.0.0.0", "2001:db8::/64", "not an address", ""):
        assert lk.lookup(addr) is None
    assert r.calls == []
    assert lookup_address("8.8.8.8") == "8.8.8.8"


def test_hostile_names_are_refused(tmp_path, monkeypatch):
    _public(monkeypatch)
    for bad in ("a" * 300 + ".example", "a\x00b.example", "a\nb.example", "bücher.example",
                "x", "a..example", ""):
        r = FakeResolver({PUBLIC: bad}, {bad: [PUBLIC]})
        assert _lookup(tmp_path, r).lookup(PUBLIC) is None


def test_from_config_is_off_by_default_and_bounds_its_numbers(tmp_path):
    cp = ConfigParser()
    assert from_config(cp, tmp_path) is None
    cp.read_string("[rdns]\nenabled = true\nmax_lookups_per_run = 999999\n"
                   "timeout_seconds = abc\ncache_entries = 0\n")
    lk = from_config(cp, tmp_path)
    assert lk is not None and lk.max_lookups == 10_000 and lk.max_entries == 1
    assert lk.resolver.timeout == 3.0 and lk.cache_path == tmp_path / CACHE_FILE
