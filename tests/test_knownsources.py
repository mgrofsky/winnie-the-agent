"""``agents.knownsources``: parsing, bounds, matching and error messages of
``[known_sources]``."""

from __future__ import annotations

import configparser
import ipaddress

import pytest

from agents import knownsources
from agents.knownsources import ConfigError, from_config, from_entries


def _cp(text: str) -> configparser.ConfigParser:
    cp = configparser.ConfigParser()
    cp.read_string(text)
    return cp


def _known(**entries):
    return from_entries(entries.items())


def test_without_the_section_nothing_is_known():
    known = from_config(configparser.ConfigParser())
    assert not known
    assert known.entry_for("192.0.2.10") is None
    assert from_config(None) is knownsources.NONE
    assert not from_config(_cp("[known_sources]\n"))


def test_reads_named_entries_in_file_order():
    known = from_config(_cp("[known_sources]\nscanner = 192.0.2.10, 198.51.100.0/28\n"
                            "monitor = 2001:db8:5::/48\n"))
    assert known.names() == ["scanner", "monitor"]
    assert known.summary() == [{"name": "scanner", "networks": 2},
                               {"name": "monitor", "networks": 1}]


def test_ipv4_addresses_and_ranges():
    known = _known(scanner="192.0.2.10, 198.51.100.0/28")
    assert known.entry_for("192.0.2.10") == "scanner"
    assert known.entry_for("192.0.2.11") is None
    assert known.entry_for("198.51.100.15") == "scanner"
    assert known.entry_for("198.51.100.16") is None


def test_ipv6_addresses_ranges_and_zones():
    known = _known(monitor="2001:db8:5::/48, 2001:db8::1")
    assert known.entry_for("2001:db8:5:1::9") == "monitor"
    assert known.entry_for("2001:db8::1") == "monitor"
    assert known.entry_for("2001:db8::1%eth0") == "monitor"
    assert known.entry_for("[2001:db8::1]") == "monitor"
    assert known.entry_for("2001:db8:6::1") is None


def test_mapped_ipv4_matches_its_ipv4_entry_both_ways():
    known = _known(scanner="192.0.2.10")
    assert known.entry_for("::ffff:192.0.2.10") == "scanner"
    mapped = _known(scanner="::ffff:192.0.2.0/120")
    assert mapped.entry_for("192.0.2.77") == "scanner"
    assert mapped.entry_for("::ffff:192.0.2.77") == "scanner"


def test_a_network_matches_when_an_entry_holds_all_of_it():
    known = _known(lab="2001:db8:5::/48")
    assert known.entry_for("2001:db8:5:1::/64") == "lab"
    assert known.entry_for("2001:db8::/32") is None
    assert known.entry_for("192.0.2.0/24") is None


def test_an_action_target_matches_when_it_shares_any_address_with_an_entry():
    known = _known(probe="2001:db8:1:2::9", office="192.0.2.0/28")
    # A /64 that holds a known /128 is a known target, though no entry holds all of it.
    assert known.entry_for("2001:db8:1:2::/64") is None
    assert known.entry_overlapping("2001:db8:1:2::/64") == "probe"
    assert known.entry_overlapping("192.0.2.0/24") == "office"
    assert known.entry_overlapping("192.0.2.5") == "office"
    assert known.entry_overlapping("2001:db8:1:3::/64") is None
    for value in ("", "x/64", "192.0.2.0/99", None, 7, "1" * 400 + "/8"):
        assert known.entry_overlapping(value) is None


def test_first_entry_wins():
    known = _known(a="192.0.2.0/24", b="192.0.2.10")
    assert known.entry_for("192.0.2.10") == "a"


@pytest.mark.parametrize("value", [None, "", "-", "not an address", "192.0.2.300",
                                   "x" * 500, 12, "192.0.2.10/33"])
def test_anything_else_matches_nothing(value):
    assert _known(scanner="192.0.2.0/24").entry_for(value) is None


def test_mixed_versions_never_raise():
    known = _known(v4="192.0.2.0/24", v6="2001:db8::/32")
    assert known.entry_for("2001:db8::/64") == "v6"
    assert known.entry_for("192.0.2.0/25") == "v4"


@pytest.mark.parametrize("value,wanted", [
    ("10.0.0.0/7", "wider than /8"),
    ("0.0.0.0/0", "wider than /8"),
    ("2000::/15", "wider than /16"),
    ("::/0", "wider than /16"),
    ("::ffff:0:0/96", "wider than /8"),
])
def test_too_wide_ranges_are_refused(value, wanted):
    with pytest.raises(ConfigError) as exc:
        from_config(_cp(f"[known_sources]\nscanner = {value}\n"))
    assert wanted in str(exc.value)
    assert "[known_sources] scanner" in str(exc.value)


def test_widest_accepted_ranges():
    known = _known(a="10.0.0.0/8", b="2001::/16")
    assert known.entry_for("10.200.0.1") == "a"
    assert known.entry_for("2001:ffff::1") == "b"


@pytest.mark.parametrize("value,wanted", [
    ("192.0.2.1/24", "host bits"),
    ("203.0.113.999", "not an IPv4 or IPv6"),
    ("example.test", "not an IPv4 or IPv6"),
    ("192.0.2.10,", "empty item"),
    ("192.0.2.10,, 192.0.2.11", "empty item"),
    ("192.0.2.10 198.51.100.1", "not an IPv4 or IPv6"),
])
def test_malformed_values_name_the_key_never_the_value(value, wanted):
    with pytest.raises(ConfigError) as exc:
        from_config(_cp(f"[known_sources]\nscanner = {value}\n"))
    message = str(exc.value)
    assert wanted in message
    assert "scanner" in message
    for part in value.replace(",", " ").split():
        assert part not in message


@pytest.mark.parametrize("value", [
    "2001:db8::1%eth0",
    "2001:db8::1%eth0/128",
    "2001:db8::1%\U0001F600/128",          # a zone id outside the Basic Multilingual Plane
    "2001:db8::1%\x07/128",                # a zone id holding a control character
    "192.0.2.10, 2001:db8::1%0",
])
def test_an_ipv6_zone_id_is_refused_in_config_and_console(value):
    with pytest.raises(ConfigError) as exc:
        from_config(_cp(f"[known_sources]\nscanner = {value}\n"))
    message = str(exc.value)
    assert "[known_sources] scanner" in message and "zone id" in message
    for part in ("2001:db8", "eth0", "\U0001F600", "\x07"):
        assert part not in message
    with pytest.raises(ConfigError) as exc:
        knownsources.console_entry("scanner", knownsources.split_items(value))
    assert "zone id" in str(exc.value)
    for part in ("2001:db8", "eth0", "\U0001F600", "\x07"):
        assert part not in str(exc.value)


def test_the_same_address_without_a_zone_id_is_taken():
    assert from_config(_cp("[known_sources]\nscanner = 2001:db8::1/128\n")).names() == ["scanner"]
    assert knownsources.console_entry("scanner", ["2001:db8::1"])[0] == "scanner"


@pytest.mark.parametrize("key", ["-scanner", "a" * 33, "scan.ner", "scan ner",
                                 "192.0.2.10", "_x"])
def test_bad_names_are_refused_without_echo(key):
    with pytest.raises(ConfigError) as exc:
        from_entries([(key, "192.0.2.10")])
    assert key not in str(exc.value)
    assert "short id" in str(exc.value)


def test_names_are_lowercased_by_the_config_parser():
    known = from_config(_cp("[known_sources]\nScanner_1 = 192.0.2.10\n"))
    assert known.names() == ["scanner_1"]


def test_bounds():
    with pytest.raises(ConfigError, match="more than 64 entries"):
        from_entries([(f"e{i}", "192.0.2.10") for i in range(65)])
    many = ", ".join(f"192.0.2.{i}" for i in range(1, 255)) + ", " + \
        ", ".join(f"198.51.100.{i}" for i in range(1, 10))
    with pytest.raises(ConfigError, match="more than 256 addresses"):
        from_entries([("big", many)])
    with pytest.raises(ConfigError, match="longer than 8192"):
        from_entries([("big", "192.0.2.10, " * 1000)])
    with pytest.raises(ConfigError, match="longer than 64"):
        from_entries([("big", "1" * 70)])
    with pytest.raises(ConfigError, match="not text"):
        from_entries([("big", 7)])


def test_duplicates_in_one_entry_are_kept_once():
    known = _known(scanner="192.0.2.10, 192.0.2.10, ::ffff:192.0.2.10")
    assert known.summary() == [{"name": "scanner", "networks": 1}]


def test_default_section_keys_are_not_entries():
    cp = _cp("[DEFAULT]\nshared = yes\n[known_sources]\nscanner = 192.0.2.10\n")
    assert from_config(cp).names() == ["scanner"]


def test_a_default_key_given_its_own_value_is_an_entry():
    cp = _cp("[DEFAULT]\nscanner = 192.0.2.1\n[known_sources]\nscanner = 192.0.2.10\n")
    known = from_config(cp)
    assert known.entry_for("192.0.2.10") == "scanner"


def test_load_keeps_a_trap_running_on_a_bad_section():
    known, error = knownsources.load(_cp("[known_sources]\nscanner = nope\n"))
    assert not known and "[known_sources] scanner" in error and "nope" not in error
    known, error = knownsources.load(_cp("[known_sources]\nscanner = 192.0.2.10\n"))
    assert known.holds("192.0.2.10") and error is None


def test_lookups_are_cached_and_bounded():
    known = _known(scanner="192.0.2.0/24")
    for i in range(knownsources._CACHE_MAX + 10):
        known.entry_for(f"203.0.113.{i % 256}")
    assert len(known._cache) <= knownsources._CACHE_MAX
    assert known.entry_for("192.0.2.4") == "scanner"


def test_the_cache_drops_the_least_recently_used_one_at_a_time():
    known = _known(scanner="192.0.2.0/24")
    known.entry_for("192.0.2.1")
    for i in range(knownsources._CACHE_MAX - 1):
        known.entry_for(f"2001:db8::{i:x}")
    known.entry_for("192.0.2.1")                         # used again: now the newest
    known.entry_for("198.51.100.1")                      # one past the cap
    assert len(known._cache) == knownsources._CACHE_MAX
    assert "192.0.2.1" in known._cache and "2001:db8::0" not in known._cache
    assert "2001:db8::1" in known._cache


def test_lookups_from_many_threads_never_raise():
    import threading

    known = _known(scanner="192.0.2.0/24", probe="2001:db8:5::/48")
    errors, wrong = [], []

    def work(seed):
        try:
            for i in range(3000):
                last = (seed * 3000 + i) % 250
                if known.entry_for(f"192.0.2.{last}") != "scanner":
                    wrong.append(last)
                if known.entry_for(f"203.0.{seed}.{i % 256}") is not None:
                    wrong.append(i)
                if known.entry_for(f"2001:db8:5::{i:x}") != "probe":
                    wrong.append(i)
        except Exception as exc:  # noqa: BLE001 - the test collects it
            errors.append(exc)

    threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == [] and wrong == []
    assert len(known._cache) <= knownsources._CACHE_MAX


class _Counting(dict):
    probes = 0

    def get(self, key, default=None):
        _Counting.probes += 1
        return super().get(key, default)


def _max_config() -> knownsources.KnownSources:
    """64 entries of 256 networks each, at every IPv4 and IPv6 prefix length allowed."""
    entries = []
    for e in range(knownsources.MAX_ENTRIES):
        nets = []
        for n in range(knownsources.MAX_NETWORKS):
            if n % 2:
                plen = 16 + (e * 7 + n) % 113
                base = (0x2001_0db8 << 96) | (e << 80) | (n << 64)
                net = ipaddress.ip_network((base, 128), strict=False).supernet(
                    new_prefix=plen)
            else:
                plen = 8 + (e + n) % 25
                net = ipaddress.ip_network(((10 << 24) | (e << 16) | (n << 8), 32)).supernet(
                    new_prefix=plen)
            nets.append(str(net))
        entries.append((f"e{e}", ", ".join(dict.fromkeys(nets))))
    return from_entries(entries)


def test_the_table_answers_as_a_plain_scan_does():
    import random

    known = _max_config()
    rng = random.Random(5)

    def scan(text):
        if "/" in text:
            q = ipaddress.ip_network(text, strict=False)
            hits = [name for name, nets in known.entries
                    if any(q.version == n.version and q.subnet_of(n) for n in nets)]
        else:
            ip = ipaddress.ip_address(text)
            ip = getattr(ip, "ipv4_mapped", None) or ip
            hits = [name for name, nets in known.entries if any(ip in n for n in nets)]
        return hits[0] if hits else None

    probes = []
    for _ in range(3000):
        if rng.random() < 0.5:
            probes.append(str(ipaddress.IPv4Address((10 << 24) | rng.getrandbits(24))))
        else:
            v6 = (0x2001_0db8 << 96) | (rng.getrandbits(6) << 80) | (rng.getrandbits(8) << 64) \
                | rng.getrandbits(64)
            probes.append(str(ipaddress.IPv6Address(v6)))
            probes.append(str(ipaddress.ip_network((v6, 64), strict=False)))
    probes += ["203.0.113.9", "::ffff:10.1.2.3", "2001:db9::1", "192.0.2.0/24"]
    assert any(scan(p) for p in probes) and any(scan(p) is None for p in probes)
    for p in probes:
        assert known.entry_for(p) == scan(p), p


def test_a_lookup_at_the_largest_configuration_probes_once_per_prefix_length():
    known = _max_config()
    assert sum(len(nets) for _, nets in known.entries) > 10_000
    tables = known._table
    for version in (4, 6):
        object.__setattr__(known, "_table", {**known._table, version: tuple(
            (plen, mask, _Counting(table)) for plen, mask, table in tables[version])})
    for version, address, limit in ((4, "203.0.113.9", 25), (6, "2001:db8:ffff::1", 113)):
        _Counting.probes = 0
        known._cache.clear()
        known.entry_for(address)
        assert 0 < _Counting.probes <= min(limit, len(tables[version]))
    # Many distinct misses stay cheap: well under a millisecond each on any machine.
    import time

    started = time.perf_counter()
    for i in range(20_000):
        known.entry_for(f"2001:db8:ffff::{i:x}")
    assert time.perf_counter() - started < 5.0
