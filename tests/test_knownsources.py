"""``agents.knownsources``: parsing, bounds, matching and error messages of
``[known_sources]``."""

from __future__ import annotations

import configparser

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
