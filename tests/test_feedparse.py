"""Feed body parsing: formats, kinds, import rules and hostile input (agents/feedparse.py)."""

import hashlib
import ipaddress
import json

import pytest

from agents.addresses import public_for_tests
from agents.feedparse import FeedParseError, normalize_address, parse_feed

DOC = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
CAPS = {"max_entries": 1000, "max_line_bytes": 512}


@pytest.fixture(autouse=True)
def documentation_is_public():
    with public_for_tests(*DOC):
        yield


def net(text):
    return ipaddress.ip_network(text)


def sha(n):
    return hashlib.sha256(b"synthetic-%d" % n).hexdigest()


def lines(body, kind="address", **kw):
    return parse_feed(body, fmt="lines", kind=kind, **{**CAPS, **kw})


# ---- lines ----------------------------------------------------------------------------------

def test_lines_comments_blank_lines_and_inline_comments():
    body = (b"# header comment\n"
            b"; another\n"
            b"\n"
            b"   192.0.2.1   \n"
            b"198.51.100.0/24 ; SBL0001\n"
            b"203.0.113.7 # seen twice\n"
            b"203.0.113.8\tsecond column ignored\n")
    r = lines(body)
    assert r.entries == (net("192.0.2.1/32"), net("198.51.100.0/24"), net("203.0.113.7/32"),
                         net("203.0.113.8/32"))
    assert r.dropped == 0


def test_bom_and_crlf_are_handled():
    r = lines(b"\xef\xbb\xbf192.0.2.1\r\n192.0.2.2\r\n")
    assert r.entries == (net("192.0.2.1/32"), net("192.0.2.2/32"))


@pytest.mark.parametrize("body", [
    b"", b"\n", b"a", b"a\n", b"a\nb", b"\n\na\n\n", b"a\r\nb\r\n", b"\xef\xbb\xbfa\nb",
    b"\xef\xbb\xbf", b"\xef\xbb\xbf\n", b"a\rb\n", b"\xef\xbb\xbf\xef\xbb\xbfa\n",
])
def test_lines_are_read_as_a_split_on_newline_gives_them(body):
    from agents.feedparse import _BOM, _raw_lines

    expected = (body[len(_BOM):] if body.startswith(_BOM) else body).split(b"\n")
    assert list(_raw_lines(body)) == expected


def test_compact_keeps_the_same_hashes_as_raw_bytes():
    body = ("# list\n" + "\n".join([sha(1), sha(2).upper(), sha(1), "nothex", sha(3) + " x"])
            + "\n").encode()
    text = lines(body, kind="hash")
    raw = lines(body, kind="hash", compact=True)
    assert text.entries == (sha(1), sha(2), sha(3))
    assert sorted(raw.entries) == sorted(bytes.fromhex(h) for h in text.entries)
    assert all(isinstance(e, bytes) and len(e) == 32 for e in raw.entries)
    assert (raw.dropped, raw.reasons, raw.kind) == (text.dropped, text.reasons, "hash") == \
        (1, ("not a valid hash: 'nothex'",), "hash")
    for fmt, extra, data in (
            ("csv", {"column": 1}, b"a," + sha(5).encode() + b"\nb," + sha(6).encode() + b"\n"),
            ("json", {"value_path": "h"}, json.dumps([{"h": sha(5)}, {"h": sha(6)}]).encode()),
            ("jsonl", {"value_path": "h"}, b'{"h": "%s"}\n{"h": "%s"}\n'
             % (sha(5).encode(), sha(6).encode()))):
        r = parse_feed(data, fmt=fmt, kind="hash", compact=True, **extra, **CAPS)
        assert sorted(r.entries) == sorted(bytes.fromhex(sha(n)) for n in (5, 6))
    # Other kinds are unchanged by the flag.
    assert lines(b"192.0.2.1\n", compact=True).entries == (net("192.0.2.1/32"),)
    assert lines(b"bad.example\n", kind="domain", compact=True).entries == ("bad.example",)


def test_compact_keeps_the_caps_and_the_empty_rules():
    body = "".join(sha(n) + "\n" for n in range(11)).encode()
    with pytest.raises(FeedParseError, match="over 10 entries"):
        parse_feed(body, fmt="lines", kind="hash", compact=True, max_entries=10,
                   max_line_bytes=100)
    # Duplicates do not count toward the cap.
    dup = (sha(1) + "\n") * 50
    assert len(parse_feed(dup.encode(), fmt="lines", kind="hash", compact=True,
                          max_entries=1, max_line_bytes=100).entries) == 1
    with pytest.raises(FeedParseError, match="no usable entries"):
        lines(b"nothex\n", kind="hash", compact=True)
    with pytest.raises(FeedParseError, match="no usable entries"):
        lines(b"# nothing\n", kind="hash", compact=True)
    assert lines(b"# nothing\n", kind="hash", compact=True, allow_empty=True).entries == ()


def test_url_keeps_hash_and_semicolon_without_whitespace():
    r = lines(b"http://bad.example/a;b#frag # comment\n", kind="url")
    assert r.entries == ("http://bad.example/a;b#frag",)


def test_long_line_is_dropped_not_truncated():
    long = b"192.0.2.9" + b"0" * 600
    r = lines(b"192.0.2.1\n" + long + b"\n192.0.2.2\n")
    assert r.entries == (net("192.0.2.1/32"), net("192.0.2.2/32"))
    assert r.dropped == 1 and "over 512 bytes" in r.reasons[0]


def test_undecodable_line_is_dropped_others_kept():
    r = lines(b"192.0.2.1\n\xff\xfe\x80bad\n192.0.2.2\n")
    assert len(r.entries) == 2 and r.dropped == 1
    assert "not UTF-8" in r.reasons[0]


def test_utf16_body_fails_as_a_whole():
    with pytest.raises(FeedParseError):
        lines("192.0.2.1\n192.0.2.2\n".encode("utf-16"))


def test_vertical_tab_and_unicode_separators_do_not_split_lines():
    # One line; its first word is the value, so 192.0.2.2 is never read as an entry.
    r = lines("192.0.2.1\x0b192.0.2.2 x\n192.0.2.3\n".encode())
    assert r.entries == (net("192.0.2.1/32"), net("192.0.2.3/32"))
    assert r.dropped == 0


def test_over_max_entries_fails_whole_parse():
    body = b"".join(b"192.0.2.%d\n" % i for i in range(1, 12))
    with pytest.raises(FeedParseError, match="over 10 entries"):
        parse_feed(body, fmt="lines", kind="address", max_entries=10, max_line_bytes=100)


def test_range_expansion_counts_toward_max_entries():
    with pytest.raises(FeedParseError, match="over 3 entries"):
        parse_feed(b"192.0.2.1-192.0.2.6\n", fmt="lines", kind="address", max_entries=3,
                   max_line_bytes=100)


def test_zero_accepted_entries_is_a_failed_parse():
    with pytest.raises(FeedParseError, match="no usable entries"):
        lines(b"# only comments\n10.0.0.1\n")
    with pytest.raises(FeedParseError):
        lines(b"")


def test_allow_empty_accepts_an_empty_or_comment_only_body():
    for body in (b"", b"# nothing listed today\n\n"):
        r = lines(body, allow_empty=True)
        assert r.entries == () and r.dropped == 0


def test_allow_empty_still_fails_when_lines_were_dropped():
    with pytest.raises(FeedParseError):
        lines(b"10.0.0.1\nnot-an-address\n", allow_empty=True)


def test_error_messages_quote_only_a_bounded_slice():
    secret_tail = "Z" * 5000
    r = lines(("x" * 100 + secret_tail + "\n192.0.2.1\n").encode(), max_line_bytes=10_000)
    assert all(len(reason) < 120 for reason in r.reasons)
    with pytest.raises(FeedParseError) as exc:
        parse_feed(b"", fmt="nope" * 500, kind="address", **CAPS)
    assert len(str(exc.value)) < 120


def test_bad_options_are_typed_errors():
    for kw in ({"fmt": "xml"}, {"kind": "email"}, {"max_entries": 0}, {"max_line_bytes": -1}):
        args = {"fmt": "lines", "kind": "address", **CAPS, **kw}
        with pytest.raises(FeedParseError):
            parse_feed(b"192.0.2.1\n", **args)
    with pytest.raises(FeedParseError):
        parse_feed("192.0.2.1", fmt="lines", kind="address", **CAPS)  # str, not bytes


def test_reasons_are_capped():
    r = lines(b"".join(b"junk%d\n" % i for i in range(50)) + b"192.0.2.1\n")
    assert r.dropped == 50 and len(r.reasons) == 5


# ---- address rules --------------------------------------------------------------------------

@pytest.mark.parametrize("value", [
    "10.0.0.1", "127.0.0.1", "100.64.0.1", "169.254.1.1", "172.16.5.4", "192.168.1.1",
    "224.0.0.1", "240.0.0.1", "0.0.0.0", "255.255.255.255", "::1", "::", "fe80::1",
    "fc00::1", "ff02::1", "10.0.0.0/8", "fe80::/10", "::ffff:10.0.0.1",
])
def test_non_public_addresses_are_dropped(value):
    nets, reason = normalize_address(value)
    assert nets == [] and reason


def test_network_straddling_a_special_block_is_dropped():
    # A /8 whose two ends are public but which holds the shared (CGNAT) block. Built from
    # integers so the repository holds no routable address literal.
    straddling = str(ipaddress.IPv4Network((100 << 24, 8)))
    nets, reason = normalize_address(straddling)
    assert nets == [] and reason == "not a public address"


def test_documentation_ranges_are_public_only_under_the_test_override():
    assert normalize_address("192.0.2.0/24")[0] == [net("192.0.2.0/24")]
    from agents import addresses
    saved = addresses._TEST_PUBLIC
    addresses._TEST_PUBLIC = ()
    try:
        for value in ("192.0.2.0/24", "198.51.100.7", "2001:db8::/48"):
            assert normalize_address(value) == ([], "not a public address")
    finally:
        addresses._TEST_PUBLIC = saved


def test_over_wide_networks_are_refused():
    assert normalize_address("192.0.0.0/7")[1] == "IPv4 network wider than /8"
    assert normalize_address("2001:db8::/18")[1] == "IPv6 network wider than /19"
    assert normalize_address("2001:db8::/32")[0] == [net("2001:db8::/32")]
    with public_for_tests("3fff::/20"):
        # A /29, the width of a regional registry allocation.
        assert normalize_address("3fff:100::/29")[0] == [net("3fff:100::/29")]
    with public_for_tests("4000::/16"):
        assert normalize_address("4000::/19")[0] == [net("4000::/19")]
        assert normalize_address("4000::1-4000:1fff::1")[0]
        assert normalize_address("4000::1-4000:2000::1")[1] == "IPv6 network wider than /19"


def test_ipv6_is_widened_to_slash_64_and_mapped_becomes_ipv4():
    assert normalize_address("2001:db8:1:2:3:4:5:6")[0] == [net("2001:db8:1:2::/64")]
    assert normalize_address("2001:db8:1:2:3::/80")[0] == [net("2001:db8:1:2::/64")]
    assert normalize_address("2001:db8:1::/48")[0] == [net("2001:db8:1::/48")]
    assert normalize_address("::ffff:192.0.2.5")[0] == [net("192.0.2.5/32")]
    assert normalize_address("::ffff:192.0.2.0/120")[0] == [net("192.0.2.0/24")]


def test_cidr_with_host_bits_is_normalized():
    assert normalize_address("192.0.2.77/24")[0] == [net("192.0.2.0/24")]


def test_ranges_are_summarized():
    nets, _ = normalize_address("192.0.2.0-192.0.2.255")
    assert nets == [net("192.0.2.0/24")]
    nets, _ = normalize_address("198.51.100.10 - 198.51.100.13")
    assert nets == [net("198.51.100.10/31"), net("198.51.100.12/31")]
    nets, _ = normalize_address("2001:db8::-2001:db8:0:1:ffff:ffff:ffff:ffff")
    assert nets == [net("2001:db8::/63")]


@pytest.mark.parametrize("value", [
    "192.0.2.9-192.0.2.1",            # backwards
    "192.0.2.1-2001:db8::1",          # mixed families
    "192.0.2.1-",                     # half
])
def test_bad_ranges_drop_whole(value):
    assert normalize_address(value)[0] == []


def test_range_running_into_a_private_block_drops_whole():
    # From just below 10.0.0.0 into it; built from integers so no routable literal is held.
    lo = str(ipaddress.IPv4Address((10 << 24) - 6))
    hi = str(ipaddress.IPv4Address((10 << 24) + 5))
    assert normalize_address(lo + "-" + hi) == ([], "not a public address")


def test_over_wide_range_is_refused():
    lo = str(ipaddress.IPv4Address(0xC0000000))
    hi = str(ipaddress.IPv4Address(0xC1FFFFFF))
    assert "wider than /8" in normalize_address(lo + "-" + hi)[1]


@pytest.mark.parametrize("value", ["192.0.2", "192.0.2.256", "2001:db8::g", "x" * 500,
                                   "192.0.2.1/33", "", "192.0.2.1%eth0/24"])
def test_malformed_addresses_are_dropped(value):
    assert normalize_address(value)[0] == []


def test_ranges_through_parse_feed_including_spaced_form():
    r = lines(b"192.0.2.0 - 192.0.2.255\n198.51.100.10-198.51.100.11 ; note\n")
    assert r.entries == (net("192.0.2.0/24"), net("198.51.100.10/31"))
    assert r.dropped == 0


def test_ipv6_range_widening_to_one_slash_64_gives_one_entry():
    r = parse_feed(b"2001:db8::1-2001:db8::4\n", fmt="lines", kind="address", max_entries=1,
                   max_line_bytes=100)
    assert r.entries == (net("2001:db8::/64"),)
    assert normalize_address("2001:db8::1-2001:db8::4")[0] == [net("2001:db8::/64")]


def test_dedupe_keeps_first_order():
    r = lines(b"192.0.2.1\n192.0.2.1/32\n192.0.2.1-192.0.2.1\n::ffff:192.0.2.1\n"
              b"192.0.2.0-192.0.2.1\n")
    assert r.entries == (net("192.0.2.1/32"), net("192.0.2.0/31"))
    assert r.dropped == 0


# ---- other kinds ----------------------------------------------------------------------------

def test_hashes_are_sha256_only_and_lowercased():
    good = sha(1)
    body = "\n".join([good.upper(), good, "d41d8cd98f00b204e9800998ecf8427e", good[:63],
                      good + "0", "g" * 64]).encode()
    r = lines(body, kind="hash")
    assert r.entries == (good,) and r.dropped == 4


def test_domains_are_normalized_and_checked():
    body = "\n".join(["Bad.Example.", "bad.example", "x", "-bad.example", "a..example",
                      "a" * 64 + ".example", ("a" * 60 + ".") * 5 + "example", "1.2",
                      "éx.example", "xn--x-9fa.example", "under_score.example"]).encode()
    r = lines(body, kind="domain")
    assert r.entries == ("bad.example", "xn--x-9fa.example", "under_score.example")


def test_urls_are_http_or_https_and_bounded():
    body = "\n".join(["HTTP://bad.example/x", "https://bad.example/p?q=1", "ftp://bad.example/",
                      "javascript:alert(1)", "http:///nohost", "http://bad.example/" + "a" * 3000,
                      "http://bad.example/\x7f"]).encode()
    r = lines(body, kind="url", max_line_bytes=4000)
    assert r.entries == ("http://bad.example/x", "https://bad.example/p?q=1")
    assert r.dropped == 5


# ---- csv ------------------------------------------------------------------------------------

def csv_parse(body, **kw):
    return parse_feed(body, fmt="csv", kind=kw.pop("kind", "address"), **{**CAPS, **kw})


def test_csv_named_column_with_header_and_quotes():
    body = (b"# comment line\n"
            b"first_seen,dst_ip,note\n"
            b'2026-01-01,192.0.2.1,"quoted, with comma"\n'
            b'2026-01-02,"198.51.100.4",plain\n')
    r = csv_parse(body, column="dst_ip", has_header=True)
    assert r.entries == (net("192.0.2.1/32"), net("198.51.100.4/32"))


def test_csv_numbered_column_counts_from_zero():
    r = csv_parse(b"a,192.0.2.1\nb,192.0.2.2\n", column=1)
    assert r.entries == (net("192.0.2.1/32"), net("192.0.2.2/32"))


def test_csv_unbalanced_quote_affects_only_its_line():
    body = b'x,"192.0.2.1\ny,192.0.2.2\nz,192.0.2.3\n'
    r = csv_parse(body, column=1)
    assert r.entries == (net("192.0.2.2/32"), net("192.0.2.3/32"))
    assert r.dropped == 1


def test_csv_huge_field_is_dropped():
    huge = b'a,"' + b"9" * 200_000 + b'"\n'
    r = csv_parse(huge + b"b,192.0.2.2\n", column=1, max_line_bytes=500_000)
    assert r.entries == (net("192.0.2.2/32"),) and r.dropped == 1


def test_csv_missing_column_rows_are_dropped():
    r = csv_parse(b"192.0.2.1\nb,192.0.2.2\n", column=1)
    assert r.entries == (net("192.0.2.2/32"),) and r.dropped == 1


def test_csv_header_without_the_named_column_fails():
    with pytest.raises(FeedParseError, match="no column"):
        csv_parse(b"a,b\n1,2\n", column="dst_ip", has_header=True)


def test_csv_named_column_needs_header_and_column_is_bounded():
    with pytest.raises(FeedParseError):
        csv_parse(b"a,b\n", column="b")
    with pytest.raises(FeedParseError):
        csv_parse(b"a,b\n", column=-1)
    with pytest.raises(FeedParseError):
        csv_parse(b"a,b\n", column=None)
    with pytest.raises(FeedParseError):
        csv_parse(b"a,b\n", column=True)


# ---- json -----------------------------------------------------------------------------------

def json_parse(doc, **kw):
    body = doc if isinstance(doc, bytes) else json.dumps(doc).encode()
    return parse_feed(body, fmt="json", kind=kw.pop("kind", "address"), **{**CAPS, **kw})


def test_json_list_and_value_paths():
    doc = {"data": {"items": [{"ip": {"addr": "192.0.2.1"}}, {"ip": {"addr": "192.0.2.2"}}]}}
    r = json_parse(doc, list_path="data.items", value_path="ip.addr")
    assert r.entries == (net("192.0.2.1/32"), net("192.0.2.2/32"))


def test_json_top_level_list_of_strings():
    r = json_parse([sha(1), sha(2)], kind="hash")
    assert r.entries == (sha(1), sha(2))


def test_json_wrong_types_are_dropped():
    doc = [{"v": "192.0.2.1"}, {"v": 5}, {"v": None}, {"v": True}, {"v": ["192.0.2.2"]},
           {"v": {"x": 1}}, "192.0.2.3", 7, {}]
    r = json_parse(doc, value_path="v")
    assert r.entries == (net("192.0.2.1/32"),) and r.dropped == 8


def test_json_list_path_must_name_a_list():
    with pytest.raises(FeedParseError, match="does not name a list"):
        json_parse({"data": {"items": "x"}}, list_path="data.items")
    with pytest.raises(FeedParseError, match="does not name a list"):
        json_parse({"data": 1}, list_path="data.missing")


def test_json_deep_nesting_fails_cleanly():
    deep = b"[" * 100_000 + b"]" * 100_000
    with pytest.raises(FeedParseError, match="deeper than"):
        json_parse(deep)
    # Brackets inside strings do not count.
    r = json_parse(json.dumps([{"v": "192.0.2.1", "note": "[" * 1000}]).encode(), value_path="v")
    assert len(r.entries) == 1


@pytest.mark.parametrize("body", [
    b'["' + b'\\"' * 200_000,                     # a string that never closes
    b'["' + b'\\"' * 200_000 + b"\\",             # ... ending on a lone backslash
    b'"' * 200_000,                               # quotes only
    b'["' + b"a" * 200_000 + b'", "' * 50_000,    # many short strings, last one open
])
def test_json_depth_scan_is_linear_on_hostile_strings(body):
    import time

    for fmt in ("json", "jsonl"):
        start = time.perf_counter()
        with pytest.raises(FeedParseError):
            parse_feed(body, fmt=fmt, kind="hash", value_path="v", max_entries=10,
                       max_line_bytes=10_000_000)
        assert time.perf_counter() - start < 1.0, fmt


def test_json_huge_list_fails_before_iterating():
    with pytest.raises(FeedParseError, match="over 1000 items"):
        json_parse(["x"] * 5000)


@pytest.mark.parametrize("body", [b"{", b"\xff\xfe", b"nul\x00l", b'{"a": NaN', b""])
def test_json_malformed_bodies_fail(body):
    with pytest.raises(FeedParseError):
        json_parse(body)


def test_json_bad_paths_are_refused():
    for path in ("a..b", "a." * 20 + "a", "a b", 7):
        with pytest.raises(FeedParseError):
            json_parse([], list_path=path)


# ---- jsonl ----------------------------------------------------------------------------------

def jsonl(body, **kw):
    return parse_feed(body, fmt="jsonl", kind=kw.pop("kind", "address"),
                      value_path=kw.pop("value_path", "cidr"), **{**CAPS, **kw})


def test_jsonl_value_per_object():
    body = (b'{"cidr":"192.0.2.0/24","sblid":"SBL1"}\n'
            b'{"cidr":"198.51.100.0/24","sblid":"SBL2"}\n'
            b'\n'
            b'{"type":"metadata","timestamp":1}\n')
    r = jsonl(body)
    assert r.entries == (net("192.0.2.0/24"), net("198.51.100.0/24"))
    assert r.dropped == 0 and r.reasons == ()  # the metadata line is skipped


def test_jsonl_missing_field_is_skipped_but_wrong_values_are_dropped():
    body = (b'{"cidr":"192.0.2.0/24"}\n'
            b'{"type":"metadata"}\n'                 # no field: skipped
            b'{"other":{"cidr":"192.0.2.9"}}\n'      # field only deeper: skipped
            b'{"cidr":null}\n'                       # field present, not a string
            b'{"cidr":5}\n'
            b'{"cidr":"not-an-address"}\n'           # fails normalization
            b'["cidr"]\n')                           # not an object
    r = jsonl(body)
    assert r.entries == (net("192.0.2.0/24"),)
    assert r.dropped == 4


def test_jsonl_nested_path_partly_present_is_skipped():
    r = jsonl(b'{"a":{"b":"192.0.2.1"}}\n{"a":{"c":1}}\n{"a":"x"}\n', value_path="a.b")
    assert r.entries == (net("192.0.2.1/32"),) and r.dropped == 0


def test_jsonl_bad_lines_are_dropped_and_counted():
    body = (b'{"cidr":"192.0.2.0/24"}\n'
            b'{"cidr": \n'
            b'[1,2]\n'
            b'"192.0.2.9"\n'
            b'\xff\xfe\n'
            b'{"cidr":"10.0.0.0/8"}\n'
            + b"[" * 500 + b"\n"
            + b'{"cidr":"' + b"9" * 1000 + b'"}\n'
            b'{"cidr":"203.0.113.0/24"}\n')
    r = jsonl(body)
    assert r.entries == (net("192.0.2.0/24"), net("203.0.113.0/24"))
    assert r.dropped == 7


def test_jsonl_nested_value_path_and_required_path():
    r = jsonl(b'{"a":{"b":"192.0.2.1"}}\n', value_path="a.b")
    assert r.entries == (net("192.0.2.1/32"),)
    with pytest.raises(FeedParseError, match="value_path"):
        jsonl(b'{"cidr":"192.0.2.1"}\n', value_path="")


def test_jsonl_allow_empty():
    assert jsonl(b"\n\n", allow_empty=True).entries == ()
    r = jsonl(b'{"type":"metadata","timestamp":1}\n', allow_empty=True)
    assert r.entries == () and r.dropped == 0
    with pytest.raises(FeedParseError, match="no usable entries"):
        jsonl(b'{"type":"metadata","timestamp":1}\n')            # allow_empty off
    with pytest.raises(FeedParseError):
        jsonl(b'{"type":"metadata"}\n{"cidr":"10.0.0.0/8"}\n', allow_empty=True)
    with pytest.raises(FeedParseError):
        jsonl(b'{"type":"metadata"}\n[1]\n', allow_empty=True)


def test_jsonl_over_cap_fails_whole_parse():
    body = b"".join(b'{"cidr":"192.0.2.%d"}\n' % i for i in range(1, 30))
    with pytest.raises(FeedParseError):
        parse_feed(body, fmt="jsonl", kind="address", value_path="cidr", max_entries=5,
                   max_line_bytes=100)


# ---- no exception escapes -------------------------------------------------------------------

@pytest.mark.parametrize("fmt", ["lines", "csv", "json", "jsonl"])
@pytest.mark.parametrize("kind", ["address", "hash", "domain", "url"])
def test_random_bytes_never_raise_anything_but_feedparseerror(fmt, kind):
    import random

    rng = random.Random(1234)  # noqa: S311 - test data
    for _ in range(30):
        body = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 400)))
        try:
            parse_feed(body, fmt=fmt, kind=kind, column=0, value_path="v", **CAPS)
        except FeedParseError:
            pass
