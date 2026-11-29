"""Network class: the offline classifier (precedence, IPv4 and IPv6, every range format with
hostile input, bad data files, reloads, bounds), its place on the triage record, the
"what this is" join, the digest's Who line, the check command and the console's answers.

Addresses are documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
2001:db8::/32); range files treat them as global through the ``_is_global`` seam. AS numbers
are the private-use and documentation ones (64496-64511, 65536-65551).
"""

from __future__ import annotations

import configparser
import datetime
import ipaddress
import json
import os

import pytest
import ui_fixture

from agents import enrich, identity, netclass
from agents.enrich import GeoLookup, GeoSettings
from agents.netclass import (
    NetClassifier,
    NetSettings,
    RangeFileError,
    check,
    parse_range_file,
    type_field,
)
from agents.triage import GeoInfo, NetClass, TriageRecord, record_facts, with_geo, write_record
from agents.ui.api import Api

IP = ipaddress.ip_address

ASN_FILE = """
[[networks]]
asn = 64500
class = "cloud"
provider = "Example Cloud"
confidence = "high"
sources = ["https://www.example.com/asn"]
checked = "2026-11-29"

[[networks]]
asn = 64501
class = "scanner"
provider = "Example Measurement"
confidence = "high"
sources = ["https://www.example.com/scanner"]
checked = "2026-11-29"

[[names]]
keyword = "hosting"
class = "hosting"

[[names]]
keyword = "data center"
class = "hosting"
"""


@pytest.fixture(autouse=True)
def documentation_is_global(monkeypatch):
    monkeypatch.setattr(netclass, "_is_global", lambda addr: True)


def _data(tmp_path, text=ASN_FILE, name="asns.toml"):
    d = tmp_path / "networks"
    d.mkdir(exist_ok=True)
    (d / name).write_text(text, encoding="utf-8")
    return d


def _ranges(tmp_path, files: dict):
    d = tmp_path / "ranges"
    d.mkdir(exist_ok=True)
    for name, body in files.items():
        (d / name).write_bytes(body if isinstance(body, bytes) else body.encode())
    return d


def _clf(tmp_path, ranges=None, **kw):
    s = NetSettings(path=_data(tmp_path), ranges=str(ranges) if ranges else None, **kw)
    return NetClassifier(s, log_status=False)


AWS = {"syncToken": "1", "createDate": "2026-11-29-00-00-00",
       "prefixes": [{"ip_prefix": "198.51.100.0/24", "region": "x", "service": "AMAZON"},
                    {"ip_prefix": "198.51.100.0/24", "region": "x", "service": "EC2"},
                    {"ip_prefix": "203.0.113.0/25", "region": "x", "service": "AMAZON"},
                    {"ip_prefix": "203.0.113.0/25", "region": "x", "service": "CLOUDFRONT"}],
       "ipv6_prefixes": [{"ipv6_prefix": "2001:db8:a::/48", "service": "AMAZON"}]}
GCP = {"syncToken": "1", "creationTime": "x",
       "prefixes": [{"ipv4Prefix": "192.0.2.0/25", "service": "Google Cloud", "scope": "x"},
                    {"ipv6Prefix": "2001:db8:b::/48", "service": "Google Cloud"}]}
AZURE = {"changeNumber": 1, "cloud": "Public",
         "values": [{"name": "AzureCloud", "properties": {"addressPrefixes": [
             "192.0.2.128/26", "2001:db8:c::/48"]}},
             {"name": "AzureCloud.region", "properties": {"addressPrefixes": ["203.0.113.200/29"]}}]}
ORACLE = {"last_updated_timestamp": "x", "regions": [
    {"region": "x", "cidrs": [{"cidr": "203.0.113.128/26", "tags": ["OCI"]}]}]}


# ---- precedence --------------------------------------------------------------------------

def test_precedence_range_then_type_then_asn_then_name_then_unknown(tmp_path):
    ranges = _ranges(tmp_path, {"vpn-example.txt": "# provider: Example VPN\n198.51.100.0/24\n"})
    clf = _clf(tmp_path, ranges)
    anon = [("anon.mmdb", {"is_anonymous_vpn": True, "is_hosting_provider": True})]
    hit = clf.classify(IP("198.51.100.9"), 64500, "Example Hosting", anon)
    assert (hit.klass, hit.basis, hit.provider) == ("vpn", "range", "Example VPN")
    assert hit.source == "vpn-example.txt 198.51.100.0/24" and hit.confidence == "medium"
    hit = clf.classify(IP("192.0.2.9"), 64500, "Example Hosting", anon)
    assert (hit.klass, hit.basis, hit.source) == ("vpn", "type_db", "anon.mmdb is_anonymous_vpn")
    hit = clf.classify(IP("192.0.2.9"), 64500, "Example Hosting", [("city.mmdb", {"city": {}})])
    assert (hit.klass, hit.basis, hit.provider, hit.confidence) == \
        ("cloud", "asn", "Example Cloud", "high")
    assert hit.source == "asns.toml AS64500"
    hit = clf.classify(IP("192.0.2.9"), 64502, "Example Hosting GmbH")
    assert (hit.klass, hit.basis, hit.confidence) == ("hosting", "name", "low")
    assert hit.provider == "Example Hosting GmbH" and hit.source == "asns.toml keyword hosting"
    hit = clf.classify(IP("192.0.2.9"), 64502, "Example Data Center Ltd")
    assert hit.klass == "hosting"
    hit = clf.classify(IP("192.0.2.9"), 64502, "Examplehosting Networks")   # not a whole word
    assert (hit.klass, hit.basis) == ("unknown", "none")


def test_nothing_to_decide_with_gives_no_class(tmp_path):
    clf = _clf(tmp_path)
    assert clf.classify(IP("192.0.2.9")) is None
    assert clf.classify(IP("192.0.2.9"), 64502).klass == "unknown"


def test_longest_prefix_wins_across_files_ipv4_and_ipv6(tmp_path):
    ranges = _ranges(tmp_path, {
        "a-cloud.json": json.dumps(AWS),
        "b-scanner.txt": "# class: scanner\n# provider: Example Measurement\n"
                         "198.51.100.64/26\n2001:db8:a:1::/64\n",
        "c-tor.txt": "198.51.100.0/24\n"})
    clf = _clf(tmp_path, ranges)
    assert clf.classify(IP("198.51.100.70")).klass == "scanner"
    # Equal prefix in two files: the first file by name keeps it.
    assert clf.classify(IP("198.51.100.5")).provider == "Amazon Web Services"
    assert clf.classify(IP("2001:db8:a:1::5")).klass == "scanner"
    assert clf.classify(IP("2001:db8:a:2::5")).klass == "cloud"
    assert clf.classify(IP("2001:db8:ff::1"), 64502).klass == "unknown"


def test_names_off_and_classifier_off(tmp_path):
    clf = _clf(tmp_path, names=False)
    assert clf.classify(IP("192.0.2.9"), 64502, "Example Hosting").klass == "unknown"
    off = NetClassifier(NetSettings(enabled=False), log_status=False)
    assert off.classify(IP("192.0.2.9"), 64500) is None and not off.enabled
    assert off.status.startswith("off")


def test_classify_never_raises(tmp_path):
    clf = _clf(tmp_path)
    for args in ((None,), ("not an address", "x", 5), (IP("192.0.2.1"), object(), None,
                                                       [("x", object())])):
        assert clf.classify(*args) is None or isinstance(clf.classify(*args), NetClass)


# ---- range formats -----------------------------------------------------------------------

@pytest.mark.parametrize("name,doc,addr,want", [
    ("aws.json", AWS, "198.51.100.1", ("cloud", "Amazon Web Services")),
    ("aws.json", AWS, "203.0.113.1", ("cdn", "Amazon CloudFront")),
    ("aws.json", AWS, "2001:db8:a::1", ("cloud", "Amazon Web Services")),
    ("gcp.json", GCP, "192.0.2.1", ("cloud", "Google Cloud")),
    ("gcp.json", GCP, "2001:db8:b::1", ("cloud", "Google Cloud")),
    ("azure.json", AZURE, "192.0.2.130", ("cloud", "Microsoft Azure")),
    ("oracle.json", ORACLE, "203.0.113.130", ("cloud", "Oracle Cloud")),
])
def test_published_json_formats(tmp_path, name, doc, addr, want):
    clf = _clf(tmp_path, _ranges(tmp_path, {name: json.dumps(doc)}))
    hit = clf.classify(IP(addr))
    assert (hit.klass, hit.provider, hit.confidence, hit.basis) == (*want, "high", "range")


def test_azure_reads_only_the_aggregate_tag(tmp_path):
    clf = _clf(tmp_path, _ranges(tmp_path, {"azure.json": json.dumps(AZURE)}))
    assert clf.classify(IP("203.0.113.201"), 64502).klass == "unknown"


def test_tor_exit_list_formats(tmp_path):
    dnsel = ("ExitNode 0011223344556677889900112233445566778899\n"
             "Published 2026-11-29 00:00:00\nLastStatus 2026-11-29 01:00:00\n"
             "ExitAddress 192.0.2.44 2026-11-29 01:02:03\n"
             "ExitAddress 192.0.2.0/24 2026-11-29 01:02:03\n"      # not a single address
             "ExitAddress not-an-address 2026-11-29 01:02:03\n")
    ranges = _ranges(tmp_path, {"exit-addresses": dnsel, "torbulkexitlist": "198.51.100.44\n"})
    clf = _clf(tmp_path, ranges)
    for addr in ("192.0.2.44", "198.51.100.44"):
        hit = clf.classify(IP(addr))
        assert (hit.klass, hit.provider, hit.confidence) == ("tor", "Tor", "high")
    assert clf.classify(IP("192.0.2.45"), 64502).klass == "unknown"
    assert check(clf.settings)["files"]["exit-addresses"] == "Tor exit-addresses, 1 ranges"


def test_plain_list_header_name_and_skips(tmp_path):
    body = ("# class: scanner\n# provider: Example\x07 Measurement\n# confidence: high\n"
            "\n203.0.113.0/28  # trailing comment\nnot-a-network\n203.0.113.99\n")
    fmt, rows = parse_range_file(_ranges(tmp_path, {"list.txt": body}) / "list.txt")
    assert fmt == "plain list"
    assert [(str(n), h.klass, h.provider, h.confidence) for n, h in rows] == [
        ("203.0.113.0/28", "scanner", "Example Measurement", "high"),
        ("203.0.113.99/32", "scanner", "Example Measurement", "high")]


@pytest.mark.parametrize("name,body,message", [
    ("list.txt", "198.51.100.0/24\n", "no class"),
    ("list.txt", "# class: everything\n198.51.100.0/24\n", "no class"),
    ("unknown.txt", "198.51.100.0/24\n", "no class"),
    ("vpn.txt", "# confidence: total\n198.51.100.0/24\n", "confidence"),
    ("vpn.txt", "198.51.100.0/24 " + "x" * 300 + "\n", "longer than"),
    ("vpn.txt", b"\xff\xfe\x00junk", "UTF-8"),
    ("x.json", "{not json", "not valid JSON"),
    ("x.json", "[1, 2]", "not a JSON object"),
    ("x.json", json.dumps({"hello": "world"}), "not a known range list format"),
    ("x.json", json.dumps({"changeNumber": 1, "values": []}), "no AzureCloud"),
    ("x.json", json.dumps({"changeNumber": 1, "values": [{"name": "AzureCloud",
                                                           "properties": {"addressPrefixes": "x"}}]}),
     "not a list"),
    ("x.json", json.dumps({"syncToken": "1", "prefixes": [{"ip_prefix": "x"}]}), "not a network"),
    ("x.json", json.dumps({"regions": "x", "last_updated_timestamp": "x"}), "not a list"),
    ("x.json", "{" + '"a":[' * 100000 + "]" * 100000 + "}", "JSON"),
])
def test_hostile_range_files_are_refused_whole(tmp_path, name, body, message):
    path = _ranges(tmp_path, {name: body}) / name
    with pytest.raises(RangeFileError, match=message):
        parse_range_file(path)


def test_wide_and_non_global_ranges_are_skipped(tmp_path, monkeypatch):
    monkeypatch.setattr(netclass, "_is_global", lambda addr: addr.is_global)
    body = "# class: vpn\n0.0.0.0/0\n10.0.0.0/8\n::/0\n192.0.2.0/24\n2001:db8::/32\n::ffff:0:0/96\n"
    _, rows = parse_range_file(_ranges(tmp_path, {"vpn.txt": body}) / "vpn.txt")
    assert rows == []
    doc = {"syncToken": "1", "prefixes": [{"ip_prefix": "0.0.0.0/0", "service": "AMAZON"},
                                          {"ip_prefix": "10.0.0.0/8", "service": "AMAZON"}]}
    _, rows = parse_range_file(_ranges(tmp_path, {"aws.json": json.dumps(doc)}) / "aws.json")
    assert rows == []


def test_a_bad_range_file_leaves_the_others_working(tmp_path, caplog):
    ranges = _ranges(tmp_path, {"a.json": "{broken", "vpn.txt": "198.51.100.0/24\n"})
    clf = NetClassifier(NetSettings(path=_data(tmp_path), ranges=str(ranges)))
    assert clf.classify(IP("198.51.100.1")).klass == "vpn"
    assert any("a.json" in e for e in clf.errors)
    assert any("network class file refused: a.json" in r.getMessage() for r in caplog.records)


def test_range_bounds(tmp_path, monkeypatch):
    monkeypatch.setattr(netclass, "MAX_RANGES", 2)
    ranges = _ranges(tmp_path, {"vpn.txt": "198.51.100.1\n198.51.100.2\n198.51.100.3\n"})
    clf = _clf(tmp_path, ranges)
    assert clf.classify(IP("198.51.100.2")).klass == "vpn"
    assert clf.classify(IP("198.51.100.3"), 64502).klass == "unknown"
    assert any("more than 2 ranges" in e for e in clf.errors)
    monkeypatch.setattr(netclass, "MAX_RANGE_FILE_BYTES", 10)
    with pytest.raises(RangeFileError, match="too large"):
        parse_range_file(ranges / "vpn.txt")


# ---- data files ---------------------------------------------------------------------------

@pytest.mark.parametrize("bad", [
    ASN_FILE.replace('"https://www.example.com/asn"', '"http://www.example.com/asn"'),
    ASN_FILE.replace('class = "cloud"', 'class = "unknown"'),
    ASN_FILE.replace("asn = 64500", "asn = 0"),
    ASN_FILE.replace('provider = "Example Cloud"', 'provider = "<b>Example</b>"'),
    ASN_FILE.replace('keyword = "hosting"', 'keyword = "Hosting!"'),
    ASN_FILE + "\nsurprise = 1\n",
    "[[networks]\nbroken",
])
def test_bad_data_file_is_left_out_whole(tmp_path, bad):
    d = _data(tmp_path, bad, "a-bad.toml")
    (d / "b-good.toml").write_text(ASN_FILE.replace("64500", "64510"), encoding="utf-8")
    clf = NetClassifier(NetSettings(path=d), log_status=False)
    assert any(e.startswith("a-bad.toml") for e in clf.errors)
    assert clf.classify(IP("192.0.2.1"), 64510).klass == "cloud"


def test_repeated_asn_keeps_the_first(tmp_path):
    d = _data(tmp_path)
    (d / "b-more.toml").write_text(ASN_FILE.replace('class = "cloud"', 'class = "isp"')
                                   .split("[[names]]")[0], encoding="utf-8")
    clf = NetClassifier(NetSettings(path=d), log_status=False)
    assert clf.classify(IP("192.0.2.1"), 64500).klass == "cloud"
    assert "b-more.toml: repeated AS64500" in clf.errors


def test_shipped_files_validate_and_cite_sources():
    out = check(NetSettings())
    assert out["errors"] == [] and out["asns"] >= 50 and out["names"] >= 10
    assert out["asns_by_class"]["scanner"] == 6
    loaded = netclass.load(NetSettings())
    for entry, _ in loaded.asns.values():
        assert entry.sources and all(s.startswith("https://") for s in entry.sources)
    scanners = {e.provider for e, _ in loaded.asns.values() if e.klass == "scanner"}
    assert scanners == {"Censys", "Driftnet", "Modat", "ONYPHE"}


# ---- reloads ------------------------------------------------------------------------------

def test_files_reload_when_changed_added_or_removed(tmp_path):
    now = [0.0]
    ranges = _ranges(tmp_path, {"vpn.txt": "198.51.100.0/24\n"})
    clf = NetClassifier(NetSettings(path=_data(tmp_path), ranges=str(ranges)),
                        recheck_seconds=60, clock=lambda: now[0], log_status=False)
    assert clf.classify(IP("198.51.100.1")).klass == "vpn"
    (ranges / "vpn.txt").write_text("203.0.113.0/24\n")
    os.utime(ranges / "vpn.txt", ns=(1, 1))
    assert not clf.refresh()                      # not yet: within the recheck interval
    now[0] = 61
    assert clf.refresh()
    assert clf.classify(IP("198.51.100.1"), 64502).klass == "unknown"
    assert clf.classify(IP("203.0.113.1")).klass == "vpn"
    (ranges / "tor.txt").write_text("192.0.2.7\n")
    now[0] = 200
    assert clf.refresh() and clf.classify(IP("192.0.2.7")).klass == "tor"
    (ranges / "tor.txt").unlink()
    now[0] = 300
    assert clf.refresh() and clf.classify(IP("192.0.2.7"), 64502).klass == "unknown"


def test_the_lookup_generation_changes_when_a_range_file_does(tmp_path):
    now = [0.0]
    ranges = _ranges(tmp_path, {"vpn.txt": "198.51.100.0/24\n"})
    clf = NetClassifier(NetSettings(path=_data(tmp_path), ranges=str(ranges)),
                        recheck_seconds=60, clock=lambda: now[0], log_status=False)
    geo = GeoLookup(GeoSettings(), classifier=clf, recheck_seconds=60, clock=lambda: now[0],
                    log_status=False)
    first = geo.generation()
    now[0] = 61
    assert geo.generation() == first              # nothing changed
    (ranges / "vpn.txt").write_text("203.0.113.0/24\n")
    os.utime(ranges / "vpn.txt", ns=(1, 1))
    now[0] = 200
    assert geo.generation() != first


# ---- database type fields ----------------------------------------------------------------

@pytest.mark.parametrize("rec,want", [
    ({"is_tor_exit_node": True, "is_anonymous_vpn": True}, ("tor", "is_tor_exit_node")),
    ({"is_anonymous_vpn": True}, ("vpn", "is_anonymous_vpn")),
    ({"is_residential_proxy": True}, ("vpn", "is_residential_proxy")),
    ({"is_hosting_provider": True}, ("hosting", "is_hosting_provider")),
    ({"is_vpn": "true"}, ("vpn", "is_vpn")),
    ({"traits": {"user_type": "college"}}, ("education", "user_type=college")),
    ({"traits": {"user_type": "Cellular"}}, ("mobile", "user_type=cellular")),
    ({"traits": {"connection_type": "Corporate"}}, ("business", "connection_type=corporate")),
    ({"connection_type": "Cable/DSL"}, ("isp", "connection_type=cable/dsl")),
    ({"type": "Hosting"}, ("hosting", "type=hosting")),
    ({"mobile_country_code": "001"}, ("mobile", "mobile_country_code")),
])
def test_type_fields(rec, want):
    assert type_field(rec)[:2] == want


@pytest.mark.parametrize("rec", [None, [], "x", {}, {"is_anonymous_vpn": False},
                                 {"is_vpn": "false"}, {"traits": "x"},
                                 {"traits": {"user_type": "traveler"}}, {"type": 5},
                                 {"mobile_country_code": True}, {"connection_type": ["x"]}])
def test_type_fields_ignore_other_values(rec):
    assert type_field(rec) is None


# ---- the place lookup ---------------------------------------------------------------------

class FakeReader:
    def __init__(self, records):
        self.records = records

    def get(self, ip):
        return self.records.get(ip)

    def metadata(self):
        return type("Meta", (), {"build_epoch": 0})()

    def close(self):
        pass


def test_geo_lookup_stores_the_class_and_reads_the_type_file(tmp_path):
    asn_db, type_db = tmp_path / "asn.mmdb", tmp_path / "anon.mmdb"
    for p in (asn_db, type_db):
        p.write_bytes(b"x")
    files = {str(asn_db): {"8.8.8.8": {"autonomous_system_number": 64500,
                                       "autonomous_system_organization": "Example Cloud"},
                           "8.8.4.4": {"autonomous_system_number": 64500},
                           "1.1.1.1": {"autonomous_system_number": 64502}},
             str(type_db): {"8.8.4.4": {"is_tor_exit_node": True}}}
    clf = NetClassifier(NetSettings(path=_data(tmp_path), type_db=str(type_db)),
                        log_status=False)
    geo = GeoLookup(GeoSettings(asn_db=str(asn_db)), opener=lambda p: FakeReader(files[p]),
                    classifier=clf, log_status=False)
    assert geo.classifying and "network class on" in geo.status
    one = geo("8.8.8.8")
    assert one.netclass.klass == "cloud" and one.asn == 64500
    assert geo("8.8.4.4").netclass.source == "anon.mmdb is_tor_exit_node"
    assert geo("1.1.1.1").netclass.klass == "unknown"
    assert geo("10.0.0.1").netclass is None                  # non-global: labelled only
    assert geo("192.0.2.3").netclass is None


def test_geo_lookup_classifies_without_any_mmdb(tmp_path):
    ranges = _ranges(tmp_path, {"scanner-example.txt": "8.8.8.8/32\n"})
    geo = GeoLookup(GeoSettings(), classifier=_clf(tmp_path, ranges), log_status=False)
    assert not geo.enabled and geo.classifying
    assert geo("8.8.8.8").netclass.klass == "scanner"
    assert geo("8.8.4.4").netclass.klass == "unknown"
    assert geo.point("8.8.8.8") is None


def test_from_config_reads_the_section(tmp_path):
    cp = configparser.ConfigParser()
    cp["netclass"] = {"path": str(_data(tmp_path)), "names": "off",
                      "ranges": str(_ranges(tmp_path, {"vpn.txt": "198.51.100.0/24\n"}))}
    clf = netclass.from_config(cp, log_status=False)
    assert clf.classify(IP("198.51.100.1")).klass == "vpn" and not clf.settings.names
    cp["netclass"]["ranges"] = "relative/path"
    with pytest.raises(netclass.ConfigError):
        NetSettings.from_config(cp)
    assert netclass.from_config(cp, log_status=False).settings == NetSettings()


# ---- the record ---------------------------------------------------------------------------

def _record(**update):
    tree_record = TriageRecord.model_validate({
        "id": "c-198.51.100.7-ssh-20261129T10", "kind": "campaign", "protocol": "ssh",
        "src_ip": "198.51.100.7", "first_seen": "2026-11-29T10:00:00+00:00",
        "last_seen": "2026-11-29T10:05:00+00:00", "judgement": "SUSPICIOUS",
        "stage": "RECONNAISSANCE", "intent": "UNKNOWN", "skill": "AUTOMATED", "narrative": "x"})
    return tree_record.model_copy(update=update)


def test_record_round_trip_and_old_records(tmp_path):
    net = NetClass(klass="cloud", provider="Example Cloud", basis="asn",
                   source="asns.toml AS64500", confidence="high")
    rec = _record(src_geo=GeoInfo(asn=64500, as_org="Example Cloud", netclass=net))
    path = write_record(rec, tmp_path)
    raw = json.loads(path.read_text())
    assert raw["src_geo"]["netclass"] == {"class": "cloud", "provider": "Example Cloud",
                                          "basis": "asn", "source": "asns.toml AS64500",
                                          "confidence": "high"}
    assert TriageRecord.model_validate_json(path.read_text()).src_geo.netclass == net
    old = _record(src_geo=GeoInfo(asn=64500))
    raw_old = json.loads(write_record(old, tmp_path).read_text())
    assert "netclass" not in raw_old["src_geo"]
    assert TriageRecord.model_validate(raw_old).src_geo.netclass is None


@pytest.mark.parametrize("bad", [{"class": "evil"}, {"class": "cloud", "provider": "a\x1bb"},
                                 {"class": "cloud", "provider": "x" * 65},
                                 {"class": "cloud", "source": "x‮"},
                                 {"class": "cloud", "basis": "guess"},
                                 {"class": "cloud", "surprise": 1}])
def test_stored_class_is_validated_on_read(bad):
    with pytest.raises(ValueError):
        TriageRecord.model_validate({**json.loads(_record().model_dump_json()),
                                     "src_geo": {"asn": 64500, "netclass": bad}})


def test_old_stored_place_gets_a_class_when_shown():
    rec = _record(src_geo=GeoInfo(country_code="DE", asn=64500))
    later = GeoInfo(country_code="FR", netclass=NetClass(klass="cloud"))
    shown = with_geo(rec, lambda ip: later)
    assert shown.src_geo.country_code == "DE" and shown.src_geo.netclass.klass == "cloud"
    assert with_geo(shown, lambda ip: None).src_geo.netclass.klass == "cloud"


def test_old_stored_place_is_classed_by_its_stored_as_number(tmp_path, monkeypatch):
    monkeypatch.setattr(enrich, "non_global_label", lambda ip: None)
    # No AS database at all: the stored AS number still places the record.
    clf = NetClassifier(NetSettings(path=_data(tmp_path)), log_status=False)
    bare = GeoLookup(GeoSettings(), classifier=clf, log_status=False)
    rec = _record(src_geo=GeoInfo(country_code="DE", asn=64500, as_org="Example Cloud"))
    shown = with_geo(rec, bare).src_geo
    assert shown.netclass.klass == "cloud" and shown.netclass.source == "asns.toml AS64500"
    assert shown.asn == 64500 and shown.country_code == "DE"
    # The AS database now puts the address in another AS: the class follows the stored one.
    asn_db = tmp_path / "asn.mmdb"
    asn_db.write_bytes(b"x")
    files = {str(asn_db): {"198.51.100.7": {"autonomous_system_number": 64501,
                                            "autonomous_system_organization": "Example"}}}
    geo = GeoLookup(GeoSettings(asn_db=str(asn_db)), opener=lambda p: FakeReader(files[p]),
                    classifier=clf, log_status=False)
    assert geo("198.51.100.7").netclass.klass == "scanner"
    shown = with_geo(rec, geo).src_geo
    assert shown.netclass.klass == "cloud" and shown.asn == 64500
    # The owner's name places a stored AS that is not on the list.
    named = _record(src_geo=GeoInfo(asn=64999, as_org="Example Hosting"))
    assert with_geo(named, geo).src_geo.netclass.basis == "name"
    # A range file, read by address, still comes first.
    ranges = _ranges(tmp_path, {"vpn.txt": "198.51.100.0/24\n"})
    ranged = GeoLookup(GeoSettings(), classifier=_clf(tmp_path, ranges), log_status=False)
    assert with_geo(rec, ranged).src_geo.netclass.klass == "vpn"


def test_who_line_names_the_network_but_not_unknown():
    net = NetClass(klass="hosting", provider="Example Hosting")
    who = record_facts(_record(src_geo=GeoInfo(asn=64500, netclass=net)))["who"]
    assert "network: Hosting / data centre (Example Hosting)" in who
    who = record_facts(_record(src_geo=GeoInfo(asn=64500, netclass=NetClass(klass="unknown"))))
    assert not any(w.startswith("network:") for w in who["who"])


def test_research_scanner_network_joins_what_this_is():
    scan = NetClass(klass="scanner", provider="Example Measurement", basis="asn")
    rec = _record(src_geo=GeoInfo(asn=64501, netclass=scan))
    assert identity.of_record(rec) == {"class": "research",
                                       "label": "Example Measurement research scanner"}
    assert identity.of_record(_record(src_geo=GeoInfo(netclass=NetClass(klass="cloud")))) == \
        identity.UNIDENTIFIED
    # A tool indicator is stronger than the network.
    from agents.indicators import IndicatorMatch

    tool = IndicatorMatch(id="tool-x", tool="sqlmap", klass="tool", label="sqlmap",
                          confidence="low", count=1)
    assert identity.of_record(rec.model_copy(update={"indicator_matches": [tool]}))["class"] \
        == "tool"


# ---- the console --------------------------------------------------------------------------

NETS = {"198.51.100.7": NetClass(klass="cloud", provider="Example <b>Cloud</b>",
                                 basis="asn", source="asns.toml AS64500", confidence="high"),
        "198.51.100.8": NetClass(klass="scanner", provider="Example Measurement", basis="range",
                                 source="scanner.txt 198.51.100.8/32", confidence="medium")}


def _geo(ip):
    net = NETS.get(ip)
    return GeoInfo(asn=64500, netclass=net) if net else None


@pytest.fixture
def tree(tmp_path):
    return ui_fixture.build_tree(tmp_path)


def test_records_filter_and_facets_by_class(tree):
    api = Api(tree.api_paths(), cache_seconds=0, geo=_geo)
    status, page = api.get("/api/records", {})
    assert status == 200
    facets = {f["class"]: f["records"] for f in page["facets"]["networks"]}
    assert set(facets) == {"cloud", "scanner"}
    assert any(i.get("geo", {}).get("netclass", {}).get("class") == "cloud" for i in page["items"])
    status, cloud = api.get("/api/records", {"net": "cloud"})
    assert status == 200 and cloud["total"] == facets["cloud"]
    assert {i["src_ip"] for i in cloud["items"]} == {"198.51.100.7"}
    # The facet group counts over the other filters only, so every class stays listed.
    assert {f["class"] for f in cloud["facets"]["networks"]} == {"cloud", "scanner"}
    for bad in ("evil", "<b>", "Cloud"):
        assert api.get("/api/records", {"net": bad})[0] == 400
    status, scan = api.get("/api/records", {"identity": "research"})
    assert {i["src_ip"] for i in scan["items"]} == {"198.51.100.8"}


def test_record_page_carries_the_class_as_data(tree):
    api = Api(tree.api_paths(), cache_seconds=0, geo=_geo)
    status, body = api.get(f"/api/records/{tree.ids['session_a']}", {})
    assert status == 200
    assert body["geo"]["netclass"]["provider"] == "Example <b>Cloud</b>"
    assert body["record"]["src_geo"]["netclass"]["class"] == "cloud"


def test_without_a_class_answers_are_as_before(tree):
    api = Api(tree.api_paths(), cache_seconds=0)
    status, page = api.get("/api/records", {})
    assert page["facets"]["networks"] == []
    assert "netclass" not in json.dumps(page)


def test_map_filters_and_counts_sources_by_class(tmp_path):
    from ui_fixture import FakeGeo, build_tree, map_lines

    tree = build_tree(tmp_path / "tree")
    nets = {"203.0.113.10": NetClass(klass="hosting", provider="Example Hosting"),
            "203.0.113.11": NetClass(klass="tor", provider="Tor", basis="range")}
    with open(tree.log, "a", encoding="utf-8") as f:
        for line in map_lines(tree.now - datetime.timedelta(seconds=40), 40):
            f.write(json.dumps(line) + "\n")
    api = Api(tree.api_paths(), cache_seconds=0, now=lambda: tree.now,
              geo=FakeGeo(nets=nets))
    status, body = api.get("/api/map", {})
    assert status == 200
    counts = {n["class"]: n["sources"] for n in body["networks"]}
    assert counts == {"hosting": 1, "tor": 1}
    status, tor = api.get("/api/map", {"net": "tor"})
    assert status == 200 and tor["net"] == "tor"
    assert {s["src"] for s in tor["sources"]} == {"203.0.113.11"}
    assert tor["items"] and {i["src"] for i in tor["items"]} == {"203.0.113.11"}
    assert all(i["net"]["class"] == "tor" for i in tor["items"])
    assert api.get("/api/map", {"net": "nope"})[0] == 400


def test_check_command(tmp_path):
    from agents.__main__ import _run

    cfg = tmp_path / "config.ini"
    bad = _ranges(tmp_path, {"broken.json": "{"})
    cfg.write_text(f"[netclass]\nranges = {bad}\n", encoding="utf-8")
    out = _run(["netclass", "--config", str(cfg), "--validate"])["netclass"]
    assert out["asns"] >= 50 and out["errors"] and "error" in out
    cfg.write_text("[netclass]\n", encoding="utf-8")
    out = _run(["netclass", "--config", str(cfg), "--validate"])["netclass"]
    assert out["errors"] == [] and "error" not in out
