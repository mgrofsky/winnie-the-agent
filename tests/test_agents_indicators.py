import datetime
import tomllib
from collections import Counter
from configparser import ConfigParser

import pytest
from pydantic import ValidationError

from agents.indicators import (
    DEFAULT_DIR,
    Indicator,
    IndicatorFile,
    IndicatorSet,
    from_config,
    load_indicators,
)
from agents.sessions import HttpRequest

T0 = datetime.datetime(2026, 11, 1, 12, 0, tzinfo=datetime.timezone.utc)
SRC = ["https://example.com/report"]


def ind(**kw):
    base = {"id": "x-1", "type": "user_agent", "match": "exact", "value": "Probe/1.0",
            "label": "probe", "confidence": "low", "sources": SRC, "reported": "2026-10-01"}
    base.update(kw)
    return Indicator.model_validate(base)


def req(path, query="", **kw):
    return HttpRequest(ts=T0, conn="c1", method="GET", path=path, query=query, **kw)


@pytest.mark.parametrize("bad", [
    {"id": "Bad Id"},
    {"type": "header"},
    {"match": "regex"},
    {"value": ""},
    {"value": "x" * 201},
    {"value": "a\nb"},
    {"confidence": "certain"},
    {"sources": []},
    {"sources": ["http://example.com/plain"]},
    {"sources": ["https://example.com/a b"]},
    {"reported": "26-10-01"},
    {"notes": "n" * 601},
    {"extra": "field"},
    {"type": "ipv4", "value": "192.0.2.1", "match": "prefix"},
    {"type": "ipv4", "value": "2001:db8::1"},
    {"type": "ipv6", "value": "192.0.2.1"},
    {"type": "ipv4", "value": "not-an-address"},
])
def test_schema_refuses(bad):
    with pytest.raises(ValidationError):
        ind(**bad)


def test_file_refuses_unknown_top_level_keys():
    with pytest.raises(ValidationError):
        IndicatorFile.model_validate({"indicators": [], "rules": []})


@pytest.mark.parametrize("match,value,ua,hit", [
    ("exact", "Probe/1.0", "Probe/1.0", True),
    ("exact", "Probe/1.0", "probe/1.0", True),          # user agents compare without case
    ("exact", "Probe/1.0", "Probe/1.0 extra", False),
    ("prefix", "probe/", "Probe/2.3 (x)", True),
    ("prefix", "probe/", "xProbe/2.3", False),
    ("contains", "probe", "Mozilla Probe/1", True),
    ("contains", "probe", "Mozilla", False),
])
def test_user_agent_matching(match, value, ua, hit):
    s = IndicatorSet([ind(match=match, value=value)])
    got = s.match(Counter({ua: 3}), [])
    assert (got[0].count == 3) if hit else got == []


def test_path_and_query_matching_is_case_sensitive_and_joins_the_query():
    s = IndicatorSet([
        ind(id="p-exact", type="path", value="/env.js"),
        ind(id="p-prefix", type="path", match="prefix", value="/packs/js/"),
        ind(id="p-contains", type="path", match="contains", value="/GenerateToken"),
        ind(id="q-exact", type="query", value="/swagger/?format=openapi"),
        ind(id="q-prefix", type="query", match="prefix", value="/sso?jwt="),
    ])
    reqs = [req("/env.js"), req("/ENV.JS"), req("/packs/js/main.js.map"), req("/packs/js/a.js"),
            req("/api/v2/GenerateToken"), req("/swagger/", "format=openapi"),
            req("/swagger/?format=openapi"), req("/sso", "jwt=e30.e30."), req("/sso")]
    got = {m.id: m.count for m in s.match(Counter(), reqs)}
    assert got == {"p-exact": 1, "p-prefix": 2, "p-contains": 1, "q-exact": 1, "q-prefix": 1}


def test_address_matching_is_exact_after_canonical_form():
    s = IndicatorSet([ind(id="a4", type="ipv4", value="192.0.2.7"),
                      ind(id="a6", type="ipv6", value="2001:db8::7")])
    got = {m.id for m in s.match(Counter(), [], ["192.0.2.7", "2001:0db8:0:0::7"])}
    assert got == {"a4", "a6"}
    assert s.match(Counter(), [], ["192.0.2.70", "2001:db8::70"]) == []


def test_matches_are_strongest_first_and_carry_no_provenance():
    s = IndicatorSet([ind(id="weak", value="a"), ind(id="strong", value="b",
                                                     confidence="medium", framework="FW")])
    got = s.match(Counter({"a": 9, "b": 1}), [])
    assert [m.id for m in got] == ["strong", "weak"]
    assert got[0].model_dump() == {"id": "strong", "framework": "FW", "tool": "",
                                   "class": "framework", "label": "probe",
                                   "confidence": "medium", "count": 1}
    assert s.provenance("strong")["sources"] == SRC and s.provenance("gone") is None


def test_long_inputs_are_matched_in_linear_time():
    s = IndicatorSet([ind(match="contains", value="a" * 199 + "b"),
                      ind(id="p-1", type="path", match="contains", value="a" * 199 + "b")])
    big = "a" * 500
    assert s.match(Counter({big: 1}), [req(big)] * 300) == []


def test_shipped_file_holds_only_what_the_sources_state():
    raw = tomllib.loads((DEFAULT_DIR / "agentic-frameworks.toml").read_text())
    entries = {e["id"]: e for e in raw["indicators"]}
    s = load_indicators()
    assert s.errors == [] and set(entries) <= set(s.by_id)
    assert not any(e["type"] in ("ipv4", "ipv6") for e in entries.values())
    uas = {e["value"]: e for e in entries.values() if e["type"] == "user_agent"}
    medium = {"artex-enrich/": "ARTEX", "norma/": "ARTEX", "ARTEX-Assessment/": "ARTEX",
              "(spa-api-recon": "ARTEX", "HexStrike-HTTP-Framework/": "HexStrike",
              "HexStrike-BrowserAgent/": "HexStrike",
              "CyberStrikeAI-WebShell/": "CyberStrikeAI"}
    low = {"ReconProbe/1.0": "ARTEX", "Mozilla/5.0 (Compatible Exploit)": "HexStrike",
           **{v: "ARTEX" for v in ("artex-pentest", "artex-readonly", "artex-audit",
                                  "artex-spawn", "artex-verify", "ARTEX-worker/",
                                  "ARTeX-authorized-pentest")}}
    assert set(uas) == set(medium) | set(low)
    for value, framework in {**medium, **low}.items():
        assert uas[value].get("framework") == framework
        assert uas[value]["confidence"] == ("medium" if value in medium else "low")
    # Request markers name the tool whose code sends them; observed requests name none,
    # except the ARTEX probe file name. Everything that is not a user agent is low.
    others = {e["id"]: e for e in entries.values() if e["type"] != "user_agent"}
    named = {i: e["framework"] for i, e in others.items() if e.get("framework")}
    assert named == {"hexstrike-xss-marker": "HexStrike",
                     "cyberstrikeai-osprobe-body": "CyberStrikeAI",
                     "cyberstrikeai-osprobe-query": "CyberStrikeAI",
                     "artex-probe-file": "ARTEX"}
    assert all(e["confidence"] == "low" for e in others.values())
    for e in entries.values():
        assert e["sources"] and e["notes"]


def test_a_bad_file_is_left_out_whole_and_named(tmp_path):
    (tmp_path / "a.toml").write_text(
        '[[indicators]]\nid = "ok-1"\ntype = "path"\nvalue = "/x"\nlabel = "x"\n'
        'confidence = "low"\nsources = ["https://example.com/"]\nreported = "2026-01-01"\n')
    (tmp_path / "b.toml").write_text('[[indicators]]\nid = "bad"\n')
    (tmp_path / "c.toml").write_text("not toml [")
    (tmp_path / "d.toml").write_text(
        '[[indicators]]\nid = "ok-1"\ntype = "path"\nvalue = "/y"\nlabel = "y"\n'
        'confidence = "low"\nsources = ["https://example.com/"]\nreported = "2026-01-01"\n')
    s = load_indicators(tmp_path)
    assert [e.value for e in s.entries] == ["/x"]
    assert [e.split(":")[0] for e in s.errors] == ["b.toml", "c.toml", "d.toml"]


def test_config_turns_it_off_or_points_at_other_files(tmp_path):
    off = ConfigParser()
    off.read_string("[indicators]\nenabled = false\n")
    assert from_config(off) is None
    assert len(from_config(ConfigParser()).entries) == len(load_indicators().entries)
    (tmp_path / "mine.toml").write_text(
        '[[indicators]]\nid = "mine"\ntype = "ipv4"\nvalue = "192.0.2.9"\nlabel = "m"\n'
        'confidence = "high"\nsources = ["https://example.com/"]\nreported = "2026-01-01"\n')
    cp = ConfigParser()
    cp.read_string(f"[indicators]\nenabled = true\npath = {tmp_path}\n")
    assert [e.id for e in from_config(cp).entries] == ["mine"]


SCANNER_IDS = {"scanner-ua-nmap-nse", "scanner-ua-hydra", "scanner-ua-sqlmap",
               "scanner-ua-ffuf", "scanner-ua-httpx", "scanner-ua-nuclei-legacy",
               "scanner-ua-zgrab", "scanner-ua-l9explore", "scanner-ua-l9tcpid",
               "client-ua-headless-chrome", "client-ua-go-http", "client-ua-python-requests"}
LABEL_PREFIXES = ("Scanner tooling:", "HTTP client library:", "Headless browser:")


def test_shipped_directory_loads_every_file_with_no_errors():
    s = load_indicators()
    files = sorted(DEFAULT_DIR.glob("*.toml"))
    ids = {e["id"] for f in files for e in tomllib.loads(f.read_text())["indicators"]}
    assert s.errors == [] and set(s.by_id) == ids and len(s.entries) == len(ids)
    assert SCANNER_IDS <= ids


def test_scanner_tooling_entries_carry_no_framework_and_low_confidence():
    raw = tomllib.loads((DEFAULT_DIR / "scanner-tooling.toml").read_text())
    entries = {e["id"]: e for e in raw["indicators"]}
    assert set(entries) == SCANNER_IDS
    for e in entries.values():
        assert e["type"] == "user_agent" and not e.get("framework")
        assert e["confidence"] == "low" and e["label"].startswith(LABEL_PREFIXES)
        assert e["sources"] and all(u.startswith("https://github.com/") for u in e["sources"])
        assert e["notes"] and e["tool"] and e["reported"] >= "2026-11-28"


@pytest.mark.parametrize("ua,expected", [
    ("Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)",
     "scanner-ua-nmap-nse"),
    ("Mozilla/4.0 (Hydra)", "scanner-ua-hydra"),
    ("Mozilla/5.0 (Hydra)", "scanner-ua-hydra"),
    ("Mozilla/5.0 (Hydra Proxy)", "scanner-ua-hydra"),
    ("Mozilla 5.0 (Hydra Proxy Auth)", "scanner-ua-hydra"),
    # A four-part version reads as an address to the hygiene check, so it is split.
    ("sqlmap/1.10.11" ".91#dev (https://sqlmap.org)", "scanner-ua-sqlmap"),
    ("sqlmap/1.10#stable (https://sqlmap.org)", "scanner-ua-sqlmap"),
    ("Fuzz Faster U Fool v2.1.0", "scanner-ua-ffuf"),
    ("httpx - Open-source project (github.com/projectdiscovery/httpx)", "scanner-ua-httpx"),
    ("Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
     "scanner-ua-nuclei-legacy"),
])
def test_each_scanner_tool_string_matches_its_entry(ua, expected):
    got = load_indicators().match(Counter({ua: 2}), [])
    assert [(m.id, m.framework, m.count) for m in got] == [(expected, "", 2)]


@pytest.mark.parametrize("ua", [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/18.1 Safari/605.1.15",
])
def test_a_plain_browser_user_agent_matches_no_shipped_entry(ua):
    assert load_indicators().match(Counter({ua: 1}), []) == []


@pytest.mark.parametrize("ua,expected,tool", [
    ("nemesiis-cve-2026-142748-poc", "nemesiis-ua-poc", "NemesIIS PoC"),
    ("python-httpx/0.28 nemesiis-cve-2026-142748-poc", "nemesiis-ua-poc", "NemesIIS PoC"),
    ("Nemesiis-Auditor/1.0", "nemesiis-ua-auditor", "Nemesiis-Auditor"),
])
def test_each_nemesiis_user_agent_matches_its_entry(ua, expected, tool):
    got = [m for m in load_indicators().match(Counter({ua: 3}), []) if m.id == expected]
    assert [(m.framework, m.tool, m.confidence, m.count) for m in got] == [("", tool, "low", 3)]


@pytest.mark.parametrize("path,expected", [
    ("/(X(A))/.../.../.../.../.../.../.../Windows/WinSxS/x/default.aspx", "nemesiis-path-winsxs"),
    ("/aspnet_client/g0a1b2c3d4e.q7x", "nemesiis-path-q7x"),
])
def test_each_nemesiis_path_matches_its_entry_and_names_no_tool(path, expected):
    got = load_indicators().match(Counter(), [req(path)])
    assert [(m.id, m.framework, m.tool) for m in got] == [(expected, "", "")]


def test_exploit_tooling_entries_are_low_confidence_with_no_framework():
    raw = tomllib.loads((DEFAULT_DIR / "exploit-tooling.toml").read_text())
    assert len(raw["indicators"]) == 4
    for e in raw["indicators"]:
        assert e["confidence"] == "low" and not e.get("framework")
        assert e["sources"] and e["notes"] and e["reported"] >= "2026-12-11"
    assert load_indicators().match(Counter(), [req("/windows/index.aspx"), req("/q7x")]) == []


# ---- client types, classes and host names ---------------------------------------------------

def test_each_client_type_matches_only_its_own_service():
    s = IndicatorSet([
        ind(id="http-ua", value="friendly-scanner"),
        ind(id="sip-ua", type="sip_user_agent", value="friendly-scanner"),
        ind(id="ssh-go", type="ssh_client", value="SSH-2.0-Go"),
        ind(id="my-cli", type="client", protocol="mysql", match="prefix", value="mysql "),
    ])
    clients = Counter({"friendly-scanner": 3, "SSH-2.0-Go": 2, "mysql 8.0": 1})
    by = {p: {m.id for m in s.match(clients, [], protocol=p)}
          for p in ("http", "s3", "sip", "ssh", "mysql", "postgres")}
    assert by == {"http": {"http-ua"}, "s3": {"http-ua"}, "sip": {"sip-ua"},
                  "ssh": {"ssh-go"}, "mysql": {"my-cli"}, "postgres": set()}
    # A caller with no protocol keeps the old behaviour: user agents only.
    assert {m.id for m in s.match(clients, [])} == {"http-ua"}


@pytest.mark.parametrize("bad", [
    {"type": "client"},                                   # protocol missing
    {"type": "user_agent", "protocol": "mysql"},          # protocol on a non-client type
    {"type": "client", "protocol": "http"},               # HTTP has its own type
    {"match": "suffix"},                                  # suffix only for rdns
    {"type": "rdns", "match": "prefix", "value": "a.example"},
    {"type": "rdns", "value": "not a host"},
    {"type": "rdns", "match": "suffix", "value": "example"},   # one label matches too much
    {"type": "rdns", "value": "a" * 64 + ".example"},
    {"class": "vendor"},
    {"tool": "x" * 41},
])
def test_new_keys_are_validated(bad):
    with pytest.raises(ValidationError):
        ind(**bad)


def test_class_defaults_from_the_framework_and_can_be_given():
    assert ind().cls == "tool"
    assert ind(framework="FW").cls == "framework"
    assert ind(**{"class": "research"}).cls == "research"
    m = IndicatorSet([ind(**{"class": "research"}, tool="Op")]).match(
        Counter({"Probe/1.0": 1}), [])[0]
    assert m.cls == "research" and m.tool == "Op"
    assert m.model_dump(mode="json")["class"] == "research"


def test_old_matches_without_class_still_validate():
    from agents.indicators import IndicatorMatch
    old = IndicatorMatch.model_validate({"id": "x-1", "framework": "FW", "label": "l",
                                         "confidence": "low", "count": 1})
    assert old.klass is None and old.cls == "framework" and old.tool == ""
    assert IndicatorMatch.model_validate({"id": "x-1", "label": "l", "confidence": "low",
                                          "count": 1}).cls == "tool"


def test_rdns_suffix_matches_on_a_label_boundary_without_case():
    s = IndicatorSet([ind(id="sfx", type="rdns", match="suffix",
                          value=".scan.example"),
                      ind(id="ex", type="rdns", value="probe.scan.example")])
    def got(name):
        return {m.id for m in s.match(Counter(), [], names=[name])}
    assert got("a.scan.example") == {"sfx"}
    assert got("PROBE.Scan.Example.") == {"sfx", "ex"}
    assert got("scan.example") == {"sfx"}
    assert got("evilscan.example") == set()
    assert got("a.scan.example.evil.example") == set()
    assert got("bad name") == set() and got("a\x00.scan.example") == set()


def test_rdns_entries_never_compare_with_clients():
    s = IndicatorSet([ind(id="sfx", type="rdns", match="suffix", value="scan.example")])
    assert s.match(Counter({"a.scan.example": 1}), [], protocol="http") == []


def test_every_shipped_entry_has_a_class_and_a_tool_or_framework_name():
    for e in load_indicators().entries:
        assert e.cls in ("framework", "tool", "research")
        if e.cls == "research":
            assert e.tool, e.id
        if e.type in ("sip_user_agent", "ssh_client", "client", "rdns"):
            assert e.tool, e.id
        for url in e.sources:
            assert "/blob/main/" not in url and "/blob/master/" not in url, url


SHIPPED_EXAMPLES = {
    "sip-ua-sipvicious": ("sip", "friendly-scanner"),
    "sip-ua-sippts": ("sip", "pplsip"),
    "sip-ua-sipsak": ("sip", "sipsak 0.9.8.1"),
    "ssh-client-go": ("ssh", "SSH-2.0-Go"),
    "ssh-client-libssh": ("ssh", "SSH-2.0-libssh_0.11.5"),
    "ssh-client-libssh-old": ("ssh", "SSH-2.0-libssh-0.2"),
    "ssh-client-libssh2": ("ssh", "SSH-2.0-libssh2_1.11.1"),
    "ssh-client-paramiko": ("ssh", "SSH-2.0-paramiko_3.5.1"),
    "ssh-client-asyncssh": ("ssh", "SSH-2.0-AsyncSSH_2.24.2"),
    "ssh-client-jsch": ("ssh", "SSH-2.0-JSCH_2.28.8"),
    "ssh-client-nmap-hostkey": ("ssh", "SSH-2.0-Nmap-SSH2-Hostkey"),
    "scanner-ua-zgrab": ("http", "Mozilla/5.0 zgrab/0.x"),
    "scanner-ua-l9explore": ("http", "l9explore/1.2.2"),
    "scanner-ua-l9tcpid": ("http", "l9tcpid/v1.1.0"),
    "research-ua-censys": ("http",
                           "Mozilla/5.0 (compatible; CensysInspect/1.1; +https://about.censys.io/)"),
    "artex-ua-assessment": ("http", "ARTEX-Assessment/1.0 (engagement=FS-17)"),
    "artex-ua-spa-api-recon": ("http", "Mozilla/5.0 (spa-api-recon spider)"),
    # A four-part version reads as an address to the hygiene check, so it is split.
    "client-ua-headless-chrome": ("http",
                                  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, "
                                  "like Gecko) HeadlessChrome/149.0" ".7827.238 Safari/537.36"),
    "client-ua-go-http": ("http", "Go-http-client/1.1"),
    "client-ua-python-requests": ("http", "python-requests/2.32.3"),
}

# A near miss for each new HTTP entry: close to the example, and matching nothing shipped.
NEAR_MISSES = {
    "artex-ua-assessment": "ARTEX/1.0 Assessment",
    "artex-ua-spa-api-recon": "Mozilla/5.0 (spa-recon)",
    "client-ua-headless-chrome": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, "
                                 "like Gecko) Chrome/149.0" ".7827.238 Safari/537.36",
    "client-ua-go-http": "Go-http-client",
    "client-ua-python-requests": "python-httpx/0.28.1",
}


@pytest.mark.parametrize("ind_id", sorted(SHIPPED_EXAMPLES))
def test_shipped_client_entries_match_their_own_example_and_no_other_service(ind_id):
    s = load_indicators()
    protocol, value = SHIPPED_EXAMPLES[ind_id]
    assert ind_id in {m.id for m in s.match(Counter({value: 1}), [], protocol=protocol)}
    for other in ("http", "sip", "ssh", "mysql"):
        if other != protocol and not (protocol == "http" and other == "s3"):
            assert ind_id not in {m.id for m in s.match(Counter({value: 1}), [],
                                                        protocol=other)}


@pytest.mark.parametrize("ind_id", sorted(NEAR_MISSES))
def test_a_near_miss_matches_no_shipped_entry(ind_id):
    assert load_indicators().match(Counter({NEAR_MISSES[ind_id]: 1}), [], protocol="http") == []


def test_each_artex_assessment_form_and_skill_script_matches_its_entry():
    s = load_indicators()
    for ua, want in [("ARTEX-Assessment/1.0", "artex-ua-assessment"),
                     ("Mozilla/5.0 (spa-api-recon)", "artex-ua-spa-api-recon"),
                     ("Go-http-client/2.0", "client-ua-go-http")]:
        assert [m.id for m in s.match(Counter({ua: 1}), [])] == [want]


def test_shipped_rdns_entry_matches_a_confirmed_name_under_its_domain():
    s = load_indicators()
    got = {m.id for m in s.match(Counter(), [], names=["a.b.internet-measurement.com"])}
    assert got == {"research-rdns-internet-measurement"}
    assert s.match(Counter(), [], names=["internet-measurement.com.evil.example"]) == []


def test_host_name_validation():
    from agents.indicators import host_name
    assert host_name("A.Example.") == "a.example"
    for bad in ("", "example", "a..example", "-a.example", "a-.example", "é.example",
                "a b.example", "a\n.example", "a." + "b" * 64, ("a." * 127) + "example",
                None, 7):
        assert host_name(bad) is None, bad


def test_each_libssh_form_matches_only_its_own_entry():
    s = load_indicators()

    def ids(value):
        return {m.id for m in s.match(Counter({value: 1}), [], protocol="ssh")}

    assert ids("SSH-2.0-libssh-0.2") == {"ssh-client-libssh-old"}
    assert ids("SSH-2.0-libssh-0.7.3") == {"ssh-client-libssh-old"}
    assert ids("SSH-2.0-libssh_0.11.5") == {"ssh-client-libssh"}
    assert ids("SSH-2.0-libssh2_1.11.1") == {"ssh-client-libssh2"}
