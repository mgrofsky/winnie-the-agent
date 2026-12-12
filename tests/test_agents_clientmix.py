"""The client mix: known client families per source in the evidence ledger and the
``client_mix`` rule."""

import datetime
import json
import tomllib

import pytest

from agent_fakes import GOOD_TRIAGE, T0, FakeJsonLLM, trap_event, ts, write_log
from agents import chain, identity
from agents.behaviours import DEFAULT_DIR, BehaviourMatch, ClientFamily, RuleFile, RuleSet, \
    load_rules
from agents.indicators import load_indicators
from agents.sessions import parse_log
from agents.triage import LEDGER_FILE, findings_lines, load_records, run_triage

IP = "203.0.113.41"
MIX_ID = "client-family-mix"
MIN = datetime.timedelta(minutes=1)
INDICATORS = load_indicators()
FAMILIES = chain.ClientFamilies(INDICATORS)

SQLMAP = "sqlmap/1.8.2#stable (https://sqlmap.org)"
NUCLEI = "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)"
REQUESTS = "python-requests/2.32.3"
GO_HTTP = "Go-http-client/1.1"
NMAP_UA = "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"
CENSYS = "Mozilla/5.0 (compatible; CensysInspect/1.1; +https://about.censys.io/)"
BROWSER = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"


# ---- synthetic events --------------------------------------------------------------------

def http(ip, minutes, client, path="/", task=None, **data):
    return trap_event("http", "command", ip, task or f"http-{client[:8]}-{minutes}", minutes,
                      dst_port=80, client=client,
                      data={"method": "GET", "path": path, "query": "", "status": 404,
                            "host": "web01", **data})


def sip(ip, minutes, client, task=None, transport="tcp", **data):
    return trap_event("sip", "register", ip, task or f"sip-{client[:8]}-{minutes}", minutes,
                      dst_port=5060, client=client, transport=transport, data=data)


def ssh(ip, minutes, client, sid=None, guesses=0):
    """One SSH connection that sends ``client`` and makes ``guesses`` failed attempts."""
    sid = sid or f"session-{client[-6:]}-{minutes}"
    base = {"level": "INFO", "task_name": sid, "src_ip": ip, "src_port": 50000,
            "dst_ip": "10.0.0.5", "dst_port": 22, "sensor_name": "t", "sensor_protocol": "ssh"}
    recs = [dict(base, timestamp=ts(minutes), message="SSH connection received"),
            dict(base, timestamp=ts(minutes + 1 / 600), message="SSH client version",
                 client=client)]
    for i in range(guesses):
        recs.append(dict(base, timestamp=ts(minutes + (i + 2) / 600),
                         message="Authentication failed", username="root", password=f"pw{i}"))
    recs.append(dict(base, timestamp=ts(minutes + (guesses + 2) / 600),
                     message="SSH connection closed"))
    return recs


def ledger_of(events, tmp_path, name="log.jsonl", families=FAMILIES):
    ledger = chain.Ledger(families=families)
    parse_log(write_log(tmp_path / name, events), ledger=ledger)
    return ledger


def mix(ledger, ip=IP, first=-30, last=30, rules=None):
    rs = rules or load_rules()
    return rs.evaluate_mix(ledger, ip, T0 + first * MIN, T0 + last * MIN)


def names(found):
    return [f.name for f in found[0].families] if found else []


# ---- the shipped rule and its bounds -------------------------------------------------------

def test_shipped_rule():
    rs = load_rules()
    [rule] = rs.mix_rules()
    assert (rule.id, rule.confidence, rule.window_seconds, rule.min_families, rule.classes) \
        == (MIX_ID, "low", 600, 3, ["framework", "tool"])
    assert len(rule.label) <= 120 and "shared" in rule.label
    # Every shipped rule, the fetched wordlist rule loaded or inactive.
    shipped = sum(len(tomllib.loads(p.read_text())["rules"])
                  for p in sorted(DEFAULT_DIR.glob("*.toml")))
    assert len(rs.rules) + len(rs.inactive) == shipped and rs.errors == []
    assert rs.narrative([BehaviourMatch(id=MIX_ID, kind="client_mix", label="x",
                                        confidence="low", count=3)]) == []


@pytest.mark.parametrize("bad", [
    {"window_seconds": 59}, {"window_seconds": 3601}, {"min_families": 1},
    {"min_families": chain.ITEMS_PER_SLOT + 1}, {"classes": []}, {"classes": ["tool", "tool"]},
    {"classes": ["scanner"]}, {"classes": ["tool", "framework", "research", "tool"]},
    {"families": 3},
])
def test_rule_bounds_are_enforced_at_load(bad):
    with pytest.raises(Exception):
        RuleFile.model_validate({"rules": [{"id": "cm", "kind": "client_mix", "label": "c",
                                            "confidence": "low", **bad}]})


def test_family_names_that_count_today():
    allowed = FAMILIES.allowed(["framework", "tool"])
    assert sorted(allowed.values(), key=str.casefold) == [
        "ARTEX", "AsyncSSH", "CyberStrikeAI", "ffuf", "Go net/http", "Go SSH library",
        "Headless Chrome", "HexStrike", "httpx", "JSch", "LeakIX l9explore", "LeakIX l9tcpid", "libssh", "libssh2",
        "NemesIIS PoC", "Nemesiis-Auditor", "Nmap",
        "nuclei", "Paramiko", "python-requests", "sippts", "sipsak", "SIPVicious", "sqlmap",
        "THC Hydra", "zgrab2"]
    research = set(FAMILIES.allowed(["research"]).values())
    assert research == {"Censys", "Net Systems Research", "ipip.net"}
    assert not research & set(allowed.values())


def test_every_service_fits_in_a_client_item():
    assert len(chain.SERVICES) < chain.OTHER_SERVICE
    item = chain.family_item(0xFFFFFFFF, "s3")
    assert item >> chain.FAMILY_SHIFT == 0xFFFFFFFF
    assert chain.SERVICES[item & chain.OTHER_SERVICE] == "s3"
    assert chain.family_item(1, "") & chain.OTHER_SERVICE == chain.OTHER_SERVICE


def test_resolve_matches_only_the_protocol_entries_and_caches_within_its_cap(monkeypatch):
    assert FAMILIES.resolve("http", SQLMAP) == (chain.family_hash("sqlmap", "tool"),)
    assert FAMILIES.resolve("ssh", SQLMAP) == ()
    assert FAMILIES.resolve("sip", "friendly-scanner") == (chain.family_hash("SIPVicious", "tool"),)
    assert FAMILIES.resolve("http", "friendly-scanner") == ()
    assert FAMILIES.resolve("http", BROWSER) == ()
    monkeypatch.setattr(chain, "FAMILY_CACHE_MAX", 8)
    fam = chain.ClientFamilies(INDICATORS)
    for i in range(100):
        fam.resolve("http", f"agent-{i}")
        assert len(fam._cache) <= 8
    assert fam.resolve("http", REQUESTS) == (chain.family_hash("python-requests", "tool"),)


# ---- must match ----------------------------------------------------------------------------

def test_three_http_families_inside_the_window_match(tmp_path):
    led = ledger_of([http(IP, 0, SQLMAP), http(IP, 3, NUCLEI), http(IP, 8, REQUESTS)], tmp_path)
    found = mix(led)
    assert [b.id for b in found] == [MIX_ID] and found[0].count == 3
    assert found[0].kind == "client_mix" and found[0].confidence == "low"
    assert names(found) == ["nuclei", "python-requests", "sqlmap"]
    assert all(f.services == ["http"] for f in found[0].families)


def test_three_families_across_http_ssh_and_sip_match(tmp_path):
    # The Go HTTP default and the Go SSH default are two families.
    events = http(IP, 0, GO_HTTP), *ssh(IP, 2, "SSH-2.0-Go"), sip(IP, 4, "friendly-scanner")
    found = mix(ledger_of(list(events), tmp_path))
    assert [(f.name, f.services) for f in found[0].families] == [
        ("Go net/http", ["http"]), ("Go SSH library", ["ssh"]), ("SIPVicious", ["sip"])]


def test_a_family_seen_on_two_services_lists_both(tmp_path):
    events = [http(IP, 0, NMAP_UA), *ssh(IP, 1, "SSH-2.0-Nmap-SSH2-Hostkey"),
              http(IP, 2, SQLMAP), http(IP, 3, REQUESTS)]
    found = mix(ledger_of(events, tmp_path))
    assert found[0].count == 3
    assert ("Nmap", ["ssh", "http"]) in [(f.name, f.services) for f in found[0].families]


def test_ipv6_sources_group_by_64(tmp_path):
    events = [http("2001:db8:5:6::1", 0, SQLMAP), http("2001:db8:5:6::2", 1, NUCLEI),
              *ssh("2001:db8:5:6:ffff::9", 2, "SSH-2.0-paramiko_3.4.0")]
    led = ledger_of(events, tmp_path)
    assert list(led.sources) == ["2001:db8:5:6::"]
    assert mix(led, ip="2001:db8:5:6::/64")[0].count == 3
    assert mix(led, ip="2001:db8:5:7::1") == []


# ---- must stay quiet -----------------------------------------------------------------------

def test_two_families_do_not_match(tmp_path):
    assert mix(ledger_of([http(IP, 0, SQLMAP), http(IP, 1, NUCLEI)], tmp_path)) == []


def test_three_families_spread_over_more_than_the_window_do_not_match(tmp_path):
    led = ledger_of([http(IP, 0, SQLMAP), http(IP, 6, NUCLEI), http(IP, 12, REQUESTS)],
                    tmp_path)
    assert mix(led) == []


def test_the_same_family_through_two_indicators_counts_once(tmp_path):
    # Nmap's user agent and its SSH host-key string are one family; so are the two libssh
    # string forms, and names compare after trimming and case-folding.
    events = [http(IP, 0, NMAP_UA), *ssh(IP, 1, "SSH-2.0-Nmap-SSH2-Hostkey"),
              *ssh(IP, 2, "SSH-2.0-libssh_0.10.6"), *ssh(IP, 3, "SSH-2.0-libssh-0.6.0")]
    assert mix(ledger_of(events, tmp_path)) == []
    assert chain.family_hash(" Nmap ") == chain.family_hash("nmap")


def test_unknown_strings_never_count(tmp_path):
    events = [http(IP, i / 10, f"Mozilla/5.0 custom-{i}") for i in range(60)]
    events += [http(IP, 1, BROWSER), *ssh(IP, 2, "SSH-2.0-OpenSSH_9.6"),
               sip(IP, 3, "Linphone/5.2"), http(IP, 4, SQLMAP), http(IP, 5, NUCLEI)]
    led = ledger_of(events, tmp_path)
    assert mix(led) == []
    held = [i for src in led.sources.values() for slot in src["slots"].values()
            for i in slot.get(chain.CLIENT_KEY, [[]])[0]]
    assert len(held) == 2


def test_research_scanners_do_not_count_unless_the_rule_lists_them(tmp_path):
    led = ledger_of([http(IP, 0, CENSYS), http(IP, 1, SQLMAP), http(IP, 2, NUCLEI)], tmp_path)
    assert mix(led) == []
    rs = RuleSet(RuleFile.model_validate({"rules": [{
        "id": "with-research", "kind": "client_mix", "label": "c", "confidence": "low",
        "classes": ["framework", "tool", "research"]}]}).rules)
    assert names(mix(led, rules=rs)) == ["Censys", "nuclei", "sqlmap"]


def test_a_family_named_by_entries_of_two_classes_counts_only_through_an_allowed_entry(tmp_path):
    from agents.indicators import Indicator, IndicatorSet

    def entry(**kw):
        return Indicator.model_validate({
            "type": "user_agent", "match": "exact", "label": "x", "confidence": "low",
            "sources": ["https://example.com/report"], "reported": "2026-10-01", **kw})

    fam = chain.ClientFamilies(IndicatorSet(INDICATORS.entries + [
        entry(id="shared-research", value="SharedSurvey/1.0", tool="Shared family",
              **{"class": "research"}),
        entry(id="shared-tool", value="SharedTool/1.0", tool="shared family",
              **{"class": "tool"})]))
    # Only the research entry matched: the family does not count toward the default rule.
    led = ledger_of([http(IP, 0, "SharedSurvey/1.0"), http(IP, 1, SQLMAP), http(IP, 2, NUCLEI)],
                    tmp_path, families=fam)
    assert mix(led) == []
    # The tool entry matched: it counts, once, whichever entries named it.
    led = ledger_of([http(IP, 0, "SharedSurvey/1.0"), http(IP, 0, "SharedTool/1.0"),
                     http(IP, 1, SQLMAP), http(IP, 2, NUCLEI)], tmp_path, "b.jsonl",
                    families=fam)
    found = mix(led)
    assert found and found[0].count == 3
    assert [n.casefold() for n in names(found)] == ["nuclei", "shared family", "sqlmap"]


def test_an_unverified_udp_source_adds_nothing(tmp_path):
    events = [sip(IP, 0, ua, transport="udp", nonce_verified=False)
              for ua in ("friendly-scanner", "pplsip", "sipsak 0.9.8")]
    events += [http(IP, 1, SQLMAP), http(IP, 2, NUCLEI)]
    led = ledger_of(events, tmp_path)
    assert mix(led) == []
    verified = [sip(IP, 0, "friendly-scanner", transport="udp", nonce_verified=True)]
    assert mix(ledger_of(events + verified, tmp_path, "b.jsonl"))[0].count == 3


def test_a_sip_register_flood_from_one_tool_stays_quiet(tmp_path):
    flood = [trap_event("sip", "auth_attempt", IP, f"sip-{i}", i / 400, dst_port=5060,
                        transport="udp", client="friendly-scanner", username="100",
                        password=f"p{i}", data={"nonce_verified": True, "method": "digest"})
             for i in range(3000)]
    led = ledger_of(flood, tmp_path, families=chain.ClientFamilies(INDICATORS))
    assert mix(led) == [] and led.slots <= 9
    assert len(led.families._cache) == 1


def test_one_path_tens_of_thousands_of_times_with_one_agent_stays_quiet(tmp_path):
    led = ledger_of([http(IP, i / 2500, GO_HTTP, path="/wp-login.php", task=f"h{i}")
                     for i in range(20_000)], tmp_path)
    assert mix(led) == []
    for src in led.sources.values():
        for slot in src["slots"].values():
            assert len(slot[chain.CLIENT_KEY][0]) == 1


def test_ssh_guessing_alone_with_one_client_stays_quiet(tmp_path):
    events = []
    for k in range(300):
        events += ssh(IP, k / 40, "SSH-2.0-libssh2_1.11.0", sid=f"session-{k}", guesses=10)
    assert mix(ledger_of(events, tmp_path)) == []


def test_no_family_index_records_and_matches_nothing(tmp_path):
    events = [http(IP, 0, SQLMAP), http(IP, 1, NUCLEI), http(IP, 2, REQUESTS)]
    led = ledger_of(events, tmp_path, families=None)
    assert all(chain.CLIENT_KEY not in slot for src in led.sources.values()
               for slot in src["slots"].values())
    assert "clients" not in led.to_json()
    assert mix(led) == []
    led.families = FAMILIES
    assert mix(led) == []                             # nothing was recorded


# ---- the ledger file -----------------------------------------------------------------------

MIX_EVENTS = [http(IP, 0, SQLMAP), *ssh(IP, 1, "SSH-2.0-Go", guesses=3),
              sip(IP, 2, "friendly-scanner")]


def test_round_trip_keeps_client_evidence_out_of_the_stage_slots(tmp_path):
    led = ledger_of(MIX_EVENTS, tmp_path)
    path = tmp_path / "state" / LEDGER_FILE
    chain.save(led, path)
    raw = json.loads(path.read_text())
    assert raw["version"] == 1 and set(raw) == {"version", "sources", "clients"}
    for src in raw["sources"].values():
        for slot in src["slots"].values():
            assert set(slot) <= {"s", "e", "p", "a"}
    back = chain.load(path)
    assert back.to_json() == led.to_json() and back.slots == led.slots
    back.families = FAMILIES
    assert mix(back)[0].count == 3


def test_a_file_without_clients_loads_and_a_reader_of_stages_only_sees_the_same_stages(
        tmp_path):
    led = ledger_of(MIX_EVENTS, tmp_path)
    raw = led.to_json()
    old = {"version": 1, "sources": raw["sources"]}   # what a reader of stages only keeps
    stages_only = chain.Ledger.from_json(json.loads(json.dumps(old)))
    rule = load_rules().chain_rules()[0]
    for ledger in (led, stages_only):
        assert ledger.best_window(IP, T0 - 30 * MIN, T0 + 30 * MIN, rule.window_seconds,
                                  rule.thresholds(), 1) == \
            led.best_window(IP, T0 - 30 * MIN, T0 + 30 * MIN, rule.window_seconds,
                            rule.thresholds(), 1)
    assert stages_only.slots == led.slots
    stages_only.families = FAMILIES
    assert mix(stages_only) == []


@pytest.mark.parametrize("clients", [
    [], {"192.0.2.9": {"1": [[1], 1, 0, 0]}}, {IP: []}, {IP: {"1": [[1], 1, 0, 0]}},
    {IP: {"x": [[1], 1, 0, 0]}}, "MINUTE:[[1], 1, 5, 2]", "MINUTE:[[true], 1, 0, 0]",
    "MINUTE:[[1], 1, 0]", "MINUTE:[" + json.dumps(list(range(20))) + ", 1, 0, 0]",
])
def test_bad_client_evidence_is_a_bad_file(tmp_path, caplog, clients):
    raw = ledger_of(MIX_EVENTS, tmp_path).to_json()
    if isinstance(clients, str):
        minute = next(iter(raw["clients"][IP]))
        clients = {IP: {minute: json.loads(clients.split(":", 1)[1])}}
    raw["clients"] = clients
    path = tmp_path / "l.json"
    path.write_text(json.dumps(raw))
    assert chain.load(path).sources == {}
    assert "starting empty" in caplog.text


def test_merging_with_client_evidence_is_idempotent_and_independent_of_order(tmp_path):
    a = ledger_of(MIX_EVENTS[:3], tmp_path, "a.jsonl")
    b = ledger_of(MIX_EVENTS[3:], tmp_path, "b.jsonl")
    ab, ba = chain.Ledger(), chain.Ledger()
    for x in (a, b, a):
        ab.merge(x)
    for x in (b, a, b):
        ba.merge(x)
    assert ab.to_json() == ba.to_json() == ledger_of(MIX_EVENTS, tmp_path, "c.jsonl").to_json()


def test_a_full_client_entry_keeps_its_smallest_items():
    led = chain.Ledger()
    items = [chain.family_item(chain.family_hash(f"tool-{i}"), "http") for i in range(40)]
    for item in items:
        led.add(IP, T0, chain.CLIENT, item, "http")
    [slot] = led.sources[IP]["slots"].values()
    assert slot[chain.CLIENT_KEY][0] == sorted(items)[:chain.ITEMS_PER_SLOT]


def test_caps_and_pruning_cover_client_evidence(monkeypatch):
    monkeypatch.setattr(chain, "MAX_SOURCES", 20)
    monkeypatch.setattr(chain, "MAX_TOTAL_SLOTS", 30)
    monkeypatch.setattr(chain, "MAX_SLOTS_PER_SOURCE", 4)
    led = chain.Ledger(families=FAMILIES)
    for i in range(300):
        rec = http(f"198.51.100.{i % 100}", i, SQLMAP)
        led.observe(rec, T0 + i * MIN, "http", rec["src_ip"], True)
    led.trim()
    assert len(led.sources) <= 20 and led.slots <= 30
    assert led.slots == sum(len(s["slots"]) for s in led.sources.values())
    assert all(len(s["slots"]) <= 4 for s in led.sources.values())
    monkeypatch.setattr(chain, "RETENTION_SECONDS", 10 * 60)
    led.prune()
    newest = max(s["seen"] for s in led.sources.values()) // 60
    assert all(m >= newest - 10 for s in led.sources.values() for m in s["slots"])
    assert all(chain.CLIENT_KEY in slot for s in led.sources.values()
               for slot in s["slots"].values())


def test_worst_case_file_size_with_client_evidence(tmp_path):
    led = chain.Ledger()
    for s in range(20):
        ip = f"198.51.100.{s}"
        for m in range(60):
            at = T0 + m * MIN
            for i in range(40):
                led.add(ip, at, "sweep", 1 + (i * 977 + m) % 65535, "ssh")
                for stage in ("enumeration", "probing", "authentication"):
                    led.add(ip, at, stage, chain.short_hash(ip, m, i, stage), "http")
                led.add(ip, at, chain.CLIENT, chain.family_item(
                    chain.short_hash(ip, m, i), chain.SERVICES[i % len(chain.SERVICES)]),
                    "http")
    chain.save(led, tmp_path / "l.json")
    per_slot = (tmp_path / "l.json").stat().st_size / led.slots
    assert per_slot < 1250
    assert per_slot * chain.MAX_TOTAL_SLOTS < chain.MAX_FILE_BYTES


# ---- triage: records -----------------------------------------------------------------------

FINAL = T0 + 5 * 60 * MIN


def _mix_log():
    return [http(IP, 0, SQLMAP), http(IP, 1, NUCLEI), *ssh(IP, 2, "SSH-2.0-Go", guesses=2),
            sip(IP, 3, "friendly-scanner"), http("198.51.100.77", 0, SQLMAP)]


def _matches(reports):
    return {r.id: b for r in load_records(reports) for b in r.behaviours if b.id == MIX_ID}


def test_matched_records_carry_the_families_and_services(tmp_path):
    log = write_log(tmp_path / "log.jsonl", _mix_log())
    run_triage(log, tmp_path / "reports", None, now=FINAL, rules=load_rules(),
               indicators=INDICATORS)
    got = _matches(tmp_path / "reports")
    assert sorted(got) == sorted(f"campaign-{p}-203_0_113_41-{T0:%Y%m%dT%H%M}"
                                 for p in ("http", "ssh", "sip"))
    b = next(iter(got.values()))
    assert b.count == 4 and b.kind == "client_mix" and b.stages == []
    assert [(f.name, f.services) for f in b.families] == [
        ("Go SSH library", ["ssh"]), ("nuclei", ["http"]), ("SIPVicious", ["sip"]),
        ("sqlmap", ["http"])]
    assert (tmp_path / "reports" / "state" / LEDGER_FILE).is_file()
    r = next(r for r in load_records(tmp_path / "reports") if r.protocol == "http"
             and r.src_ip == IP)
    line = next(x for x in findings_lines(r) if x.startswith("several known client families"))
    assert line.endswith("low confidence, 4 client families: Go SSH library (ssh), nuclei "
                         "(http), SIPVicious (sip), sqlmap (http)")
    # A tool named on the record itself comes before the hint about its address.
    assert identity.of_record(r)["class"] == "tool"
    assert identity.identity(r.behaviours, []) == {
        "class": "behaviour", "label": "Several known client families from one source"}


def test_without_indicators_the_rule_matches_nothing(tmp_path):
    log = write_log(tmp_path / "log.jsonl", _mix_log())
    run_triage(log, tmp_path / "reports", None, now=FINAL, rules=load_rules())
    assert _matches(tmp_path / "reports") == {}
    raw = json.loads((tmp_path / "reports" / "state" / LEDGER_FILE).read_text())
    assert "clients" not in raw


def test_a_split_run_gives_the_same_matches_from_the_stored_ledger(tmp_path):
    events = _mix_log()
    whole, split = tmp_path / "whole", tmp_path / "split"
    for d in (whole, split):
        d.mkdir()
    run_triage(write_log(whole / "log.jsonl", events), whole / "reports", None, now=FINAL,
               rules=load_rules(), indicators=INDICATORS)
    log = write_log(split / "log.jsonl", events[:2])
    run_triage(log, split / "reports", None, now=T0 + 2 * MIN, rules=load_rules(),
               indicators=INDICATORS)
    write_log(log, events)
    run_triage(log, split / "reports", None, now=FINAL, rules=load_rules(),
               indicators=INDICATORS)
    assert {k: v.model_dump() for k, v in _matches(split / "reports").items()} == \
        {k: v.model_dump() for k, v in _matches(whole / "reports").items()}


@pytest.mark.usefixtures("public_test_net")
def test_a_mix_match_changes_nothing_else_and_asks_no_model(tmp_path):
    from agents.detect import blocklist_rows, record_reasons

    (tmp_path / "plain").mkdir()
    (tmp_path / "found").mkdir()
    write_log(tmp_path / "plain" / "log.jsonl", _mix_log())
    run_triage(tmp_path / "plain" / "log.jsonl", tmp_path / "plain" / "reports", None,
               now=FINAL, indicators=INDICATORS)
    llm = FakeJsonLLM(GOOD_TRIAGE)
    log = write_log(tmp_path / "found" / "log.jsonl", _mix_log())
    out = run_triage(log, tmp_path / "found" / "reports", llm, now=FINAL, rules=load_rules(),
                     indicators=INDICATORS)
    assert out["llm_calls"] == 0 and llm.calls == []
    plain = {r.id: r for r in load_records(tmp_path / "plain" / "reports")}
    found = {r.id: r for r in load_records(tmp_path / "found" / "reports")}
    assert plain.keys() == found.keys()
    assert sum(1 for r in found.values() if any(b.id == MIX_ID for b in r.behaviours)) == 3
    for r in found.values():
        p = plain[r.id]
        strip = {"behaviours", "llm_used"}
        assert r.model_dump(exclude=strip) == p.model_dump(exclude=strip)
        assert record_reasons(r) == record_reasons(p)
    assert blocklist_rows(list(found.values()), now=FINAL) == \
        blocklist_rows(list(plain.values()), now=FINAL)


def test_the_read_only_report_counts_the_rule(tmp_path):
    from agents.triage import behaviour_report

    log = write_log(tmp_path / "log.jsonl", _mix_log())
    report = behaviour_report(log, load_rules(), now=FINAL, indicators=INDICATORS)
    assert report["rules"][MIX_ID]["records"] == 3
    assert report["rules"][MIX_ID]["sources"] == 1


def test_a_playbook_condition_can_name_the_rule(tmp_path):
    from agents.playbooks import Conditions, derive_facts, matches

    log = write_log(tmp_path / "log.jsonl", _mix_log())
    run_triage(log, tmp_path / "reports", None, now=FINAL, rules=load_rules(),
               indicators=INDICATORS)
    records = load_records(tmp_path / "reports")
    hit = next(r for r in records if r.src_ip == IP)
    miss = next(r for r in records if r.src_ip != IP)
    cond = Conditions(behaviours_any=[MIX_ID])
    assert matches(cond, hit, derive_facts(hit))
    assert not matches(cond, miss, derive_facts(miss))


def test_family_names_on_a_match_are_bounded_text():
    with pytest.raises(Exception):
        ClientFamily(name="x" * 41)
    with pytest.raises(Exception):
        BehaviourMatch(id=MIX_ID, label="l", confidence="low", count=40,
                       families=[ClientFamily(name=f"f{i}") for i in range(33)])
    hostile = ClientFamily(name="<svg onload=alert(1)>", services=["http"])
    assert hostile.name == "<svg onload=alert(1)>"
