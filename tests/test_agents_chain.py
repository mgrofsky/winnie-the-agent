"""The cross-service chain: the per-source evidence ledger and the ``service_chain`` rule."""

import datetime
import json
import shutil

import pytest

from agent_fakes import GOOD_TRIAGE, T0, FakeJsonLLM, b64, ssh_session, trap_event, ts, write_log
from agents import chain
from agents.behaviours import RuleFile, RuleSet, load_rules
from agents.sessions import parse_log
from agents.triage import LEDGER_FILE, findings_lines, load_records, run_triage

IP = "203.0.113.40"
CHAIN_ID = "cross-service-chain"
MIN = datetime.timedelta(minutes=1)


# ---- synthetic events --------------------------------------------------------------------

def connect(ip, minutes, port, protocol="ftp", task=None, **fields):
    return trap_event(protocol, "connection", ip, task or f"{protocol}-{port}-{minutes}", minutes,
                      dst_port=port, **fields)


def sweep(ip, minutes, ports=(21, 23, 3306)):
    names = {21: "ftp", 23: "telnet", 3306: "mysql", 6379: "redis", 25: "smtp", 5432: "postgres"}
    return [connect(ip, minutes + i / 60, p, names.get(p, "ftp")) for i, p in enumerate(ports)]


def http(ip, minutes, path, status=404, task=None, query="", body=None, method="GET", **data):
    d = {"method": method, "path": path, "query": query, "status": status, "host": "web01",
         **data}
    if body is not None:
        d["body"] = body
    return trap_event("http", "command", ip, task or f"http-{path}-{minutes}", minutes,
                      dst_port=80, data=d)


def enum(ip, minutes, n=10):
    return [http(ip, minutes + i / 60, f"/p{i}") for i in range(n)]


def probes(ip, minutes, n=2):
    return [http(ip, minutes + i / 60, "/search", query=f"q=1%27%20or%20%271%27=%27{i}")
            for i in range(n)]


def ssh_guess(ip, minutes, n=3, sid=None):
    """One login-only SSH connection with ``n`` failed password attempts."""
    sid = sid or f"session-g{minutes}"
    base = {"level": "INFO", "task_name": sid, "src_ip": ip, "src_port": 50000,
            "dst_ip": "10.0.0.5", "dst_port": 22, "sensor_name": "t", "sensor_protocol": "ssh"}
    recs = [dict(base, timestamp=ts(minutes), message="SSH connection received")]
    for i in range(n):
        recs.append(dict(base, timestamp=ts(minutes + (i + 1) / 600),
                         message="Authentication failed", username="root", password=f"pw{i}"))
    recs.append(dict(base, timestamp=ts(minutes + (n + 1) / 600), message="SSH connection closed"))
    return recs


def ledger_of(events, tmp_path, name="log.jsonl"):
    ledger = chain.Ledger()
    parse_log(write_log(tmp_path / name, events), ledger=ledger)
    return ledger


def ledger_of_list(events):
    """A ledger fed by ``Ledger.observe`` directly, as ``parse_log`` does."""
    from agents.sessions import _ts

    ledger = chain.Ledger()
    for e in events:
        verified = e.get("transport", "tcp") == "tcp"
        ledger.observe(e, _ts(e["timestamp"]), e["sensor_protocol"], e["src_ip"], verified)
    return ledger


def best(ledger, ip=IP, first=-30, last=30, min_stages=3, **kw):
    rule = load_rules().chain_rules()[0]
    th = {**rule.thresholds(), **kw}
    return ledger.best_window(ip, T0 + first * MIN, T0 + last * MIN, rule.window_seconds, th,
                              min_stages)


def stage_names(met):
    return [s["name"] for s in met] if met else []


# ---- the shipped rule --------------------------------------------------------------------

def test_shipped_rule():
    rs = load_rules()
    [rule] = rs.chain_rules()
    assert (rule.id, rule.confidence, rule.window_seconds, rule.min_stages) == (
        CHAIN_ID, "medium", 600, 3)
    assert rule.thresholds() == {"sweep": 3, "enumeration": 10, "probing": 2,
                                 "authentication": 3}
    assert "artex" not in (rule.label + rule.description).lower()
    m = rs.evaluate_chain(ledger_of_list(sweep(IP, 0) + enum(IP, 2) + ssh_guess(IP, 6)),
                          IP, T0, T0 + 7 * MIN)
    assert [b.id for b in m] == [CHAIN_ID] and rs.narrative(m) == []


@pytest.mark.parametrize("bad", [
    {"window_seconds": 59}, {"window_seconds": 3601}, {"min_stages": 1}, {"min_stages": 5},
    {"sweep_min_ports": 1}, {"enum_min_paths": chain.ITEMS_PER_SLOT + 1},
    {"probe_min_requests": 0}, {"auth_min_attempts": chain.ITEMS_PER_SLOT + 1},
])
def test_thresholds_are_bounded(bad):
    with pytest.raises(Exception):
        RuleFile.model_validate({"rules": [{"id": "cc", "kind": "service_chain", "label": "c",
                                            "confidence": "low", **bad}]})


def test_request_only_callers_are_unchanged():
    rs = load_rules()
    assert rs.evaluate([]) == []
    from agents.sessions import HttpRequest
    reqs = [HttpRequest(ts=T0, conn="c", method="GET", path=f"/p{i}") for i in range(50)]
    assert CHAIN_ID not in {b.id for b in rs.evaluate(reqs)}


# ---- must stay quiet ---------------------------------------------------------------------

def test_sip_register_flood_stays_quiet(tmp_path):
    flood = [trap_event("sip", "auth_attempt", IP, f"sip-{i}", i / 400, dst_port=5060,
                        transport="udp", username="100", password=f"p{i}",
                        data={"nonce_verified": True, "method": "digest"}) for i in range(3000)]
    led = ledger_of(flood, tmp_path)
    assert stage_names(best(led, min_stages=1)) == ["authentication"]
    assert best(led) is None
    assert led.slots <= 9                           # one slot per minute, whatever the rate
    for src in led.sources.values():
        for slot in src["slots"].values():
            assert all(len(e[0]) <= chain.ITEMS_PER_SLOT for e in slot.values())


def test_login_flood_with_injection_stays_at_two_stages(tmp_path):
    events = []
    for i in range(20_000):
        if i % 4 == 0:
            events.append(http(IP, i / 2500, "/login", status=401, method="POST", task=f"h{i}",
                               body=f"user=admin' or '1'='1&pw={i}"))
            events.append(trap_event("http", "auth_attempt", IP, f"h{i}", i / 2500, dst_port=80,
                                     username="admin' or '1'='1", password=str(i),
                                     data={"method": "form"}))
        else:
            events.append(http(IP, i / 2500, "/login", status=200, task=f"h{i}",
                               query=f"next=/home&r={i}"))
    led = ledger_of(events, tmp_path)
    assert stage_names(best(led, min_stages=2)) == ["probing", "authentication"]
    assert best(led) is None


def test_ssh_password_guessing_alone_stays_quiet(tmp_path):
    events = []
    for k in range(300):
        events += ssh_guess(IP, k / 40, n=10, sid=f"session-{k}")
    led = ledger_of(events, tmp_path)
    assert stage_names(best(led, min_stages=1)) == ["authentication"]
    assert best(led) is None


def test_sweep_alone_and_sweep_with_guessing_on_two_services_stay_quiet(tmp_path):
    led = ledger_of(sweep(IP, 0, ports=tuple(range(1000, 1200))), tmp_path)
    assert stage_names(best(led, min_stages=1)) == ["sweep"]
    events = sweep(IP, 0) + ssh_guess(IP, 1, n=500)
    events += [trap_event("ftp", "auth_attempt", IP, f"ftp-a{i}", 2 + i / 100, dst_port=21,
                          username="anonymous", password=f"p{i}") for i in range(500)]
    led = ledger_of(events, tmp_path, "b.jsonl")
    assert stage_names(best(led, min_stages=2)) == ["sweep", "authentication"]
    assert best(led) is None


def test_crawler_stays_quiet(tmp_path):
    led = ledger_of([http(IP, i / 10, f"/docs/page-{i}.html", status=200) for i in range(50)],
                    tmp_path)
    assert stage_names(best(led, min_stages=1)) == ["enumeration"]
    assert best(led) is None


def test_forged_udp_cannot_build_a_chain_for_another_address(tmp_path):
    # The address's own TCP traffic is one stage; forged UDP adds ports and attempts.
    events = enum(IP, 0)
    events += [trap_event("sip", "auth_attempt", IP, f"sip-{p}", 1, dst_port=p, transport="udp",
                          username="100", password="x", data={"source_verified": False})
               for p in range(5060, 5070)]
    events += [trap_event("sip", "register", IP, f"sipr-{p}", 1, dst_port=p, transport="udp")
               for p in range(5070, 5080)]
    led = ledger_of(events, tmp_path)
    assert stage_names(best(led, min_stages=1)) == ["enumeration"]


# ---- must match --------------------------------------------------------------------------

def test_sweep_enumeration_authentication_inside_ten_minutes(tmp_path):
    led = ledger_of(sweep(IP, 0) + enum(IP, 2) + ssh_guess(IP, 6), tmp_path)
    met = best(led)
    assert stage_names(met) == ["sweep", "enumeration", "authentication"]
    sw = met[0]
    assert sw["count"] == 5 and sw["services"] == ["ssh", "ftp", "telnet", "mysql", "http"]
    assert sw["first"] == T0.isoformat() and met[2]["services"] == ["ssh"]


def test_probing_instead_of_authentication(tmp_path):
    led = ledger_of(sweep(IP, 0) + enum(IP, 2) + probes(IP, 7), tmp_path)
    assert stage_names(best(led)) == ["sweep", "enumeration", "probing"]


def test_all_four_stages(tmp_path):
    led = ledger_of(sweep(IP, 0) + enum(IP, 2) + probes(IP, 5) + ssh_guess(IP, 8), tmp_path)
    assert stage_names(best(led)) == ["sweep", "enumeration", "probing", "authentication"]


def test_stages_spread_over_more_than_the_window_do_not_match(tmp_path):
    led = ledger_of(sweep(IP, 0) + enum(IP, 6) + ssh_guess(IP, 12), tmp_path)
    assert best(led) is None
    assert len(best(led, min_stages=2)) == 2


def test_a_record_outside_every_window_does_not_get_the_match(tmp_path):
    led = ledger_of(sweep(IP, 0) + enum(IP, 2) + ssh_guess(IP, 6) + sweep(IP, 40), tmp_path)
    assert best(led, first=0, last=7) is not None
    assert best(led, first=40, last=41) is None
    # Earliest best: the window starts at the first stage's minute.
    assert best(led, first=6, last=6)[0]["first"] == T0.isoformat()


def test_thresholds_exact_at_the_boundary(tmp_path):
    led = ledger_of(sweep(IP, 0, ports=(21, 23)) + enum(IP, 2, n=9) + ssh_guess(IP, 6, n=2),
                    tmp_path)
    assert best(led) is None
    assert stage_names(best(led, enumeration=9, authentication=2, sweep=2)) == [
        "sweep", "enumeration", "authentication"]


def test_ipv6_sources_group_by_64(tmp_path):
    a, b, c = "2001:db8:1:2::10", "2001:db8:1:2::20", "2001:db8:1:2:aa::1"
    led = ledger_of(sweep(a, 0) + enum(b, 2) + ssh_guess(c, 6), tmp_path)
    assert stage_names(best(led, ip="2001:db8:1:2::99")) == ["sweep", "enumeration",
                                                             "authentication"]


# ---- markers -----------------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    "/../../etc/passwd", "/a/..%5c..%5cwin.ini", "/x/%2e%2e/%2e%2e/", "q=1' or '1'='1",
    "q=1+union+select+1,2", "id=sleep(5)", "x=benchmark(1000,md5(1))", "f=a;cat /etc/hosts",
    "c=$(id)", "c=`id`", "u=a|id", "n={{7*7}}", "n=${jndi:x}", "<script>alert(1)</script>",
    "file=php://filter/resource=index", "q=%3Cscript%3E",
])
def test_markers_match_injection_and_traversal(text):
    assert chain.has_marker(text)


def _scenario_paths():
    from scenarios.loader import load_scenario

    out = set()

    def walk(value, key=""):
        if isinstance(value, dict):
            for k, v in value.items():
                walk(v, str(k))
                if isinstance(k, str) and k.startswith("/"):
                    out.add(k)               # OpenAPI document paths
        elif isinstance(value, list):
            for v in value:
                walk(v, key)
        elif isinstance(value, str) and "path" in key and value.startswith("/"):
            out.add(value)
    for name in ("api_platform", "bank", "contact_center", "dev_portal", "healthcare", "saas",
                 "sip_provider"):
        walk(load_scenario(name, seed="t").scenario.model_dump())
    return out


def test_markers_do_not_match_shipped_scenario_paths():
    paths = _scenario_paths()
    assert len(paths) > 100
    hits = [p for p in paths if chain.has_marker(p)]
    assert hits == []
    ordinary = ["/", "/favicon.ico", "/wp-login.php", "/.git/config", "/.env", "/cgi-bin/",
                "/api/v1/users?page=2&sort=name", "/search?q=hello+world", "/static/app.js",
                "/api/v1/projects/{id}", '{"username": "ops@example.org", "password": "x"}']
    assert [p for p in ordinary if chain.has_marker(p)] == []


# ---- the ledger: idempotence, bounds, storage --------------------------------------------

CHAIN_EVENTS = sweep(IP, 0) + enum(IP, 2) + probes(IP, 4) + ssh_guess(IP, 6)


def test_merging_is_idempotent_and_independent_of_order(tmp_path):
    whole = ledger_of(CHAIN_EVENTS, tmp_path, "a.jsonl")
    twice = ledger_of(CHAIN_EVENTS + CHAIN_EVENTS, tmp_path, "b.jsonl")
    half = len(CHAIN_EVENTS) // 2
    split = ledger_of(CHAIN_EVENTS[half:], tmp_path, "c.jsonl")
    split.merge(ledger_of(CHAIN_EVENTS[:half], tmp_path, "d.jsonl"))
    split.merge(whole)
    assert whole.to_json() == twice.to_json() == split.to_json()


def test_a_full_slot_keeps_its_smallest_items_in_any_order(tmp_path):
    events = [http(IP, 0, f"/a{i}") for i in range(200)]
    fwd, rev = ledger_of(events, tmp_path, "f.jsonl"), ledger_of(events[::-1], tmp_path, "r.jsonl")
    assert fwd.to_json() == rev.to_json()
    [slot] = fwd.sources[IP]["slots"].values()
    items = slot["e"][0]
    assert len(items) == chain.ITEMS_PER_SLOT and items == sorted(items)
    every = sorted(chain.short_hash(f"/a{i}") for i in range(200))
    assert items == every[:chain.ITEMS_PER_SLOT]


def test_short_hash_is_stable():
    import hashlib

    want = int.from_bytes(hashlib.blake2b(b"/p0", digest_size=4).digest(), "big")
    assert chain.short_hash("/p0") == want
    assert chain.short_hash("a", None, 1) == chain.short_hash("a", "", "1")


def test_sources_and_slots_are_bounded(monkeypatch):
    monkeypatch.setattr(chain, "MAX_SOURCES", 50)
    monkeypatch.setattr(chain, "MAX_TOTAL_SLOTS", 80)
    monkeypatch.setattr(chain, "MAX_SLOTS_PER_SOURCE", 5)
    led = chain.Ledger()
    for i in range(500):
        led.add(f"198.51.100.{i % 250}", T0 + i * MIN, "sweep", 22, "ssh")
    led.trim()
    assert len(led.sources) <= 50 and led.slots <= 80
    assert all(len(s["slots"]) <= 5 for s in led.sources.values())
    assert led.slots == sum(len(s["slots"]) for s in led.sources.values())
    # The least recently seen sources went first.
    assert min(s["seen"] for s in led.sources.values()) > int((T0 + 400 * MIN).timestamp())


def test_prune_uses_event_time():
    led = chain.Ledger()
    led.add(IP, T0, "sweep", 22, "ssh")
    led.add(IP, T0 + 7 * 60 * MIN, "sweep", 23, "telnet")
    led.add("198.51.100.1", T0 + 30 * MIN, "sweep", 21, "ftp")
    led.prune()
    assert list(led.sources) == [IP] and len(led.sources[IP]["slots"]) == 1
    old = chain.Ledger()
    old.add(IP, T0 - datetime.timedelta(days=400), "sweep", 22, "ssh")
    old.prune()
    assert old.slots == 1                            # an old log is pruned against itself


def test_worst_case_file_size(tmp_path):
    led = chain.Ledger()
    for s in range(20):
        ip = f"198.51.100.{s}"
        for m in range(60):
            at = T0 + m * MIN
            for i in range(40):
                led.add(ip, at, "sweep", 1 + (i * 977 + m) % 65535, "ssh")
                for stage in ("enumeration", "probing", "authentication"):
                    led.add(ip, at, stage, chain.short_hash(ip, m, i, stage), "http")
    chain.save(led, tmp_path / "l.json")
    per_slot = (tmp_path / "l.json").stat().st_size / led.slots
    assert per_slot < 1000
    assert per_slot * chain.MAX_TOTAL_SLOTS < chain.MAX_FILE_BYTES


def test_round_trip_and_bad_files(tmp_path, caplog):
    led = ledger_of(CHAIN_EVENTS, tmp_path)
    path = tmp_path / "state" / LEDGER_FILE
    chain.save(led, path)
    assert chain.load(path).to_json() == led.to_json()
    assert chain.load(tmp_path / "missing.json").sources == {}
    for text in ("{", "[]", '{"version": 2, "sources": {}}',
                 '{"version": 1, "sources": {"not-an-ip": {"seen": 1, "slots": {}}}}',
                 '{"version": 1, "sources": {"192.0.2.1": {"seen": 1, "slots": {"5": '
                 '{"s": [[1], 1, 70, 2]}}}}}',
                 '{"version": 1, "sources": {"192.0.2.1": {"seen": true, "slots": {}}}}'):
        path.write_text(text)
        caplog.clear()
        assert chain.load(path).sources == {}
        assert "starting empty" in caplog.text
    path.write_bytes(b" " * (chain.MAX_FILE_BYTES + 1))
    assert chain.load(path).sources == {}


def test_an_ipv6_source_survives_a_save_and_load(tmp_path):
    led = chain.Ledger()
    at = datetime.datetime(2026, 1, 5, 12, 0, tzinfo=datetime.timezone.utc)
    for port in (21, 22, 80):
        led.add("2001:db8:1:2::10", at, "sweep", port, "ssh")
    led.add("192.0.2.7", at, "sweep", 22, "ssh")
    path = tmp_path / "l.json"
    chain.save(led, path)
    back = chain.load(path)
    assert back.to_json() == led.to_json() and len(back.sources) == 2
    assert all(chain.source_key(key) == key for key in back.sources)
    back.add("2001:db8:1:2:ffff::1", at, "sweep", 443, "http")
    assert len(back.sources) == 2


def test_a_slot_minute_out_of_range_is_a_bad_file(tmp_path, caplog):
    path = tmp_path / "l.json"
    path.write_text('{"version": 1, "sources": {"192.0.2.1": {"seen": 1, "slots": {"'
                    + "9" * 40 + '": {"s": [[1], 1, 0, 2]}}}}}')
    assert chain.load(path).sources == {}
    assert "starting empty" in caplog.text


def test_a_ledger_without_caps_keeps_every_source_while_recording(monkeypatch):
    monkeypatch.setattr(chain, "MAX_SOURCES", 5)
    monkeypatch.setattr(chain, "MAX_TOTAL_SLOTS", 5)
    monkeypatch.setattr(chain, "MAX_SLOTS_PER_SOURCE", 2)
    at = datetime.datetime(2026, 1, 5, 12, 0, tzinfo=datetime.timezone.utc)
    capped, whole = chain.Ledger(), chain.Ledger(bounded=False)
    for led in (capped, whole):
        for i in range(40):
            for m in range(4):
                led.add(f"192.0.2.{i}", at + datetime.timedelta(minutes=m), "sweep", 22, "ssh")
    assert len(whole.sources) == 40 and whole.slots == 160
    assert len(capped.sources) <= 10 and capped.slots <= 20


# ---- triage: records, run timing ---------------------------------------------------------

def _chain_log():
    """A chain straddling 12:00: a sweep at 11:57, SSH guessing at 11:59, ten 404 paths at
    12:04, probing at 12:12, and a later sweep of the same source at 14:30."""
    return (sweep(IP, -3) + ssh_guess(IP, -1) + enum(IP, 4) + probes(IP, 12)
            + sweep(IP, 150, ports=(21,)))


def _matches(reports):
    out = {}
    for r in load_records(reports):
        for b in r.behaviours:
            if b.id == CHAIN_ID:
                out[r.id] = b.model_dump()
    return out


def _triage(tmp_path, events, now, **kw):
    log = tmp_path / "log.jsonl"
    write_log(log, events)
    kw.setdefault("rules", load_rules())
    return run_triage(log, tmp_path / "reports", None, now=now, **kw)


FINAL = T0 + 5 * 60 * MIN


def _once(tmp_path):
    _triage(tmp_path, _chain_log(), FINAL)
    return _matches(tmp_path / "reports")


def test_matched_records_in_one_run(tmp_path):
    got = _once(tmp_path)
    hour11 = T0 - 60 * MIN
    assert sorted(got) == sorted(
        [f"campaign-{p}-203_0_113_40-{hour11:%Y%m%dT%H%M}" for p in ("ftp", "telnet", "mysql",
                                                                      "ssh")]
        + [f"campaign-http-203_0_113_40-{T0:%Y%m%dT%H%M}"])
    m = next(iter(got.values()))
    assert m["count"] == 3 and [s["name"] for s in m["stages"]] == [
        "sweep", "enumeration", "authentication"]
    assert (m["first_seq"], m["last_seq"]) == (None, None)
    # The later sweep of the same source, outside every window, is written without it.
    later = [r for r in load_records(tmp_path / "reports") if r.first_seen.startswith(
        (T0 + 150 * MIN).strftime("%Y-%m-%dT%H"))]
    assert len(later) == 1 and later[0].behaviours == []


def _split(tmp_path, save_ledger=True, monkeypatch=None):
    """Run at 12:11 over the lines logged by then, then at the end over the whole log."""
    events = _chain_log()
    first = [e for e in events if e["timestamp"] <= ts(11)]
    assert len(first) < len(events)
    if not save_ledger:
        monkeypatch.setattr(chain, "save", lambda ledger, path: None)
    _triage(tmp_path, first, T0 + 11 * MIN)
    written_early = set(_matches(tmp_path / "reports"))
    _triage(tmp_path, events, FINAL)
    return written_early, _matches(tmp_path / "reports")


def test_split_mid_chain_gives_the_same_matches(tmp_path):
    (tmp_path / "once").mkdir()
    (tmp_path / "split").mkdir()
    once = _once(tmp_path / "once")
    early, split = _split(tmp_path / "split")
    assert len(early) == 4                           # the 11:00 campaigns, written at 12:11
    assert split == once


def test_split_needs_the_stored_ledger(tmp_path, monkeypatch):
    (tmp_path / "once").mkdir()
    (tmp_path / "split").mkdir()
    once = _once(tmp_path / "once")
    _, split = _split(tmp_path / "split", save_ledger=False, monkeypatch=monkeypatch)
    http_id = f"campaign-http-203_0_113_40-{T0:%Y%m%dT%H%M}"
    assert http_id in once and http_id not in split


def _deferred(tmp_path):
    out = _triage(tmp_path, _chain_log(), FINAL, max_records_per_run=4)
    assert len(out["deferred"]) == 2                 # the 12:00 HTTP and the 14:00 campaigns
    # The offset moved past the 11:00 lines; the deferred campaign is evaluated next run,
    # over the same file, which is read from the offset.
    from agents.sessions import Cursor
    offset = Cursor(tmp_path / "reports" / "state" / "triage_cursor.json").offset
    out = run_triage(tmp_path / "log.jsonl", tmp_path / "reports", None, now=FINAL + MIN,
                     rules=load_rules())
    assert offset > 0 and out["bytes_read"] < (tmp_path / "log.jsonl").stat().st_size
    return _matches(tmp_path / "reports")


def test_a_deferred_campaign_gets_the_same_match(tmp_path):
    (tmp_path / "once").mkdir()
    (tmp_path / "defer").mkdir()
    assert _deferred(tmp_path / "defer") == _once(tmp_path / "once")


def test_a_deferred_campaign_needs_the_stored_ledger(tmp_path, monkeypatch):
    (tmp_path / "once").mkdir()
    (tmp_path / "defer").mkdir()
    once = _once(tmp_path / "once")
    monkeypatch.setattr(chain, "save", lambda ledger, path: None)
    got = _deferred(tmp_path / "defer")
    assert set(once) - set(got) == {f"campaign-http-203_0_113_40-{T0:%Y%m%dT%H%M}"}


def test_the_same_lines_parsed_twice_or_reread_from_zero_change_nothing(tmp_path):
    (tmp_path / "once").mkdir()
    once = _once(tmp_path / "once")
    state = tmp_path / "once" / "reports" / "state"
    stored = (state / LEDGER_FILE).read_text()
    # A rotated log (new inode, same content) is read from offset 0 again.
    log = tmp_path / "once" / "log.jsonl"
    shutil.copy(log, tmp_path / "copy.jsonl")
    log.unlink()
    shutil.copy(tmp_path / "copy.jsonl", log)
    run_triage(log, tmp_path / "once" / "reports", None, now=FINAL + MIN, rules=load_rules())
    assert (state / LEDGER_FILE).read_text() == stored
    assert _matches(tmp_path / "once" / "reports") == once


def test_an_ipv6_campaign_gets_the_match(tmp_path):
    a, b = "2001:db8:1:2::10", "2001:db8:1:2::20"       # one /64, one source
    _triage(tmp_path, sweep(a, 0) + enum(b, 2) + ssh_guess(a, 5), FINAL)
    got = _matches(tmp_path / "reports")
    assert len(got) == 5                                 # ftp, telnet, mysql, http, ssh
    records = {r.id: r for r in load_records(tmp_path / "reports")}
    assert {records[rid].src_ip for rid in got} == {"2001:db8:1:2::/64"}
    assert all(m["count"] == 3 for m in got.values())
    # The stored ledger loads again with its IPv6 source.
    stored = chain.load(tmp_path / "reports" / "state" / LEDGER_FILE)
    assert list(stored.sources) == ["2001:db8:1:2::"]


def test_a_window_longer_than_the_grace_holds_campaigns_back(tmp_path):
    rules = RuleSet(RuleFile.model_validate({"rules": [
        {"id": "long-chain", "kind": "service_chain", "label": "long", "confidence": "low",
         "window_seconds": 1800}]}).rules)
    out = _triage(tmp_path, _chain_log(), T0 + 11 * MIN, rules=rules)
    assert out["written"] == []                      # 11:00 campaigns wait until 12:30
    out = _triage(tmp_path, _chain_log(), T0 + 31 * MIN, rules=rules)
    assert len(out["written"]) == 4


def test_session_auth_feeds_the_chain_and_the_session_record_has_no_match(tmp_path):
    events = sweep(IP, 0) + enum(IP, 2)
    events += ssh_session("session-cmd", IP, ["id", "uname -a"], start=6)
    # Two more failed attempts on the same connection make three.
    for i in range(2):
        events.append({"timestamp": ts(6.05 + i / 100), "level": "INFO",
                       "task_name": "session-cmd", "src_ip": IP, "src_port": 50000,
                       "dst_ip": "10.0.0.5", "dst_port": 22, "sensor_name": "t",
                       "sensor_protocol": "ssh", "message": "Authentication failed",
                       "username": "root", "password": f"x{i}"})
    events.sort(key=lambda e: e["timestamp"])
    _triage(tmp_path, events, FINAL)
    records = {r.kind: r for r in load_records(tmp_path / "reports") if r.protocol in ("ssh",
                                                                                        "http")}
    assert records["session"].behaviours == []
    http_rec = next(r for r in load_records(tmp_path / "reports") if r.protocol == "http")
    [m] = [b for b in http_rec.behaviours if b.id == CHAIN_ID]
    assert [s.name for s in m.stages][-1] == "authentication"
    assert m.stages[-1].services == ["ssh"]


def test_dry_run_writes_no_ledger(tmp_path):
    out = _triage(tmp_path, _chain_log(), FINAL, dry_run=True)
    assert out["written"] and not (tmp_path / "reports").exists()


# ---- the match on the record -------------------------------------------------------------

@pytest.mark.usefixtures("public_test_net")
def test_a_chain_match_changes_nothing_else_and_asks_no_model(tmp_path):
    from agents.detect import blocklist_rows, record_reasons

    (tmp_path / "plain").mkdir()
    (tmp_path / "found").mkdir()
    write_log(tmp_path / "plain" / "log.jsonl", _chain_log())
    run_triage(tmp_path / "plain" / "log.jsonl", tmp_path / "plain" / "reports", None, now=FINAL)
    llm = FakeJsonLLM(GOOD_TRIAGE)
    log = write_log(tmp_path / "found" / "log.jsonl", _chain_log())
    out = run_triage(log, tmp_path / "found" / "reports", llm, now=FINAL, rules=load_rules())
    assert out["llm_calls"] == 0 and llm.calls == []
    plain = {r.id: r for r in load_records(tmp_path / "plain" / "reports")}
    found = {r.id: r for r in load_records(tmp_path / "found" / "reports")}
    assert plain.keys() == found.keys()
    matched = [r for r in found.values() if r.behaviours]
    assert len(matched) == 5
    for r in matched:
        p = plain[r.id]
        strip = {"indicator_matches", "behaviours", "llm_used"}
        assert r.model_dump(exclude=strip) == p.model_dump(exclude=strip)
        assert record_reasons(r) == record_reasons(p)
        assert r.high_signal == p.high_signal
    assert blocklist_rows(list(found.values()), now=FINAL) == \
        blocklist_rows(list(plain.values()), now=FINAL)


def test_findings_line_names_the_stages_and_times(tmp_path):
    _triage(tmp_path, _chain_log(), FINAL)
    r = next(r for r in load_records(tmp_path / "reports") if r.protocol == "http")
    line = next(x for x in findings_lines(r) if x.startswith("multi-stage activity"))
    assert line.endswith("medium confidence, 3 stages: sweep 11:57-12:04 (ssh, ftp, telnet, "
                         "mysql, http), enumeration 12:04 (http), authentication 11:59 (ssh) UTC")


def test_old_records_and_matches_still_validate(tmp_path):
    _triage(tmp_path, _chain_log(), FINAL)
    path = next((tmp_path / "reports" / "campaigns").glob("*http*.json"))
    raw = json.loads(path.read_text())
    for b in raw["behaviours"]:
        b.pop("stages")
    path.write_text(json.dumps(raw))
    r = next(r for r in load_records(tmp_path / "reports") if r.protocol == "http")
    assert r.behaviours[0].stages == []
