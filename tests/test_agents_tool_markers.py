"""Request bodies and file names as indicator values, the HexStrike, CyberStrikeAI and
ARTEX client strings and markers, the observed reconnaissance requests and object names,
and the HexStrike directory check sequence."""

import datetime
from collections import Counter

import pytest
from pydantic import ValidationError

from agent_fakes import T0, trap_event, write_log
from agents.behaviours import load_rules
from agents.indicators import Indicator, IndicatorSet, load_indicators
from agents.sessions import MAX_BODY_KEPT, MAX_FILE_NAME, HttpRequest, file_name, parse_log
from agents.triage import campaign_findings

IP = "203.0.113.61"
SRC = ["https://example.com/report"]
SEQ_ID = "hexstrike-directory-check"
NEW_IDS = {
    "hexstrike-ua-http-framework", "hexstrike-ua-browser-agent", "hexstrike-ua-exploit-template",
    "hexstrike-xss-marker", "cyberstrikeai-ua-webshell", "cyberstrikeai-osprobe-body",
    "cyberstrikeai-osprobe-query", "artex-ua-pentest", "artex-ua-readonly", "artex-ua-audit",
    "artex-ua-spawn", "artex-ua-verify", "artex-ua-worker", "artex-ua-authorized-pentest",
    "recon-notfound-canary", "recon-oauth-callback-probe", "recon-unsigned-jwt",
    "recon-register-user", "recon-generate-redirect-link", "recon-s3-placeholder-zzz",
    "recon-s3-placeholder-notexist", "artex-probe-file",
}


def ind(**kw):
    base = {"id": "x-1", "type": "body", "match": "contains", "value": "MARK",
            "label": "probe", "confidence": "low", "sources": SRC, "reported": "2026-10-01"}
    base.update(kw)
    return Indicator.model_validate(base)


def req(path="/", query="", body="", method="GET"):
    return HttpRequest(ts=T0, conn="c1", method=method, path=path, query=query, body=body)


def http(minutes, path, query="", body=None, method="GET", ua="curl/8.11.1", task=None,
         status=404):
    data = {"method": method, "path": path, "query": query, "status": status, "host": "web01"}
    if body is not None:
        data["body"] = body
    return trap_event("http", "command", IP, task or f"h-{minutes}", minutes, dst_port=80,
                      client=ua, data=data)


def s3(minutes, key, ua="aws-cli/2.22.0"):
    return trap_event("s3", "command", IP, f"s3-{minutes}", minutes, dst_port=9000, client=ua,
                      data={"operation": "GetObject", "method": "GET", "status": 404,
                            "bucket": "backups", "key": key, "path": f"/backups/{key}"})


def ftp(minutes, cmd, path, **extra):
    return trap_event("ftp", "command", IP, f"ftp-{minutes}", minutes, dst_port=21,
                      data={"cmd": cmd, "path": path, **extra})


def findings(events, tmp_path):
    parsed = parse_log(write_log(tmp_path / "log.jsonl", events))
    found = {}
    for c in parsed.campaigns.values():
        matched, behaved = campaign_findings(c, load_indicators(), load_rules())
        found.setdefault(c.protocol, set()).update(m.id for m in matched)
        found[c.protocol].update(b.id for b in behaved)
    return found


# ---- the body and file_name types ---------------------------------------------------------

@pytest.mark.parametrize("bad", [{"match": "exact"}, {"match": "prefix"}, {"match": "suffix"},
                                 {"type": "file_name", "match": "suffix"},
                                 {"type": "body", "protocol": "ftp"}])
def test_body_matches_only_by_contains_and_file_name_takes_no_suffix(bad):
    with pytest.raises(ValidationError):
        ind(**bad)
    ind(type="file_name", match="prefix", value="probe-")


def test_body_and_file_name_compare_exactly_and_only_with_their_values():
    s = IndicatorSet([ind(id="b-1", value="Mark%3A"), ind(id="f-1", type="file_name",
                                                         match="exact", value="Probe.txt")])
    assert [m.id for m in s.match(Counter(), [req(body="x=Mark%3A")])] == ["b-1"]
    assert s.match(Counter(), [req(body="x=mark%3a")]) == []
    # A body entry never compares with the path, query or clients, nor a file name with them.
    assert s.match(Counter({"Mark%3A": 1, "Probe.txt": 1}),
                   [req(path="/Mark%3A", query="Mark%3A"), req(path="/Probe.txt")]) == []
    got = s.match(Counter(), [], files=Counter({"Probe.txt": 3, "probe.txt": 1}))
    assert [(m.id, m.count) for m in got] == [("f-1", 3)]
    # Callers from before file names still work.
    assert s.match(Counter(), []) == []


def test_file_name_takes_the_last_key_segment_and_ftp_transfers_only():
    assert file_name("s3", {"key": "a/b/zzz_nonexistent_abc.txt"}) == "zzz_nonexistent_abc.txt"
    assert file_name("s3", {"key": "Notexist-xyz/"}) == "Notexist-xyz"
    assert file_name("s3", {"key": ""}) == "" and file_name("s3", {}) == ""
    assert file_name("s3", {"key": 7}) == "" and file_name("s3", {"key": "a\x00b"}) == ""
    assert len(file_name("s3", {"key": "k" * 5000})) == MAX_FILE_NAME
    assert file_name("ftp", {"cmd": "STOR", "path": "/up/artex-probe-12345.txt"}) \
        == "artex-probe-12345.txt"
    assert file_name("ftp", {"cmd": "RETR", "path": "/pub/x.bin"}) == "x.bin"
    assert file_name("ftp", {"cmd": "CWD", "path": "/pub"}) == ""
    assert file_name("ftp", {"cmd": ["RETR"], "path": "/pub/x"}) == ""
    assert file_name("http", {"key": "x.txt", "path": "/x.txt"}) == ""


def test_body_is_kept_capped_and_an_older_line_without_one_parses(tmp_path):
    events = [http(0, "/shell.php", body="a" * 5000, method="POST", task="t1"),
              http(1, "/old", task="t2"), http(2, "/odd", body={"x": 1}, method="POST", task="t3")]
    [camp] = parse_log(write_log(tmp_path / "log.jsonl", events)).campaigns.values()
    bodies = [r.body for r in camp.requests]
    assert [len(b) for b in bodies] == [MAX_BODY_KEPT, 0, 0]


def test_file_names_are_counted_with_the_distinct_cap(tmp_path):
    events = [s3(i / 100, f"k{i}.txt") for i in range(1_100)] + [s3(12, "k0.txt")]
    [camp] = parse_log(write_log(tmp_path / "log.jsonl", events)).campaigns.values()
    assert len(camp.file_names) == 1_000 and camp.file_names["k0.txt"] == 2


# ---- shipped entries -------------------------------------------------------------------------

def test_the_shipped_entries_load():
    s = load_indicators()
    assert s.errors == [] and NEW_IDS <= set(s.by_id) and len(s.entries) == 63
    for i in NEW_IDS:
        e = s.by_id[i]
        assert e.sources and e.notes and all("/blob/main/" not in u for u in e.sources)


UA_EXAMPLES = {
    "HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)": "hexstrike-ua-http-framework",
    "HexStrike-BrowserAgent/1.0 (Security Testing)": "hexstrike-ua-browser-agent",
    "Mozilla/5.0 (Compatible Exploit)": "hexstrike-ua-exploit-template",
    "Mozilla/5.0 (compatible; CyberStrikeAI-WebShell/1.0)": "cyberstrikeai-ua-webshell",
    "artex-pentest/1.0": "artex-ua-pentest",
    "artex-readonly/1.0": "artex-ua-readonly",
    "artex-audit/1.0": "artex-ua-audit",
    "artex-spawn/1": "artex-ua-spawn",
    "artex-verify/1.0": "artex-ua-verify",
    "Mozilla/5.0 (X11; Linux x86_64) artex-verify/1.0": "artex-ua-verify",
    "artex-verify-i8921": "artex-ua-verify",
    "ARTEX-worker/1.0": "artex-ua-worker",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ARTeX-authorized-pentest":
        "artex-ua-authorized-pentest",
    # The shipped ARTEX entries keep one match each.
    "artex-enrich/1.0": "artex-ua-enrich",
    "ARTEX-Assessment/1.0 (engagement=FS-17)": "artex-ua-assessment",
}


@pytest.mark.parametrize("ua", sorted(UA_EXAMPLES))
def test_each_client_string_gives_exactly_one_match(ua):
    s = load_indicators()
    assert [m.id for m in s.match(Counter({ua: 1}), [], protocol="http")] == [UA_EXAMPLES[ua]]
    assert s.match(Counter({ua: 1}), [], protocol="sip") == []


@pytest.mark.parametrize("ua", [
    "Mozilla/5.0 (compatible; Exploit)", "HexStrike/1.0", "CyberStrikeAI/1.0",
    "artex/1.0", "Mozilla/5.0 ARTeX", "artex-i21861-canary", "artex-worker",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
])
def test_near_misses_match_none_of_the_new_entries(ua):
    got = {m.id for m in load_indicators().match(Counter({ua: 1}), [], protocol="http")}
    assert not got & NEW_IDS


def test_request_markers_and_observed_requests_through_the_log(tmp_path):
    probe = "cmd=echo+%3AOSPROBE_%25OS%25%3AEND&pass=s3cret"
    events = [
        http(0, "/search", query="q=%3ChexstrikeXSSTest123%3E"),
        http(0.1, "/search", query="q=<hexstrikeXSSTest123>&x=1"),
        http(0.2, "/up/shell.php", body=probe, method="POST", status=200,
             ua="Mozilla/5.0 (compatible; CyberStrikeAI-WebShell/1.0)"),
        http(0.3, "/up/shell.php", query=probe, status=200),
        http(0.4, "/zzz-nonexistent-xyz123"),
        http(0.5, "/sign_in/oauth/microsoft/callback", query="code=AAAA&state=notvalidb64!!"),
        http(0.6, "/sso/jwt", query="jwt=eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0."),
        http(0.7, "/v2/register_user", method="POST", body="email=a%40example.com"),
        http(0.8, "/api/users/generate_redirect_link", query="role=admin"),
        s3(1, "zzz_nonexistent_abc.txt"), s3(1.1, "site/Notexist-xyz"),
        s3(1.2, "probe/artex-probe-40213.json"),
        ftp(2, "STOR", "/incoming/artex-probe-40214.txt", filename="artex-probe-40214.txt"),
    ]
    found = findings(events, tmp_path)
    assert found["http"] >= {"hexstrike-xss-marker", "cyberstrikeai-ua-webshell",
                             "cyberstrikeai-osprobe-body", "cyberstrikeai-osprobe-query",
                             "recon-notfound-canary", "recon-oauth-callback-probe",
                             "recon-unsigned-jwt", "recon-register-user",
                             "recon-generate-redirect-link"}
    assert found["s3"] == {"recon-s3-placeholder-zzz", "recon-s3-placeholder-notexist",
                           "artex-probe-file"}
    assert found["ftp"] == {"artex-probe-file"}


def test_the_literal_probe_command_is_not_what_the_client_sends():
    # The web shell client form-encodes the command; a decoded or literal form is not matched,
    # so a shell command that merely mentions the marker does not count.
    s = load_indicators()
    assert s.match(Counter(), [req(body="cmd=echo :OSPROBE_%OS%:END")]) == []
    assert s.match(Counter(), [req(path="/x", query="cmd=echo :OSPROBE_x:END")]) == []


# ---- the HexStrike directory check ---------------------------------------------------------

CHECK = [("HEAD", "/admin"), ("HEAD", "/login"), ("HEAD", "/api"), ("HEAD", "/wp-admin"),
         ("HEAD", "/phpmyadmin"), ("HEAD", "/robots.txt")]


def run(*pairs, spacing=0.05, host="web01:8080", port=8080):
    out = []
    for i, (method, path, *status) in enumerate(pairs):
        out.append(HttpRequest(ts=T0 + datetime.timedelta(seconds=i * spacing), conn=f"s{i}",
                               method=method, path=path, status=status[0] if status else 404,
                               host=host, dst_port=port, seq=i + 1))
    return out


def seq(requests):
    return [b.id for b in load_rules().evaluate(requests) if b.id == SEQ_ID]


def test_shipped_rule_shape():
    r = next(r for r in load_rules().rules if r.id == SEQ_ID)
    assert (r.kind, r.confidence, r.window_seconds, r.interleaved, r.retry_after_405) == (
        "ordered_sequence", "low", 30, True, "")
    assert [(s.methods, s.path) for s in r.steps] == [(["HEAD"], p) for _, p in CHECK]
    assert "other clients" in r.label and r.sources
    assert all("/blob/main/" not in u for u in r.sources)


def test_the_run_matches_and_does_not_ask_for_a_narrative():
    rs = load_rules()
    found = rs.evaluate(run(*CHECK))
    hit = next(b for b in found if b.id == SEQ_ID)
    assert (hit.count, hit.first_seq, hit.last_seq) == (6, 1, 6)
    assert [b.id for b in rs.narrative(found) if b.id == SEQ_ID] == []


def test_followed_redirects_and_timeouts_fit_the_window():
    redirected = run(("HEAD", "/admin", 301), ("HEAD", "/admin/"), ("HEAD", "/login", 302),
                     ("HEAD", "/login/form"), *CHECK[2:])
    assert seq(redirected) == [SEQ_ID]
    # Five gaps of one five-second timeout each.
    assert seq(run(*CHECK, spacing=5)) == [SEQ_ID]
    assert seq(run(*CHECK, spacing=6.01)) == []


@pytest.mark.parametrize("shape", [
    [CHECK[1], CHECK[0], *CHECK[2:]],                       # out of order
    [("GET", p) for _, p in CHECK],                         # GET instead of HEAD
    [("HEAD", "/admin"), ("GET", "/login"), *CHECK[2:]],    # one step as GET
    CHECK[:5],                                              # five of six
    CHECK[1:],                                              # five of six
    [*CHECK[:3], *CHECK[4:]],                               # five of six
])
def test_near_runs_do_not_match(shape):
    assert seq(run(*shape)) == []


def test_the_run_stays_on_one_host_and_port():
    moved = run(*CHECK[:3]) + run(*CHECK[3:], host="other.example")
    assert seq(moved) == []


# ---- the daily noise shapes ----------------------------------------------------------------

def noise():
    events = []
    # A SIP REGISTER flood from one source: thousands of REGISTERs, a handful of user names.
    for i in range(3_000):
        events.append(trap_event("sip", "auth_attempt", "198.51.100.7", f"sip-{i}", i / 100,
                                 client="PolycomVVX-VVX_410-UA/5.9.5.0614", transport="udp",
                                 username=f"10{i % 4}", password="x",
                                 data={"method": "REGISTER", "source_verified": True}))
    # Tens of thousands of GET and POST requests to one path from one source.
    for i in range(20_000):
        method = "POST" if i % 2 else "GET"
        events.append(trap_event("http", "command", "198.51.100.8", f"h-{i}", i / 400,
                                 dst_port=80, client="Mozilla/5.0 (compatible; bot)",
                                 data={"method": method, "path": "/wp-login.php",
                                       "query": "", "status": 200, "host": "web01",
                                       **({"body": "log=admin&pwd=hunter2"} if i % 2 else {})}))
    # SSH password guessing alone, at a bursty pace.
    base = {"level": "INFO", "src_ip": "198.51.100.9", "src_port": 50000, "dst_ip": "10.0.0.5",
            "dst_port": 22, "sensor_name": "t", "sensor_protocol": "ssh"}
    for s in range(40):
        sid = f"g{s}"
        start = (s // 10) * 15 + (s % 10) * 0.02
        events.append(dict(base, task_name=sid, timestamp=_ts(start),
                           message="SSH connection received"))
        events.append(dict(base, task_name=sid, timestamp=_ts(start + 0.01),
                           message="Authentication failed", username="root", password=f"p{s}"))
        events.append(dict(base, task_name=sid, timestamp=_ts(start + 0.015),
                           message="SSH connection closed"))
    return events


def _ts(minutes):
    return (T0 + datetime.timedelta(minutes=minutes)).isoformat()


def test_the_daily_noise_shapes_match_nothing_new(tmp_path):
    found = findings(noise(), tmp_path)
    assert set(found) >= {"sip", "http"}
    for ids in found.values():
        assert not ids & (NEW_IDS | {SEQ_ID})
