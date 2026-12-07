"""The ``secret_files`` behaviour rule: kinds of secret file named in one shell session's
commands or requested in one HTTP campaign inside a window."""

import datetime

import pytest
from pydantic import ValidationError

from agent_fakes import GOOD_TRIAGE, T0, FakeJsonLLM, b64, ssh_session, trap_event, ts, \
    write_log
from agents import identity
from agents.behaviours import RuleFile, RuleSet, load_rules
from agents.sessions import HttpRequest
from agents.triage import SHELL_ARGS_PER_LINE, behaviour_report, findings_lines, \
    load_records, run_triage, shell_arguments

RULE_ID = "secret-file-reads"
IP = "203.0.113.70"
FINAL = T0 + datetime.timedelta(hours=5)
SHIPPED = load_rules()


def shipped_rule():
    return next(r for r in SHIPPED.rules if r.id == RULE_ID)


def rule(**kw):
    base = {"id": "secrets", "kind": "secret_files", "label": "secret files",
            "confidence": "low", "http_min_kinds": 4,
            "kinds": [{"name": "shadow", "files": ["/etc/shadow"]},
                      {"name": "env file", "files": [".env"]},
                      {"name": "ssh private key", "files": ["id_rsa", "id_ed25519"]},
                      {"name": "azure", "files": [".azure/"]}]}
    return {**base, **kw}


def ruleset(**kw):
    return RuleSet(RuleFile.model_validate({"rules": [rule(**kw)]}).rules)


def lines(*commands, step=6):
    return [(T0 + datetime.timedelta(seconds=i * step), shell_arguments(c))
            for i, c in enumerate(commands)]


def req(i, path, query="", seconds=None):
    return HttpRequest(ts=T0 + datetime.timedelta(seconds=i if seconds is None else seconds),
                       conn=f"c{i}", method="GET", path=path, query=query, status=404, seq=i)


# ---- the shipped rule ----------------------------------------------------------------------

def test_shipped_rule():
    r = shipped_rule()
    assert (r.kind, r.confidence, r.min_kinds, r.http_min_kinds, r.window_seconds,
            r.enabled) == ("secret_files", "low", 3, 5, 600, True)
    assert [k.name for k in r.kinds] == [
        "shadow", "env file", "ssh private key", "aws credentials", "azure cli profile",
        "kubeconfig", "git credentials", "postgresql password file", "mysql client config",
        "wordpress config", "iis web.config", "asp.net appsettings"]
    files = [f for k in r.kinds for f in k.files]
    assert files == ["/etc/shadow", ".env", ".env.production", ".env.prod", ".env.local",
                     ".env.development", ".env.dev", ".env.staging", ".env.backup", ".env.bak",
                     ".env.old", ".env.save", ".env.example", "id_rsa", "id_ecdsa", "id_ed25519",
                     ".aws/credentials", ".azure/", ".kube/config", ".git-credentials",
                     ".pgpass", ".my.cnf", "wp-config.php", "web.config", "appsettings.json"]
    assert r.sources == ["https://www.microsoft.com/en-us/security/blog/2026/11/25/"
                         "what-defenders-need-to-know-artex-agentic-ai-framework-threat-"
                         "actors-abuse/"]
    assert "worms" in r.label and "artex" not in (r.label + r.description).lower()


@pytest.mark.parametrize("token,kind", [
    ("/etc/shadow", "shadow"), ("../../../etc/shadow", "shadow"), ("/ETC/SHADOW", "shadow"),
    ("..\\..\\etc\\shadow", "shadow"), ("/srv/app/.env", "env file"), (".env", "env file"),
    ("/root/.ssh/id_ecdsa", "ssh private key"), ("id_rsa", "ssh private key"),
    ("/root/.azure/accessTokens.json", "azure cli profile"), ("~/.azure", "azure cli profile"),
    ("/home/u/.kube/config", "kubeconfig"), ("C:\\inetpub\\wwwroot\\web.config",
                                             "iis web.config"),
    ("/etc/passwd", None), ("shadow", None), ("/root/.ssh/id_rsa.pub", None),
    ("/root/.kube/config.bak", None), ("/root/.ssh", None), (".environment", None),
    ("/srv/kube/config", None), ("", None), ("/" * 5000, None)])
def test_kind_of(token, kind):
    assert shipped_rule().kind_of(token) == kind


@pytest.mark.parametrize("bad", [
    {"kinds": [{"name": "a", "files": ["x"]}, {"name": "a", "files": ["y"]}]},
    {"kinds": [{"name": "a", "files": ["x"]}, {"name": "b", "files": ["/X"]}]},
    {"kinds": [{"name": "a", "files": ["x/"]}, {"name": "b", "files": ["x"]}]},
    {"kinds": [{"name": "a", "files": ["x"]}]},
    {"min_kinds": 5},
    {"http_min_kinds": 5},
    {"min_kinds": 1},
    {"http_min_kinds": 1},
    {"window_seconds": 0},
    {"window_seconds": 3601},
    {"kinds": [{"name": "a", "files": ["../etc/x"]}, {"name": "b", "files": ["y"]}]},
    {"kinds": [{"name": "a", "files": ["has space"]}, {"name": "b", "files": ["y"]}]},
    {"kinds": [{"name": "a", "files": ["/"]}, {"name": "b", "files": ["y"]}]},
    {"kinds": [{"name": "a", "files": ["a\\b"]}, {"name": "b", "files": ["y"]}]},
    {"kinds": [{"name": "a", "files": ["/".join("p" * 9)]}, {"name": "b", "files": ["y"]}]},
    {"kinds": [{"name": "a", "files": ["x" * 101]}, {"name": "b", "files": ["y"]}]},
    {"kinds": [{"name": "Upper", "files": ["x"]}, {"name": "b", "files": ["y"]}]},
    {"kinds": [{"name": "a", "files": []}, {"name": "b", "files": ["y"]}]},
    {"kinds": [{"name": "a", "files": [f"f{i}" for i in range(17)]},
               {"name": "b", "files": ["y"]}]},
    {"kinds": [{"name": f"k{i}", "files": [f"f{i}"]} for i in range(33)]},
    {"kinds": [{"name": "a", "files": ["x"], "extra": 1}, {"name": "b", "files": ["y"]}]},
])
def test_rule_bounds_are_enforced_at_load(bad):
    with pytest.raises(ValidationError):
        RuleFile.model_validate({"rules": [rule(**bad)]})


# ---- shell arguments -------------------------------------------------------------------------

def test_shell_arguments():
    assert shell_arguments("sudo cat /etc/shadow 2>/dev/null; head -n1 '/root/.env' | base64") \
        == ["/etc/shadow", "-n1", "/root/.env"]
    assert shell_arguments("scp root@192.0.2.9:~/.kube/config /tmp/k") == [
        "root@192.0.2.9:~/.kube/config", "~/.kube/config", "/tmp/k"]
    assert shell_arguments("tool --file=/root/.git-credentials") == [
        "--file=/root/.git-credentials", "/root/.git-credentials"]
    assert shell_arguments("find / -name id_rsa -o -name .pgpass") == [
        "/", "-name", "id_rsa", "-o", "-name", ".pgpass"]
    assert shell_arguments("/etc/shadow") == []          # the command word is not an argument
    assert len(shell_arguments("cat " + "a " * 3000)) == SHELL_ARGS_PER_LINE


def test_three_kinds_in_one_session_match_and_two_do_not():
    rs = ruleset()
    found = rs.evaluate_shell(lines("cat /etc/shadow", "cat .env", "ls ~/.azure/"))
    assert [(b.id, b.kind, b.count) for b in found] == [("secrets", "secret_files", 3)]
    assert rs.evaluate_shell(lines("cat /etc/shadow", "cat .env")) == []


def test_one_kind_through_several_names_counts_once():
    rs = ruleset()
    assert rs.evaluate_shell(lines("cat ~/.ssh/id_rsa", "cat ~/.ssh/id_ed25519",
                                   "cat /etc/shadow")) == []
    # Several kinds on one line count, each once.
    assert rs.evaluate_shell(lines("tar czf x.tgz /etc/shadow .env ~/.ssh/id_rsa"))[0].count == 3


def test_the_window_bounds_the_count():
    rs = ruleset()
    cmds = ("cat /etc/shadow", "cat .env", "cat ~/.ssh/id_rsa")
    assert rs.evaluate_shell(lines(*cmds, step=300))[0].count == 3       # 600 s first to last
    assert rs.evaluate_shell(lines(*cmds, step=301)) == []
    # Telnet lines share one time: the span stands in, and a longer span is not evaluated.
    same = [(T0, shell_arguments(c)) for c in cmds]
    assert rs.evaluate_shell(same, span_seconds=600)[0].count == 3
    assert rs.evaluate_shell(same, span_seconds=601) == []


def test_a_disabled_rule_matches_nothing():
    rs = ruleset(enabled=False)
    assert rs.evaluate_shell(lines("cat /etc/shadow", "cat .env", "ls ~/.azure/")) == []
    assert rs.evaluate([req(i, p) for i, p in enumerate(
        ["/etc/shadow", "/.env", "/.azure/x", "/id_rsa"])]) == []


@pytest.mark.parametrize("commands", [
    ["cat /etc/passwd", "uname -a", "ls ~/.ssh"],
    ["cat /etc/passwd", "cat ~/.ssh/id_rsa.pub", "cat ~/.ssh/authorized_keys", "id"],
    ["echo shadow env id_rsa", "cat /root/.kube/config.bak", "ls -la /root"],
    ["cat /proc/cpuinfo | grep name | wc -l", "nvidia-smi", "free -m"],
])
def test_ordinary_shell_sessions_stay_quiet(commands):
    assert SHIPPED.evaluate_shell(lines(*commands)) == []


# ---- HTTP ------------------------------------------------------------------------------------

FIVE = ["/.env", "/wp-config.php", "/.git-credentials", "/.aws/credentials", "/web.config"]


def test_five_kinds_over_http_match_and_three_do_not():
    found = SHIPPED.evaluate([req(i, p) for i, p in enumerate(FIVE)])
    b = next(b for b in found if b.id == RULE_ID)
    assert (b.kind, b.count, b.first_seq, b.last_seq) == ("secret_files", 5, 0, 4)
    assert [b for b in SHIPPED.evaluate([req(i, p) for i, p in enumerate(FIVE[:4])])
            if b.id == RULE_ID] == []


def test_every_env_lure_path_of_the_http_trap_is_the_env_file_kind():
    from listeners.http import ENV_PATHS

    assert {shipped_rule().kind_of(p) for p in ENV_PATHS} == {"env file"}
    assert shipped_rule().kind_of("/.env.production.zip") is None
    # Variants are one kind: five of them and nothing else never reach five kinds.
    variants = ["/.env", "/.env.production", "/app/.env.local", "/.env.bak", "/.env.example"]
    assert [b for b in SHIPPED.evaluate([req(i, p) for i, p in enumerate(variants)])
            if b.id == RULE_ID] == []
    swapped = ["/.env.production"] + FIVE[1:]
    assert [b.count for b in SHIPPED.evaluate([req(i, p) for i, p in enumerate(swapped)])
            if b.id == RULE_ID] == [5]


def test_a_path_in_a_query_value_and_an_encoded_path_count():
    reqs = [req(0, "/download", "file=..%2F..%2Fetc%2Fshadow"),
            req(1, "/%2eenv"), req(2, "/.git-credentials"), req(3, "/.aws/credentials"),
            req(4, "/.kube/config")]
    assert [b.count for b in SHIPPED.evaluate(reqs) if b.id == RULE_ID] == [5]


def test_one_request_counts_every_kind_it_names_once():
    def count(reqs):
        return [b.count for b in SHIPPED.evaluate(reqs) if b.id == RULE_ID]

    # Path and query value name two kinds; the encoded and plain path name one kind once.
    two = req(0, "/.env", "file=/.aws/credentials")
    assert count([two, req(1, "/.git-credentials"), req(2, "/web.config"),
                  req(3, "/.kube/config")]) == [5]
    assert count([req(0, "/.env", "file=/.env&f2=%2e%65nv"), req(1, "/.git-credentials"),
                  req(2, "/web.config"), req(3, "/.kube/config")]) == []
    many = req(0, "/.env", "&".join(f"f{i}=/{p}" for i, p in enumerate(
        [".aws/credentials", ".git-credentials", "web.config", ".kube/config"])))
    found = [b for b in SHIPPED.evaluate([many]) if b.id == RULE_ID]
    assert [(b.count, b.first_seq, b.last_seq) for b in found] == [(5, 0, 0)]


def test_one_command_line_counts_every_kind_it_names():
    rs = ruleset()
    assert rs.evaluate_shell(lines("cat /etc/shadow ~/.ssh/id_rsa", "cat .env"))[0].count == 3
    assert rs.evaluate_shell(lines("cat /etc/shadow ~/.ssh/id_rsa ~/.ssh/id_ed25519")) == []
    assert SHIPPED.evaluate_shell(lines(
        "cat /etc/shadow ~/.aws/credentials; base64 /root/.kube/config"))[0].count == 3


def test_http_kinds_outside_the_window_do_not_count():
    reqs = [req(i, p, seconds=i * 151) for i, p in enumerate(FIVE)]      # 604 s first to last
    assert [b for b in SHIPPED.evaluate(reqs) if b.id == RULE_ID] == []


def test_http_noise_shapes_stay_quiet():
    def secret(reqs):
        return [b for b in SHIPPED.evaluate(reqs) if b.id == RULE_ID]

    # A scanner asking for /.env a thousand times and nothing else of the list.
    assert secret([req(i, "/.env", seconds=i / 10) for i in range(1000)]) == []
    # /.env and /wp-config.php only.
    assert secret([req(i, p) for i, p in enumerate(["/.env", "/wp-config.php"] * 50)]) == []
    # A wordlist with three of the kinds among thousands of other paths.
    words = [f"/w{i}.php" for i in range(3000)]
    words[10:10] = ["/.env", "/wp-config.php", "/.git-credentials"]
    assert secret([req(i, p, seconds=i / 20) for i, p in enumerate(words)]) == []
    # Tens of thousands of requests to one path.
    assert secret([req(i, "/api/login", seconds=i / 50) for i in range(20_000)]) == []


# ---- through triage ----------------------------------------------------------------------------

def _session(sid, commands, start=0):
    return ssh_session(sid, IP, commands, start=start)


def _secret_log():
    return [*_session("session-secrets", ["cat /etc/shadow", "cat /root/.aws/credentials",
                                          "find / -name id_rsa 2>/dev/null"]),
            *_session("session-plain", ["cat /etc/passwd", "uname -a", "ls ~/.ssh"], start=20)]


def _behaviours(reports):
    return {r.id: [b for b in r.behaviours if b.id == RULE_ID] for r in load_records(reports)}


def test_an_ssh_session_record_carries_the_match(tmp_path):
    log = write_log(tmp_path / "log.jsonl", _secret_log())
    run_triage(log, tmp_path / "reports", None, now=FINAL, rules=load_rules())
    got = _behaviours(tmp_path / "reports")
    assert got["session-plain"] == []
    (b,) = got["session-secrets"]
    assert (b.kind, b.count, b.confidence, b.first_seq) == ("secret_files", 3, "low", None)
    r = next(r for r in load_records(tmp_path / "reports") if r.id == "session-secrets")
    assert any(x.startswith("reads of several kinds of secret file")
               and x.endswith("low confidence, count 3") for x in findings_lines(r))
    assert identity.of_record(r) == {
        "class": "behaviour", "label": "Reads of several kinds of secret file"}
    report = behaviour_report(log, load_rules(), now=FINAL)
    assert report["rules"][RULE_ID]["records"] == 1
    assert report["rules"][RULE_ID]["record_ids"] == ["session-secrets"]


def test_session_commands_spread_past_the_window_do_not_match(tmp_path):
    base = {"level": "INFO", "task_name": "session-slow", "src_ip": IP, "src_port": 50000,
            "dst_ip": "10.0.0.5", "dst_port": 22, "sensor_name": "t", "sensor_protocol": "ssh"}
    recs = [dict(base, timestamp=ts(0), message="SSH connection received"),
            dict(base, timestamp=ts(0.1), message="Authentication success", username="root",
                 password="toor")]
    for m, c in ((1, "cat /etc/shadow"), (6, "cat .env"), (11.1, "cat ~/.ssh/id_rsa")):
        recs.append(dict(base, timestamp=ts(m), message="User input", details=b64(c),
                         interactive=True))
    recs.append(dict(base, timestamp=ts(12), message="SSH connection closed"))
    run_triage(write_log(tmp_path / "log.jsonl", recs), tmp_path / "reports", None, now=FINAL,
               rules=load_rules())
    assert _behaviours(tmp_path / "reports") == {"session-slow": []}


def _telnet(ip, task, commands, step=0.1, success=True):
    recs = [trap_event("telnet", "auth_attempt", ip, task, username="root", password="x",
                       success=success)]
    for i, c in enumerate(commands):
        recs.append(trap_event("telnet", "command", ip, task, minutes=(i + 1) * step,
                               data={"input": c, "response": "", "persona": False}))
    return recs


def test_a_telnet_login_carries_the_match_inside_the_window_only(tmp_path):
    cmds = ["cat /etc/shadow", "cat /var/www/.env", "cat /root/.my.cnf"]
    recs = [*_telnet("203.0.113.71", "telnet-1", cmds),
            *_telnet("203.0.113.72", "telnet-2", cmds, step=4),          # 12 minutes
            *_telnet("203.0.113.73", "telnet-3", cmds, success=False)]
    run_triage(write_log(tmp_path / "log.jsonl", recs), tmp_path / "reports", None, now=FINAL,
               rules=load_rules())
    got = {r.src_ip: [b.count for b in r.behaviours if b.id == RULE_ID]
           for r in load_records(tmp_path / "reports")}
    assert got == {"203.0.113.71": [3], "203.0.113.72": [], "203.0.113.73": []}


def test_the_daily_noise_shapes_stay_quiet(tmp_path):
    recs = [trap_event("sip", "register", "198.51.100.20", f"sip-{i}", minutes=i / 600,
                       dst_port=5060, client="friendly-scanner",
                       data={"user": "100" if i % 2 else "101"}) for i in range(3000)]
    recs += [trap_event("http", "command", "198.51.100.21", f"http-{i}", minutes=i / 1000,
                        dst_port=80, client="python-requests/2.32.3",
                        data={"method": "POST", "path": "/.env", "query": "", "status": 404,
                              "host": "web01"}) for i in range(20_000)]
    base = {"level": "INFO", "src_ip": "198.51.100.22", "src_port": 50000, "dst_ip": "10.0.0.5",
            "dst_port": 22, "sensor_name": "t", "sensor_protocol": "ssh"}
    for i in range(60):
        sid = f"guess-{i}"
        at = i * 1.7 + (i % 5) * 0.3                     # bursty, irregular
        recs += [dict(base, task_name=sid, timestamp=ts(at), message="SSH connection received"),
                 dict(base, task_name=sid, timestamp=ts(at + 0.01),
                      message="Authentication failed", username="root", password=f"pw{i}"),
                 dict(base, task_name=sid, timestamp=ts(at + 0.02),
                      message="SSH connection closed")]
    run_triage(write_log(tmp_path / "log.jsonl", recs), tmp_path / "reports", None, now=FINAL,
               rules=load_rules())
    records = load_records(tmp_path / "reports")
    assert records and all(b.id != RULE_ID for r in records for b in r.behaviours)


@pytest.mark.usefixtures("public_test_net")
def test_a_match_changes_nothing_else_and_asks_no_model(tmp_path):
    from agents.detect import blocklist_rows, record_reasons

    for d in ("plain", "found"):
        (tmp_path / d).mkdir()
        write_log(tmp_path / d / "log.jsonl", _secret_log())
    run_triage(tmp_path / "plain" / "log.jsonl", tmp_path / "plain" / "reports", None,
               now=FINAL)
    run_triage(tmp_path / "found" / "log.jsonl", tmp_path / "found" / "reports", None,
               now=FINAL, rules=load_rules())
    plain = {r.id: r for r in load_records(tmp_path / "plain" / "reports")}
    found = {r.id: r for r in load_records(tmp_path / "found" / "reports")}
    assert plain.keys() == found.keys()
    for rid, r in found.items():
        assert r.model_dump(exclude={"behaviours"}) == plain[rid].model_dump(
            exclude={"behaviours"})
        assert record_reasons(r) == record_reasons(plain[rid])
    assert blocklist_rows(list(found.values()), now=FINAL) == \
        blocklist_rows(list(plain.values()), now=FINAL)
    # The session already reads a credential file, so it asks the model either way; the
    # rule adds no call of its own.
    llm = FakeJsonLLM(GOOD_TRIAGE)
    (tmp_path / "llm").mkdir()
    out = run_triage(write_log(tmp_path / "llm" / "log.jsonl", _secret_log()),
                     tmp_path / "llm" / "reports", llm, now=FINAL, rules=load_rules())
    assert out["llm_calls"] == 2 and len(llm.calls) == 2


def test_a_playbook_condition_can_name_the_rule(tmp_path):
    from agents.playbooks import Conditions, derive_facts, matches

    run_triage(write_log(tmp_path / "log.jsonl", _secret_log()), tmp_path / "reports", None,
               now=FINAL, rules=load_rules())
    by_id = {r.id: r for r in load_records(tmp_path / "reports")}
    cond = Conditions(behaviours_any=[RULE_ID])
    hit, miss = by_id["session-secrets"], by_id["session-plain"]
    assert matches(cond, hit, derive_facts(hit))
    assert not matches(cond, miss, derive_facts(miss))
