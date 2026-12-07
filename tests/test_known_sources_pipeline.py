"""Known sources through the pipeline: each stage leaves a known source's events out, next
to an ordinary source whose events it handles. Each check runs twice, with the entry in
``[known_sources]`` and with the same entry added in the console (``known_sources.toml`` in
the state folder, published to the traps beside the overlay). Synthetic data only."""

from __future__ import annotations

import configparser
import csv
import datetime
import json
from types import SimpleNamespace

import pytest
from agent_fakes import GOOD_TRIAGE, T0, FakeJsonLLM, ssh_session, trap_event, write_log

import agents.__main__ as cli
from agents import bazaar, hooks, internetdb, knownsources, rulematch, runtime, ship, sigmamatch
from agents import suricata
from agents.behaviours import load_rules
from agents.detect import run_detect
from agents.playbooks import Playbook
from agents.respond import list_queue, run_respond, source_refusal
from agents.sessions import parse_log
from agents.triage import CredentialStats, Ioc, TriageRecord, digest, load_records, run_triage
from agents.tuner import tune

pytestmark = pytest.mark.usefixtures("public_test_net")

KNOWN_IP = "198.51.100.10"         # the operator's scanner
ORDINARY_IP = "198.51.100.34"      # both in TEST-NET-2, public for these tests
LATER = T0 + datetime.timedelta(days=1)
NOW = T0 + datetime.timedelta(hours=2)
SEED = "a" * 64
ENTRY = [KNOWN_IP, "2001:db8:5::/48"]


def _config(text: str) -> configparser.ConfigParser:
    cp = configparser.ConfigParser()
    cp.read_string(text)
    return cp


@pytest.fixture(params=["config", "console"])
def where(request) -> str:
    """Where the entry is: ``[known_sources]`` in config.ini, or the console's file."""
    return request.param


def _setup(tmp_path, where: str, text: str = "", entry=None):
    """(config, state folder) with ``scanner`` (``entry``) in ``where``; ``text`` is the
    rest of the config."""
    entry = ENTRY if entry is None else entry
    state = tmp_path / "known-state"
    if where == "config":
        return _config(f"{text}[known_sources]\nscanner = {', '.join(entry)}\n"), state
    knownsources.write_console(state, (knownsources.console_entry("scanner", list(entry)),))
    return _config(text), state


def _settings(tmp_path, where, text: str = "", entry=None):
    return runtime.respond_settings(*_setup(tmp_path, where, text, entry))


@pytest.fixture
def known(tmp_path, where):
    """The known sources as the agents read them (``knownsources.union``)."""
    return knownsources.union(*_setup(tmp_path, where))


def _trap_known(tmp_path, where):
    """The known sources as the traps read them: config.ini, and for a console entry the
    file a pipeline run published beside the overlay."""
    overlay = tmp_path / "overlay" / "overlay.json"
    cp, state = _setup(tmp_path, where, f"[scenario]\noverlay = {overlay}\n")
    if where == "console":
        assert knownsources.publish_console(cp, state)["status"] == "written"
    return knownsources.for_traps(cp)


@pytest.fixture
def trap_known(tmp_path, where):
    return _trap_known(tmp_path, where)


def _record(rid, ip, kind="campaign", protocol="redis", **kw) -> TriageRecord:
    return TriageRecord(
        kind=kind, id=rid, protocol=protocol, src_ip=ip, first_seen=NOW.isoformat(),
        last_seen=NOW.isoformat(), auth_attempts=5, connections=1, commands=1,
        intent="SERVICE_TAKEOVER", stage="PERSISTENCE", skill="AUTOMATED",
        judgement=kw.pop("judgement", "MALICIOUS"), narrative="Redis takeover.",
        high_signal=kw.pop("high_signal", {"redis_takeover": 1}), **kw)


def _write(reports, *records) -> None:
    for r in records:
        sub = reports / ("sessions" if r.kind == "session" else "campaigns")
        sub.mkdir(parents=True, exist_ok=True)
        (sub / f"{r.id}.json").write_text(r.model_dump_json())


def _two_sessions(tmp_path):
    return write_log(tmp_path / "log.jsonl",
                     ssh_session("session-known", KNOWN_IP, ["wget http://192.0.2.80/x"])
                     + ssh_session("session-plain", ORDINARY_IP, ["wget http://192.0.2.80/x"], start=1)
                     + [trap_event("redis", "command", KNOWN_IP, "kr", minutes=2,
                                   data={"input": "INFO"})])


# ---- the setting and the union with never_act_on -------------------------------------------

def test_an_empty_section_changes_nothing(tmp_path):
    cp = _config("[respond]\nnever_act_on = 192.0.2.0/24\n")
    assert not knownsources.union(cp, tmp_path)
    assert [str(n) for n in runtime.respond_settings(cp, tmp_path).networks()] == [
        "192.0.2.0/24"]


def test_known_sources_join_never_act_on_in_one_place(tmp_path, where):
    networks = _settings(tmp_path, where, "[respond]\nnever_act_on = 192.0.2.0/24\n").networks()
    assert {str(n) for n in networks} == {"192.0.2.0/24", f"{KNOWN_IP}/32", "2001:db8:5::/48"}
    assert source_refusal(KNOWN_IP, networks) == "never_act_on"
    assert source_refusal(ORDINARY_IP, networks) is None


def _malformed(tmp_path, where):
    """(config, state) whose ``scanner`` entry holds ``not-an-address-xyz``."""
    state = tmp_path / "known-state"
    if where == "config":
        return _config("[known_sources]\nscanner = not-an-address-xyz\n"), state
    state.mkdir(parents=True, exist_ok=True)
    knownsources.console_path(state).write_text(
        '[known_sources]\nscanner = ["not-an-address-xyz"]\n')
    return _config(""), state


def test_a_malformed_section_refuses_the_union_without_echoing_the_value(tmp_path, where):
    with pytest.raises(ValueError) as exc:
        runtime.respond_settings(*_malformed(tmp_path, where))
    assert "scanner" in str(exc.value) and "not-an-address-xyz" not in str(exc.value)
    if where == "console":
        assert knownsources.CONSOLE_FILE in str(exc.value)


def test_lookups_and_sharing_skip_known_sources_through_the_union(tmp_path, where):
    networks = _settings(tmp_path, where, entry=[KNOWN_IP]).networks()
    records = [_record("k", KNOWN_IP), _record("o", ORDINARY_IP)]
    assert internetdb.select_addresses(records, networks, NOW, 7) == [ORDINARY_IP]
    uploads = [{"sha256": "a" * 64, "src": KNOWN_IP, "stored_at": NOW.isoformat()},
               {"sha256": "b" * 64, "src": ORDINARY_IP, "stored_at": NOW.isoformat()}]
    assert bazaar.wanted_hashes(uploads, networks) == ["b" * 64]


# ---- the log readers -----------------------------------------------------------------------

def test_parse_log_reads_past_known_sources(tmp_path, known):
    log = _two_sessions(tmp_path)
    plain = parse_log(log)
    assert {s.src_ip for s in plain.sessions.values()} == {KNOWN_IP, ORDINARY_IP}
    parsed = parse_log(log, known=known)
    assert [s.src_ip for s in parsed.sessions.values()] == [ORDINARY_IP]
    assert all(c.src_ip != KNOWN_IP for c in parsed.campaigns.values())
    assert parsed.known_lines > 0 and parsed.end_offset == plain.end_offset


def test_a_session_already_started_is_dropped_at_its_first_known_line(tmp_path, known):
    recs = ssh_session("session-mixed", ORDINARY_IP, ["id", "uname -a", "wget http://192.0.2.80/x"])
    recs[4]["src_ip"] = KNOWN_IP        # the second command's line, after the session began
    recs += ssh_session("session-plain", ORDINARY_IP, ["id"], start=1)
    log = write_log(tmp_path / "log.jsonl", recs)
    assert set(parse_log(log).sessions) == {"session-mixed", "session-plain"}
    parsed = parse_log(log, known=known)
    # The lines read before the known one are taken back, and the ones after are left out.
    assert set(parsed.sessions) == {"session-plain"}
    assert parsed.known_lines == 5       # the known line and the four after it
    assert all(c.src_ip != KNOWN_IP for c in parsed.campaigns.values())


def test_triage_makes_no_model_call_record_or_ledger_entry_for_a_known_source(tmp_path, known):
    log = _two_sessions(tmp_path)
    reports, state = tmp_path / "reports", tmp_path / "state"
    llm = FakeJsonLLM(GOOD_TRIAGE)
    out = run_triage(log, reports, llm, now=LATER, state_dir=state, known=known,
                     rules=load_rules())
    assert out["written"] == ["session-plain"] and len(llm.calls) == 1
    assert out["known_lines"] > 0
    assert {r.src_ip for r in load_records(reports)} == {ORDINARY_IP}
    cursor = json.loads((state / "triage_cursor.json").read_text())
    assert cursor["offset"] == log.stat().st_size
    ledger = (state / "chain_ledger.json").read_text()
    assert KNOWN_IP not in ledger and ORDINARY_IP in ledger
    # A second run reads nothing new and still calls no model.
    again = FakeJsonLLM(GOOD_TRIAGE)
    assert run_triage(log, reports, again, now=LATER, state_dir=state, known=known)[
        "written"] == [] and again.calls == []


def test_triage_without_known_sources_judges_both(tmp_path):
    log = _two_sessions(tmp_path)
    llm = FakeJsonLLM(GOOD_TRIAGE)
    out = run_triage(log, tmp_path / "reports", llm, now=LATER, state_dir=tmp_path / "state",
                     rules=load_rules())
    assert {"session-known", "session-plain"} <= set(out["written"]) and len(llm.calls) >= 2
    assert KNOWN_IP in (tmp_path / "state" / "chain_ledger.json").read_text()
    assert any(w.startswith("campaign-redis-198_51_100_10") for w in out["written"])


def test_load_records_leaves_out_known_sources_and_known_addresses_in_a_campaign(tmp_path,
                                                                               known):
    reports = tmp_path / "reports"
    _write(reports, _record("k", KNOWN_IP), _record("o", ORDINARY_IP),
           _record("v6", "2001:db8:5::9"))
    assert {r.id for r in load_records(reports)} == {"k", "o", "v6"}
    assert {r.id for r in load_records(reports, known)} == {"o"}


def test_rule_matching_stores_nothing_for_a_known_source(tmp_path, where, known):
    wget = {"title": "Download with wget", "id": "6f0d6b8e-5e0e-4c41-9d7a-1c1f4d3c2b10",
            "level": "high", "logsource": {"product": "winnie"},
            "detection": {"sel": {"command|contains": "wget"}, "condition": "sel"}}
    rules = sigmamatch.SigmaRules([sigmamatch.compile_rules("test", [wget])])
    log = write_log(tmp_path / "events.log", [
        trap_event("telnet", "command", KNOWN_IP, "c1", minutes=1, data={"input": "wget x"}),
        trap_event("telnet", "command", ORDINARY_IP, "c2", minutes=2, data={"input": "wget x"})])
    state = tmp_path / "state"
    state.mkdir()
    settings = rulematch.RulesSettings(enabled=True, known=known)
    out = rulematch.run(settings, state, log, rules=rules, now=T0 + datetime.timedelta(hours=1))
    assert out["known_lines"] == 1
    rows = list(rulematch.MatchReader(rulematch.store_path(state)).after_seq(0, 100))
    assert [r["src_ip"] for r in rows] == [ORDINARY_IP]
    cp, kstate = _setup(tmp_path / "rs", where, "[rules]\nenabled = true\n")
    assert rulematch.RulesSettings.from_config(cp, kstate, tmp_path / "d").known.holds(KNOWN_IP)


def test_suricata_alerts_from_a_known_source_are_left_out(tmp_path, known):
    sensor = "192.0.2.10"
    log = write_log(tmp_path / "events.log", [
        trap_event("redis", "command", KNOWN_IP, "r1", minutes=0, data={"input": "INFO"}),
        trap_event("redis", "command", ORDINARY_IP, "r2", minutes=0, data={"input": "INFO"})])
    eve_file = tmp_path / "eve.json"
    lines = []
    for src in (KNOWN_IP, ORDINARY_IP):
        when = T0 + datetime.timedelta(seconds=30)
        lines.append(json.dumps({
            "timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.%f") + "+0000", "event_type": "alert",
            "src_ip": src, "src_port": 40000, "dest_ip": sensor, "dest_port": 6379,
            "proto": "TCP", "app_proto": "redis",
            "alert": {"gid": 1, "signature_id": 2000001, "rev": 1, "severity": 2,
                      "signature": "ET SCAN Example probe", "category": "x"}}))
    eve_file.write_text("\n".join(lines) + "\n")
    alerts = suricata.SuricataSettings(enabled=True, eve_file=eve_file,
                                       sensor_networks=(suricata.ipaddress.ip_network(sensor),))
    state = tmp_path / "state"
    settings = rulematch.RulesSettings(enabled=True, suricata=alerts, known=known)
    out = rulematch.run(settings, state, log, rules=sigmamatch.SigmaRules([]),
                        now=T0 + datetime.timedelta(hours=1))
    assert out["suricata"]["left_out"] == {suricata.KNOWN_SOURCE: 1}
    rows = list(rulematch.MatchReader(rulematch.store_path(state)).after_seq(0, 100))
    assert [r["src_ip"] for r in rows] == [ORDINARY_IP]


class _S3:
    def __init__(self):
        self.puts = []

    def put_object(self, **params):
        self.puts.append(params)
        return {}


def test_ship_sends_no_line_of_a_known_source_and_moves_past_it(tmp_path, known):
    log = _two_sessions(tmp_path)
    cp = _config("[connector.s3_events]\nenabled = true\nbucket = example-honeypot-events\n")
    settings = ship.ShipSettings.from_config(cp)
    s3 = _S3()
    out = ship.run_ship(settings, str(log), tmp_path / "state", seed="0" * 32, sensor="s",
                        client_factory=lambda _s: s3, now=NOW, known=known)
    sent = "".join(p["Body"].decode() for p in s3.puts)
    assert ORDINARY_IP in sent and KNOWN_IP not in sent
    assert out["skipped_known"] > 0
    again = ship.run_ship(settings, str(log), tmp_path / "state", seed="0" * 32, sensor="s",
                          client_factory=lambda _s: s3, now=NOW, known=known)
    assert again.get("objects", 0) == 0 and len(s3.puts) == 1


# ---- the stages over records ---------------------------------------------------------------

def _playbook():
    return Playbook.model_validate({
        "name": "test_pb", "when": {"signals": ["redis_takeover"]},
        "steps": [{"action": "enrich"}, {"action": "tag_source", "tag": "x_tag"},
                  {"action": "export_blocklist"}]})


class _Connectors:
    def __init__(self):
        self.calls = []

    def enabled(self, name):
        return True

    def notify(self, name, n):
        self.calls.append(("notify", name, n))
        return SimpleNamespace(ok=True, status="sent", data=None)

    def enrich(self, ip):
        from agents.connectors.base import ConnectorResult
        self.calls.append(("enrich", ip))
        return ConnectorResult(True, "sent", {"reputation": "bad"})

    def open_ticket(self, payload):
        self.calls.append(("ticket", payload))

    def block(self, ip, reason):
        self.calls.append(("block", ip, reason))


def test_respond_runs_no_playbook_and_queues_nothing_for_a_known_source(tmp_path, known):
    reports = tmp_path / "reports"
    _write(reports, _record("k", KNOWN_IP), _record("o", ORDINARY_IP))
    conn = _Connectors()
    out = run_respond(reports, tmp_path / "state", tmp_path / "det", tmp_path / "ss.json",
                      connectors=conn, playbooks=[_playbook()], seed=SEED, now=NOW,
                      queue_enforce=True, known=known)
    assert len(out["runs"]) == 1
    assert conn.calls == [("enrich", ORDINARY_IP)]
    queue = list_queue(tmp_path / "state", now=NOW)
    assert len(queue) == 1 and KNOWN_IP not in json.dumps(queue)
    assert KNOWN_IP not in (tmp_path / "ss.json").read_text()


def test_respond_without_known_sources_acts_on_both(tmp_path):
    reports = tmp_path / "reports"
    _write(reports, _record("k", KNOWN_IP), _record("o", ORDINARY_IP))
    conn = _Connectors()
    out = run_respond(reports, tmp_path / "state", tmp_path / "det", tmp_path / "ss.json",
                      connectors=conn, playbooks=[_playbook()], seed=SEED, now=NOW,
                      queue_enforce=True)
    assert len(out["runs"]) == 2 and ("enrich", KNOWN_IP) in conn.calls


def _creds(ip, rid):
    return TriageRecord(
        kind="campaign", id=rid, protocol="ssh", src_ip=ip, first_seen=NOW.isoformat(),
        last_seen=NOW.isoformat(), auth_attempts=5, intent="CREDENTIAL_BRUTE_FORCE",
        stage="CREDENTIAL_ACCESS", skill="AUTOMATED", judgement="SUSPICIOUS", narrative="x",
        credentials=CredentialStats(top_usernames=[("oracle", 4)],
                                    top_pairs=[("oracle", "oracle%123", 4)]))


def test_the_tuner_learns_nothing_from_a_known_source(tmp_path, known):
    reports = tmp_path / "reports"
    _write(reports, _creds(KNOWN_IP, "k1"), _creds(KNOWN_IP, "k2"))
    overlay = tmp_path / "overlay.json"
    res = tune(overlay, reports, now=NOW, known=known)
    assert res.changes == [] and not overlay.exists()
    control = tune(tmp_path / "control.json", reports, now=NOW, dry_run=True)
    assert control.changes


def test_detect_drafts_nothing_from_a_known_source(tmp_path, known):
    reports = tmp_path / "reports"
    url = [Ioc(type="url", value="http://198.51.100.40/bins/sora.arm7")]
    _write(reports, *[_record(f"k{i}", KNOWN_IP, iocs=url, command_sample=["wget x"])
                      for i in range(3)], _record("o", ORDINARY_IP, high_signal={}))
    llm = FakeJsonLLM({})
    result = run_detect(reports, tmp_path / "det", llm, now=NOW, known=known)
    assert result["rules"] == 0 and llm.calls == []
    rows = list(csv.DictReader((tmp_path / "det" / "pending" / "blocklist-candidates.csv").open()))
    assert [r["ip"] for r in rows] == [ORDINARY_IP]
    control = run_detect(reports, tmp_path / "det2", now=NOW)
    assert control["blocklist_rows"] == 2 and control["rules"] >= 1


def test_the_digest_leaves_out_known_sources(tmp_path, known):
    reports = tmp_path / "reports"
    _write(reports, _record("k", KNOWN_IP), _record("o", ORDINARY_IP))
    day = NOW.date().isoformat()
    text = digest(reports, day=day, dry_run=True, known=known)
    plain = digest(reports, day=day, dry_run=True)
    assert KNOWN_IP not in json.dumps(text, default=str)
    assert KNOWN_IP in json.dumps(plain, default=str)


# ---- live model calls ----------------------------------------------------------------------

class _History:
    def __init__(self):
        self.calls = 0

    async def ainvoke(self, _inputs, config=None):
        self.calls += 1
        return SimpleNamespace(content="output\r\nroot@srv01:~# ", usage_metadata=None)


async def _ask(tmp_path, history, ip, known):
    from agents.budget import Budget, BudgetConfig

    hooks.reset()
    hooks.set_budget(Budget(BudgetConfig(state_file=str(tmp_path / "budget.json"))))
    hooks.set_local_replies(False)
    hooks.set_known(known)
    try:
        reply = await hooks.persona_invoke(
            history, session_id=f"s-{ip}", src_ip=ip, username="root", text="cat /etc/hosts",
            interactive=True, llm_config={}, logger=None, log_extra={})
        summary = await hooks.summary_invoke(
            history, session_id=f"s-{ip}", src_ip=ip, username="root", prompt="summarise",
            llm_config={})
        return reply, summary
    finally:
        hooks.reset()


def test_a_known_source_takes_no_session_slot(tmp_path, trap_known):
    from agents.budget import Budget, BudgetConfig

    hooks.reset()
    budget = Budget(BudgetConfig(state_file=str(tmp_path / "budget.json"),
                                 max_concurrent_sessions=1, max_concurrent_sessions_per_ip=1))
    hooks.set_budget(budget)
    hooks.set_known(trap_known)
    try:
        # Several of the scanner's sessions at once leave the one visitor slot free.
        assert [hooks.session_open(f"k{i}", KNOWN_IP) for i in range(3)] == [None] * 3
        assert hooks.session_open("v1", ORDINARY_IP) is None
        assert hooks.session_open("v2", ORDINARY_IP) == hooks.CANNED_CONNECTION_REFUSED
        for i in range(3):
            hooks.session_close(f"k{i}")
        hooks.session_close("v1")
        assert hooks.session_open("v3", ORDINARY_IP) is None
    finally:
        hooks.reset()


async def test_the_shell_answers_a_known_source_without_a_model_call(tmp_path, trap_known):
    history = _History()
    reply, summary = await _ask(tmp_path, history, KNOWN_IP, trap_known)
    assert history.calls == 0 and reply.reply_step == "known"
    assert reply.content.endswith("# ") and summary.content == hooks.SUMMARY_SKIPPED


async def test_the_shell_asks_the_model_for_an_ordinary_source(tmp_path, trap_known):
    history = _History()
    reply, _ = await _ask(tmp_path, history, ORDINARY_IP, trap_known)
    assert history.calls >= 1 and reply.reply_step == "model"


async def _local(tmp_path, ip, text, known):
    """``text`` with local replies on (the default), as a session's first command."""
    from agents.budget import Budget, BudgetConfig

    hooks.reset()
    hooks.set_budget(Budget(BudgetConfig(state_file=str(tmp_path / f"b-{ip}.json"))))
    hooks.set_known(known)
    history = _History()
    try:
        reply = await hooks.persona_invoke(
            history, session_id=f"l-{ip}", src_ip=ip, username="root", text=text,
            interactive=True, llm_config={}, logger=None, log_extra={})
        return reply, history.calls
    finally:
        hooks.reset()


@pytest.mark.parametrize("text", ["uname -a", "id", "cat /etc/hostname"])
async def test_a_known_source_gets_the_deterministic_shell_an_ordinary_one_gets(tmp_path, text,
                                                                                trap_known):
    known, known_calls = await _local(tmp_path, KNOWN_IP, text, trap_known)
    plain, plain_calls = await _local(tmp_path, ORDINARY_IP, text, trap_known)
    assert plain.reply_step == "local" and known.reply_step == "known"
    assert known.content == plain.content and known_calls == plain_calls == 0
    assert len(known.content) > len("root@srv01:~# ")


async def test_listener_model_calls_skip_a_known_source(trap_known):
    from pydantic import BaseModel, ConfigDict

    from agents.budget import Budget, BudgetConfig
    from listeners.base import Limits, ListenerContext
    from listeners.events import EventWriter

    class Answer(BaseModel):
        model_config = ConfigDict(extra="forbid")
        value: str

    class LLM:
        calls = 0

        def complete_json(self, system, user, schema):
            LLM.calls += 1
            return Answer(value="ok")

    ctx = ListenerContext(EventWriter(None), limits=Limits(), bind_host="127.0.0.1")
    ctx.budget = Budget(BudgetConfig())
    ctx.json_llm = LLM()
    ctx.known = trap_known
    assert await ctx.llm_json("c1", KNOWN_IP, "s", "u", Answer) is None
    assert await ctx.llm_json("c2", "::ffff:" + KNOWN_IP, "s", "u", Answer) is None
    assert LLM.calls == 0
    assert (await ctx.llm_json("c3", ORDINARY_IP, "s", "u", Answer)).value == "ok"
    assert LLM.calls == 1


# ---- the command line ----------------------------------------------------------------------

def _cli_args(tmp_path, section: str):
    write_log(tmp_path / "log.jsonl", ssh_session("plain-s", ORDINARY_IP, ["id"]))
    cfg = tmp_path / "config.ini"
    cfg.write_text(f"[honeypot]\nlog_file = log.jsonl\n[scenario]\nseed = {SEED}\n{section}")
    (tmp_path / "overlay.json").write_text("{}\n")
    return ["--config", str(cfg), "--reports-dir", str(tmp_path / "reports"),
            "--detections-dir", str(tmp_path / "det"), "--overlay", str(tmp_path / "overlay.json"),
            "--data-dir", str(tmp_path / "data")]


def _cli_known(tmp_path, where, entries: dict):
    """The command line's arguments with ``entries`` in ``where``: ``[known_sources]``, or
    the console file in the state folder the command line uses (``<reports>/state``)."""
    if where == "config":
        return _cli_args(tmp_path, "[known_sources]\n" + "".join(
            f"{name} = {', '.join(items)}\n" for name, items in entries.items()))
    knownsources.write_console(tmp_path / "reports" / "state", tuple(
        knownsources.console_entry(name, list(items)) for name, items in entries.items()))
    return _cli_args(tmp_path, "")


def test_known_lists_entries_and_checks_an_address(tmp_path, monkeypatch, where):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    args = _cli_known(tmp_path, where, {"scanner": ENTRY, "lab": ["192.0.2.0/28"]})
    listed = cli.run(["known", *args])["known"]
    assert listed["entries"] == [{"name": "scanner", "networks": 2}, {"name": "lab", "networks": 1}]
    assert cli.run(["known", "check", KNOWN_IP, *args])["known"]["entry"] == "scanner"
    assert cli.run(["known", "check", "::ffff:192.0.2.3", *args])["known"]["entry"] == "lab"
    assert cli.run(["known", "check", ORDINARY_IP, *args])["known"]["entry"] is None
    assert "error" in cli.run(["known", "check", "not-an-address", *args])["known"]


def test_known_with_an_empty_section(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    out = cli.run(["known", *_cli_args(tmp_path, "")])["known"]
    assert out["entries"] == [] and "no known sources" in out["text"]


def test_a_malformed_section_stops_triage_and_names_the_key_only(tmp_path, monkeypatch, where):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    if where == "config":
        args = _cli_args(tmp_path, "[known_sources]\nscanner = 10.0.0.0/4\n")
    else:
        args = _cli_args(tmp_path, "")
        state = tmp_path / "reports" / "state"
        state.mkdir(parents=True)
        knownsources.console_path(state).write_text('[known_sources]\nscanner = ["10.0.0.0/4"]\n')
    out = cli.run(["triage", *args])["triage"]
    assert "scanner" in out["error"] and "10.0.0.0/4" not in out["error"]
    if where == "console":
        assert knownsources.CONSOLE_FILE in out["error"]
    assert not (tmp_path / "reports" / "sessions").exists()


def test_each_run_reads_the_console_entries_fresh(tmp_path, monkeypatch):
    """A scheduled run is a new process each time: an entry added between two runs is in
    force for the second, with no restart of anything."""
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    args = _cli_args(tmp_path, "")
    write_log(tmp_path / "log.jsonl", ssh_session("first", KNOWN_IP, ["id"]))
    first = cli.run(["triage", *args, "--max-llm-calls", "0"])["triage"]
    assert "error" not in first and not first.get("known_lines")
    knownsources.write_console(tmp_path / "reports" / "state",
                               (knownsources.console_entry("scanner", [KNOWN_IP]),))
    with (tmp_path / "log.jsonl").open("a") as f:
        for rec in ssh_session("second", KNOWN_IP, ["id"], start=1):
            f.write(json.dumps(rec) + "\n")
    second = cli.run(["triage", *args, "--max-llm-calls", "0"])["triage"]
    assert second["known_lines"] > 0


# ---- the traps read the section and the published file -------------------------------------

def test_the_traps_install_the_section_and_keep_running_on_a_malformed_one(tmp_path, caplog,
                                                                          where):
    from listeners.__main__ import build_context

    def context(cp):
        cp.read_string(f"[honeypot]\nlog_file = {tmp_path / 'events.jsonl'}\n"
                       f"[listeners]\nbind_host = 127.0.0.1\nquarantine_dir = {tmp_path / 'q'}\n")
        return build_context(cp, tmp_path, None, data_dir=str(tmp_path / "data"))

    overlay = tmp_path / "overlay" / "overlay.json"
    try:
        cp, state = _setup(tmp_path, where, f"[scenario]\noverlay = {overlay}\n",
                           entry=[KNOWN_IP])
        if where == "console":
            knownsources.publish_console(cp, state)
        ctx = context(cp)
        assert ctx.known.entry_for(KNOWN_IP) == "scanner"
        assert hooks.known_source(KNOWN_IP) == "scanner"
        assert hooks.known_source(ORDINARY_IP) is None
        if where == "config":
            ctx = context(_config("[known_sources]\nscanner = not-an-address-xyz\n"))
        else:
            published = overlay.parent / knownsources.PUBLISHED_FILE
            published.write_text('{"version": 1, "entries": [{"name": "scanner", '
                                 '"networks": ["not-an-address-xyz"]}]}\n')
            ctx = context(_config(f"[scenario]\noverlay = {overlay}\n"))
        assert not ctx.known and hooks.known_source(KNOWN_IP) is None
        logged = " ".join(r.getMessage() for r in caplog.records)
        assert "scanner" in logged and "not-an-address-xyz" not in logged
    finally:
        hooks.reset()


# ---- connectors, approvals and lookups through a fake transport ----------------------------

class _Transport:
    def __init__(self):
        self.sent = []

    def request(self, method, url, headers, body, timeout, address, max_bytes=None):
        self.sent.append((method, url, body))
        return 200, b"{}"


def _resolver(host, port, proto=0):
    return [(2, 1, 6, "", ("198.51.100.200", port))]


def _connectors(tmp_path, transport):
    from agents.connectors import Connectors

    cp = _config("[connector.webhook]\nenabled = true\nurl = https://hooks.example.com/x\n")
    return Connectors(cp, tmp_path / "conn", transport=transport, resolver=_resolver)


def _notify_pb():
    return Playbook.model_validate({
        "name": "notify_pb", "when": {"signals": ["redis_takeover"]},
        "steps": [{"action": "notify", "connectors": ["webhook"]},
                  {"action": "export_blocklist"}]})


@pytest.mark.parametrize("ip,sent", [(KNOWN_IP, 0), (ORDINARY_IP, 1)])
def test_real_connectors_send_nothing_for_a_known_source(tmp_path, ip, sent, known):
    reports = tmp_path / "reports"
    _write(reports, _record("r", ip))
    transport = _Transport()
    run_respond(reports, tmp_path / "state", tmp_path / "det", tmp_path / "ss.json",
                connectors=_connectors(tmp_path, transport), playbooks=[_notify_pb()], seed=SEED,
                now=NOW, queue_enforce=True, known=known)
    assert len(transport.sent) == sent
    assert len(list_queue(tmp_path / "state", now=NOW)) == (1 if sent else 0)


def test_a_queue_item_made_before_the_entry_cannot_be_approved(tmp_path, where):
    from agents.respond import ApprovalError, approve

    reports = tmp_path / "reports"
    _write(reports, _record("k", KNOWN_IP), _record("o", ORDINARY_IP))
    run_respond(reports, tmp_path / "state", tmp_path / "det", tmp_path / "ss.json",
                connectors=None, playbooks=[_playbook()], seed=SEED, now=NOW,
                queue_enforce=True)                 # no known sources yet
    queue = {a["subject"]: a["id"] for a in list_queue(tmp_path / "state", now=NOW)}
    never = _settings(tmp_path, where, entry=[KNOWN_IP]).never_act_on

    def decide(aid):
        return approve(aid, tmp_path / "state", reports, tmp_path / "det", by="owner", now=NOW,
                       never_act_on=never)

    refused = decide(queue[KNOWN_IP])
    assert refused["status"] == "failed", refused
    assert "never_act_on" in json.dumps(refused)
    with pytest.raises(ApprovalError):              # decided once, never again
        decide(queue[KNOWN_IP])
    assert decide(queue[ORDINARY_IP])["status"] == "done"
    text = (reports / "blocklist" / "approved.txt").read_text()
    assert ORDINARY_IP in text and KNOWN_IP not in text


@pytest.mark.parametrize("ip,calls", [(KNOWN_IP, 0), (ORDINARY_IP, 1)])
def test_internetdb_asks_nothing_about_a_known_source(tmp_path, ip, calls, where):
    networks = _settings(tmp_path, where, entry=[KNOWN_IP]).networks()
    transport = _Transport()
    internetdb.run_lookup(internetdb.InternetDbSettings(enabled=True),
                          [_record("r", ip, kind="session", protocol="ssh")], networks,
                          tmp_path, transport=transport, resolver=_resolver, now=NOW,
                          clock=lambda: 100.0, sleep=lambda _s: None)
    assert len(transport.sent) == calls


def test_stix_and_otx_leave_out_a_known_source(tmp_path, where):
    from agents import otx, stix

    union = _settings(tmp_path, where, entry=[KNOWN_IP]).networks()
    records = [_record("k", KNOWN_IP, kind="session", protocol="ssh", auth_successes=1),
               _record("o", ORDINARY_IP, kind="session", protocol="ssh", auth_successes=1)]
    for name, networks, wanted, unwanted in (("known", union, {ORDINARY_IP}, {KNOWN_IP}),
                                             ("plain", [], {ORDINARY_IP, KNOWN_IP}, set())):
        base = tmp_path / name
        (base / "state").mkdir(parents=True)
        out = stix.run_export(stix.StixSettings(enabled=True), records, base / "reports",
                              base / "state", list(networks), now=NOW)
        assert "error" not in out, out
        bundle = (base / "reports" / "stix" / "bundle.json").read_text()
        path = base / "otx.json"
        otx.write_candidates(otx.OtxSettings(enabled=True, dry_run=False,
                                             secret_env="WINNIE_OTX_KEY"),
                             records, list(networks), path, now=NOW)
        candidates = path.read_text()
        for text in (bundle, candidates):
            assert all(ip in text for ip in wanted)
            assert not any(ip in text for ip in unwanted)


# ---- reverse DNS and the behaviour report --------------------------------------------------

class _Ptr:
    def __init__(self):
        self.asked = []

    def lookup(self, address):
        self.asked.append(address)
        return None

    def save(self):
        pass


def test_no_reverse_dns_lookup_for_a_known_source(tmp_path, known):
    log = _two_sessions(tmp_path)
    ptr = _Ptr()
    run_triage(log, tmp_path / "reports", None, now=LATER, state_dir=tmp_path / "state",
               rdns=ptr, known=known)
    assert ptr.asked and KNOWN_IP not in ptr.asked and ORDINARY_IP in ptr.asked
    control = _Ptr()
    run_triage(log, tmp_path / "r2", None, now=LATER, state_dir=tmp_path / "s2", rdns=control)
    assert KNOWN_IP in control.asked


def test_the_behaviour_report_counts_no_known_source(tmp_path, known):
    from agents.triage import behaviour_report

    log = _two_sessions(tmp_path)
    plain = behaviour_report(log, load_rules(), now=LATER)
    left = behaviour_report(log, load_rules(), now=LATER, known=known)
    assert "198_51_100_10" in json.dumps(plain) and "198_51_100_10" not in json.dumps(left)
