"""The match loop (agents/matchloop.py): rule matches applied to the per-source state within
one turn, never twice, one loop per state directory, the stage lock shared with run-all,
clean shutdown, failures that never end the loop, back-off, and the heartbeat. Time is
injected: no test sleeps. Synthetic rules and events, documentation addresses only."""

from __future__ import annotations

import configparser
import datetime
import json
import os
import signal
import sys
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
from agent_fakes import T0, trap_event, write_log

from agents import matchloop, rulematch, sigmamatch
from agents import source_state as ss
from agents.matchloop import LoopSettings, MatchLoop
from agents.playbooks import PLAYBOOKS_DIR
from agents.respond import RespondSettings
from agents.rulematch import RulesSettings

pytestmark = pytest.mark.usefixtures("public_test_net")

UTC = datetime.timezone.utc
NOW = T0 + datetime.timedelta(hours=1)
IP = "198.51.100.34"
OTHER = "198.51.100.77"
RULE_ID = str(uuid.uuid5(uuid.NAMESPACE_URL, "winnie-test-loop-redis"))
LOW_ID = str(uuid.uuid5(uuid.NAMESPACE_URL, "winnie-test-loop-low"))
SEED = "b" * 64


def _rules(*extra) -> sigmamatch.SigmaRules:
    docs = [{"title": "Redis dump directory changed", "id": RULE_ID,
             "author": "Example Author", "level": "high", "tags": ["attack.t1053"],
             "logsource": {"product": "redis"},
             "detection": {"keywords": ["CONFIG SET dir"], "condition": "keywords"}},
            {"title": "Redis info", "id": LOW_ID, "level": "low",
             "logsource": {"product": "redis"},
             "detection": {"keywords": ["INFO"], "condition": "keywords"}}, *extra]
    rules = sigmamatch.SigmaRules([sigmamatch.compile_rules("ops-sigma", docs)])
    rules.status = [{"source_id": "ops-sigma", "stale": False, "fetched_at": None,
                     "last_error": False}]
    return rules


def _event(ip=IP, task="r1", minutes=0.0, cmd="CONFIG SET dir /root/.ssh") -> dict:
    return trap_event("redis", "command", ip, task, minutes=minutes,
                      data={"input": cmd, "high_signal": True, "signal": "redis_takeover"})


def _append(path: Path, *events) -> None:
    with open(path, "a", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")


class Clock:
    """Monotonic seconds, wall time and sleep, all driven by the test."""

    def __init__(self, start: datetime.datetime = NOW) -> None:
        self.t = 0.0
        self.start = start
        self.sleeps: list[float] = []
        self.on_sleep = None

    def clock(self) -> float:
        return self.t

    def now(self) -> datetime.datetime:
        return self.start + datetime.timedelta(seconds=self.t)

    def sleep(self, s: float) -> None:
        self.sleeps.append(s)
        self.t += s
        if self.on_sleep is not None:
            self.on_sleep(self)


class Env:
    def __init__(self, tmp_path: Path) -> None:
        self.root = tmp_path
        tmp_path.mkdir(parents=True, exist_ok=True)
        self.log = tmp_path / "events.log"
        self.log.touch()
        self.state = tmp_path / "state"
        self.reports = tmp_path / "reports"
        self.source_state = tmp_path / "source_state.json"
        self.playbooks = tmp_path / "playbooks"
        self.playbooks.mkdir()
        # The shipped example, turned on (it ships off).
        (self.playbooks / "rule_match_high.toml").write_text(
            (PLAYBOOKS_DIR / "rule_match_high.toml").read_text(encoding="utf-8")
            .replace("enabled = false", "enabled = true"), encoding="utf-8")
        self.rules = _rules()
        self.clock = Clock()

    def loop(self, settings: LoopSettings | None = None, **kw) -> MatchLoop:
        kw.setdefault("load_rules", lambda _now: self.rules)
        kw.setdefault("respond_settings", RespondSettings())
        kw.setdefault("seed", SEED)
        return MatchLoop(RulesSettings(enabled=True), settings or LoopSettings(), self.state,
                         self.log, source_state_file=self.source_state,
                         reports_dir=self.reports, playbooks_dir=self.playbooks,
                         clock=self.clock.clock, now=self.clock.now, sleep=self.clock.sleep,
                         **kw)

    def entry(self, ip: str = IP):
        return ss.load(self.source_state).entries.get(ip)


@pytest.fixture
def env(tmp_path) -> Env:
    return Env(tmp_path)


# ---- settings ----------------------------------------------------------------------------------

def test_settings_defaults_and_bounds():
    s = LoopSettings.from_config(None)
    assert (s.follow_interval_s, s.follow_max_idle_s) == (5.0, 60.0)
    cfg = configparser.ConfigParser()
    cfg.read_string("[rules]\nfollow_interval_s = 2\nfollow_max_idle_s = 30\n"
                    "loop_max_actions_per_turn = 7\nloop_action_ttl_hours = 12\n"
                    "loop_failure_alarm = 3\n")
    s = LoopSettings.from_config(cfg)
    assert (s.follow_interval_s, s.follow_max_idle_s, s.loop_max_actions_per_turn,
            s.loop_action_ttl_hours, s.loop_failure_alarm) == (2.0, 30.0, 7, 12.0, 3)
    for bad in ("follow_interval_s = 0", "follow_interval_s = x",
                "follow_interval_s = 10\nfollow_max_idle_s = 5", "loop_failure_alarm = 0"):
        cfg = configparser.ConfigParser()
        cfg.read_string("[rules]\n" + bad + "\n")
        with pytest.raises(rulematch.ConfigError):
            LoopSettings.from_config(cfg)
    cfg = configparser.ConfigParser()
    cfg.read_string("[rules]\nstage_lock_wait_s = 5\n")
    assert RulesSettings.from_config(cfg, "/nonexistent/s", "/nonexistent/d") \
        .stage_lock_wait_s == 5.0


# ---- one turn ----------------------------------------------------------------------------------

def test_new_lines_produce_a_match_and_an_inside_action_within_one_turn(env):
    loop = env.loop()
    assert loop.turn() is False                          # nothing logged yet
    _append(env.log, _event())
    assert loop.turn() is True
    entry = env.entry()
    assert entry is not None and entry.tarpit_ms == 2000 and "rule_match" in entry.tags
    assert entry.reasons == ["rule_match_high"]
    hb = matchloop.read_heartbeat(env.state, env.clock.now())
    assert hb["last_turn"] == {"lines": 1, "matches": 1, "actions": 1, "repeats": 0,
                               "refused": 0}
    (note,) = matchloop.read_notes(env.state)
    assert (note["source"], note["playbook"], note["steps"]) == (
        IP, "rule_match_high", ["tarpit", "tag_source"])
    assert note["rules"] == [{"source_id": "ops-sigma", "rule_id": RULE_ID, "kind": "event"}]


def test_only_local_steps_and_only_rule_triggered_playbooks(env):
    # An enforce step, a notify step, and a playbook the loop cannot decide never run here.
    (env.playbooks / "mixed.toml").write_text(
        'name = "mixed"\n[when]\nrule_level_at_least = "high"\n'
        '[[steps]]\naction = "deepen"\n'
        '[[steps]]\naction = "notify"\nconnectors = ["webhook"]\n'
        '[[steps]]\naction = "capture_more"\n[steps.only_if]\njudgement_at_least = "MALICIOUS"\n'
        '[[steps]]\naction = "export_blocklist"\n[steps.only_if]\nsignals = ["redis_takeover"]\n',
        encoding="utf-8")
    (env.playbooks / "needs_triage.toml").write_text(
        'name = "needs_triage"\n[when]\nrule_level_at_least = "high"\n'
        'signals = ["redis_takeover"]\n[[steps]]\naction = "shallow"\n', encoding="utf-8")
    loop = env.loop()
    _append(env.log, _event())
    loop.turn()
    entry = env.entry()
    assert entry.budget_mode == "deep" and not entry.capture_more
    assert sorted(entry.reasons) == ["mixed", "rule_match_high"]
    assert not (env.state / "approvals").exists() or not any((env.state / "approvals").iterdir())
    assert not (env.reports / "blocklist").exists()


def test_a_low_match_selects_nothing(env):
    loop = env.loop()
    _append(env.log, _event(cmd="INFO"))
    loop.turn()
    assert env.entry() is None
    assert matchloop.read_heartbeat(env.state, env.clock.now())["last_turn"]["matches"] == 1


def test_matches_from_before_the_loop_first_ran_are_left_to_the_hourly_run(env):
    _append(env.log, _event())
    rulematch.run(RulesSettings(enabled=True), env.state, env.log, rules=env.rules,
                  now=NOW - datetime.timedelta(minutes=5))
    env.loop().turn()
    assert env.entry() is None


def test_source_gates_hold(env, monkeypatch):
    sip = {"title": "SIP register", "id": str(uuid.uuid5(uuid.NAMESPACE_URL, "winnie-test-sip")),
           "level": "high", "logsource": {"product": "winnie"},
           "detection": {"sel": {"protocol": "sip"}, "condition": "sel"}}
    env.rules = _rules(sip)
    sip_ip = "198.51.100.90"
    events = [_event(ip=OTHER, task="o1"), _event(ip="192.0.2.5", task="d1"),
              trap_event("sip", "register", sip_ip, "s1", data={"user": "1001"})]
    loop = env.loop(respond_settings=RespondSettings(never_act_on=(OTHER,)))
    _append(env.log, *events)
    loop.turn()
    assert ss.load(env.source_state).entries == {}
    last = matchloop.read_heartbeat(env.state, env.clock.now())["last_turn"]
    assert (last["matches"], last["refused"]) == (3, 3)
    # The SIP refusal is the protocol gate, not another one: without it the source is acted on.
    monkeypatch.setattr(matchloop, "UDP_PROTOCOLS", frozenset())
    env2 = Env(env.root / "nogate")
    env2.rules = env.rules
    loop = env2.loop()
    _append(env2.log, events[2])
    loop.turn()
    assert env2.entry(sip_ip) is not None


def _known_now(env):
    from agents import knownsources, runtime

    cp = configparser.ConfigParser()
    return lambda: (knownsources.union(cp, env.state), runtime.respond_settings(cp, env.state))


@pytest.mark.parametrize("reload", [True, False])
def test_a_console_entry_is_gated_within_one_reload(env, reload):
    """A known source added in the console while the loop runs is left alone from the
    loop's next rules reload (every ``RULES_RELOAD_S``), with no restart."""
    from agents import knownsources

    loop = env.loop(known_now=_known_now(env)) if reload else env.loop()
    assert loop.turn() is False                          # the rules are loaded
    knownsources.write_console(env.state, (knownsources.console_entry("scanner", [IP]),))
    env.clock.t += matchloop.RULES_RELOAD_S
    _append(env.log, _event())
    loop.turn()
    if reload:
        assert env.entry() is None and not ss.load(env.source_state).entries
        assert loop.rules_settings.known.holds(IP) and loop.networks
    else:
        assert env.entry() is not None                  # the control: no reload, no gate


def test_known_sources_that_cannot_be_read_fail_the_turn(env):
    from agents import knownsources

    loop = env.loop(known_now=_known_now(env))
    loop.turn()
    knownsources.console_path(env.state).write_text('[known_sources]\nscanner = ["x"]\n')
    env.clock.t += matchloop.RULES_RELOAD_S
    _append(env.log, _event())
    loop.turn()
    assert env.entry() is None
    hb = matchloop.read_heartbeat(env.state, env.clock.now())
    assert hb["consecutive_failures"] == 1 and hb["last_error"] == "ConfigError"
    knownsources.console_path(env.state).unlink()
    loop.turn()                                          # read again on the next turn
    assert env.entry() is not None


def test_respond_off_or_a_proxy_means_no_action(env):
    loop = env.loop(respond_enabled=False)
    _append(env.log, _event())
    loop.turn()
    assert env.entry() is None
    env2 = Env(env.root / "b")
    (env2.state).mkdir(parents=True)
    (env2.state / "respond_state.json").write_text(json.dumps(
        {"proxy": {"at": NOW.isoformat(), "address": "10.0.0.1"}}))
    loop = env2.loop()
    _append(env2.log, _event())
    loop.turn()
    assert env2.entry() is None


def test_a_restart_does_not_repeat_an_action(env):
    loop = env.loop()
    _append(env.log, _event())
    loop.turn()
    snaps = sorted((env.state / "source-state-snapshots").glob("*.json"))
    assert len(snaps) == 1
    # A new process: same state directory, later.
    env.clock.t += 120
    again = env.loop()
    _append(env.log, _event(minutes=1))                  # same source, same rule
    again.turn()
    assert len(sorted((env.state / "source-state-snapshots").glob("*.json"))) == 1
    assert matchloop.read_heartbeat(env.state, env.clock.now())["last_turn"]["repeats"] == 1
    assert len(matchloop.read_notes(env.state)) == 1
    # After the ledger entry expires, the same match applies again.
    env.clock.t += 25 * 3600
    _append(env.log, _event(minutes=2))
    again.turn()
    assert len(matchloop.read_notes(env.state)) == 2


def _snapshots(env) -> list:
    return sorted((env.state / "source-state-snapshots").glob("*.json"))


def test_nothing_is_applied_while_the_ledger_cannot_be_written(env, monkeypatch):
    loop = env.loop()
    _append(env.log, _event())
    real = matchloop._write

    def fail_ledger(path, payload):
        if path.name == matchloop.LEDGER_FILE:
            raise OSError("disk full")
        real(path, payload)

    monkeypatch.setattr(matchloop, "_write", fail_ledger)
    for _ in range(3):
        loop.turn()
    # No re-apply and no new snapshot each turn: nothing at all until the ledger is written.
    assert env.entry() is None and _snapshots(env) == []
    hb = matchloop.read_heartbeat(env.state, env.clock.now())
    assert hb["consecutive_failures"] == 3 and hb["last_error"] == "ledger_not_written"
    assert loop._wait_for() > loop.settings.follow_interval_s       # backing off
    monkeypatch.setattr(matchloop, "_write", real)
    loop.turn()
    loop.turn()
    assert env.entry().tarpit_ms == 2000 and len(_snapshots(env)) == 1


def _book(env, name="capped", cap=2, cooldown=60, extra="") -> None:
    (env.playbooks / "rule_match_high.toml").unlink(missing_ok=True)
    (env.playbooks / f"{name}.toml").write_text(
        f'name = "{name}"\nmax_runs_per_day = {cap}\ncooldown_minutes = {cooldown}\n{extra}'
        '[when]\nrule_level_at_least = "high"\n[[steps]]\naction = "tarpit"\n',
        encoding="utf-8")


def _many_rules(n: int) -> sigmamatch.SigmaRules:
    return _rules(*[{"title": f"Redis dir {i}", "level": "high",
                     "id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"winnie-test-many-{i}")),
                     "logsource": {"product": "redis"},
                     "detection": {"keywords": ["CONFIG SET dir"], "condition": "keywords"}}
                    for i in range(n)])


def test_one_source_tripping_many_rules_runs_a_playbook_once(env):
    _book(env, cap=2)
    env.rules = _many_rules(4)                       # five high rules meet one event
    loop = env.loop()
    _append(env.log, _event())
    loop.turn()
    assert len(matchloop.read_notes(env.state)) == 1
    ledger = matchloop.read_ledger(env.state, env.clock.now())
    assert ledger["counts"] == {"capped": 1}
    assert list(ledger["applied"]) == [f"{IP}|capped"]
    # The cap still has room for another source.
    _append(env.log, _event(ip=OTHER, task="o1"))
    loop.turn()
    assert env.entry(OTHER) is not None


def test_the_daily_cap_and_cooldown_count_the_hourly_runs(env):
    _book(env, cap=3)
    env.state.mkdir(parents=True)
    today = env.clock.now().date().isoformat()
    recent = (env.clock.now() - datetime.timedelta(minutes=10)).isoformat()
    (env.state / "respond_state.json").write_text(json.dumps(
        {"day": today, "counts": {"capped": 2}, "cooldowns": {f"capped|{OTHER}": recent}}))
    loop = env.loop()
    _append(env.log, _event(ip=OTHER, task="o1"))    # in the hourly run's cooldown
    loop.turn()
    assert env.entry(OTHER) is None
    _append(env.log, _event())                       # 2 + 1 = the cap of 3
    loop.turn()
    assert env.entry() is not None
    _append(env.log, _event(ip="198.51.100.55", task="t5"))
    loop.turn()
    assert env.entry("198.51.100.55") is None
    assert matchloop.read_heartbeat(env.state, env.clock.now())["refused_total"] == 2


def test_one_source_takes_only_a_share_of_the_cap(env):
    _book(env, cap=20, cooldown=0)                   # share: 2 runs a day
    loop = env.loop(LoopSettings(loop_action_ttl_hours=1))
    for i in range(3):
        _append(env.log, _event(minutes=i))
        loop.turn()
        env.clock.t += 2 * 3600
    assert len(matchloop.read_notes(env.state)) == 2
    assert matchloop.read_ledger(env.state, env.clock.now())["by_source"] == {f"capped|{IP}": 2}
    assert matchloop.source_share(SimpleNamespace(max_runs_per_day=200)) == 20


def test_a_match_that_meets_no_step_counts_no_run(env):
    (env.playbooks / "rule_match_high.toml").unlink()
    (env.playbooks / "later.toml").write_text(
        'name = "later"\nmax_runs_per_day = 5\ncooldown_minutes = 60\n'
        '[when]\nrule_level_at_least = "high"\n[[steps]]\naction = "tarpit"\n'
        '[steps.only_if]\nrule_level_at_least = "critical"\n', encoding="utf-8")
    env.rules = _rules({"title": "Redis replica", "level": "critical",
                        "id": str(uuid.uuid5(uuid.NAMESPACE_URL, "winnie-test-critical")),
                        "logsource": {"product": "redis"},
                        "detection": {"keywords": ["SLAVEOF"], "condition": "keywords"}})
    loop = env.loop()
    _append(env.log, _event())                       # a high match: the step is not met
    loop.turn()
    ledger = matchloop.read_ledger(env.state, env.clock.now())
    assert ledger["counts"] == {} and ledger["applied"] == {} and ledger["by_source"] == {}
    assert env.entry() is None
    _append(env.log, _event(minutes=1, cmd="SLAVEOF 203.0.113.9 6379"))
    loop.turn()
    assert env.entry() is not None
    assert matchloop.read_ledger(env.state, env.clock.now())["counts"] == {"later": 1}


def test_the_action_bound_holds_inside_one_match(env):
    _book(env, name="first")
    _book(env, name="second")
    loop = env.loop(LoopSettings(loop_max_actions_per_turn=1))
    _append(env.log, _event())                       # one match selects both playbooks
    loop.turn()
    assert [n["playbook"] for n in matchloop.read_notes(env.state)] == ["first"]
    assert loop.more
    loop.turn()
    assert sorted(n["playbook"] for n in matchloop.read_notes(env.state)) == ["first", "second"]
    assert matchloop.read_ledger(env.state, env.clock.now())["counts"] == {"first": 1,
                                                                           "second": 1}
    loop.turn()
    assert len(matchloop.read_notes(env.state)) == 2


def test_the_hourly_run_uses_the_loop_count_once(env):
    from agents import respond

    now = env.clock.now()
    at = (now - datetime.timedelta(hours=3)).isoformat()
    pb = SimpleNamespace(name="capped", max_runs_per_day=1, cooldown_minutes=60)
    run = SimpleNamespace(now=now, loop_notes={(IP, "capped"): at}, loop_runs={"capped": 1},
                          st=SimpleNamespace(cooldowns={}, counts={}))
    ck = f"capped|{IP}"
    # The loop's run for this source finishes here once, inside the cap it already counted.
    assert respond._limit_reason(run, pb, ck, IP) is None
    # After that run (its cooldown over), a later record meets the cap.
    run.st.cooldowns[ck] = (now - datetime.timedelta(hours=2)).isoformat()
    assert respond._limit_reason(run, pb, ck, IP) == "daily cap"
    # A run here from before the loop's does not use the count up.
    run.st.cooldowns[ck] = (now - datetime.timedelta(hours=5)).isoformat()
    assert respond._limit_reason(run, pb, ck, IP) is None


def test_a_clock_step_backwards_skips_no_match(env):
    loop = env.loop()
    _append(env.log, _event())
    loop.turn()
    env.clock.start -= datetime.timedelta(hours=3)   # the wall clock steps back
    _append(env.log, _event(ip=OTHER, task="o1"))
    loop.turn()
    assert env.entry(OTHER) is not None
    assert matchloop.read_ledger(env.state, env.clock.now())["checkpoint"] == {"seq": 2}


def test_the_store_counter_never_goes_back_after_pruning(env):
    _append(env.log, _event(), _event(ip=OTHER, task="o1"))
    rulematch.run(RulesSettings(enabled=True), env.state, env.log, rules=env.rules, now=NOW)
    store = rulematch.MatchStore(rulematch.store_path(env.state))
    store.prune(float("inf"))                        # every row goes
    reader = rulematch.MatchReader(rulematch.store_path(env.state))
    assert reader.last_seq() == 2 and reader.after_seq(0, 10) == []
    _append(env.log, _event(ip="198.51.100.55", task="t5"))
    rulematch.run(RulesSettings(enabled=True), env.state, env.log, rules=env.rules, now=NOW)
    assert [r["seq"] for r in reader.after_seq(2, 10)] == [3]


def test_a_store_made_before_the_counter_gets_it(env):
    import sqlite3

    env.state.mkdir(parents=True)
    path = rulematch.store_path(env.state)
    con = sqlite3.connect(path)
    con.executescript(rulematch._SCHEMA.replace(", seq INTEGER", "")
                      .replace("CREATE TABLE IF NOT EXISTS meta", "CREATE TABLE IF NOT EXISTS m0"))
    con.close()
    _append(env.log, _event())
    out = rulematch.run(RulesSettings(enabled=True), env.state, env.log, rules=env.rules,
                        now=NOW)
    assert out["stored"] == 1
    assert [r["seq"] for r in rulematch.MatchReader(path).after_seq(0, 10)] == [1]


def test_work_per_turn_is_bounded(env):
    loop = env.loop(LoopSettings(loop_max_actions_per_turn=2))
    _append(env.log, *[_event(ip=f"198.51.100.{10 + i}", task=f"t{i}") for i in range(5)])
    assert loop.turn() is True and loop.more
    assert len(ss.load(env.source_state).entries) == 2
    loop.turn()
    loop.turn()
    assert len(ss.load(env.source_state).entries) == 5 and not loop.more


def test_per_source_state_updates_take_the_lock(env, monkeypatch):
    seen = []
    real = ss.update_lock

    def spy(state_dir):
        seen.append(Path(state_dir))
        return real(state_dir)

    monkeypatch.setattr(ss, "update_lock", spy)
    loop = env.loop()
    _append(env.log, _event())
    loop.turn()
    assert seen == [env.state]


def test_a_planted_token_is_registered(env):
    (env.playbooks / "plant.toml").write_text(
        'name = "plant"\n[when]\nrule_ids = ["' + RULE_ID + '"]\n'
        '[[steps]]\naction = "plant_token"\n', encoding="utf-8")
    loop = env.loop()
    _append(env.log, _event())
    loop.turn()
    assert env.entry().plant_token
    tokens = json.loads((env.reports / "honeytokens.json").read_text())["tokens"]
    assert any(t.get("planted_for") == IP for t in tokens)
    # Without a seed the step waits for the hourly run.
    env2 = Env(env.root / "c")
    (env2.playbooks / "plant.toml").write_text(
        (env.playbooks / "plant.toml").read_text(), encoding="utf-8")
    (env2.playbooks / "rule_match_high.toml").unlink()
    loop = env2.loop(seed=None)
    _append(env2.log, _event())
    loop.turn()
    assert env2.entry() is None


# ---- locks -------------------------------------------------------------------------------------

def test_a_second_instance_exits_with_a_message(env):
    with matchloop.instance_lock(env.state):
        with pytest.raises(matchloop.LoopRunning, match="another match loop holds"):
            env.loop().run(max_turns=1)
    assert env.loop().run(max_turns=1)["turns"] == 1


def test_the_instance_lock_does_not_follow_a_link(env, tmp_path):
    env.state.mkdir()
    target = tmp_path / "elsewhere"
    target.write_text("")
    os.symlink(target, env.state / matchloop.INSTANCE_LOCK_FILE)
    with pytest.raises(OSError):
        env.loop().run(max_turns=1)


def test_a_busy_stage_skips_the_turn_without_failing(env):
    loop = env.loop()
    _append(env.log, _event())
    with rulematch.stage_lock(env.state):
        loop.turn()
    hb = matchloop.read_heartbeat(env.state, env.clock.now())
    assert hb["state"] == "waiting" and hb["busy_turns"] == 1 and hb["failed_turns"] == 0
    assert env.entry() is None
    loop.turn()
    assert env.entry() is not None


def test_run_all_waits_a_bounded_time_then_skips_matching(env):
    clock = Clock()
    with rulematch.stage_lock(env.state):
        with pytest.raises(rulematch.StageBusy):
            with rulematch.stage_lock(env.state, 3.0, clock=clock.clock, sleep=clock.sleep):
                pass
    assert 3.0 <= clock.t <= 3.3


def _heartbeat(state_dir: Path, **kw) -> None:
    """A heartbeat as a loop running now would write (real time: run-all reads it so)."""
    now = datetime.datetime.now(UTC)
    hb = {"version": 1, "pid": 1, "started_at": now.isoformat(), "state": "running",
          "last_turn_at": now.isoformat(), "turns": 3, "consecutive_failures": 0,
          "failure_alarm": False, "stale_after_s": 300.0, **kw}
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / matchloop.HEARTBEAT_FILE).write_text(json.dumps(hb))


@pytest.mark.parametrize("loop_state", ["healthy", "stale", "failing", "stopped", "none"])
def test_run_all_with_the_loop_holding_the_stage(loop_state, tmp_path, caplog):
    """While a healthy loop holds the stage, triage still waits at the stage's cursor, so no
    record is written without its matches; a stale, failing or stopped loop (or none) must
    not stall triage, which then reads on and says so."""
    from agents import __main__ as cli

    env = Env(tmp_path / loop_state)
    old = (datetime.datetime.now(UTC) - datetime.timedelta(hours=2)).isoformat()
    beats = {"healthy": {}, "stale": {"last_turn_at": old},
             "failing": {"state": "failing", "failure_alarm": True, "consecutive_failures": 6},
             "stopped": {"state": "stopped"}}
    if loop_state in beats:
        _heartbeat(env.state, **beats[loop_state])
    cfg = tmp_path / "config.ini"
    cfg.write_text("[rules]\nenabled = true\nstage_lock_wait_s = 0\n[respond]\nenabled = false\n")
    _append(env.log, _event())
    args = ["run-all", "--config", str(cfg), "--log", str(env.log), "--no-llm",
            "--reports-dir", str(env.reports), "--state-dir", str(env.state),
            "--detections-dir", str(tmp_path / "det"), "--data-dir", str(tmp_path / "data")]
    with rulematch.stage_lock(env.state):
        out = cli._run(args)
    assert out["rules"]["status"] == "busy" and "error" not in out["rules"]
    assert "error" not in out["triage"]
    held = out["triage"].get("held_bytes") or 0
    if loop_state == "healthy":
        assert held == env.log.stat().st_size            # waits at the (unmoved) cursor
        assert "no healthy match loop" not in caplog.text
    else:
        assert held == 0
        assert "no healthy match loop" in caplog.text


def test_the_stage_wait_outlasts_one_stage_call():
    s = RulesSettings()
    assert s.stage_lock_wait_s > s.max_run_seconds


# ---- the outer loop ----------------------------------------------------------------------------

def test_sigterm_finishes_the_turn_then_stops(env):
    loop = env.loop()
    _append(env.log, _event())
    stage = rulematch.run

    def stage_then_signal(*a, **kw):
        out = stage(*a, **kw)
        os.kill(os.getpid(), signal.SIGTERM)             # arrives mid-turn
        return out

    before = signal.getsignal(signal.SIGTERM)
    loop._stage = stage_then_signal
    out = loop.run()
    assert out["stopped"] == "SIGTERM" and out["turns"] == 1
    assert env.entry() is not None                       # the turn finished
    hb = matchloop.read_heartbeat(env.state, env.clock.now())
    assert hb["state"] == "stopped" and hb["stale"] is False
    assert signal.getsignal(signal.SIGTERM) == before


def test_a_failing_stage_never_ends_the_loop_and_backs_off(env, caplog):
    calls = []

    def broken(*_a, **_kw):
        calls.append(env.clock.t)
        raise RuntimeError("detection text WINNIE-SECRET")

    loop = env.loop(LoopSettings(follow_interval_s=1, follow_max_idle_s=8,
                                 loop_failure_alarm=3), stage=broken)
    loop.run(max_turns=5)
    hb = matchloop.read_heartbeat(env.state, env.clock.now())
    assert hb["failed_turns"] == 5 and hb["consecutive_failures"] == 5
    assert hb["failure_alarm"] is True and hb["last_error"] == "RuntimeError"
    gaps = [b - a for a, b in zip(calls, calls[1:])]
    assert gaps == sorted(gaps) and gaps[-1] == pytest.approx(8, abs=1)
    assert "WINNIE-SECRET" not in caplog.text
    assert "FAILING" in matchloop.heartbeat_text(hb)
    # A stage that returns an error counts the same way; a good turn clears the alarm.
    loop._stage = lambda *a, **kw: {"error": "rule match store not written (OSError)"}
    loop.turn()
    assert loop.hb["last_error"] == "stage_error"
    loop._stage = None
    loop.turn()
    hb = matchloop.read_heartbeat(env.state, env.clock.now())
    assert hb["consecutive_failures"] == 0 and hb["failure_alarm"] is False


def test_idle_back_off_and_a_new_line_wakes_the_loop(env):
    loop = env.loop(LoopSettings(follow_interval_s=2, follow_max_idle_s=16))
    turns = []
    real_turn = loop.turn

    def turn():
        turns.append(env.clock.t)
        return real_turn()

    loop.turn = turn
    loop.run(max_turns=5)
    gaps = [round(b - a) for a, b in zip(turns, turns[1:])]
    assert gaps == [4, 8, 16, 16]                        # doubles up to the ceiling
    # A line written while idle runs a turn at the floor interval, not the idle wait.
    turns.clear()
    wrote = []

    def write_once(clock):
        if not wrote and clock.t > turns[-1] + 2.5:
            wrote.append(clock.t)
            _append(env.log, _event())

    env.clock.on_sleep = write_once
    loop.run(max_turns=7)                                # turns count across runs
    assert env.entry() is not None
    assert turns[-1] - wrote[0] <= 1.5


def test_no_real_sleep(env):
    loop = env.loop()
    loop.run(max_turns=4)
    assert env.clock.sleeps and all(s <= matchloop.TICK for s in env.clock.sleeps)


# ---- heartbeat ---------------------------------------------------------------------------------

def test_heartbeat_contents_staleness_and_status(env):
    assert matchloop.read_heartbeat(env.state) is None
    assert "not running" in matchloop.heartbeat_text(None)
    loop = env.loop()
    _append(env.log, _event())
    loop.turn()
    path = env.state / matchloop.HEARTBEAT_FILE
    assert path.stat().st_mode & 0o777 == 0o600
    hb = matchloop.read_heartbeat(env.state, env.clock.now())
    assert hb["state"] == "running" and hb["pid"] == os.getpid() and hb["lag_bytes"] == 0
    assert (hb["turns"], hb["matches_total"], hb["actions_total"]) == (1, 1, 1)
    assert hb["stale"] is False and hb["stale_after_s"] == LoopSettings().stale_after(
        RulesSettings().max_run_seconds)
    later = env.clock.now() + datetime.timedelta(seconds=hb["stale_after_s"] + 1)
    stale = matchloop.read_heartbeat(env.state, later)
    assert stale["stale"] is True and "STALE" in matchloop.heartbeat_text(stale)
    status = rulematch.status(RulesSettings(enabled=True), env.state, env.log, rules=env.rules,
                              now=env.clock.now())
    assert status["loop"]["turns"] == 1
    assert "match loop: running" in rulematch.status_text(status)


def test_a_bad_heartbeat_is_flagged(env):
    env.state.mkdir()
    (env.state / matchloop.HEARTBEAT_FILE).write_text("{not json")
    assert matchloop.read_heartbeat(env.state) == {"state": "unreadable", "stale": True}
    (env.state / matchloop.HEARTBEAT_FILE).unlink()
    os.symlink(env.root / "x", env.state / matchloop.HEARTBEAT_FILE)
    assert matchloop.read_heartbeat(env.state)["stale"] is True


# ---- the command -------------------------------------------------------------------------------

def test_the_command_refuses_when_rules_are_off_or_another_loop_runs(env, tmp_path):
    from agents import __main__ as cli

    cfg = tmp_path / "config.ini"
    cfg.write_text("[rules]\nenabled = false\n")
    base = ["match", "--follow", "--config", str(cfg), "--log", str(env.log),
            "--state-dir", str(env.state), "--reports-dir", str(env.reports)]
    assert "enabled is off" in cli._run(base)["match"]["error"]
    cfg.write_text("[rules]\nenabled = true\n")
    with matchloop.instance_lock(env.state):
        assert "another match loop" in cli._run(base)["match"]["error"]
    with pytest.raises(SystemExit):
        cli._run(["triage", "--follow"])
    # The loop never takes the run lock: it runs beside a run-all.
    from agents.respond import run_lock

    with run_lock(env.state), matchloop.instance_lock(env.state):
        assert "another match loop" in cli._run(base)["match"]["error"]


def test_the_loop_never_imports_a_model_client(tmp_path):
    # agents.llm (the protocol and call cap, no client) may load through triage's types;
    # no model or cloud client library may.
    import subprocess

    code = ("import sys; from agents import matchloop, rulematch, respond, playbooks; "
            "import agents.source_state; "
            "bad = [m for m in sys.modules if m.split('.')[0] in ('langchain', "
            "'langchain_core', 'langchain_aws', 'langchain_anthropic', 'anthropic', "
            "'openai', 'boto3', 'botocore')]; print(bad)")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         check=True, cwd=Path(__file__).resolve().parents[1])
    assert out.stdout.strip() == "[]"


# ---- end to end --------------------------------------------------------------------------------

def test_end_to_end_the_loop_slows_the_source_and_the_hourly_run_asks_a_person(env):
    """A synthetic rule source and log lines: the loop applies a tarpit within one turn; the
    hourly run writes the record with its rule matches and queues an enforce request naming
    the rule and its author; nothing outside the honeypot changes without approval."""
    from agents.respond import list_queue, run_respond
    from agents.triage import load_records, run_triage

    (env.playbooks / "rule_match_high.toml").unlink()
    (env.playbooks / "rule_block.toml").write_text(
        'name = "rule_block"\n[when]\nrule_level_at_least = "high"\n'
        '[[steps]]\naction = "tarpit"\ndelay_ms = 1500\n'
        '[[steps]]\naction = "export_blocklist"\n[steps.only_if]\n'
        'signals = ["redis_takeover"]\n', encoding="utf-8")
    loop = env.loop()
    write_log(env.log, [trap_event("redis", "auth_attempt", IP, "r1", minutes=0,
                                   username="default", password="redis", success=True),
                        _event(minutes=0.1)])
    loop.turn()
    assert env.entry().tarpit_ms == 1500
    reader = rulematch.MatchReader(rulematch.store_path(env.state))
    later = env.clock.now() + datetime.timedelta(minutes=30)
    run_triage(env.log, env.reports, None, now=later, state_dir=env.state,
               rule_matches=reader)
    (record,) = [r for r in load_records(env.reports) if r.rule_matches]
    assert record.rule_matches[0].rule_id == RULE_ID
    from agents.playbooks import load_playbooks

    pbs, errors = load_playbooks(env.playbooks)
    assert errors == []
    out = run_respond(env.reports, env.state, env.root / "det", env.source_state,
                      connectors=None, playbooks=pbs, seed=SEED, now=later,
                      queue_enforce=True)
    (run,) = [r for r in out["runs"] if r["playbook"] == "rule_block"]
    assert run["loop_applied_at"]
    (item,) = list_queue(env.state, now=later)
    assert item["status"] == "pending" and item["action"] == "export_blocklist"
    (ev,) = item["evidence"]["rule_matches"]
    assert (ev["title"], ev["author"], ev["level"]) == ("Redis dump directory changed",
                                                        "Example Author", "high")
    assert not (env.reports / "blocklist").exists()
    assert not any(p.name.startswith("blocklist") for p in env.reports.rglob("*"))
