"""The feature switches override (``agents.switches``): reading ``<state dir>/settings.toml``,
the allowlist holding at load, the refused and unreadable cases, and every ``python -m
agents`` command building its configuration through ``_configuration``."""

from __future__ import annotations

import ast
import configparser
import logging
import os
from pathlib import Path

import pytest
from test_agents_cli import _setup

import agents.__main__ as cli
from agents import switches

REPO = Path(__file__).resolve().parent.parent
INI = "[honeypot]\nlog_file = log.jsonl\n[indicators]\nenabled = true\n[rules]\nmax_stored = 50\n"


def _ini(tmp_path, text=INI) -> Path:
    path = tmp_path / "config.ini"
    path.write_text(text)
    return path


def _state(tmp_path) -> Path:
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    return state


def _write(state: Path, text) -> None:
    data = text.encode() if isinstance(text, str) else text
    (state / switches.FILE_NAME).write_bytes(data)


def _as_dict(cp: configparser.ConfigParser) -> dict:
    return {"DEFAULT": dict(cp.defaults()),
            **{s: {k: cp.get(s, k, raw=True) for k in cp[s]} for s in cp.sections()}}


def _effective(tmp_path, ini_text=INI):
    cp, _base, error, override, ini = cli._configuration(str(_ini(tmp_path, ini_text)),
                                                         _state(tmp_path))
    assert error is None
    return cp, override, ini


# ---- the allowlist constant -----------------------------------------------------------------

def test_every_switch_is_a_listed_key_with_its_effect_and_readers():
    assert len(switches.BY_ID) == len(switches.SWITCHES)
    for s in switches.SWITCHES:
        assert s.label and s.effect.endswith(".") and s.readers
        assert set(s.accepted) == set(switches.ACCEPTED)
        assert s.section not in ("ui", "respond", "agents", "llm", "listeners", "ssh",
                                 "user_accounts", "rdns", "feeds", "budget", "honeypot")
        assert not s.section.startswith("connector")
    ids = set(switches.BY_ID)
    assert "rules.enabled" not in ids and "actor.model" not in ids
    assert ids == {"indicators.enabled", "behaviours.enabled", "netclass.enabled",
                   "netclass.names", "engage.enabled", "rules.yara_scan_events",
                   "rules.stix_feed_store",
                   "actor.enabled", "suricata.show_titles"}


def test_the_two_keys_that_decide_what_goes_out_say_so_plainly():
    a, t = switches.BY_ID["actor.enabled"], switches.BY_ID["suricata.show_titles"]
    assert "analyst model" in a.on_note and "max_calls_per_run" in a.on_note
    assert "reports/actors/" in a.on_note and "no model call" in a.off_note
    for row in ("OTX pulse", "MalwareBazaar", "docs/actor-assessment.md"):
        assert row in a.on_note
    assert a.readers == (switches.PIPELINE, switches.CONSOLE_RESTART)
    for word in ("console", "digest", "triage records in reports/",
                 "evidence of queued approvals and their audit records",
                 "actor stage's evidence rows", "analyst model", "licence"):
        assert word in t.on_note
    # Notifications, tickets, block calls and the tracked export carry no rule titles.
    for absent in ("tracked export", "connector", "payload", "notif", "ticket"):
        assert absent not in t.on_note
    assert "Rule ids replace" in t.off_note
    for kept in ("reports/daily/", "shows them as written", "approval audit records",
                 "until the actor stage runs again"):
        assert kept in t.off_note
    assert "everywhere" not in t.on_note + t.off_note
    assert t.readers == (switches.PIPELINE, switches.CONSOLE_RESTART, switches.LOOP_RESTART)


@pytest.mark.parametrize("text, word", [("", "is off"), ("[actor]\nmodel = false\n", "is off"),
                                        ("[actor]\nmodel = yes\n", "is on"),
                                        ("[actor]\nmodel = maybe\n", "refuses")])
def test_the_actor_switch_states_whether_actor_model_is_on_in_config_ini(text, word):
    cp = configparser.ConfigParser()
    cp.read_string(text)
    by = {r.switch.id: r for r in switches.resolve(cp, {})}
    assert word in by["actor.enabled"].context
    assert "max_calls_per_run" in by["actor.enabled"].context or word != "is on"
    assert all(r.context == "" for i, r in by.items() if i != "actor.enabled")


@pytest.mark.parametrize("value", switches.ACCEPTED)
def test_each_accepted_word_reads_in_the_key_s_own_parser(value):
    """Every word the override takes is one the module's own parser takes, and the loader
    writes only true or false."""
    from agents import actor, netclass, rulematch, suricata

    cp = configparser.ConfigParser()
    for s in switches.SWITCHES:
        cp.read_dict({s.section: {s.key: value}})
    netclass.NetSettings.from_config(cp)
    rulematch.RulesSettings.from_config(cp, Path("/nonexistent-state"), REPO / "detections")
    actor.ActorSettings.from_config(cp)
    suricata.SuricataSettings.from_config(cp)


def test_written_values_read_as_written_in_every_parser(tmp_path):
    from agents import actor, behaviours, indicators, netclass, rulematch, suricata

    for on in (True, False):
        cp = configparser.ConfigParser()
        override = switches.Override("loaded", values={s.id: on for s in switches.SWITCHES})
        switches.apply(cp, override)
        assert indicators.enabled(cp) is on
        assert (behaviours.from_config(cp) is not None) is on
        net = netclass.NetSettings.from_config(cp)
        assert net.enabled is on and net.names is on
        rs = rulematch.RulesSettings.from_config(cp, tmp_path, REPO / "detections")
        assert rs.yara.scan_events is on and rs.stix.feed_store is on
        assert rs.enabled is False                      # not switched
        assert actor.ActorSettings.from_config(cp).enabled is on
        assert actor.ActorSettings.from_config(cp).model is False      # not switched
        assert suricata.SuricataSettings.from_config(cp).show_titles is on
        from agents import engage
        assert engage.enabled(cp) is on


def _module_reads(cp, switch, tmp_path):
    """What the feature's own module makes of ``cp``: on, off, or None when it refuses."""
    from agents import actor, behaviours, indicators, netclass, rulematch, suricata

    if switch.id == "actor.enabled":
        try:
            return actor.ActorSettings.from_config(cp).enabled
        except actor.ConfigError:
            return None
    if switch.id == "suricata.show_titles":
        try:
            return suricata.SuricataSettings.from_config(cp).show_titles
        except suricata.ConfigError:
            return None
    if switch.id == "indicators.enabled":
        return indicators.enabled(cp)
    if switch.id == "behaviours.enabled":
        return behaviours.from_config(cp) is not None
    if switch.section == "netclass":
        return getattr(netclass.NetSettings.from_config(cp), switch.key)
    if switch.id == "engage.enabled":
        from agents import engage
        return engage.enabled(cp)
    try:
        rs = rulematch.RulesSettings.from_config(cp, tmp_path, REPO / "detections")
    except rulematch.ConfigError:
        return None
    return rs.yara.scan_events if switch.key == "yara_scan_events" else rs.stix.feed_store


@pytest.mark.parametrize("switch", switches.SWITCHES, ids=lambda s: s.id)
@pytest.mark.parametrize("value", [None, "", "  ", "banana", "TRUE", "Off", "Yes", "0", " on "])
def test_a_config_ini_value_reads_as_the_feature_s_own_parser_reads_it(tmp_path, switch, value):
    """The rows, the effective value and the confirmation read config.ini through
    ``Switch.reads``: empty, unknown words and mixed case alike match the module."""
    cp = configparser.ConfigParser()
    cp.add_section(switch.section)
    if value is not None:
        cp.set(switch.section, switch.key, value)
    assert switches.module_value(cp, switch) == _module_reads(cp, switch, tmp_path)
    (r,) = [r for r in switches.resolve(cp, {}) if r.switch is switch]
    assert r.config == r.effective == _module_reads(cp, switch, tmp_path)
    # An absent section reads as the module's default too.
    assert switches.module_value(configparser.ConfigParser(), switch) == \
        _module_reads(configparser.ConfigParser(), switch, tmp_path)


def test_an_empty_value_is_off_where_the_module_reads_it_so():
    cp = configparser.ConfigParser()
    cp.read_string("[indicators]\nenabled =\n[rules]\nyara_scan_events =\n")
    by = {r.switch.id: r for r in switches.resolve(cp, {})}
    assert by["indicators.enabled"].effective is False
    assert by["indicators.enabled"].origin == "config.ini"
    assert by["rules.yara_scan_events"].effective is True
    assert by["rules.yara_scan_events"].origin == "default"


# ---- applying never changes another key -----------------------------------------------------

DEFAULTS = "[DEFAULT]\nenabled = true\nmodel = true\nfetch = true\nactions = true\n"


def _every_key(cp) -> dict:
    """Every section's every key, as written and as read (interpolated)."""
    out = {"DEFAULT": dict(cp.defaults())}
    for s in cp.sections():
        for k in cp[s]:
            try:
                read = cp.get(s, k)
            except configparser.Error as exc:
                read = type(exc).__name__
            out[(s, k)] = (cp.get(s, k, raw=True), read)
    return out


def _changed(before: dict, after: dict) -> set:
    return {k for k in set(before) | set(after) if before.get(k) != after.get(k)}


@pytest.mark.parametrize("switch", switches.SWITCHES, ids=lambda s: s.id)
@pytest.mark.parametrize("with_section", [False, True])
@pytest.mark.parametrize("on", [True, False])
def test_applying_a_switch_changes_only_the_switched_key(switch, with_section, on):
    text = DEFAULTS + "[ui]\nbind = 127.0.0.1\n[feeds]\nsecret_dir = /x\n"
    if with_section:
        text += f"[{switch.section}]\nother = 1\n"
    cp = configparser.ConfigParser()
    cp.read_string(text)
    before = _every_key(cp)
    names, kept = switches.apply(cp, switches.Override("loaded", values={switch.id: on}))
    changed = _changed(before, _every_key(cp))
    if with_section:
        assert names == [switch.name] and kept == []
        assert changed <= {(switch.section, switch.key)}
        assert cp.get(switch.section, switch.key) == ("true" if on else "false")
    else:
        # The section would take on every [DEFAULT] key: not applied, and said why.
        assert names == [] and changed == set()
        assert len(kept) == 1 and f"[{switch.section}]" in kept[0]
        assert "must exist in config.ini" in kept[0]


@pytest.mark.parametrize("switch", switches.SWITCHES, ids=lambda s: s.id)
def test_without_default_keys_an_added_section_holds_the_switched_key_alone(switch):
    cp = configparser.ConfigParser()
    cp.read_string("[ui]\nbind = 127.0.0.1\n")
    before = _every_key(cp)
    names, kept = switches.apply(cp, switches.Override("loaded", values={switch.id: False}))
    assert names == [switch.name] and kept == []
    assert _changed(before, _every_key(cp)) == {(switch.section, switch.key)}


def test_a_key_that_refers_to_the_switched_one_holds_the_switch():
    cp = configparser.ConfigParser()
    cp.read_string("[rules]\nnote = scan %(yara_scan_events)s\nyara_scan_events = true\n")
    before = _every_key(cp)
    names, kept = switches.apply(
        cp, switches.Override("loaded", values={"rules.yara_scan_events": False}))
    assert names == [] and "refers to yara_scan_events" in kept[0]
    assert _changed(before, _every_key(cp)) == set()


def test_a_held_switch_is_reported_once_per_run(tmp_path, monkeypatch, caplog):
    args, state = _args_with_state(tmp_path, monkeypatch)
    text = (tmp_path / "config.ini").read_text()
    (tmp_path / "config.ini").write_text("[DEFAULT]\nfetch = false\n" + text)
    _write(state, "[netclass]\nnames = false\n")
    with caplog.at_level(logging.WARNING):
        summary = cli.run(["triage", *args])
    lines = [r.getMessage() for r in caplog.records if "settings.toml" in r.getMessage()]
    assert len(lines) == 1 and lines[0] == summary["settings_override"]
    assert "[netclass] names" in lines[0] and "[netclass]" in lines[0]
    assert "must exist in config.ini" in lines[0]


# ---- reading the file ----------------------------------------------------------------------

def test_no_file_is_none_and_changes_nothing(tmp_path):
    cp, override, ini = _effective(tmp_path)
    assert override.status == "none" and override.in_force == {}
    assert switches.report(override) is None
    plain, _, _ = cli._load_config(str(tmp_path / "config.ini"))
    assert _as_dict(cp) == _as_dict(plain) and ini is cp


def test_a_loaded_file_applies_its_keys_and_keeps_config_ini_apart(tmp_path):
    _write(_state(tmp_path), "[indicators]\nenabled = false\n[netclass]\nnames = \"off\"\n")
    cp, override, ini = _effective(tmp_path)
    assert override.status == "loaded" and override.ignored == ()
    assert override.values == {"indicators.enabled": False, "netclass.names": False}
    assert cp["indicators"]["enabled"] == "false" and cp["netclass"]["names"] == "false"
    assert ini["indicators"]["enabled"] == "true" and not ini.has_section("netclass")
    assert switches.report(override) is None


def test_an_override_on_an_absent_section_reads_as_config_ini_with_that_key_alone(tmp_path):
    from agents import behaviours, netclass

    _write(_state(tmp_path), "[netclass]\nenabled = false\n[behaviours]\nenabled = false\n")
    cp, _override, _ini_cp = _effective(tmp_path)
    alone = configparser.ConfigParser()
    alone.read_string(INI + "[netclass]\nenabled = false\n[behaviours]\nenabled = false\n")
    assert _as_dict(cp) == _as_dict(alone)
    assert netclass.NetSettings.from_config(cp) == netclass.NetSettings.from_config(alone)
    assert behaviours.from_config(cp) is None and behaviours.from_config(alone) is None


@pytest.mark.parametrize("text", [
    "[ui]\nactions = true\n",
    "[respond]\nenabled = false\n",
    "[connector.otx]\nenabled = true\n",
    "[feeds]\nfetch = true\nenabled = true\n",
    "[indicators]\npath = \"/tmp/elsewhere\"\n",
    "[rules]\nenabled = true\n",
    "[actor]\nmodel = true\n",
    "[actor]\nmax_calls_per_run = 99\n",
    "[suricata]\nenabled = true\n",
    "[actor]\nenabled = \"maybe\"\n",
    "[Indicators]\nenabled = false\n",
    "[DEFAULT]\nenabled = false\n",
    "[indicators]\nenabled = 0\n",
    "[indicators]\nenabled = 1.5\n",
    "[indicators]\nenabled = \"maybe\"\n",
    "[indicators]\nenabled = \"\"\n",
    "[indicators]\nenabled = [true]\n",
    "[indicators.enabled]\nx = true\n",
    "[indicators]\n",
])
def test_the_allowlist_holds_at_load(tmp_path, text, caplog):
    """Any other section or key, or a value the key's parser refuses, is left out and
    reported once without its value; the configuration is exactly config.ini's."""
    _write(_state(tmp_path), text + "[behaviours]\nenabled = false\n")
    ini_text = INI + "[ui]\nactions = false\n[respond]\nenabled = true\n"
    with caplog.at_level(logging.WARNING, logger="agents"):
        cp, override, _ini_cp = _effective(tmp_path, ini_text)
    alone = configparser.ConfigParser()
    alone.read_string(ini_text + "[behaviours]\nenabled = false\n")
    assert _as_dict(cp) == _as_dict(alone)
    assert override.status == "loaded" and override.ignored
    lines = [r.getMessage() for r in caplog.records if "settings.toml" in r.getMessage()]
    assert len(lines) == 1
    assert "/tmp/elsewhere" not in lines[0] and "maybe" not in lines[0]
    assert "1.5" not in lines[0]


def test_ignored_names_are_cleaned_and_capped(tmp_path):
    many = "".join(f"[s{i}]\nk = true\n" for i in range(40))
    _write(_state(tmp_path), "[\"bad\\u202ename\"]\nk = true\n" + many)
    override = switches.read(_state(tmp_path))
    assert override.status == "loaded"
    assert override.ignored[0].startswith("[(section)] k")
    assert len(override.ignored) == switches.MAX_IGNORED + 1
    assert override.ignored[-1] == "and 21 more"


@pytest.mark.parametrize("data, problem", [
    (b"[indicators\nenabled = true\n", "not valid TOML"),
    (b"enabled = true\n", "outside a [section]"),
    (b"[indicators]\nenabled = true\n# " + b"x" * 5000 + b"\n", "larger than"),
    (b"[indicators]\nenabled = true\n# \xff\n", "not UTF-8"),
    (b"[indicators]\nenabled = true # \xe2\x80\xae\n", "invisible"),
])
def test_refused_content_leaves_config_ini_alone_in_force(tmp_path, data, problem, caplog):
    _write(_state(tmp_path), data)
    with caplog.at_level(logging.WARNING, logger="agents"):
        cp, override, _ini_cp = _effective(tmp_path)
    assert override.status == "refused" and problem in override.problem
    assert override.in_force == {} and cp["indicators"]["enabled"] == "true"
    lines = [r.getMessage() for r in caplog.records if "settings.toml" in r.getMessage()]
    assert len(lines) == 1 and "is refused" in lines[0] and "config.ini alone" in lines[0]


def test_the_toml_parser_s_own_value_error_refuses_the_file(tmp_path, monkeypatch):
    from agents import operatorfile

    def limit(text):
        raise ValueError("Exceeds the limit for integer string conversion")

    _write(_state(tmp_path), "[indicators]\nenabled = false\n")
    monkeypatch.setattr(operatorfile.tomllib, "loads", limit)
    cp, override, _ini_cp = _effective(tmp_path)
    assert override.status == "refused" and "parser refuses" in override.problem
    assert cp["indicators"]["enabled"] == "true"


def test_a_file_that_cannot_be_read_is_its_own_case(tmp_path, caplog):
    state = _state(tmp_path)
    (state / "real.toml").write_text("[indicators]\nenabled = false\n")
    os.symlink(state / "real.toml", state / switches.FILE_NAME)
    with caplog.at_level(logging.WARNING, logger="agents"):
        cp, override, _ini_cp = _effective(tmp_path)
    assert override.status == "unreadable" and override.in_force == {}
    assert cp["indicators"]["enabled"] == "true"
    lines = [r.getMessage() for r in caplog.records if "settings.toml" in r.getMessage()]
    assert len(lines) == 1 and "cannot be read" in lines[0]
    os.unlink(state / switches.FILE_NAME)
    (state / switches.FILE_NAME).mkdir()
    assert switches.read(state).status == "unreadable"


def test_the_override_cannot_move_the_state_folder(tmp_path):
    """The state folder comes from the command line before either file is read; keys that
    name folders are not switches."""
    _write(_state(tmp_path), "[agents]\nstate_dir = \"/tmp/x\"\n[honeypot]\nlog_file = "
                             "\"/tmp/y\"\n")
    cp, override, _ini_cp = _effective(tmp_path)
    assert override.in_force == {} and cp["honeypot"]["log_file"] == "log.jsonl"
    assert not cp.has_section("agents")


def test_render_writes_only_listed_keys_and_reads_back(tmp_path):
    values = {"rules.stix_feed_store": False, "indicators.enabled": True}
    text = switches.render(values)
    assert text.index("[indicators]") < text.index("[rules]")
    assert switches.parse(text) == (values, ())
    assert switches.problems(text) == [] and switches.render({}) == ""
    assert len(switches.render({s.id: True for s in switches.SWITCHES})) < switches.MAX_BYTES


# ---- commands ------------------------------------------------------------------------------

def _args_with_state(tmp_path, monkeypatch):
    args = _setup(tmp_path, monkeypatch)
    state = tmp_path / "reports" / "state"
    state.mkdir(parents=True)
    return args, state


def test_a_run_without_the_file_is_unchanged(tmp_path, monkeypatch):
    args, state = _args_with_state(tmp_path, monkeypatch)
    summary = cli.run(["run-all", *args])
    assert "settings_override" not in summary and "config_error" not in summary
    assert not (state / switches.FILE_NAME).exists()


def test_a_refused_file_runs_on_config_ini_and_says_so_once(tmp_path, monkeypatch, caplog):
    args, state = _args_with_state(tmp_path, monkeypatch)
    _write(state, "[actor]\nenabled = false\nnot toml")
    with caplog.at_level(logging.WARNING):
        summary = cli.run(["run-all", *args])
    assert "is refused" in summary["settings_override"]
    assert summary["actors"]["sources"] == 2              # config.ini: actor on
    assert cli.main(["digest", *args]) == 0
    lines = [r for r in caplog.records if "settings.toml" in r.getMessage()]
    assert len(lines) == 2                                  # once per command


def _capture(monkeypatch, module, name):
    import importlib

    mod = importlib.import_module(module)
    real = getattr(mod, name)
    seen: list = []

    def spy(*a, **kw):
        seen.append((a, kw))
        return real(*a, **kw)

    monkeypatch.setattr(mod, name, spy)
    return seen


def _append(tmp_path, text: str) -> None:
    with open(tmp_path / "config.ini", "a") as f:
        f.write(text)


@pytest.mark.parametrize("on", [True, False])
def test_the_actor_switch_runs_or_skips_the_actor_stage(tmp_path, monkeypatch, on):
    args, state = _args_with_state(tmp_path, monkeypatch)
    _append(tmp_path, f"[actor]\nenabled = {'false' if on else 'true'}\n")
    _write(state, f"[actor]\nenabled = {'true' if on else 'false'}\n")
    summary = cli.run(["run-all", *args])
    assert "settings_override" not in summary
    assert ("actors" in summary) is on
    assert (tmp_path / "reports" / "actors").exists() is on
    if on:
        assert summary["actors"]["sources"] == 2 and summary["actors"]["model_calls"] == 0


@pytest.mark.parametrize("model", [False, True])
def test_the_actor_switch_asks_the_model_only_when_config_ini_turns_actor_model_on(
        tmp_path, monkeypatch, model):
    """``[actor] enabled`` on from the console: no model call while config.ini has ``[actor]
    model`` off, and at most ``max_calls_per_run`` while it is on."""
    from test_actor import rec, write

    from agents import actor
    from tests.agent_fakes import FakeJsonLLM

    args, state = _args_with_state(tmp_path, monkeypatch)
    _append(tmp_path, f"[actor]\nenabled = false\nmodel = {str(model).lower()}\n"
                      "max_calls_per_run = 2\n")
    _write(state, "[actor]\nenabled = true\n")
    write(tmp_path / "reports", *[rec(f"c{n}", src=f"192.0.2.{n}", stage="EXECUTION",
                                      skill="LOW") for n in range(1, 6)])
    llm = FakeJsonLLM({"assessment": "unknown", "confidence": "low"})
    monkeypatch.setattr(cli, "_llm", lambda *a, **k: llm)
    summary = cli.run(["actors", *args])
    asked = [c for c in llm.calls if c[2] is actor.ActorModelOutput]
    assert summary["actors"]["sources"] == 5
    if model:
        assert 0 < len(asked) <= 2 and summary["actors"]["model_calls"] == len(asked)
    else:
        assert asked == [] and summary["actors"]["model_calls"] == 0


def _suricata_rows(tmp_path, monkeypatch, ini_titles: bool, switched: bool) -> list:
    """Run the match stage with Suricata on, ``show_titles`` as config.ini says and as the
    override says, and return the stored rows."""
    import datetime
    import json

    from agents import rulematch

    args, state = _args_with_state(tmp_path, monkeypatch)
    eve = tmp_path / "eve.json"
    when = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    eve.write_text(json.dumps({
        "timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.%f") + "+0000", "flow_id": 1,
        "event_type": "alert", "src_ip": "198.51.100.34", "src_port": 40000,
        "dest_ip": "192.0.2.10", "dest_port": 6379, "proto": "TCP", "app_proto": "redis",
        "alert": {"action": "allowed", "gid": 1, "signature_id": 2000001, "rev": 3,
                  "signature": "ET SCAN Example probe", "category": "Attempted Information Leak",
                  "severity": 2, "metadata": {}}}) + "\n")
    _append(tmp_path, f"[rules]\nenabled = true\n[suricata]\nenabled = true\neve_file = {eve}\n"
                      "sensor_addresses = 192.0.2.10\nrecord_wait_s = 0\n"
                      f"show_titles = {str(ini_titles).lower()}\n")
    _write(state, f"[suricata]\nshow_titles = {str(switched).lower()}\n")
    summary = cli.run(["rules", "match", *args])
    assert "settings_override" not in summary
    return list(rulematch.MatchReader(rulematch.store_path(state)).after_seq(0, 100))


@pytest.mark.usefixtures("public_test_net")
@pytest.mark.parametrize("on", [True, False])
def test_the_titles_switch_decides_what_a_stored_suricata_match_carries(tmp_path, monkeypatch,
                                                                        on):
    (row,) = _suricata_rows(tmp_path, monkeypatch, ini_titles=not on, switched=on)
    assert row["rule_id"] == "1:2000001"
    assert row["title"] == ("ET SCAN Example probe" if on else "1:2000001")


@pytest.mark.parametrize("on", [True, False])
def test_the_titles_switch_decides_what_the_written_digest_shows(tmp_path, monkeypatch, on):
    from test_actor import rec, write

    from agents import sigmamatch
    from agents.triage import RuleMatchInfo

    args, state = _args_with_state(tmp_path, monkeypatch)
    _append(tmp_path, f"[suricata]\nshow_titles = {'false' if on else 'true'}\n")
    _write(state, f"[suricata]\nshow_titles = {'true' if on else 'false'}\n")
    write(tmp_path / "reports", rec("c1", headline="Probe", rule_matches=[RuleMatchInfo(
        source_id="suricata", format=sigmamatch.SURICATA_FORMAT, kind="event",
        rule_id="1:2000001", title="ET SCAN Example probe")]))
    cli.run(["digest", "--day", "2026-11-01", *args])
    text = (tmp_path / "reports" / "daily" / "2026-11-01.md").read_text()
    shown = "ET SCAN Example probe" if on else "1:2000001"
    assert f"Suricata alert 1:2000001, rule source says: {shown}" in text
    assert ("ET SCAN Example probe" in text) is on


@pytest.mark.parametrize("on", [True, False])
def test_indicator_and_behaviour_switches_reach_triage(tmp_path, monkeypatch, on):
    args, state = _args_with_state(tmp_path, monkeypatch)
    word = "true" if on else "false"
    _write(state, f"[indicators]\nenabled = {word}\n[behaviours]\nenabled = {word}\n")
    seen = _capture(monkeypatch, "agents.triage", "run_triage")
    cli.run(["triage", *args])
    kw = seen[0][1]
    assert (kw["indicators"] is not None) is on and (kw["rules"] is not None) is on


@pytest.mark.parametrize("on", [True, False])
def test_netclass_switches_reach_the_lookup_triage_uses(tmp_path, monkeypatch, on):
    args, state = _args_with_state(tmp_path, monkeypatch)
    word = "true" if on else "false"
    _write(state, f"[netclass]\nnames = {word}\n")
    seen = _capture(monkeypatch, "agents.triage", "run_triage")
    cli.run(["triage", *args])
    assert seen[0][1]["geo"]._net.settings.names is on
    _write(state, f"[netclass]\nenabled = {word}\n")
    seen.clear()
    cli.run(["triage", *args])
    assert (seen[0][1]["geo"]._net is not None) is on


@pytest.mark.parametrize("on", [True, False])
def test_rule_switches_reach_the_match_stage(tmp_path, monkeypatch, on):
    args, state = _args_with_state(tmp_path, monkeypatch)
    with open(tmp_path / "config.ini", "a") as f:
        f.write("[rules]\nenabled = true\n")
    word = "true" if on else "false"
    _write(state, f"[rules]\nyara_scan_events = {word}\nstix_feed_store = {word}\n")
    seen = _capture(monkeypatch, "agents.rulematch", "run")
    cli.run(["run-all", *args])
    settings = seen[0][0][0]
    assert settings.enabled is True
    assert settings.yara.scan_events is on and settings.stix.feed_store is on


def test_the_console_lists_config_ini_and_runs_on_the_override(tmp_path, monkeypatch):
    from test_agents_cli import _capture_serve

    args, state = _args_with_state(tmp_path, monkeypatch)
    _write(state, "[netclass]\nenabled = false\n")
    seen = _capture_serve(monkeypatch)
    cli.run(["ui", *args])
    api = seen["routes"]
    status, body = api.get("/api/settings", {})
    row = next(r for r in body["switches"]["switches"] if r["id"] == "netclass.enabled")
    assert row["config"] is None and row["override"] == "off" and row["running"] == "off"
    assert row["effective"] == "off" and row["origin"] == "settings.toml"
    net = next(s for s in body["configuration"]["sections"] if s["name"] == "netclass")
    assert net["added"] is True
    assert net["keys"] == [{"key": "enabled", "set": False,
                            "override": {"effective": "off", "origin": "settings.toml"}}]
    # The rows read config.ini as it is now.
    with open(tmp_path / "config.ini", "a") as f:
        f.write("[behaviours]\nenabled = no\n")
    status, body = api.get("/api/settings", {})
    row = next(r for r in body["switches"]["switches"] if r["id"] == "behaviours.enabled")
    assert row["config"] == "no" and row["effective"] == "off" and row["running"] == "on"


# ---- the docs ------------------------------------------------------------------------------

def _doc_section() -> str:
    text = (REPO / "docs" / "configuration.md").read_text()
    start = text.index("\n## Feature switches\n")
    return text[start:text.index("\n## ", start + 1)]


def test_the_docs_list_exactly_the_switches_with_their_labels_and_defaults():
    import re

    doc = _doc_section()
    switched, never = doc.split("Never switched here")
    listed = re.findall(r"^\| `\[([a-z_.]+)\] ([a-z_]+)` \| ([^|]+) \| (on|off) \|", switched,
                        re.MULTILINE)
    assert [(f"{s}.{k}", label.strip(), default) for s, k, label, default in listed] == \
        [(s.id, s.label, "on" if s.default else "off") for s in switches.SWITCHES]
    rows = re.findall(r"^\| (.+?) \| (.+?) \|$", never, re.MULTILINE)[1:]     # past the head
    assert len(rows) == len(switches.NOT_SWITCHABLE)
    for (doc_key, _why), (key, _reason) in zip(rows, switches.NOT_SWITCHABLE):
        assert doc_key.replace("`", "") == key


# ---- one loader ----------------------------------------------------------------------------

# Parsers outside ``_load_config`` that read config.ini for one section the override never
# switches, each named with what it reads.
OTHER_PARSERS = {
    "agents/tuner.py": "[user_accounts], read only",
    "agents/knownsources.py": "[known_sources], for the Settings screen's clash check",
    "agents/hooks.py": "[user_accounts], in the SSH trap",
    "agents/ui/settingsscreen.py": "a copy of the console's parser, for display",
}


def _calls(tree: ast.AST, name: str) -> list:
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            f = node.func
            called = f.id if isinstance(f, ast.Name) else f.attr if isinstance(
                f, ast.Attribute) else None
            if called == name:
                out.append(node)
    return out


def test_every_agents_command_builds_its_configuration_through_one_loader():
    """``_run`` calls ``_configuration`` once and nothing else in ``agents/__main__.py``
    calls ``_load_config`` or builds a parser, but for the console's re-read of config.ini
    alone (``switch_config`` in ``_ui``), which only the Settings screen's switch rows read;
    any other module that builds a ``ConfigParser`` is a named exception reading a section
    that is never switched."""
    main = ast.parse((REPO / "agents" / "__main__.py").read_text())
    funcs = {n.name: n for n in ast.walk(main) if isinstance(n, ast.FunctionDef)}
    assert len(_calls(main, "_configuration")) == 1
    assert len(_calls(funcs["_run"], "_configuration")) == 1
    assert len(_calls(main, "_load_config")) == 2
    assert len(_calls(funcs["_configuration"], "_load_config")) == 1
    assert len(_calls(funcs["switch_config"], "_load_config")) == 1
    assert funcs["switch_config"] in ast.walk(funcs["_ui"])
    uses = [n for n in ast.walk(funcs["_ui"])
            if isinstance(n, ast.Name) and n.id == "switch_config"]
    assert len(uses) == 1                         # handed to the console's Api, nothing else
    assert {id(c) for c in _calls(main, "ConfigParser")} == \
        {id(c) for c in _calls(funcs["_load_config"], "ConfigParser")}
    found = set()
    for path in sorted((REPO / "agents").rglob("*.py")):
        rel = path.relative_to(REPO).as_posix()
        if rel == "agents/__main__.py":
            continue
        if _calls(ast.parse(path.read_text()), "ConfigParser"):
            found.add(rel)
    assert found == set(OTHER_PARSERS)
