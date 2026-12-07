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

def test_every_switch_is_a_local_key_with_its_effect_and_readers():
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
                   "netclass.names", "actor.enabled", "rules.yara_scan_events",
                   "rules.stix_feed_store", "suricata.show_titles"}


@pytest.mark.parametrize("value", switches.ACCEPTED)
def test_each_accepted_word_reads_in_the_key_s_own_parser(value):
    """Every word the override takes is one the module's own parser takes, and the loader
    writes only true or false."""
    from agents import actor, netclass, rulematch, suricata

    cp = configparser.ConfigParser()
    for s in switches.SWITCHES:
        cp.read_dict({s.section: {s.key: value}})
    actor.ActorSettings.from_config(cp)
    netclass.NetSettings.from_config(cp)
    suricata.SuricataSettings.from_config(cp)
    rulematch.RulesSettings.from_config(cp, Path("/nonexistent-state"), REPO / "detections")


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
        assert actor.ActorSettings.from_config(cp).enabled is on
        assert suricata.SuricataSettings.from_config(cp).show_titles is on
        rs = rulematch.RulesSettings.from_config(cp, tmp_path, REPO / "detections")
        assert rs.yara.scan_events is on and rs.stix.feed_store is on
        assert rs.enabled is False                      # not switched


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
    from agents import netclass, suricata

    _write(_state(tmp_path), "[netclass]\nenabled = false\n[suricata]\nshow_titles = false\n")
    cp, _override, _ini_cp = _effective(tmp_path)
    alone = configparser.ConfigParser()
    alone.read_string(INI + "[netclass]\nenabled = false\n[suricata]\nshow_titles = false\n")
    assert _as_dict(cp) == _as_dict(alone)
    assert netclass.NetSettings.from_config(cp) == netclass.NetSettings.from_config(alone)
    assert suricata.SuricataSettings.from_config(cp) == \
        suricata.SuricataSettings.from_config(alone)


@pytest.mark.parametrize("text", [
    "[ui]\nactions = true\n",
    "[respond]\nenabled = false\n",
    "[connector.otx]\nenabled = true\n",
    "[feeds]\nfetch = true\nenabled = true\n",
    "[indicators]\npath = \"/tmp/elsewhere\"\n",
    "[rules]\nenabled = true\n",
    "[actor]\nmodel = true\n",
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
    values = {"suricata.show_titles": False, "indicators.enabled": True}
    text = switches.render(values)
    assert text.index("[indicators]") < text.index("[suricata]")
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


@pytest.mark.parametrize("on", [True, False])
def test_actor_switch_runs_or_skips_the_actor_stage(tmp_path, monkeypatch, on):
    args, state = _args_with_state(tmp_path, monkeypatch)
    with open(tmp_path / "config.ini", "a") as f:
        f.write(f"[actor]\nenabled = {'false' if on else 'true'}\n")
    _write(state, f"[actor]\nenabled = {'true' if on else 'false'}\n")
    summary = cli.run(["run-all", *args])
    assert ("actors" in summary) is on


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


@pytest.mark.parametrize("on", [True, False])
def test_suricata_titles_switch_reaches_the_digest(tmp_path, monkeypatch, on):
    args, state = _args_with_state(tmp_path, monkeypatch)
    _write(state, f"[suricata]\nshow_titles = {'true' if on else 'false'}\n")
    seen = _capture(monkeypatch, "agents.triage", "digest")
    cli.run(["digest", *args])
    assert seen[0][1]["titles"].hides("suricata") is not on


def test_the_console_lists_config_ini_and_runs_on_the_override(tmp_path, monkeypatch):
    from test_agents_cli import _capture_serve

    args, state = _args_with_state(tmp_path, monkeypatch)
    _write(state, "[actor]\nenabled = false\n")
    seen = _capture_serve(monkeypatch)
    cli.run(["ui", *args])
    api = seen["routes"]
    assert api.actor_enabled is False
    status, body = api.get("/api/settings", {})
    row = next(r for r in body["switches"]["switches"] if r["id"] == "actor.enabled")
    assert row["config"] is None and row["override"] == "off" and row["running"] == "off"
    assert row["effective"] == "off" and row["origin"] == "settings.toml"
    actor = next(s for s in body["configuration"]["sections"] if s["name"] == "actor")
    assert actor["added"] is True
    assert actor["keys"] == [{"key": "enabled", "set": False,
                              "override": {"effective": "off", "origin": "settings.toml"}}]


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
    calls ``_load_config`` or builds a parser; any other module that builds a
    ``ConfigParser`` is a named exception reading a section that is never switched."""
    main = ast.parse((REPO / "agents" / "__main__.py").read_text())
    funcs = {n.name: n for n in ast.walk(main) if isinstance(n, ast.FunctionDef)}
    assert len(_calls(main, "_configuration")) == 1
    assert len(_calls(funcs["_run"], "_configuration")) == 1
    assert len(_calls(main, "_load_config")) == 1
    assert len(_calls(funcs["_configuration"], "_load_config")) == 1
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
