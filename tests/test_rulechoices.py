"""The operator's on/off choices for shipped indicator and behaviour rules
(``agents.rulechoices``), and triage and ``python -m agents behaviours`` honouring them."""

from __future__ import annotations

import datetime
import json
import logging
import os
import stat

import pytest
from agent_fakes import trap_event, ts, write_log

import agents.__main__ as cli
from agents import rulechoices
from agents.behaviours import RuleSet, load_rules
from agents.indicators import load_indicators
from agents.triage import load_records

SQLMAP = "scanner-ua-sqlmap"
CHAIN = "cross-service-chain"


# ---- the file ----------------------------------------------------------------------------

def test_choices_round_trip_and_are_written_owner_only(tmp_path):
    c = rulechoices.Choices().with_choice("indicators", "a.b-c", False) \
        .with_choice("behaviours", "x_y", True)
    path = rulechoices.path(tmp_path / "state")
    rulechoices.write(path, c)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert rulechoices.load(path) == c
    assert dict(c.indicators) == {"a.b-c": False} and dict(c.behaviours) == {"x_y": True}
    assert rulechoices.parse(rulechoices.text(c)) == c
    assert [p.name for p in path.parent.iterdir()] == [path.name]     # no temporary left


def test_a_missing_file_holds_no_choices(tmp_path):
    assert rulechoices.load(tmp_path / "none.toml") == rulechoices.Choices()


@pytest.mark.parametrize("text,why", [
    ("[other]\nx = true\n", r"only \[indicators\] and \[behaviours\]"),
    ("indicators = 3\n", "must be a table"),
    ("[indicators]\n\"Bad Id\" = false\n", "not a rule id"),
    ("[indicators]\n\"-x\" = false\n", "not a rule id"),
    ("[indicators]\nabc = \"no\"\n", "true or false"),
    ("[indicators]\nabc.def = false\n", "true or false"),     # a dotted key is a table
    ("[indicators\n", "not valid TOML"),
])
def test_a_bad_file_is_refused(tmp_path, text, why):
    path = tmp_path / "rule_choices.toml"
    path.write_text(text)
    with pytest.raises(rulechoices.ChoicesError, match=why):
        rulechoices.load(path)


def test_the_file_is_bounded_in_bytes_and_choices(tmp_path):
    path = tmp_path / "rule_choices.toml"
    path.write_text("# " + "x" * rulechoices.MAX_BYTES + "\n")
    with pytest.raises(rulechoices.ChoicesError, match="larger than"):
        rulechoices.load(path)
    many = "[indicators]\n" + "".join(f'"r{i:05d}" = false\n'
                                      for i in range(rulechoices.MAX_CHOICES + 1))
    path.write_text(many)
    with pytest.raises(rulechoices.ChoicesError, match="more than"):
        rulechoices.load(path)


def test_a_link_or_a_folder_is_refused(tmp_path):
    real = tmp_path / "real.toml"
    real.write_text("[indicators]\nabc = false\n")
    link = tmp_path / "rule_choices.toml"
    os.symlink(real, link)
    with pytest.raises(rulechoices.ChoicesError, match="cannot be read"):
        rulechoices.load(link)
    folder = tmp_path / "folder.toml"
    folder.mkdir()
    with pytest.raises(rulechoices.ChoicesError, match="cannot be read"):
        rulechoices.load(folder)


def test_a_refused_file_falls_back_to_the_shipped_defaults(tmp_path, caplog):
    caplog.set_level(logging.WARNING)
    rulechoices.path(tmp_path).write_text("[indicators]\nabc = 1\n")
    choices, error = rulechoices.load_or_default(tmp_path)
    assert choices == rulechoices.Choices() and "true or false" in error
    assert "shipped rule defaults apply" in caplog.text
    assert rulechoices.load_or_default(None) == (rulechoices.Choices(), "")


# ---- applying them -----------------------------------------------------------------------

def test_an_indicator_turned_off_is_not_matched_but_keeps_its_provenance():
    from collections import Counter

    found = load_indicators()
    clients = Counter({"sqlmap/1.8#stable (https://sqlmap.org)": 3})
    assert SQLMAP in {m.id for m in found.match(clients, [], protocol="http")}
    off = rulechoices.apply_indicators(
        found, rulechoices.Choices().with_choice("indicators", SQLMAP, False))
    assert SQLMAP not in {m.id for m in off.match(clients, [], protocol="http")}
    assert off.provenance(SQLMAP) is not None
    assert len(off.entries) == len(found.entries) - 1
    assert rulechoices.apply_indicators(None, rulechoices.Choices()) is None


def test_the_choice_wins_over_a_rule_files_own_enabled_in_both_directions():
    shipped = load_rules()
    first = shipped.rules[0]
    held_off = RuleSet([first.model_copy(update={"enabled": False}), *shipped.rules[1:]])
    on = rulechoices.apply_behaviours(
        held_off, rulechoices.Choices().with_choice("behaviours", first.id, True))
    assert on.rules[0].enabled is True
    off = rulechoices.apply_behaviours(
        shipped, rulechoices.Choices().with_choice("behaviours", first.id, False))
    assert off.rules[0].enabled is False
    assert all(a.enabled == b.enabled for a, b in zip(off.rules[1:], shipped.rules[1:]))
    # Without a choice the file's own value stands.
    assert rulechoices.apply_behaviours(held_off, rulechoices.Choices()).rules[0].enabled \
        is False


# ---- triage and the behaviours command ----------------------------------------------------

def _events():
    old = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=2)
           ).replace(minute=5, second=0, microsecond=0)
    ip = "203.0.113.90"
    events = [trap_event(p, "connection", ip, f"{p}-c", 0, dst_port=port)
              for p, port in (("ftp", 21), ("telnet", 23), ("mysql", 3306))]
    events += [trap_event("http", "command", ip, f"http-{i}", 1 + i / 60, dst_port=80,
                          data={"method": "GET", "path": f"/p{i}", "status": 404})
               for i in range(10)]
    events += [trap_event("redis", "auth_attempt", ip, f"r{i}", 3, dst_port=6379,
                          username="default", password=f"p{i}") for i in range(3)]
    events += [trap_event("http", "command", "203.0.113.91", f"t{i}", 5 + i / 60, dst_port=80,
                          client="sqlmap/1.8#stable (https://sqlmap.org)",
                          data={"method": "GET", "path": f"/q{i}", "status": 404})
               for i in range(4)]
    base = datetime.datetime.fromisoformat(ts(0))
    for e in events:
        e["timestamp"] = (old + (datetime.datetime.fromisoformat(e["timestamp"]) - base)
                          ).isoformat()
    return events


def _setup(tmp_path, choices: str = ""):
    tmp_path.mkdir(parents=True)
    log = write_log(tmp_path / "log.jsonl", _events())
    cfg = tmp_path / "config.ini"
    cfg.write_text("[honeypot]\nlog_file = log.jsonl\n")
    state = tmp_path / "state"
    if choices:
        state.mkdir()
        rulechoices.path(state).write_text(choices)
    return log, cfg, state


def _behaviours(tmp_path, capsys, choices: str = "") -> dict:
    log, cfg, state = _setup(tmp_path, choices)
    snapshot = sorted(p.name for p in state.iterdir()) if state.exists() else None
    assert cli.main(["behaviours", "--log", str(log), "--config", str(cfg), "--state-dir",
                     str(state), "--reports-dir", str(tmp_path / "r")]) == 0
    assert (sorted(p.name for p in state.iterdir()) if state.exists() else None) == snapshot
    return json.loads(capsys.readouterr().out)


def test_the_behaviours_command_honours_the_choices(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key-not-used")
    before = _behaviours(tmp_path / "a", capsys)
    assert before["rules"][CHAIN]["records"] > 0
    assert before["indicators"][SQLMAP]["records"] == 1
    assert before["rules_off_by_choice"] == []
    after = _behaviours(tmp_path / "b", capsys,
                        f'[behaviours]\n"{CHAIN}" = false\n[indicators]\n"{SQLMAP}" = false\n')
    assert after["rules"].get(CHAIN, {}).get("records", 0) == 0
    assert after["indicators"].get(SQLMAP, {}).get("records", 0) == 0
    assert after["rules_off_by_choice"] == [f"behaviour {CHAIN}", f"indicator {SQLMAP}"]
    # A refused file changes nothing and says so.
    broken = _behaviours(tmp_path / "c", capsys, f'[behaviours]\n"{CHAIN}" = 1\n')
    assert broken["rules"][CHAIN]["records"] == before["rules"][CHAIN]["records"]
    assert "true or false" in broken["rule_choices_error"]


def _triage(tmp_path, choices: str = "") -> list:
    log, cfg, state = _setup(tmp_path, choices)
    reports = tmp_path / "reports"
    out = cli.run(["triage", "--config", str(cfg), "--log", str(log), "--no-llm",
                   "--state-dir", str(state), "--reports-dir", str(reports)])
    assert "error" not in out["triage"], out
    return load_records(reports)


def test_triage_honours_the_choices(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key-not-used")
    records = _triage(tmp_path / "a")
    assert any(m.id == SQLMAP for r in records for m in r.indicator_matches)
    assert any(m.id == CHAIN for r in records for m in r.behaviours)
    records = _triage(tmp_path / "b",
                      f'[behaviours]\n"{CHAIN}" = false\n[indicators]\n"{SQLMAP}" = false\n')
    assert records
    assert not any(m.id == SQLMAP for r in records for m in r.indicator_matches)
    assert not any(m.id == CHAIN for r in records for m in r.behaviours)
