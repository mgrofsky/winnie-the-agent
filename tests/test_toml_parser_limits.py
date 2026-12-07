"""Every TOML reader treats a value the parser refuses on its own limits (a number of
thousands of digits, which ``tomllib`` reports as a plain ``ValueError``) exactly as it
treats invalid TOML."""
from __future__ import annotations

import pytest

from agents import behaviours, feeds, indicators, knownsources, netclass, playbooks, \
    rulechoices
from scenarios.loader import load_scenario

HUGE = "x = " + "1" * 5000 + "\n"
BROKEN = "x = = 1\n"


def _raised(call) -> tuple:
    """The exception class and whether its message names invalid TOML."""
    try:
        call()
    except Exception as exc:  # noqa: BLE001 - the outcome is what the test compares
        return type(exc).__name__, "not valid TOML" in str(exc)
    return "no error", False


def _behaviours(tmp_path, line):
    (tmp_path / "rules.toml").write_text(f'[[rules]]\nid = "r"\n{line}')
    rs = behaviours.load_rules(tmp_path)
    return len(rs.rules), [e.split(":")[0] for e in rs.errors]


def _behaviours_text(tmp_path, line):
    check = behaviours.check_operator_text(f"[[rules]]\n{line}")
    return [p.startswith("not valid TOML") for p in check.problems]


def _indicators(tmp_path, line):
    (tmp_path / "ind.toml").write_text(f'[[indicators]]\nid = "i"\n{line}')
    ind = indicators.load_indicators(tmp_path)
    return len(ind.entries), [e.split(":")[0] for e in ind.errors]


def _indicators_text(tmp_path, line):
    check = indicators.check_operator_text(f"[[indicators]]\n{line}")
    return [p.startswith("not valid TOML") for p in check.problems]


def _feeds_catalog(tmp_path, line):
    path = tmp_path / "catalog.toml"
    path.write_text(f'[[feed]]\nid = "f"\n{line}')
    return _raised(lambda: feeds.load_catalog(path))


def _feeds_operator_file(tmp_path, line):
    path = tmp_path / "feeds.toml"
    path.write_text(f"[catalog.f]\n{line}")
    return _raised(lambda: feeds.load_operator(path))


def _feeds_operator_text(tmp_path, line):
    return _raised(lambda: feeds.parse_operator(f"[catalog.f]\n{line}"))


def _knownsources(tmp_path, line):
    (tmp_path / knownsources.CONSOLE_FILE).write_text(f"[{knownsources.SECTION}]\n{line}")
    return _raised(lambda: knownsources.read_console(tmp_path))


def _netclass(tmp_path, line):
    (tmp_path / "asns.toml").write_text(f"[[networks]]\n{line}")
    loaded = netclass.load(netclass.NetSettings(path=tmp_path))
    return len(loaded.asns), [e.split(":")[0] for e in loaded.errors]


def _playbooks(tmp_path, line):
    (tmp_path / "p.toml").write_text(f'name = "p"\n{line}')
    out, errors = playbooks.load_playbooks(tmp_path)
    return len(out), [e.split(":")[0] for e in errors]


def _rulechoices(tmp_path, line):
    path = tmp_path / "rule_choices.toml"
    path.write_text(f"[indicators]\n{line}")
    return _raised(lambda: rulechoices.load(path))


def _scenario(tmp_path, line):
    pack = tmp_path / "t_pack"
    pack.mkdir()
    (pack / "scenario.toml").write_text(f'name = "t_pack"\n{line}')
    try:
        load_scenario("t_pack", seed="a", scenarios_dir=tmp_path)
    except ValueError:
        return "ValueError"
    return "no error"


READERS = {
    "behaviours": (_behaviours, (0, ["rules.toml"])),
    "behaviours_operator_text": (_behaviours_text, [True]),
    "indicators": (_indicators, (0, ["ind.toml"])),
    "indicators_operator_text": (_indicators_text, [True]),
    "feeds_catalog": (_feeds_catalog, ("CatalogError", True)),
    "feeds_operator_file": (_feeds_operator_file, ("OperatorError", True)),
    "feeds_operator_text": (_feeds_operator_text, ("OperatorError", True)),
    "knownsources": (_knownsources, ("ConfigError", True)),
    "netclass": (_netclass, (0, ["asns.toml"])),
    "playbooks": (_playbooks, (0, ["p.toml"])),
    "rulechoices": (_rulechoices, ("ChoicesError", True)),
    "scenarios": (_scenario, "ValueError"),
}


@pytest.mark.parametrize("name", sorted(READERS))
def test_parser_limit_is_invalid_toml(tmp_path, name):
    read, expected = READERS[name]
    (tmp_path / "huge").mkdir()
    (tmp_path / "broken").mkdir()
    huge = read(tmp_path / "huge", HUGE)
    broken = read(tmp_path / "broken", BROKEN)
    assert broken == expected
    assert huge == broken
