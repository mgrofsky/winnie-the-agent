"""The operator's indicators in ``<state dir>/indicators.toml``: loaded after the shipped
ones by ``indicators.load_all``, never replacing one, left out whole when the file cannot be
read or its content is refused, off with ``[indicators] enabled = false``, and written onto
new records by the pipeline."""

from __future__ import annotations

import datetime
import logging
import os
from collections import Counter
from configparser import ConfigParser

import pytest
from agent_fakes import T0, trap_event, write_log

from agents import indicators, statefile
from agents.triage import TriageRecord, load_records, run_triage, with_findings

ENTRY = """
[[indicators]]
id = "op-sip-lab"
type = "sip_user_agent"
match = "prefix"
value = "lab-sip-probe"
tool = "LabProbe"
label = "Our SIP probe"
confidence = "medium"
sources = ["https://example.com/lab-sip-probe"]
reported = "2026-01-15"
"""


def cfg(text: str = "") -> ConfigParser:
    cp = ConfigParser()
    cp.read_string(text)
    return cp


def write(state, text: str) -> None:
    state.mkdir(parents=True, exist_ok=True)
    indicators.operator_path(state).write_text(text, encoding="utf-8")


def entry(rid: str = "op-sip-lab", **fields) -> str:
    text = ENTRY.replace('"op-sip-lab"', f'"{rid}"')
    for key, value in fields.items():
        text += f"{key} = {value}\n"
    return text


# ---- loading -------------------------------------------------------------------------------

def test_shipped_then_operator_entries_marked_as_the_operators(tmp_path):
    write(tmp_path, entry())
    found = indicators.load_all(cfg(), tmp_path)
    shipped = indicators.load_indicators()
    assert [e.id for e in found.entries] == [e.id for e in shipped.entries] + ["op-sip-lab"]
    assert found.by_id["op-sip-lab"].origin == "operator"
    assert {e.origin for e in found.entries[:-1]} == {"shipped"}
    assert found.provenance("op-sip-lab")["origin"] == "operator"
    assert "origin" not in found.provenance(shipped.entries[0].id)
    # The mark is never read from a file.
    write(tmp_path, entry() + 'origin = "shipped"\n')
    assert indicators.load_all(cfg(), tmp_path).by_id.get("op-sip-lab") is None


def test_a_shipped_id_is_never_replaced(tmp_path, caplog):
    shipped = indicators.load_indicators()
    first = shipped.entries[0]
    write(tmp_path, entry(first.id) + entry("op-other"))
    with caplog.at_level(logging.WARNING, "agents.indicators"):
        found = indicators.load_all(cfg(), tmp_path)
    assert found.by_id[first.id] is not None and found.by_id[first.id].origin == "shipped"
    assert found.by_id[first.id].value == first.value
    assert "op-other" in found.by_id
    assert any("used by a shipped indicator" in e for e in found.errors)
    # One log line, with no value from the file.
    assert [r.levelno for r in caplog.records] == [logging.WARNING]
    assert "lab-sip-probe" not in caplog.text


def test_a_missing_file_is_silent(tmp_path, caplog):
    with caplog.at_level(logging.DEBUG, "agents.indicators"):
        found = indicators.load_all(cfg(), tmp_path)
    assert [e.id for e in found.entries] == [e.id for e in indicators.load_indicators().entries]
    assert caplog.records == []
    assert indicators.read_operator(tmp_path).status == "none"


def test_an_unreadable_file_is_left_out_and_reported(tmp_path, caplog):
    other = tmp_path / "elsewhere.toml"
    other.write_text(entry())
    state = tmp_path / "state"
    state.mkdir()
    indicators.operator_path(state).symlink_to(other)
    with caplog.at_level(logging.ERROR, "agents.indicators"):
        found = indicators.load_all(cfg(), state)
    assert "op-sip-lab" not in found.by_id
    assert found.entries and any("cannot be read" in e for e in found.errors)
    assert len(caplog.records) == 1 and "cannot be read" in caplog.text
    op = indicators.read_operator(state)
    assert op.status == "unreadable" and op.text is None
    os.unlink(indicators.operator_path(state))
    indicators.operator_path(state).mkdir()
    assert indicators.read_operator(state).status == "unreadable"


@pytest.mark.parametrize("text", [
    "[[indicators]\n",                                      # not TOML
    entry() + "extra = 1\n",                                # an unknown field
    entry() + "[other]\nx = 1\n",                           # an unknown table
    entry().replace('"medium"', '"certain"'),               # a value the model refuses
    entry() + 'label2 = "x‮"\n',                       # a hidden character
])
def test_a_refused_file_is_left_out_whole_and_reported(tmp_path, caplog, text):
    write(tmp_path, entry("op-good") + text)
    with caplog.at_level(logging.ERROR, "agents.indicators"):
        found = indicators.load_all(cfg(), tmp_path)
    assert "op-good" not in found.by_id and "op-sip-lab" not in found.by_id
    assert any(e.startswith(indicators.OPERATOR_FILE) for e in found.errors)
    assert len(caplog.records) == 1 and "refused" in caplog.text
    assert "lab-sip-probe" not in caplog.text
    op = indicators.read_operator(tmp_path)
    assert op.status == "refused" and op.problems and op.entries == ()


def test_a_file_over_the_cap_or_not_utf8_is_refused_and_still_shown(tmp_path):
    write(tmp_path, "#" * (indicators.OPERATOR_MAX_BYTES + 10))
    op = indicators.read_operator(tmp_path)
    assert op.status == "refused" and op.cut is True
    assert len(op.text) == indicators.OPERATOR_MAX_BYTES
    indicators.operator_path(tmp_path).write_bytes(b"# \xff\xfe\n")
    op = indicators.read_operator(tmp_path)
    assert op.status == "refused" and "UTF-8" in op.problems[0] and "�" in op.text


def test_enabled_false_turns_both_off(tmp_path):
    write(tmp_path, entry())
    assert indicators.load_all(cfg("[indicators]\nenabled = false\n"), tmp_path) is None


def test_each_load_reads_the_file_fresh(tmp_path):
    assert "op-sip-lab" not in indicators.load_all(cfg(), tmp_path).by_id
    write(tmp_path, entry())
    assert "op-sip-lab" in indicators.load_all(cfg(), tmp_path).by_id
    write(tmp_path, entry("op-renamed"))
    found = indicators.load_all(cfg(), tmp_path)
    assert "op-renamed" in found.by_id and "op-sip-lab" not in found.by_id


def test_the_example_passes_the_save_checks():
    assert indicators.save_problems(indicators.OPERATOR_EXAMPLE,
                                    indicators.load_indicators().by_id) == []


# ---- the save checks -----------------------------------------------------------------------

def test_save_problems_name_the_entry_by_position_and_id_and_the_field():
    (problem,) = indicators.save_problems(entry("op-a") + entry("op-b", extra='"x"'))
    assert problem.startswith("entry 2 (id op-b): field extra:")
    (problem,) = indicators.save_problems(entry("op-a") + entry("op-a"))
    assert problem == "entry 2 (id op-a): field id: the id is used by entry 1"
    shipped = indicators.load_indicators().entries[0].id
    (problem,) = indicators.save_problems(entry(shipped), {shipped})
    assert problem == f"entry 1 (id {shipped}): field id: the id is used by a shipped indicator"
    problems = indicators.save_problems(entry("Op-Bad"))
    assert problems[0].startswith("entry 1: field id:")


def test_hostile_texts_are_refused_quickly_and_without_raising():
    deep = "a = " + "[" * 5000 + "]" * 5000 + "\n"
    inline = "a = " + "{b = " * 3000 + "1" + "}" * 3000 + "\n"
    huge = 'x = "' + "y" * (indicators.OPERATOR_MAX_BYTES + 1) + '"\n'
    many = "".join(entry(f"op-{i}") for i in range(300))
    lookalike = entry("op-аdmin")             # a Cyrillic a in the id
    controls = entry() + 'notes = "a\x1b[31mb"\n'
    for text in (deep, inline, huge, many, lookalike, controls, "\x00", "[[indicators]]\n" * 3):
        problems = indicators.save_problems(text)
        assert problems, text[:40]
        assert all(isinstance(p, str) and len(p) < 400 for p in problems)
        assert len(problems) <= indicators.MAX_PROBLEMS + 1
    assert "more than 200 entries" in indicators.save_problems(many)[0]


ESCAPED = {"bidi": "\\u202e", "zero-width": "\\u200b", "ansi": "\\u001b[31m",
           "c1": "\\u0085"}


def _escaped(field: str, esc: str, rid: str = "op-sip-lab") -> str:
    """An entry whose ``field`` holds the TOML escape ``esc``: the raw text is clean and
    the parsed string is not."""
    text = entry(rid)
    if field == "label":
        return text.replace('"Our SIP probe"', f'"Our{esc} SIP probe"')
    if field == "value":
        return text.replace('"lab-sip-probe"', f'"lab-sip{esc}-probe"')
    if field == "tool":
        return text.replace('"LabProbe"', f'"Lab{esc}Probe"')
    if field == "sources":
        return text.replace('sources = ["https://example.com/lab-sip-probe"]',
                            f'sources = ["https://example.com/a", "https://example.com/b{esc}"]')
    return text + f'{field} = "Lab{esc}Probe"\n'


@pytest.mark.parametrize("kind", sorted(ESCAPED))
@pytest.mark.parametrize("field", ["label", "notes", "value", "framework", "tool", "sources"])
def test_a_hidden_character_written_as_an_escape_is_refused_at_save(field, kind):
    text = _escaped(field, ESCAPED[kind])
    assert statefile.hidden_character(text) is None
    (problem,) = indicators.save_problems(text)
    assert problem.startswith(f"entry 1 (id op-sip-lab): field {field}: a control or "
                              "invisible character")


@pytest.mark.parametrize("kind", sorted(ESCAPED))
@pytest.mark.parametrize("field", ["label", "notes", "value", "framework", "tool", "sources"])
def test_a_hidden_character_written_as_an_escape_leaves_its_entry_out_at_load(
        tmp_path, caplog, field, kind):
    write(tmp_path, entry("op-good") + _escaped(field, ESCAPED[kind], "op-bad"))
    with caplog.at_level(logging.WARNING):
        found = indicators.load_all(cfg(), tmp_path)
    assert "op-good" in found.by_id and "op-bad" not in found.by_id
    state = indicators.read_operator(tmp_path)
    assert state.status == "loaded"
    assert state.problems == (f"entry 2 (id op-bad): field {field}: a control or invisible "
                              "character (only newline and tab are allowed)",)
    assert "left out" in caplog.text


def test_a_hidden_character_in_a_key_is_refused():
    text = entry() + '"no\\u200bte" = "x"\n'
    (problem,) = indicators.save_problems(text)
    assert problem.startswith("entry 1 (id op-sip-lab): a field name: a control")


def test_labels_with_markup_are_text_to_the_model():
    text = entry().replace('"Our SIP probe"', '"<script>alert(1)</script><img src=x>"')
    (ind,) = indicators.check_operator_text(text).entries
    assert ind.label == "<script>alert(1)</script><img src=x>"


# ---- the live view -------------------------------------------------------------------------

def test_the_live_view_follows_the_file_and_retries_a_failed_read(tmp_path, monkeypatch):
    shipped = indicators.load_indicators()
    live = indicators.console_view(shipped, tmp_path)
    assert live.current is shipped and live.operator.status == "none"
    write(tmp_path, entry())
    live.refresh()
    assert "op-sip-lab" in live.current.by_id and live.operator.status == "loaded"
    assert live.provenance("op-sip-lab")["origin"] == "operator"
    calls = []
    real = statefile.read

    def broken(path, cap):
        calls.append(path)
        raise statefile.Unreadable("PermissionError")

    monkeypatch.setattr(statefile, "read", broken)
    write(tmp_path, entry("op-next"))
    live.refresh()
    assert live.operator.status == "unreadable" and "op-next" not in live.current.by_id
    live.refresh()                                  # the same signature, read again
    assert len(calls) == 2
    monkeypatch.setattr(statefile, "read", real)
    live.refresh()
    assert "op-next" in live.current.by_id
    os.unlink(indicators.operator_path(tmp_path))
    live.refresh()
    assert live.current is shipped and live.operator.status == "none"


def test_the_live_view_has_no_truth_value_of_its_own():
    live = indicators.console_view(None, None)
    assert live.current is None
    assert not hasattr(type(live), "__bool__") and not hasattr(type(live), "__len__")


# ---- the pipeline --------------------------------------------------------------------------

def _sip(ip: str, client: str, start: int = 0):
    return [trap_event("sip", "register", ip, f"s{ip}{i}", minutes=start + i, client=client)
            for i in range(3)]


def test_the_pipeline_writes_an_operator_match_on_new_records_only(tmp_path):
    state, reports = tmp_path / "state", tmp_path / "reports"
    later = T0 + datetime.timedelta(days=1)
    first = write_log(tmp_path / "one.jsonl", _sip("192.0.2.80", "lab-sip-probe/1.0"))
    run_triage(first, reports, None, now=later, indicators=indicators.load_all(cfg(), state))
    (old,) = load_records(reports)
    assert old.indicator_matches == []
    old_path = next((reports / "campaigns").glob("*.json"))
    before = old_path.read_bytes()
    write(state, entry())
    second = write_log(tmp_path / "two.jsonl", _sip("198.51.100.80", "lab-sip-probe/1.1"))
    run_triage(second, reports, None, now=later, indicators=indicators.load_all(cfg(), state))
    new = next(r for r in load_records(reports) if r.src_ip == "198.51.100.80")
    assert [m.id for m in new.indicator_matches] == ["op-sip-lab"]
    assert new.indicator_matches[0].tool == "LabProbe"
    # The match carries no mark of where the entry came from.
    assert "origin" not in new.indicator_matches[0].model_dump(by_alias=True)
    assert old_path.read_bytes() == before


def _broad(rid: str, confidence: str, origin: str = "shipped") -> indicators.Indicator:
    ind = indicators.Indicator.model_validate({
        "id": rid, "type": "user_agent", "match": "contains", "value": "labscan",
        "tool": "LabScan", "label": f"Lab scanner {rid}", "confidence": confidence,
        "sources": ["https://example.com/labscan"], "reported": "2026-01-15"})
    ind._origin = origin
    return ind


def _old_cut(found: indicators.IndicatorSet, clients) -> list:
    """The matches as one sorted list cut at ``MAX_MATCHES``: the stored list with no
    operator file."""
    out = [indicators.IndicatorMatch(id=i.id, framework=i.framework, tool=i.tool,
                                     klass=i.cls, label=i.label, confidence=i.confidence,
                                     count=clients["labscan/1.0"])
           for i in found.entries]
    out.sort(key=lambda m: (-indicators.CONFIDENCE_RANK[m.confidence], -m.count, m.id))
    return [m.model_dump(mode="json", by_alias=True) for m in out[:indicators.MAX_MATCHES]]


def test_operator_matches_never_push_a_shipped_match_off_a_record(tmp_path):
    clients = Counter({"labscan/1.0": 3})
    shipped = [_broad(f"lab-{i:02d}", ("low", "medium")[i % 2]) for i in range(25)]
    operator = [_broad(f"op-{i:02d}", "high", "operator") for i in range(21)]
    alone = indicators.IndicatorSet(shipped).match(clients, [])
    both = indicators.IndicatorSet(shipped + operator).match(clients, [])
    dumped = [m.model_dump(mode="json", by_alias=True) for m in both]
    assert dumped[:indicators.MAX_MATCHES] == [m.model_dump(mode="json", by_alias=True)
                                               for m in alone]
    assert [m.id for m in both[indicators.MAX_MATCHES:]] == \
        [f"op-{i:02d}" for i in range(indicators.MAX_OPERATOR_MATCHES)]
    assert len(both) == indicators.MAX_RECORD_MATCHES == 30
    # A record holds the full list, and it reads back whole.
    log = write_log(tmp_path / "one.jsonl", _sip("192.0.2.81", "labscan/1.0"))
    run_triage(log, tmp_path / "reports", None, now=T0 + datetime.timedelta(days=1))
    (plain,) = load_records(tmp_path / "reports")
    record = TriageRecord.model_validate_json(
        with_findings(plain, both, []).model_dump_json(by_alias=True))
    assert [m.id for m in record.indicator_matches] == [m.id for m in both]


def test_with_no_operator_file_the_stored_matches_are_as_before():
    clients = Counter({"labscan/1.0": 2})
    shipped = indicators.IndicatorSet(
        [_broad(f"lab-{i:02d}", ("low", "medium", "high")[i % 3]) for i in range(27)])
    got = [m.model_dump(mode="json", by_alias=True) for m in shipped.match(clients, [])]
    assert got == _old_cut(shipped, clients)


def test_with_no_file_every_answer_is_as_before(tmp_path):
    cp = cfg()
    shipped = indicators.from_config(cp)
    found = indicators.load_all(cp, tmp_path)
    assert [e.model_dump() for e in found.entries] == [e.model_dump() for e in shipped.entries]
    assert found.errors == shipped.errors
    assert indicators.merge(shipped, indicators.read_operator(tmp_path)) is shipped
    assert sorted(p.name for p in tmp_path.iterdir()) == []


def test_a_file_the_parser_refuses_outright_is_left_out_and_the_run_goes_on(tmp_path):
    # A number of thousands of digits makes the TOML parser raise a plain ValueError.
    indicators.operator_path(tmp_path).write_text("[[indicators]]\nid = " + "7" * 5000 + "\n")
    found = indicators.load_all(cfg(), tmp_path)
    assert found.entries and any("not valid TOML" in e for e in found.errors)
    assert indicators.read_operator(tmp_path).status == "refused"
