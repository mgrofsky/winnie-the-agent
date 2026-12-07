"""The operator's behaviour rules in ``<state dir>/behaviours.toml``: loaded after the
shipped ones by ``behaviours.load_all``, never replacing one, left out whole when the file
cannot be read or its content is refused, off with ``[behaviours] enabled = false``, within
the total rule cap, never opening a paths file, never crowding a shipped match off a record
or a bounded list, bounded in cost, and handled as shipped rules are when the analyst model
is down or capped."""

from __future__ import annotations

import datetime
import logging
import os
import random
from configparser import ConfigParser

import pytest
from agent_fakes import GOOD_TRIAGE, T0, FakeJsonLLM, trap_event, write_log

from agents import actor, behaviours, operatorfile, rulechoices, statefile
from agents.behaviours import BehaviourMatch, RuleSet
from agents.sessions import HttpRequest
from agents.triage import TriageRecord, load_records, run_triage, with_findings, write_record

LATER = T0 + datetime.timedelta(days=1)

RULE = """
[[rules]]
id = "op-walk"
kind = "object_enumeration"
label = "our lab walker"
confidence = "medium"
description = "Three or more object ids on one route."
min_ids = 3
"""


def cfg(text: str = "") -> ConfigParser:
    cp = ConfigParser()
    cp.read_string(text)
    return cp


def write(state, text: str) -> None:
    state.mkdir(parents=True, exist_ok=True)
    behaviours.operator_path(state).write_text(text, encoding="utf-8")


def rule(rid: str = "op-walk", **fields) -> str:
    text = RULE.replace('"op-walk"', f'"{rid}"')
    for key, value in fields.items():
        text += f"{key} = {value}\n"
    return text


def path_set(rid: str, **fields) -> str:
    text = (f'\n[[rules]]\nid = "{rid}"\nkind = "path_set"\nlabel = "admin paths"\n'
            'confidence = "low"\nmin_paths = 2\n')
    for key, value in fields.items():
        text += f"{key} = {value}\n"
    return text


SHIPPED = behaviours.load_rules()


# ---- loading -------------------------------------------------------------------------------

def test_shipped_then_operator_rules_marked_as_the_operators(tmp_path):
    write(tmp_path, rule())
    found = behaviours.load_all(cfg(), tmp_path)
    assert [r.id for r in found.rules] == [r.id for r in SHIPPED.rules] + ["op-walk"]
    assert found.rules[-1].origin == "operator"
    assert {r.origin for r in found.rules[:-1]} == {"shipped"}
    assert found.kinds()["op-walk"] == "object_enumeration"
    # The mark is never read from a file.
    write(tmp_path, rule() + 'origin = "shipped"\n')
    assert "op-walk" not in behaviours.load_all(cfg(), tmp_path).kinds()


def test_the_mark_survives_the_rules_screen_choices(tmp_path):
    write(tmp_path, rule())
    found = behaviours.load_all(cfg(), tmp_path)
    off = rulechoices.Choices().with_choice("behaviours", "op-walk", False)
    chosen = rulechoices.apply_behaviours(found, off)
    (mine,) = [r for r in chosen.rules if r.id == "op-walk"]
    assert mine.enabled is False and mine.origin == "operator"


def test_a_shipped_id_is_never_replaced(tmp_path, caplog):
    first = SHIPPED.rules[0]
    write(tmp_path, rule(first.id) + rule("op-other"))
    with caplog.at_level(logging.WARNING, "agents.behaviours"):
        found = behaviours.load_all(cfg(), tmp_path)
    (kept,) = [r for r in found.rules if r.id == first.id]
    assert kept.origin == "shipped" and kept.model_dump() == first.model_dump()
    assert "op-other" in found.kinds()
    assert any("used by a shipped rule" in e for e in found.errors)
    # One log line, with no value from the file.
    assert [r.levelno for r in caplog.records] == [logging.WARNING]
    assert "lab walker" not in caplog.text


def test_an_inactive_shipped_id_is_never_taken(tmp_path):
    inactive = {"id": "waiting-rule", "kind": "path_set", "file": "x", "state": "missing",
                "reason": "the file is missing", "fix": "", "enabled": True}
    shipped = RuleSet(SHIPPED.rules, [], [inactive])
    write(tmp_path, rule("waiting-rule"))
    state = behaviours.read_operator(tmp_path, behaviours.shipped_ids(shipped))
    assert state.entries == () and "used by a shipped rule" in state.problems[0]


def test_a_missing_file_is_silent(tmp_path, caplog):
    with caplog.at_level(logging.DEBUG, "agents.behaviours"):
        found = behaviours.load_all(cfg(), tmp_path)
    assert [r.id for r in found.rules] == [r.id for r in SHIPPED.rules]
    assert caplog.records == []
    assert behaviours.read_operator(tmp_path).status == "none"


def test_an_unreadable_file_is_left_out_and_reported(tmp_path, caplog):
    other = tmp_path / "elsewhere.toml"
    other.write_text(rule())
    state = tmp_path / "state"
    state.mkdir()
    behaviours.operator_path(state).symlink_to(other)
    with caplog.at_level(logging.ERROR, "agents.behaviours"):
        found = behaviours.load_all(cfg(), state)
    assert "op-walk" not in found.kinds()
    assert found.rules and any("cannot be read" in e for e in found.errors)
    assert len(caplog.records) == 1 and "cannot be read" in caplog.text
    op = behaviours.read_operator(state)
    assert op.status == "unreadable" and op.text is None
    os.unlink(behaviours.operator_path(state))
    behaviours.operator_path(state).mkdir()
    assert behaviours.read_operator(state).status == "unreadable"


@pytest.mark.parametrize("text", [
    "[[rules]\n",                                            # not TOML
    rule() + "extra = 1\n",                                  # an unknown field
    rule() + "[other]\nx = 1\n",                             # an unknown table
    rule().replace('"object_enumeration"', '"mind_reading"'),  # an unknown kind
    rule().replace("min_ids = 3", "min_ids = 1"),            # a value the model refuses
    rule() + 'notes = "x‮"\n',                          # a hidden character
    "[[rules]]\nid = " + "7" * 5000 + "\n",                  # a number the parser refuses
])
def test_a_refused_file_is_left_out_whole_and_reported(tmp_path, caplog, text):
    write(tmp_path, rule("op-good") + text)
    with caplog.at_level(logging.ERROR, "agents.behaviours"):
        found = behaviours.load_all(cfg(), tmp_path)
    assert "op-good" not in found.kinds() and "op-walk" not in found.kinds()
    assert [r.id for r in found.rules] == [r.id for r in SHIPPED.rules]
    assert any(e.startswith(behaviours.OPERATOR_FILE) for e in found.errors)
    assert len(caplog.records) == 1 and "refused" in caplog.text
    assert "lab walker" not in caplog.text
    op = behaviours.read_operator(tmp_path)
    assert op.status == "refused" and op.problems and op.entries == ()


def test_cannot_be_read_and_refused_stay_different_cases(tmp_path):
    write(tmp_path, "[[rules]\n")
    assert behaviours.read_operator(tmp_path).status == "refused"
    os.unlink(behaviours.operator_path(tmp_path))
    behaviours.operator_path(tmp_path).mkdir()
    assert behaviours.read_operator(tmp_path).status == "unreadable"


def test_a_file_over_the_cap_or_not_utf8_is_refused_and_still_shown(tmp_path):
    write(tmp_path, "#" * (behaviours.OPERATOR_MAX_BYTES + 10))
    op = behaviours.read_operator(tmp_path)
    assert op.status == "refused" and op.cut is True
    assert len(op.text) == behaviours.OPERATOR_MAX_BYTES
    behaviours.operator_path(tmp_path).write_bytes(b"# \xff\xfe\n")
    op = behaviours.read_operator(tmp_path)
    assert op.status == "refused" and "UTF-8" in op.problems[0] and "�" in op.text


def test_enabled_false_turns_both_off(tmp_path):
    write(tmp_path, rule())
    assert behaviours.load_all(cfg("[behaviours]\nenabled = false\n"), tmp_path) is None


def test_each_load_reads_the_file_fresh(tmp_path):
    assert "op-walk" not in behaviours.load_all(cfg(), tmp_path).kinds()
    write(tmp_path, rule())
    assert "op-walk" in behaviours.load_all(cfg(), tmp_path).kinds()
    write(tmp_path, rule("op-renamed"))
    found = behaviours.load_all(cfg(), tmp_path).kinds()
    assert "op-renamed" in found and "op-walk" not in found


def test_the_example_passes_the_save_checks():
    assert behaviours.save_problems(behaviours.OPERATOR_EXAMPLE,
                                    behaviours.shipped_ids(SHIPPED)) == []


def test_the_total_cap_leaves_out_operator_rules_last_first(tmp_path, caplog):
    folder = tmp_path / "rules"
    folder.mkdir()
    (folder / "many.toml").write_text("".join(rule(f"shipped-{i:02d}") for i in range(90)))
    write(tmp_path / "state", "".join(rule(f"op-{i:02d}") for i in range(15)))
    cp = cfg(f"[behaviours]\npath = {folder}\n")
    with caplog.at_level(logging.WARNING, "agents.behaviours"):
        found = behaviours.load_all(cp, tmp_path / "state")
    assert len(found.rules) == behaviours.MAX_RULES == 100
    assert [r.id for r in found.rules[90:]] == [f"op-{i:02d}" for i in range(10)]
    (line,) = [e for e in found.errors if "rules in all" in e]
    assert line.endswith("op-14, op-13, op-12, op-11, op-10")
    assert "op-14, op-13" in caplog.text


# ---- the save checks -----------------------------------------------------------------------

def test_save_problems_name_the_rule_by_position_and_id_and_the_field():
    (problem,) = behaviours.save_problems(rule("op-a") + rule("op-b", extra='"x"'))
    assert problem.startswith("rule 2 (id op-b): field extra:")
    (problem,) = behaviours.save_problems(rule("op-a") + rule("op-a"))
    assert problem == "rule 2 (id op-a): field id: the id is used by rule 1"
    shipped = SHIPPED.rules[0].id
    (problem,) = behaviours.save_problems(rule(shipped), {shipped})
    assert problem == f"rule 1 (id {shipped}): field id: the id is used by a shipped rule"
    (problem,) = behaviours.save_problems(rule().replace('"object_enumeration"', '"x"'))
    assert problem == ("rule 1 (id op-walk): field kind: kind must be one of the rule kinds "
                       "in detections/README.md")
    (problem,) = behaviours.save_problems(rule().replace("min_ids = 3", "min_ids = 1"))
    assert problem.startswith("rule 1 (id op-walk): field min_ids:")
    steps = ('\n[[rules]]\nid = "op-seq"\nkind = "ordered_sequence"\nlabel = "x"\n'
             'confidence = "low"\nsteps = [{path = "/a", methods = ["GET"]}, '
             '{path = "nope", methods = ["GET"]}]\n')
    (problem,) = behaviours.save_problems(steps)
    assert problem.startswith("rule 1 (id op-seq): field steps:")


def test_hostile_texts_are_refused_quickly_and_without_raising():
    deep = "a = " + "[" * 5000 + "]" * 5000 + "\n"
    inline = "a = " + "{b = " * 3000 + "1" + "}" * 3000 + "\n"
    huge = 'x = "' + "y" * (behaviours.OPERATOR_MAX_BYTES + 1) + '"\n'
    many = "".join(rule(f"op-{i}") for i in range(60))
    lookalike = rule("op-аdmin")             # a Cyrillic a in the id
    controls = rule() + 'notes = "a\x1b[31mb"\n'
    for text in (deep, inline, huge, many, lookalike, controls, "\x00", "[[rules]]\n" * 3):
        problems = behaviours.save_problems(text)
        assert problems, text[:40]
        assert all(isinstance(p, str) and len(p) < 400 for p in problems)
        assert len(problems) <= operatorfile.MAX_PROBLEMS + 1
    assert "more than 50 rules" in behaviours.save_problems(many)[0]


ESCAPED = {"bidi": "\\u202e", "zero-width": "\\u200b", "ansi": "\\u001b[31m",
           "c1": "\\u0085"}


@pytest.mark.parametrize("kind", sorted(ESCAPED))
@pytest.mark.parametrize("field", ["label", "description", "notes", "sources", "paths",
                                   "a key"])
def test_a_hidden_character_written_as_an_escape_is_refused_at_save(field, kind):
    esc = ESCAPED[kind]
    if field == "sources":
        text = rule() + f'sources = ["https://example.com/a{esc}"]\n'
    elif field == "paths":
        text = path_set("op-walk", paths=f'["/a", "/b{esc}"]')
    elif field == "a key":
        text = rule() + f'"no{esc}tes" = "x"\n'
    else:
        text = rule().replace(f'{field} = "', f'{field} = "{esc}') if field != "notes" \
            else rule() + f'notes = "x{esc}"\n'
    assert statefile.hidden_character(text) is None
    (problem,) = behaviours.save_problems(text)
    where = "a field name" if field == "a key" else f"field {field}"
    assert problem.startswith(f"rule 1 (id op-walk): {where}: a control or invisible")


def test_a_hidden_character_written_as_an_escape_leaves_its_rule_out_at_load(tmp_path,
                                                                             caplog):
    write(tmp_path, rule("op-good") + rule("op-bad") + 'notes = "x\\u202e"\n')
    with caplog.at_level(logging.WARNING):
        found = behaviours.load_all(cfg(), tmp_path)
    assert "op-good" in found.kinds() and "op-bad" not in found.kinds()
    assert "left out" in caplog.text


# ---- no paths_file -----------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["../x", "/etc/passwd", "plain.txt", "present.txt", ""])
def test_a_paths_file_is_refused_at_save_and_left_out_at_load_and_never_opened(
        tmp_path, monkeypatch, name):
    data = tmp_path / "data"
    data.mkdir()
    (data / "present.txt").write_text("/a\n/b\n")
    opened = []
    real_target = behaviours.paths_file_target
    real_open = open

    def target(folder, file_name):
        # The shipped rules' own data files are looked up here too; never the operator's.
        opened.append(file_name) if file_name == name else None
        return real_target(folder, file_name)

    def watched(file, *a, **k):
        if str(file).startswith(str(data)):
            opened.append(str(file))
        return real_open(file, *a, **k)

    monkeypatch.setattr(behaviours, "paths_file_target", target)
    monkeypatch.setattr("builtins.open", watched)
    text = path_set("op-file", paths_file=f'"{name}"', paths_url='"https://example.com/'
                    'a/0123456789012345678901234567890123456789/p.txt"',
                    paths_sha256='"' + "0" * 64 + '"')
    (problem,) = behaviours.save_problems(text)
    assert problem.startswith("rule 1 (id op-file): field paths_file:")
    write(tmp_path / "state", rule("op-good") + text)
    found = behaviours.load_all(cfg(f"[behaviours]\ndata_path = {data}\n"),
                                tmp_path / "state")
    assert "op-good" in found.kinds() and "op-file" not in found.kinds()
    assert any("paths_file" in e for e in found.errors)
    assert opened == []


def test_an_operator_path_set_holds_its_paths_inline():
    text = path_set("op-admin", paths='["/admin", "/console", "/manage"]')
    found = behaviours.check_operator_text(text)
    (r,) = found.entries
    assert r.paths == ["/admin", "/console", "/manage"] and r.origin == "operator"


# ---- no crowding -----------------------------------------------------------------------------

def _m(rid: str, origin=None) -> BehaviourMatch:
    return BehaviourMatch(id=rid, kind="path_set", label=f"rule {rid}", confidence="low",
                          count=2, origin=origin)


def test_operator_matches_never_push_a_shipped_match_off_a_record():
    shipped = [_m(f"lab-{i:03d}") for i in range(behaviours.MAX_MATCHES + 5)]
    operator = [_m(f"op-{i:02d}", "operator") for i in range(60)]
    mixed = [x for pair in zip(operator, shipped) for x in pair] + shipped[60:]
    out = behaviours.kept(mixed)
    assert out[:behaviours.MAX_MATCHES] == shipped[:behaviours.MAX_MATCHES]
    assert out[behaviours.MAX_MATCHES:] == operator[:behaviours.MAX_OPERATOR_MATCHES]
    assert behaviours.MAX_RECORD_MATCHES == 150
    # With no operator match the list is cut exactly as before.
    assert behaviours.kept(shipped) == shipped[:100]


def _record(tmp_path, matches) -> TriageRecord:
    events = [trap_event("http", "command", "192.0.2.90", "h1", i / 60,
                         data={"method": "GET", "path": "/", "status": 200, "seq": i + 1})
              for i in range(2)]
    log = write_log(tmp_path / "log.jsonl", events)
    run_triage(log, tmp_path / "reports", None, now=LATER)
    (plain,) = load_records(tmp_path / "reports")
    return with_findings(plain, [], matches)


def test_a_record_holds_both_allowances_and_reads_back_whole(tmp_path):
    shipped = [_m(f"lab-{i:03d}") for i in range(100)]
    operator = [_m(f"op-{i:02d}", "operator") for i in range(50)]
    record = _record(tmp_path, operator + shipped)
    path = write_record(record, tmp_path / "out")
    back = TriageRecord.model_validate_json(path.read_text())
    assert [b.id for b in back.behaviours] == [b.id for b in shipped + operator]
    assert {b.origin for b in back.behaviours[100:]} == {"operator"}


def _shipped_events():
    """Twelve object ids on one route from one source and two plain requests from another:
    the shipped object-enumeration rule matches the first."""
    walk = [trap_event("http", "command", "198.51.100.71", "http-e1", i / 60,
                       client="lab/1.0",
                       data={"method": "GET", "path": f"/api/items/{i}", "status": 200,
                             "seq": i + 1, "route": "/api/items/{id}",
                             "object_id_count": i + 1})
            for i in range(12)]
    plain = [trap_event("http", "command", "198.51.100.72", "http-e2", i / 60,
                        data={"method": "GET", "path": "/", "status": 200, "seq": i + 1})
             for i in range(2)]
    return walk + plain


def _answers(tmp_path, name: str, rules, view):
    """Every stored record's bytes and the console's records, facets and Rules screen
    answers after one triage run with ``rules``, read through ``view``."""
    from test_ui_api_feeds_screen import OPERATOR

    from agents.ui.api import Api, ApiPaths

    root = tmp_path / name
    state = root / "state"
    state.mkdir(parents=True)
    log = write_log(root / "log.jsonl", _shipped_events())
    run_triage(log, root / "reports", None, now=LATER, state_dir=state, rules=rules)
    stored = {p.name: p.read_bytes() for p in sorted((root / "reports").rglob("*.json"))
              if p.parent.name != "state"}
    paths = ApiPaths(reports=root / "reports", state=state, data=root / "data",
                     detections=root / "detections", overlay=root / "overlay",
                     source_state=root / "source")
    api = Api(paths, operator=OPERATOR, now=lambda: LATER, cache_seconds=0,
              behaviours=view(state))
    answers = {route: api.get(route, {}) for route in ("/api/records", "/api/rules")}
    return stored, answers


def test_with_no_operator_rule_records_are_byte_for_byte_as_before(tmp_path):
    cp = cfg()
    # The same run with the operator code path off: the shipped rules alone, as before.
    before = _answers(tmp_path, "before", behaviours.from_config(cp),
                      lambda state: behaviours.from_config(cp))
    now = _answers(tmp_path, "now", behaviours.load_all(cp, tmp_path / "now" / "state"),
                   lambda state: behaviours.for_console(cp, state))
    stored, answers = now
    assert any(b'"object-enumeration"' in text for text in stored.values())
    assert all(b'"origin"' not in text for text in stored.values())
    assert stored == before[0]
    for route in answers:
        assert answers[route][0] == 200, route
        assert answers[route] == before[1][route], route
    assert "origin" not in _m("lab-a").model_dump(mode="json")
    assert _m("op-a", "operator").model_dump(mode="json")["origin"] == "operator"


def test_with_no_file_every_answer_is_as_before(tmp_path):
    cp = cfg()
    shipped = behaviours.from_config(cp)
    found = behaviours.load_all(cp, tmp_path)
    assert [r.model_dump() for r in found.rules] == [r.model_dump() for r in shipped.rules]
    assert found.errors == shipped.errors and found.inactive == shipped.inactive
    assert behaviours.merge(shipped, behaviours.read_operator(tmp_path)) is shipped
    assert sorted(p.name for p in tmp_path.iterdir()) == []


# ---- what this is ----------------------------------------------------------------------------

def _kind_m(rid: str, kind: str, origin=None) -> BehaviourMatch:
    return BehaviourMatch(id=rid, kind=kind, label=f"{rid} label", confidence="high",
                          count=3, origin=origin)


def _ind(rid: str, cls: str, framework: str = "", tool: str = ""):
    from agents.indicators import IndicatorMatch

    return IndicatorMatch.model_validate({"id": rid, "framework": framework, "tool": tool,
                                          "class": cls, "label": rid, "confidence": "low",
                                          "count": 1})


OP_CHAIN = _kind_m("op-chain", "service_chain", "operator")
OP_PROBE = _kind_m("op-probe", "single_probe", "operator")
OP_PATHS = _kind_m("op-paths", "path_set", "operator")
IDENTITY_CASES = {
    # name: (behaviour matches without the operator's, indicator matches, operator matches)
    "beside a shipped behaviour": ([_kind_m("lab-walk", "object_enumeration")], [],
                                   [OP_CHAIN, OP_PROBE, OP_PATHS]),
    "beside a framework indicator": ([], [_ind("lab-fw", "framework", framework="ARTEX")],
                                     [OP_CHAIN, OP_PATHS]),
    "beside a tool indicator": ([], [_ind("lab-tool", "tool", tool="sqlmap")],
                                [OP_PROBE, OP_PATHS]),
    "beside a research indicator": ([], [_ind("lab-res", "research", tool="Censys")],
                                    [OP_PATHS]),
}


@pytest.mark.parametrize("case", sorted(IDENTITY_CASES))
def test_an_operator_rule_never_changes_what_shipped_data_says_this_is(tmp_path, case):
    from agents import identity
    from agents.ui import api

    theirs, indicators_, mine = IDENTITY_CASES[case]
    alone = identity.identity(theirs, indicators_)
    assert alone["class"] != "unidentified"
    assert identity.identity(mine + theirs, indicators_) == alone
    assert identity.identity(theirs + mine, indicators_) == alone
    # The Records "What this is" facet and the record's own answer, for the same record.
    plain = _record(tmp_path, [])
    with_mine = with_findings(plain, indicators_, theirs + mine)
    without = with_findings(plain, indicators_, theirs)
    sig, sig0 = api._signals_of(with_mine), api._signals_of(without)
    assert sig.identity == sig0.identity == (alone["class"], alone["label"])
    groups = {k: [sig] for k in ("framework", "technique", "identity", "net", "behaviour",
                                 "indicator", "feed", "rule")}
    assert api._facets(groups)["identities"] == [{"class": alone["class"], "records": 1}]


def test_an_operator_rule_alone_says_what_this_is(tmp_path):
    from agents import identity
    from agents.ui import api

    assert identity.identity([OP_PATHS, OP_CHAIN], []) == {"class": "chain",
                                                           "label": "Multi-stage chain"}
    assert identity.identity([OP_PATHS, OP_PROBE], [])["class"] == "probe"
    assert identity.identity([OP_PATHS], []) == {"class": "behaviour",
                                                 "label": "Op-paths label"}
    assert identity.identity([], []) == identity.UNIDENTIFIED
    plain = _record(tmp_path, [])
    sig = api._signals_of(with_findings(plain, [], [OP_CHAIN]))
    assert sig.identity == ("chain", "Multi-stage chain")
    groups = {k: [sig] for k in ("framework", "technique", "identity", "net", "behaviour",
                                 "indicator", "feed", "rule")}
    assert api._facets(groups)["identities"] == [{"class": "chain", "records": 1}]


# ---- facets by the match's own origin ---------------------------------------------------------

def test_one_id_counts_as_shipped_or_operator_by_each_records_mark(tmp_path):
    from agents.ui import api

    plain = _record(tmp_path, [])
    # Records written while the operator had "lab-x", and after a rule of that id shipped.
    old = [with_findings(plain, [], [_m("lab-x", "operator")]) for _ in range(2)]
    new = [with_findings(plain, [], [_m("lab-x")]) for _ in range(3)]
    sigs = [api._signals_of(r) for r in old + new]
    groups = {k: sigs for k in ("framework", "technique", "identity", "net", "behaviour",
                                "indicator", "feed", "rule")}
    entries = [f for f in api._facets(groups)["signals"] if f["id"] == "lab-x"]
    assert [(f["records"], f.get("origin")) for f in entries] == [(3, None), (2, "operator")]
    # Only shipped marks: one shipped entry, as before.
    groups = {k: sigs[2:] for k in groups}
    entries = [f for f in api._facets(groups)["signals"] if f["id"] == "lab-x"]
    assert [(f["records"], f.get("origin")) for f in entries] == [(3, None)]


# ---- ledger rules and the campaign wait -------------------------------------------------------

def _ledger_rule(kind: str, window: int, rid: str = "op-ledger") -> str:
    extra = 'min_stages = 2\n' if kind == "service_chain" else "min_families = 2\n"
    return (f'\n[[rules]]\nid = "{rid}"\nkind = "{kind}"\nlabel = "our ledger rule"\n'
            f'confidence = "low"\nwindow_seconds = {window}\n{extra}')


@pytest.mark.parametrize("kind", ["service_chain", "client_mix"])
def test_an_operator_ledger_window_is_at_most_the_campaign_wait(tmp_path, kind):
    from agents.triage import CAMPAIGN_GRACE_MINUTES

    limit = behaviours.OPERATOR_LEDGER_WINDOW_MAX
    assert limit == CAMPAIGN_GRACE_MINUTES * 60
    assert behaviours.save_problems(_ledger_rule(kind, limit)) == []
    assert behaviours.save_problems(_ledger_rule(kind, limit + 1)) == [
        f"rule 1 (id op-ledger): field window_seconds: an operator {kind} rule's window is "
        f"at most {limit} seconds"]
    # A file edited by hand: that rule is left out and reported, the others load.
    write(tmp_path, _ledger_rule(kind, 3600) + rule())
    found = behaviours.load_all(cfg(), tmp_path)
    assert "op-ledger" not in found.kinds() and "op-walk" in found.kinds()
    assert any("field window_seconds" in e for e in found.errors)


def _grace(tmp_path, monkeypatch, rules) -> int:
    from agents import triage

    seen = []
    real = triage.pending

    def caught(*args, **kw):
        seen.append(kw["campaign_grace_minutes"])
        return real(*args, **kw)

    monkeypatch.setattr(triage, "pending", caught)
    tmp_path.mkdir(parents=True, exist_ok=True)
    log = write_log(tmp_path / "log.jsonl", _shipped_events())
    run_triage(log, tmp_path / "reports", None, now=LATER, state_dir=tmp_path / "state",
               rules=rules)
    (grace,) = seen
    return grace


def test_an_operator_ledger_rule_never_lengthens_the_campaign_wait(tmp_path, monkeypatch):
    shipped = behaviours.from_config(cfg())
    without = _grace(tmp_path / "a", monkeypatch, shipped)
    write(tmp_path / "b" / "state", _ledger_rule("service_chain", 600, "op-chain")
          + _ledger_rule("client_mix", 600, "op-mix"))
    at_limit = behaviours.load_all(cfg(), tmp_path / "b" / "state")
    assert {"op-chain", "op-mix"} <= set(at_limit.kinds())
    assert _grace(tmp_path / "b", monkeypatch, at_limit) == without
    # Past the limit (a rule set built in code, not read from a file): the wait still
    # follows the shipped rules only.
    (long_rule,) = behaviours.check_operator_text(
        _ledger_rule("service_chain", 600, "op-long")).entries
    long_rule = long_rule.model_copy(update={"window_seconds": 3600})
    long_rule._origin = "operator"
    past = behaviours.RuleSet(list(shipped.rules) + [long_rule])
    assert _grace(tmp_path / "c", monkeypatch, past) == without


def _actor_records(tmp_path, n_shipped: int, n_operator: int) -> list:
    shipped = [_m(f"lab-{i:02d}") for i in range(n_shipped)]
    operator = [_m(f"op-{i:02d}", "operator") for i in range(n_operator)]
    return [_record(tmp_path, operator + shipped)]


def test_operator_rows_take_only_the_room_left_in_the_actor_assessment(tmp_path):
    recs = _actor_records(tmp_path, 3, 0)
    alone = [r.text for r in actor._behaviour_rows(recs)]
    (tmp_path / "b").mkdir()
    both = [r.text for r in actor._behaviour_rows(_actor_records(tmp_path / "b", 3, 20))]
    assert both[:len(alone)] == alone
    assert len(both) == actor.ROWS_PER_CATEGORY
    assert both[-1].endswith("more operator rules")
    assert all(t.startswith("Operator rule: ") for t in both[len(alone):-1])
    (tmp_path / "c").mkdir()
    full = _actor_records(tmp_path / "c", 12, 5)
    rows = [r.text for r in actor._behaviour_rows(full)]
    (tmp_path / "d").mkdir()
    assert rows == [r.text for r in actor._behaviour_rows(_actor_records(tmp_path / "d",
                                                                         12, 0))]


def test_operator_signals_have_their_own_facet_allowance(tmp_path):
    from agents.ui import api

    recs = []
    for i in range(40):
        (tmp_path / str(i)).mkdir()
        shipped = [_m(f"lab-{i:02d}")]
        # Every record carries the same operator matches: they would rank first.
        operator = [_m(f"op-{j:02d}", "operator") for j in range(15)]
        recs.append(_record(tmp_path / str(i), shipped + operator))
    sigs = [api._signals_of(r) for r in recs]
    groups = {k: sigs for k in ("framework", "technique", "identity", "net", "behaviour",
                                "indicator", "feed", "rule")}
    facets = api._facets(groups)["signals"]
    mine = [f for f in facets if f.get("origin") == "operator"]
    theirs = [f for f in facets if f["type"] == "behaviour" and "origin" not in f]
    assert len(theirs) == api.FACET_SIGNALS
    assert len(mine) == api.FACET_OPERATOR_SIGNALS
    assert facets.index(theirs[-1]) < facets.index(mine[0])


# ---- bounded cost ------------------------------------------------------------------------------

def _secret_rule(i: int, dirs: bool = True) -> behaviours.SecretFiles:
    kinds = [{"name": f"k{i}-{j}", "files": [f".k{j}/conf", f"/s{(i + j) % 5}/" if dirs
                                               else f"f{j}.key"]} for j in range(3)]
    raw = {"id": f"op-secret-{i}", "kind": "secret_files", "label": "x", "confidence": "low",
           "kinds": kinds, "min_kinds": 2, "http_min_kinds": 2}
    return behaviours.SecretFiles.model_validate(raw)


def test_the_secret_index_gives_each_rule_its_own_answer():
    rng = random.Random(7)
    rules = [_secret_rule(i, dirs=i % 3 != 0) for i in range(12)]
    index = behaviours.SecretIndex(rules)
    words = [".k0", ".k1", ".k2", "conf", "s0", "s1", "s2", "s3", "s4", "f0.key", "x", "."]
    for _ in range(2000):
        token = "/" + "/".join(rng.choice(words) for _ in range(rng.randint(0, 12)))
        assert index.kinds_of(token) == [r.kind_of(token) for r in rules], token


def test_fifty_secret_rules_look_each_argument_up_once(monkeypatch):
    rules = RuleSet([_secret_rule(i) for i in range(50)])
    calls = []
    real = behaviours.SecretIndex.kinds_of

    def counted(self, token):
        calls.append(token)
        return real(self, token)

    monkeypatch.setattr(behaviours.SecretIndex, "kinds_of", counted)
    args = ["/s1/a", "/root/.k0/conf", "-x"]
    lines = [(T0, args) for _ in range(200)]
    found = rules.evaluate_shell(lines)
    assert len(calls) == 600
    # Each rule matches as it does on its own.
    alone = [r.id for r in rules.rules
             if len({r.kind_of(a) for a in args} - {None}) >= r.min_kinds]
    assert [m.id for m in found] == alone and 0 < len(alone) < 50
    calls.clear()
    reqs = [HttpRequest(ts=T0, conn=str(i), method="GET", path="/s1/a/.k0/conf",
                        query="a=/s2/b", host="h") for i in range(100)]
    rules.evaluate(reqs)
    assert len(calls) == sum(len(behaviours.request_tokens(r)) for r in reqs)


class _Counted:
    """A request whose method reads are counted."""
    reads = 0

    def __init__(self, i: int, path: str = "/a"):
        self.ts = T0 + datetime.timedelta(milliseconds=i)
        self._method = "GET"
        self.path = path
        self.query = ""
        self.status = 200
        self.host = "h"
        self.dst_port = 80
        self.seq = i

    @property
    def method(self):
        _Counted.reads += 1
        return self._method


def test_an_ordered_sequence_that_cannot_finish_reads_each_request_a_bounded_number_of_times():
    seq = behaviours.OrderedSequence.model_validate({
        "id": "op-seq", "kind": "ordered_sequence", "label": "x", "confidence": "low",
        "window_seconds": 300, "steps": [{"path": "/a", "methods": ["GET"]},
                                         {"path": "/b", "methods": ["GET"]}]})
    _Counted.reads = 0
    assert RuleSet([seq]).evaluate([_Counted(i) for i in range(300)]) == []
    assert _Counted.reads < 3 * 300
    # The same answers as reading every start: a run that finishes is still found.
    reqs = [_Counted(i) for i in range(299)] + [_Counted(299, "/b")]
    (m,) = RuleSet([seq]).evaluate(reqs)
    assert m.count == 2


def test_incrementing_names_answers_as_before_on_random_writes():
    class F:
        def __init__(self, ts, name):
            self.ts, self.name, self.op = ts, name, "write"

    rng = random.Random(11)
    rule_ = behaviours.IncrementingNames.model_validate({
        "id": "op-inc", "kind": "incrementing_names", "label": "x", "confidence": "low",
        "min_files": 3, "window_seconds": 60})
    for _ in range(200):
        files = [F(T0 + datetime.timedelta(seconds=rng.randint(0, 200)),
                   f"/u/{rng.choice('abc')}{rng.randint(1, 30)}.{rng.choice(['php', 'txt'])}")
                 for _ in range(rng.randint(0, 40))]
        assert behaviours._incrementing_names(rule_, files) == _reference(rule_, files)


def _reference(rule_, files):
    """``_incrementing_names`` gathering every window, as it did before the skip."""
    best = None
    for group, members in behaviours._groups(behaviours._writes(rule_, files),
                                             rule_.near_spread > 0).items():
        if len({m[1] for m in members}) < rule_.min_files:
            continue
        start = 0
        for end in range(len(members)):
            while (members[end][0] - members[start][0]).total_seconds() > \
                    rule_.window_seconds:
                start += 1
            held = behaviours._distinct(members[start:end + 1])
            if group[0] == "near":
                held = behaviours._within_spread(held, rule_.near_spread)
            if len(held) >= rule_.min_files and (best is None or len(held) > best[0]):
                best = (len(held), [m[2] for m in sorted(held, key=lambda m: m[0])])
    return best


# ---- model calls -------------------------------------------------------------------------------

WALK_IP = "198.51.100.91"


def _walk_events():
    """Five object ids on one route: below the shipped rule's ten, above the operator's
    three; no discovered routes."""
    return [trap_event("http", "command", WALK_IP, "http-w1", i / 60, client="lab/1.0",
                       data={"method": "GET", "path": f"/api/items/{i}", "status": 200,
                             "seq": i + 1, "route": "/api/items/{id}",
                             "object_id_count": i + 1})
            for i in range(5)]


def _triage(tmp_path, llm, **kw):
    state = tmp_path / "state"
    write(state, rule())
    rules = behaviours.load_all(cfg(), state)
    log = write_log(tmp_path / "log.jsonl", _walk_events())
    out = run_triage(log, tmp_path / "reports", llm, now=LATER, state_dir=state,
                     rules=rules, **kw)
    return out, tmp_path / "reports"


def test_a_campaign_matched_only_by_an_operator_rule_asks_for_the_narrative(tmp_path):
    llm = FakeJsonLLM({**GOOD_TRIAGE, "judgement": "MALICIOUS",
                       "narrative": "Walked five item ids."})
    out, reports = _triage(tmp_path, llm)
    assert out["llm_calls"] == 1 and len(llm.calls) == 1
    (r,) = load_records(reports)
    assert [(b.id, b.origin) for b in r.behaviours] == [("op-walk", "operator")]
    assert r.llm_used and r.narrative.startswith("Walked five")
    assert r.judgement.value == "BENIGN"


def test_a_campaign_matched_only_by_an_operator_rule_waits_for_the_model(tmp_path):
    from agents.llm import LLMUnavailable

    down = FakeJsonLLM(LLMUnavailable("overloaded"))
    out, reports = _triage(tmp_path, down)
    assert len(out["deferred"]) == 1 and out["written"] == []


def _walks(tmp_path, rules, llm, cap: int):
    """Three sources each walking five item ids, triaged with ``rules`` and a cap of
    ``cap`` model calls."""
    events = []
    for n, ip in enumerate(("198.51.100.91", "198.51.100.92", "198.51.100.93")):
        events += [trap_event("http", "command", ip, f"http-w{n}", n * 30 + i / 60,
                              client="lab/1.0",
                              data={"method": "GET", "path": f"/api/items/{i}",
                                    "status": 200, "seq": i + 1,
                                    "route": "/api/items/{id}", "object_id_count": i + 1})
                   for i in range(5)]
    tmp_path.mkdir(parents=True, exist_ok=True)
    log = write_log(tmp_path / "log.jsonl", events)
    out = run_triage(log, tmp_path / "reports", llm, now=LATER, state_dir=tmp_path / "state",
                     rules=rules, max_llm_calls=cap)
    return out, load_records(tmp_path / "reports")


def test_an_operator_rule_never_raises_the_call_cap(tmp_path):
    write(tmp_path / "op" / "state", rule())
    operator = behaviours.load_all(cfg(), tmp_path / "op" / "state")
    llm = FakeJsonLLM(GOOD_TRIAGE)
    out, records = _walks(tmp_path / "op", operator, llm, cap=1)
    assert len(llm.calls) == 1 and out["llm_calls"] == 1
    assert len(records) == 3 and out["deferred"] == []
    assert sorted(r.llm_used for r in records) == [False, False, True]
    assert all([b.id for b in r.behaviours] == ["op-walk"] for r in records)
    # The same three campaigns matched by the same rule shipped: the same outcome.
    shipped = behaviours.RuleSet([behaviours.check_operator_text(rule()).entries[0]
                                  .model_copy()])
    shipped.rules[0]._origin = "shipped"
    llm2 = FakeJsonLLM(GOOD_TRIAGE)
    out2, records2 = _walks(tmp_path / "shipped", shipped, llm2, cap=1)
    assert len(llm2.calls) == 1 and out2["deferred"] == []
    assert sorted(r.llm_used for r in records2) == [False, False, True]
