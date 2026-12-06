"""Sigma correlation rules (agents/sigmamatch.py, agents/rulematch.py): evaluated per source
address over bounded state that is carried between runs in a state file. Synthetic rules and
events, documentation addresses only."""

from __future__ import annotations

import datetime
import json
import os
import sqlite3
import stat
import uuid

import pytest
from agent_fakes import T0, trap_event, write_log

from agents import rulematch, sigmamatch
from agents.rulematch import RulesSettings, correlation_path, run, store_path
from agents.sessions import Cursor
from agents.sigmamatch import Limits

NOW = T0 + datetime.timedelta(hours=2)
A = "192.0.2.10"
B = "192.0.2.20"


def _id(name: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "winnie-corr-" + name))


def base(name: str, needle: str) -> dict:
    return {"title": f"base {name}", "id": _id(name), "name": name,
            "logsource": {"product": "winnie"},
            "detection": {"sel": {"command|contains": needle}, "condition": "sel"}}


def corr(ctype: str, refs, *, condition=None, span: str = "10m", group=None,
         generate=None, name: str = "corr") -> dict:
    body = {"type": ctype, "rules": list(refs), "timespan": span}
    if condition is not None:
        body["condition"] = condition
    if group is not None:
        body["group-by"] = group
    if generate is not None:
        body["generate"] = generate
    return {"title": f"correlation {name}", "id": _id(name), "name": name,
            "level": "high", "correlation": body}


WGET, CURL = base("wget", "wget"), base("curl", "curl")


def rules(*docs, limits: Limits = Limits()) -> sigmamatch.SigmaRules:
    return sigmamatch.SigmaRules([sigmamatch.compile_rules("test", docs, limits)], limits)


def line(i: int, cmd: str, ip: str = A, minutes: float | None = None, conn: str = "") -> dict:
    return trap_event("telnet", "command", ip, conn or f"conn{i}",
                      minutes=i if minutes is None else minutes, data={"input": cmd})


def append(path, records) -> None:
    with open(path, "a", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")


def corr_rows(state_dir) -> list[tuple]:
    if not store_path(state_dir).exists():
        return []
    con = sqlite3.connect(store_path(state_dir))
    try:
        return con.execute("SELECT rule_id, src_ip, session FROM matches WHERE "
                           "kind = 'correlation' ORDER BY ts").fetchall()
    finally:
        con.close()


def settings(limits: Limits = Limits()) -> RulesSettings:
    return RulesSettings(enabled=True, limits=limits)


@pytest.fixture
def stage(tmp_path):
    log = tmp_path / "events.log"
    state = tmp_path / "state"
    state.mkdir()
    return log, state


# ---- each type, split across two runs ----------------------------------------------------

TYPES = [
    # (correlation, first run's commands, second run's commands)
    (corr("event_count", ["wget"], condition={"gte": 3}),
     ["wget a", "wget b"], ["wget c"]),
    (corr("value_count", ["wget"], condition={"gte": 3, "field": "command"}),
     ["wget a", "wget a", "wget b"], ["wget c"]),
    (corr("temporal", ["wget", "curl"]), ["curl a"], ["wget b"]),
    (corr("temporal_ordered", ["wget", "curl"]), ["wget a"], ["curl b"]),
]


@pytest.mark.parametrize("correlation,first,second", TYPES,
                         ids=[t[0]["correlation"]["type"] for t in TYPES])
def test_each_type_is_met_across_two_runs_for_one_address(stage, correlation, first, second):
    log, state = stage
    write_log(log, [line(i, c) for i, c in enumerate(first)])
    out = run(settings(), state, log, rules=rules(WGET, CURL, correlation), now=NOW)
    assert out["correlations"] == 1 and out["correlation_matches"] == 0
    assert correlation_path(state).exists()
    append(log, [line(10 + i, c) for i, c in enumerate(second)])
    out = run(settings(), state, log, rules=rules(WGET, CURL, correlation), now=NOW)
    assert out["correlation_matches"] == 1
    assert corr_rows(state) == [(correlation["id"], A, f"conn{10 + len(second) - 1}")]


@pytest.mark.parametrize("correlation,first,second", TYPES,
                         ids=[t[0]["correlation"]["type"] for t in TYPES])
def test_the_same_events_split_across_two_addresses_are_not_met(stage, correlation, first,
                                                                second):
    log, state = stage
    write_log(log, [line(i, c, ip=A) for i, c in enumerate(first)])
    run(settings(), state, log, rules=rules(WGET, CURL, correlation), now=NOW)
    append(log, [line(10 + i, c, ip=B) for i, c in enumerate(second)])
    out = run(settings(), state, log, rules=rules(WGET, CURL, correlation), now=NOW)
    assert out["correlation_matches"] == 0 and corr_rows(state) == []


def test_temporal_ordered_needs_the_order(stage):
    log, state = stage
    write_log(log, [line(0, "curl a"), line(1, "wget b")])
    out = run(settings(), state, log, rules=rules(WGET, CURL, corr(
        "temporal_ordered", ["wget", "curl"])), now=NOW)
    assert out["correlation_matches"] == 0


def test_events_further_apart_than_the_span_are_not_met(stage):
    log, state = stage
    c = corr("event_count", ["wget"], condition={"gte": 2}, span="5m")
    write_log(log, [line(0, "wget a"), line(1, "wget b", minutes=10)])
    out = run(settings(), state, log, rules=rules(WGET, c), now=NOW)
    assert out["correlation_matches"] == 0
    append(log, [line(2, "wget c", minutes=12)])
    assert run(settings(), state, log, rules=rules(WGET, c), now=NOW)["correlation_matches"] == 1


def test_group_by_keeps_groups_apart_within_the_address(stage):
    log, state = stage
    c = corr("event_count", ["wget"], condition={"gte": 2}, group=["session"])
    write_log(log, [line(0, "wget a", conn="one"), line(1, "wget b", conn="two")])
    out = run(settings(), state, log, rules=rules(WGET, c), now=NOW)
    assert out["correlation_matches"] == 0
    append(log, [line(2, "wget c", conn="two")])
    out = run(settings(), state, log, rules=rules(WGET, c), now=NOW)
    assert out["correlation_matches"] == 1 and corr_rows(state)[0][2] == "two"


def test_six_events_over_gte_three_are_one_match(stage):
    log, state = stage
    write_log(log, [line(i, f"wget {i}") for i in range(6)])
    out = run(settings(), state, log, rules=rules(WGET, corr(
        "event_count", ["wget"], condition={"gte": 3})), now=NOW)
    # generate is false by default: the rule's own matches are not reported.
    assert out["correlation_matches"] == 1 and out["matches"] == 1


def test_gt_and_eq(stage):
    log, state = stage
    write_log(log, [line(i, f"wget {i}") for i in range(3)])
    gt = corr("event_count", ["wget"], condition={"gt": 2}, name="gt")
    eq = corr("event_count", ["wget"], condition={"eq": 2}, name="eq")
    run(settings(), state, log, rules=rules(WGET, gt, eq), now=NOW)
    met = [r[0] for r in corr_rows(state)]
    assert sorted(met) == sorted([gt["id"], eq["id"]])
    assert [r[2] for r in corr_rows(state) if r[0] == eq["id"]] == ["conn1"]


def test_an_event_without_a_time_or_address_is_not_counted():
    r = rules(WGET, corr("event_count", ["wget"], condition={"gte": 2}, generate=True))
    state = sigmamatch.CorrelationState(r.limits, r.active_correlations())
    ev = {"protocol": "ssh", "event": "command", "command": "wget a", "src_ip": A}
    for _ in range(3):
        assert [m.kind for m in r.match(ev, state)] == ["event"]
    assert state.sources == {}


# ---- generate ----------------------------------------------------------------------------

def test_generate_false_silences_the_referenced_rule_only_when_the_correlation_loads():
    ev = {"protocol": "ssh", "event": "command", "command": "wget a", "src_ip": A,
          "time": "2026-11-01T12:00:00+00:00"}
    quiet = corr("event_count", ["wget"], condition={"gte": 1}, generate=False)
    r = rules(WGET, quiet)
    state = sigmamatch.CorrelationState(r.limits, r.active_correlations())
    assert [m.kind for m in r.match(ev, state)] == ["correlation"]
    assert r.match_event(ev) == []
    # The same correlation in a form left out silences nothing.
    left_out = corr("event_count", ["wget"], condition={"lte": 1}, generate=False)
    assert [m.title for m in rules(WGET, left_out).match_event(ev)] == ["base wget"]
    # generate: true keeps the rule's own matches; false is the default.
    loud = corr("event_count", ["wget"], condition={"gte": 1}, generate=True)
    assert [m.title for m in rules(WGET, loud).match_event(ev)] == ["base wget"]
    default = corr("event_count", ["wget"], condition={"gte": 1})
    assert rules(WGET, default).match_event(ev) == []


def test_a_correlation_dropped_by_the_rule_cap_silences_nothing():
    ev = {"protocol": "ssh", "event": "command", "command": "wget a", "src_ip": A,
          "time": "2026-11-01T12:00:00+00:00"}
    c = corr("temporal", ["wget", "curl"])          # generate false by default
    limits = Limits(max_rules=1)                     # curl, the second rule, is cut
    r = rules(WGET, CURL, c, limits=limits)
    assert r.correlation_count == 0
    assert [m.title for m in r.match_event(ev)] == ["base wget"]


# ---- temporal conditions -----------------------------------------------------------------

def test_temporal_counts_the_distinct_rules_against_its_condition():
    ev = {"protocol": "ssh", "event": "command", "src_ip": A,
          "time": "2026-11-01T12:00:00+00:00"}
    three = base("id", "id")
    some = corr("temporal", ["wget", "curl", "id"], condition={"gte": 2}, name="some")
    every = corr("temporal", ["wget", "curl", "id"], name="every")
    r = rules(WGET, CURL, three, some, every)
    state = sigmamatch.CorrelationState(r.limits, r.active_correlations())
    assert r.match({**ev, "command": "wget a"}, state) == []
    met = r.match({**ev, "command": "curl b"}, state)
    assert [m.title for m in met] == ["correlation some"]
    met = r.match({**ev, "command": "id"}, state)
    assert [m.title for m in met] == ["correlation every"]


def test_temporal_ordered_is_evaluated_only_with_its_default_condition():
    src = sigmamatch.compile_rules("test", [
        WGET, CURL,
        corr("temporal_ordered", ["wget", "curl"], name="default"),
        corr("temporal_ordered", ["wget", "curl"], condition={"gte": 2}, name="spelled"),
        corr("temporal_ordered", ["wget", "curl"], condition={"gte": 1}, name="fewer"),
        corr("temporal", ["wget", "curl"], condition={"lt": 2}, name="lt")])
    assert sorted(c.meta.title for c in src.correlations) == [
        "correlation default", "correlation spelled"]
    assert src.left_out == {sigmamatch.CORRELATION: 2}


# ---- what is loaded ----------------------------------------------------------------------

def test_forms_not_evaluated_are_left_out_and_counted():
    forms = [
        corr("event_count", ["wget"], condition={"lt": 3}, name="lt"),
        corr("event_count", ["wget"], condition={"lte": 3}, name="lte"),
        corr("event_count", ["wget"], condition={"neq": 3}, name="neq"),
        corr("value_sum", ["wget"], condition={"gte": 3, "field": "CommandLine"},
             name="sum"),
        corr("event_count", ["corr"], condition={"gte": 3}, name="of-a-correlation"),
    ]
    src = sigmamatch.compile_rules("test", [WGET, corr("event_count", ["wget"], condition={
        "gte": 2}), *forms])
    assert len(src.correlations) == 1
    assert src.left_out[sigmamatch.CORRELATION] + src.left_out[sigmamatch.INVALID_RULE] == 5
    assert src.left_out[sigmamatch.CORRELATION] >= 4


def test_a_correlation_over_a_bound_is_left_out():
    limits = Limits(correlation_max_events=5, correlation_max_timespan=600)
    src = sigmamatch.compile_rules("test", [
        WGET, corr("event_count", ["wget"], condition={"gte": 6}, name="many"),
        corr("event_count", ["wget"], condition={"gte": 2}, span="1h", name="long")], limits)
    assert src.left_out == {sigmamatch.OVER_BOUND: 2} and not src.correlations


def test_a_correlation_on_a_field_the_sensor_does_not_write_is_not_applicable():
    src = sigmamatch.compile_rules("test", [
        WGET, corr("event_count", ["wget"], condition={"gte": 2}, group=["ParentImage"])])
    assert src.not_applicable == 1 and not src.correlations


def test_group_by_goes_through_the_referenced_rules_field_map():
    lin = {**base("lin", "wget"), "logsource": {"category": "process_creation",
                                                 "product": "linux"},
           "detection": {"sel": {"CommandLine|contains": "wget"}, "condition": "sel"}}
    c = corr("value_count", ["lin"], condition={"gte": 2, "field": "CommandLine"})
    (loaded,) = sigmamatch.compile_rules("test", [lin, c]).correlations
    assert loaded.fieldref == "command"


def test_status_counts_correlation_rules():
    r = rules(WGET, corr("event_count", ["wget"], condition={"gte": 2}))
    assert r.correlation_count == 1 and r.source_status()[0]["correlations"] == 1


# ---- bounds ------------------------------------------------------------------------------

def test_the_address_bound_evicts_the_address_seen_longest_ago(stage):
    log, state = stage
    limits = Limits(correlation_max_sources=1)
    c = corr("event_count", ["wget"], condition={"gte": 2})
    write_log(log, [line(0, "wget a", ip=A), line(1, "wget b", ip=B), line(2, "wget c", ip=A)])
    out = run(settings(limits), state, log, rules=rules(WGET, c, limits=limits), now=NOW)
    assert out["correlation_matches"] == 0
    assert out["correlation_state"]["sources_evicted"] == 2
    assert list(json.loads(correlation_path(state).read_text())["sources"]) == [A]


def test_one_ipv6_64_cannot_evict_other_addresses(stage):
    log, state = stage
    limits = Limits(correlation_max_sources=2)
    c = corr("event_count", ["wget"], condition={"gte": 2})
    spray = [line(10 + i, "wget s", ip=f"2001:db8:0:1::{i + 1:x}", minutes=1 + i / 10)
             for i in range(20)]
    write_log(log, [line(0, "wget a", ip=A), *spray, line(40, "wget b", ip=A, minutes=5)])
    out = run(settings(limits), state, log, rules=rules(WGET, c, limits=limits), now=NOW)
    met = {r[1] for r in corr_rows(state)}
    # The /64 is one source for correlation state, so A keeps its entries and is met; the
    # match still records the full address.
    assert A in met and "2001:db8:0:1::2" in met
    assert out["correlation_state"]["sources_evicted"] == 0
    assert set(json.loads(correlation_path(state).read_text())["sources"]) == {
        A, "2001:db8:0:1::/64"}


def test_the_correlation_source_of_each_address_form():
    cs = sigmamatch.correlation_source
    assert cs("192.0.2.1") == "192.0.2.1"
    assert cs("::ffff:192.0.2.1") == "192.0.2.1"      # a dual-stack listener's IPv4 peer
    assert cs("2001:db8:0:1::5") == "2001:db8:0:1::/64"
    assert cs("2001:db8:0:1:ffff:ffff:ffff:ffff") == "2001:db8:0:1::/64"


def test_the_entry_bound_evicts_the_oldest_entries(stage):
    log, state = stage
    limits = Limits(correlation_max_events=3)
    c = corr("event_count", ["wget"], condition={"gte": 3})
    other = corr("event_count", ["curl"], condition={"gte": 3}, name="other")
    write_log(log, [line(0, "wget a"), line(1, "wget b"), line(2, "curl c"),
                    line(3, "curl d"), line(4, "wget e")])
    out = run(settings(limits), state, log, rules=rules(WGET, CURL, c, other, limits=limits),
              now=NOW)
    assert out["correlation_matches"] == 0 and out["correlation_state"]["events_evicted"] == 2
    saved = json.loads(correlation_path(state).read_text())["sources"][A]["e"]
    assert len(saved) == 3


# ---- the state file ----------------------------------------------------------------------

def test_dry_run_writes_no_state(stage):
    log, state = stage
    write_log(log, [line(i, f"wget {i}") for i in range(3)])
    out = run(settings(), state, log, dry_run=True, rules=rules(WGET, corr(
        "event_count", ["wget"], condition={"gte": 3})), now=NOW)
    assert out["correlation_matches"] == 1 and not correlation_path(state).exists()
    assert not store_path(state).exists()


def test_a_stop_after_the_state_is_saved_does_not_meet_it_again(stage, monkeypatch):
    log, state = stage
    c = corr("event_count", ["wget"], condition={"gte": 2})
    write_log(log, [line(0, "wget a")])
    run(settings(), state, log, rules=rules(WGET, c), now=NOW)
    append(log, [line(1, "wget b"), line(2, "wget c")])

    def stop(self):
        raise KeyboardInterrupt

    monkeypatch.setattr(Cursor, "save", stop)
    with pytest.raises(KeyboardInterrupt):
        run(settings(), state, log, rules=rules(WGET, c), now=NOW)
    monkeypatch.undo()
    out = run(settings(), state, log, rules=rules(WGET, c), now=NOW)
    assert out["correlation_matches"] == 0 and out["correlation_state"]["repeated"] == 2
    assert len(corr_rows(state)) == 1


def test_a_stop_before_the_state_is_saved_leaves_one_row(stage, monkeypatch):
    log, state = stage
    c = corr("event_count", ["wget"], condition={"gte": 2})
    write_log(log, [line(0, "wget a")])
    run(settings(), state, log, rules=rules(WGET, c), now=NOW)
    append(log, [line(1, "wget b"), line(2, "wget c")])

    def stop(path, st):
        raise KeyboardInterrupt

    monkeypatch.setattr(rulematch, "save_correlation_state", stop)
    with pytest.raises(KeyboardInterrupt):
        run(settings(), state, log, rules=rules(WGET, c), now=NOW)
    monkeypatch.undo()
    out = run(settings(), state, log, rules=rules(WGET, c), now=NOW)
    assert out["correlation_matches"] == 1 and out["stored"] == 0
    assert corr_rows(state) == [(c["id"], A, "conn1")]


def test_the_state_file_is_private_and_holds_digests_only(stage):
    log, state = stage
    c = corr("value_count", ["wget"], condition={"gte": 5, "field": "command"},
             group=["session"])
    write_log(log, [line(0, "wget http://198.51.100.9/secret-path")])
    run(settings(), state, log, rules=rules(WGET, c), now=NOW)
    path = correlation_path(state)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    text = path.read_text()
    assert "198.51.100.9" not in text and "secret-path" not in text and "conn0" not in text
    assert A in text


@pytest.mark.parametrize("content", [b"{not json", b"[]", b'{"version": 99, "sources": {}}',
                                     b'{"version": 1, "sources": {"x": {}}}',
                                     b'{"version": 1, "sources": {"192.0.2.10": {"e": [[1]]}}}'])
def test_a_malformed_state_file_starts_empty_and_says_so(stage, content):
    log, state = stage
    correlation_path(state).write_bytes(content)
    write_log(log, [line(0, "wget a")])
    out = run(settings(), state, log, rules=rules(WGET, corr(
        "event_count", ["wget"], condition={"gte": 2})), now=NOW)
    assert "starting empty" in out["correlation_note"] and "error" not in out
    assert json.loads(correlation_path(state).read_text())["version"] == 1


def test_the_state_is_trimmed_to_fit_the_read_cap(stage, tmp_path, monkeypatch):
    log, state = stage
    write_log(log, [line(i, f"wget {i}", ip=f"192.0.2.{i + 1}") for i in range(20)])
    c = corr("event_count", ["wget"], condition={"gte": 2})
    run(settings(), state, log, rules=rules(WGET, c), now=NOW)
    full = len(correlation_path(state).read_bytes())
    monkeypatch.setattr(rulematch, "MAX_CORRELATION_FILE", full // 2)
    small = tmp_path / "small"
    small.mkdir()
    out = run(settings(), small, log, rules=rules(WGET, c), now=NOW)
    assert out["correlation_state"]["sources_trimmed"] > 0
    assert len(correlation_path(small).read_bytes()) <= full // 2
    saved = json.loads(correlation_path(small).read_text())
    assert "192.0.2.20" in saved["sources"] and "192.0.2.1" not in saved["sources"]
    # The trimmed file reads back.
    append(log, [line(30, "wget x", ip="192.0.2.99")])
    out = run(settings(), small, log, rules=rules(WGET, c), now=NOW)
    assert "correlation_note" not in out


def test_an_oversized_state_file_starts_empty(stage, monkeypatch):
    log, state = stage
    monkeypatch.setattr(rulematch, "MAX_CORRELATION_FILE", 16)
    correlation_path(state).write_text('{"version": 1, "sources": {}}')
    write_log(log, [line(0, "wget a")])
    out = run(settings(), state, log, rules=rules(WGET, corr(
        "event_count", ["wget"], condition={"gte": 2})), now=NOW)
    assert "too large" in out["correlation_note"]


def test_a_linked_state_file_is_refused(stage, tmp_path):
    log, state = stage
    target = tmp_path / "elsewhere.json"
    target.write_text('{"version": 1, "sources": {}}')
    correlation_path(state).symlink_to(target)
    write_log(log, [line(0, "wget a")])
    out = run(settings(), state, log, rules=rules(WGET, corr(
        "event_count", ["wget"], condition={"gte": 2})), now=NOW)
    assert "is a link" in out["correlation_note"]
    assert out["error"].startswith("correlation state not written")
    assert target.read_text() == '{"version": 1, "sources": {}}'
    assert Cursor(state / rulematch.CURSOR_FILE).offset == 0


def test_a_changed_or_removed_correlation_starts_with_no_state(stage):
    log, state = stage
    c = corr("event_count", ["wget"], condition={"gte": 2})
    write_log(log, [line(0, "wget a")])
    run(settings(), state, log, rules=rules(WGET, c), now=NOW)
    changed = corr("event_count", ["wget"], condition={"gte": 2}, span="20m")
    append(log, [line(1, "wget b")])
    out = run(settings(), state, log, rules=rules(WGET, changed), now=NOW)
    assert out["correlation_matches"] == 0
    append(log, [line(2, "wget c")])
    out = run(settings(), state, log, rules=rules(WGET), now=NOW)
    assert "correlation_state" not in out
    # Not loaded: the state file is left as it was, and read back without the old entries.
    out = run(settings(), state, log, rules=rules(WGET, c), now=NOW)
    saved = json.loads(correlation_path(state).read_text())
    assert all(e[0] == rules(WGET, c).correlations["test"][0].key
               for s in saved["sources"].values() for e in s["e"])


def test_settings_read_the_correlation_bounds():
    import configparser

    cfg = configparser.ConfigParser()
    cfg.read_string("[rules]\ncorrelation_max_sources = 50\ncorrelation_max_events = 20\n"
                    "correlation_max_timespan = 3600\n")
    s = RulesSettings.from_config(cfg, "/nonexistent/state", "/nonexistent/det")
    assert (s.limits.correlation_max_sources, s.limits.correlation_max_events,
            s.limits.correlation_max_timespan) == (50, 20, 3600)
    cfg = configparser.ConfigParser()
    cfg.read_string("[rules]\ncorrelation_max_events = 1\n")
    with pytest.raises(rulematch.ConfigError):
        RulesSettings.from_config(cfg, "/nonexistent/state", "/nonexistent/det")
