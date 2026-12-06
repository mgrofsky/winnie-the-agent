"""The rule match stage (agents/rulematch.py): the cursor over the event log, the bounded
store, and what a match keeps. Synthetic rules and events, documentation addresses only."""

from __future__ import annotations

import datetime
import json
import os
import sqlite3
import uuid

import pytest
from agent_fakes import T0, ssh_session, trap_event, write_log

from agents import rulematch, sigmamatch
from agents.rulematch import MatchReader, MatchStore, RulesSettings, run, store_path
from agents.sessions import Cursor

UTC = datetime.timezone.utc
NOW = T0 + datetime.timedelta(hours=1)
WGET_ID = str(uuid.uuid5(uuid.NAMESPACE_URL, "winnie-test-wget"))


def _rules(*extra) -> sigmamatch.SigmaRules:
    wget = {"title": "Download with wget", "id": WGET_ID, "author": "Example Author",
            "level": "high", "tags": ["attack.t1105"], "logsource": {"product": "winnie"},
            "detection": {"sel": {"command|contains": "wget"}, "condition": "sel"}}
    return sigmamatch.SigmaRules([sigmamatch.compile_rules("test", [wget, *extra])])


def _settings(**kw) -> RulesSettings:
    return RulesSettings(enabled=True, **kw)


def _line(i: int, cmd: str, ip: str = "192.0.2.10", minutes: float | None = None) -> dict:
    return trap_event("telnet", "command", ip, f"conn{i}", minutes=i if minutes is None else minutes,
                      data={"input": cmd})


def _append(path, records) -> None:
    with open(path, "a", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")


def _rows(state_dir) -> list[tuple]:
    con = sqlite3.connect(store_path(state_dir))
    try:
        return con.execute("SELECT session, rule_id, src_ip, kind FROM matches "
                           "ORDER BY ts, session").fetchall()
    finally:
        con.close()


@pytest.fixture
def stage(tmp_path):
    log = tmp_path / "events.log"
    state = tmp_path / "state"
    state.mkdir()
    return log, state


def test_off_by_default_and_from_config():
    import configparser

    assert RulesSettings().enabled is False
    cfg = configparser.ConfigParser()
    cfg.read_string("[rules]\nenabled = true\nmax_lines_per_run = 500\nevent_time_ms = 20\n"
                    "[agents]\nrecord_retention_days = 30\n")
    s = RulesSettings.from_config(cfg, "/nonexistent/state", "/nonexistent/det")
    assert s.enabled and s.max_lines_per_run == 500 and s.limits.event_time_ms == 20
    assert s.retention_days == 30
    for bad in ("max_lines_per_run = 0", "event_time_ms = x", "enabled = maybe"):
        cfg = configparser.ConfigParser()
        cfg.read_string("[rules]\n" + bad + "\n")
        with pytest.raises(rulematch.ConfigError):
            RulesSettings.from_config(cfg, "/nonexistent/state", "/nonexistent/det")
    assert run(RulesSettings(), "/nonexistent", "/nonexistent.log") == {"status": "disabled"}


def test_only_new_lines_are_matched(stage):
    log, state = stage
    write_log(log, [_line(0, "wget http://198.51.100.9/a"), _line(1, "uname -a"),
                    _line(2, "wget http://198.51.100.9/b")])
    out = run(_settings(), state, log, rules=_rules(), now=NOW)
    assert (out["lines"], out["events"], out["matches"], out["stored"]) == (3, 3, 2, 2)
    assert out["lag_bytes"] == 0 and out["more_pending"] is False
    _append(log, [_line(3, "id"), _line(4, "cd /tmp; wget http://198.51.100.9/c")])
    out = run(_settings(), state, log, rules=_rules(), now=NOW)
    assert (out["lines"], out["matches"], out["stored"]) == (2, 1, 1)
    assert [r[0] for r in _rows(state)] == ["conn0", "conn2", "conn4"]
    assert run(_settings(), state, log, rules=_rules(), now=NOW)["lines"] == 0


def test_a_rotated_or_truncated_log_is_read_from_the_start(stage):
    log, state = stage
    write_log(log, [_line(i, f"wget x{i}") for i in range(4)])
    run(_settings(), state, log, rules=_rules(), now=NOW)
    # Rotated: a new file at the path.
    os.replace(log, log.with_suffix(".1"))
    write_log(log, [_line(10, "wget rotated")])
    out = run(_settings(), state, log, rules=_rules(), now=NOW)
    assert out["start_offset"] == 0 and out["stored"] == 1
    # Truncated in place and rewritten shorter.
    with open(log, "w", encoding="utf-8") as f:
        f.write(json.dumps(_line(11, "wget short")) + "\n")
    out = run(_settings(), state, log, rules=_rules(), now=NOW)
    assert out["start_offset"] == 0 and out["stored"] == 1
    assert len(_rows(state)) == 6


def test_a_crash_between_matching_and_saving_the_cursor_stores_nothing_twice(stage, monkeypatch):
    log, state = stage
    write_log(log, [_line(0, "wget a"), _line(1, "wget b")])

    def crash(self):
        raise KeyboardInterrupt("killed after the store write")

    monkeypatch.setattr(Cursor, "save", crash)
    with pytest.raises(KeyboardInterrupt):
        run(_settings(), state, log, rules=_rules(), now=NOW)
    assert len(_rows(state)) == 2
    monkeypatch.undo()
    out = run(_settings(), state, log, rules=_rules(), now=NOW)
    assert out["lines"] == 2 and out["matches"] == 2 and out["stored"] == 0
    assert len(_rows(state)) == 2


def test_a_store_failure_leaves_the_cursor_where_it_was(stage):
    log, state = stage
    write_log(log, [_line(0, "wget a")])
    store_path(state).mkdir()          # not a database file
    out = run(_settings(), state, log, rules=_rules(), now=NOW)
    assert out["error"].startswith("rule match store not written (")
    assert not (state / rulematch.CURSOR_FILE).exists()
    store_path(state).rmdir()
    out = run(_settings(), state, log, rules=_rules(), now=NOW)
    assert out["lines"] == 1 and out["stored"] == 1


def test_a_linked_store_is_refused(stage, tmp_path):
    log, state = stage
    write_log(log, [_line(0, "wget a")])
    target = tmp_path / "elsewhere.sqlite"
    target.write_bytes(b"")
    store_path(state).symlink_to(target)
    out = run(_settings(), state, log, rules=_rules(), now=NOW)
    assert "error" in out and target.read_bytes() == b""


def test_work_per_call_is_bounded_and_the_lag_is_reported(stage):
    log, state = stage
    write_log(log, [_line(i, f"wget x{i}") for i in range(7)])
    out = run(_settings(max_lines_per_run=3), state, log, rules=_rules(), now=NOW)
    assert out["lines"] == 3 and out["more_pending"] and out["lag_bytes"] > 0
    out = run(_settings(max_lines_per_run=3), state, log, rules=_rules(), now=NOW)
    out = run(_settings(max_lines_per_run=3), state, log, rules=_rules(), now=NOW)
    assert out["lines"] == 1 and not out["more_pending"] and out["lag_bytes"] == 0
    assert len(_rows(state)) == 7
    # The byte bound: one line per call here, and a line longer than the bound still moves
    # the cursor.
    log2 = log.with_name("long.log")
    write_log(log2, [_line(0, "wget " + "A" * 100_000), _line(1, "wget b")])
    state2 = state / "two"
    out = run(_settings(max_bytes_per_run=65_536), state2, log2, rules=_rules(), now=NOW)
    assert out["lines"] == 1 and out["more_pending"]
    out = run(_settings(max_bytes_per_run=65_536), state2, log2, rules=_rules(), now=NOW)
    assert out["lines"] == 1 and not out["more_pending"]


def test_matching_the_same_lines_again_stores_nothing_new(stage):
    log, state = stage
    write_log(log, [_line(0, "wget a"), _line(1, "wget b")])
    assert run(_settings(), state, log, rules=_rules(), now=NOW)["stored"] == 2
    (state / rulematch.CURSOR_FILE).unlink()
    out = run(_settings(), state, log, rules=_rules(), now=NOW)
    assert out["matches"] == 2 and out["stored"] == 0
    # Two rules matching one line: one row each.
    other = {"title": "Any download", "id": str(uuid.uuid4()), "logsource": {"product": "winnie"},
             "detection": {"keywords": ["wget"], "condition": "keywords"}}
    (state / rulematch.CURSOR_FILE).unlink()
    out = run(_settings(), state, log, rules=_rules(other), now=NOW)
    assert out["matches"] == 4 and out["stored"] == 2


def test_the_store_is_bounded_and_expires_with_record_retention(stage):
    log, state = stage
    write_log(log, [_line(i, f"wget x{i}", minutes=i * 60 * 24) for i in range(10)])
    # Ten days of events; a five-day retention keeps the last five (by event time).
    now = T0 + datetime.timedelta(days=10)
    out = run(_settings(retention_days=5), state, log, rules=_rules(), now=now)
    assert out["stored"] == 10 and out["pruned"] == 5
    assert [r[0] for r in _rows(state)] == [f"conn{i}" for i in range(5, 10)]
    # The row cap removes the oldest.
    store = MatchStore(store_path(state), max_rows=2)
    assert store.prune(float("-inf")) == 3
    assert [r[0] for r in _rows(state)] == ["conn8", "conn9"]
    # A retention of 0 keeps records, and so their matches.
    state2 = state / "keep"
    run(_settings(retention_days=0), state2, log, rules=_rules(), now=now)
    assert len(_rows(state2)) == 10
    assert oct(os.stat(store_path(state)).st_mode & 0o777) == "0o600"


def test_dry_run_stores_nothing_and_keeps_the_cursor(stage):
    log, state = stage
    write_log(log, [_line(0, "wget a")])
    out = run(_settings(), state, log, rules=_rules(), dry_run=True, now=NOW)
    assert out["matches"] == 1 and out["dry_run"]
    assert not store_path(state).exists() and not (state / rulematch.CURSOR_FILE).exists()


def test_malformed_lines_are_counted_and_passed(stage):
    log, state = stage
    write_log(log, [_line(0, "wget a")], extra_lines=["not json", "[1, 2]", "{\"a\": 1}"])
    out = run(_settings(), state, log, rules=_rules(), now=NOW)
    assert out["lines"] == 4 and out["stored"] == 1 and out["malformed"] >= 1


def test_ssh_sessions_are_matched_through_the_normalized_command(stage):
    log, state = stage
    write_log(log, ssh_session("sess-1", "192.0.2.20", ["uname -a", "wget http://198.51.100.9/m"]))
    run(_settings(), state, log, rules=_rules(), now=NOW)
    assert _rows(state) == [("sess-1", WGET_ID, "192.0.2.20", "event")]


def test_the_reader_finds_matches_by_session_and_by_source_and_window(stage):
    log, state = stage
    write_log(log, [_line(0, "wget a", ip="192.0.2.10"), _line(1, "wget b", ip="192.0.2.11"),
                    _line(2, "wget c", ip="2001:db8::1"), _line(3, "wget d", ip="2001:db8::2"),
                    _line(4, "wget e", ip="2001:db8:0:1::5"),           # the next /64
                    # Written compressed differently from its /64 (2001:0:0:1::/64).
                    _line(5, "wget f", ip="2001:0:0:1:2:3:4:5"),
                    _line(90, "wget late", ip="192.0.2.10")])
    run(_settings(), state, log, rules=_rules(), now=NOW)
    reader = MatchReader(store_path(state))
    (m,) = reader.for_item(["conn1"])
    assert m["src_ip"] == "192.0.2.11" and m["title"] == "Download with wget"
    assert m["author"] == "Example Author" and m["techniques"] == ["T1105"]
    window = dict(protocol="telnet", start=T0, end=T0 + datetime.timedelta(minutes=30))
    assert [x["session"] for x in reader.for_item([], src_ip="192.0.2.10", **window)] == ["conn0"]
    assert [x["session"] for x in reader.for_item(["conn0"], src_ip="192.0.2.10", **window)] \
        == ["conn0"]
    # A campaign's IPv6 /64.
    assert [x["session"] for x in reader.for_item([], src_ip="2001:db8::/64", **window)] == [
        "conn2", "conn3"]
    assert [x["session"] for x in reader.for_item([], src_ip="2001:0:0:1::/64", **window)] == [
        "conn5"]
    assert reader.for_item([], src_ip="192.0.2.10", protocol="ssh", start=T0,
                           end=T0 + datetime.timedelta(minutes=30)) == []
    # A missing store answers with nothing.
    assert MatchReader(state / "none.sqlite").for_item(["conn0"]) == []


def test_a_tampered_row_is_not_returned(stage):
    log, state = stage
    write_log(log, [_line(0, "wget a")])
    run(_settings(), state, log, rules=_rules(), now=NOW)
    con = sqlite3.connect(store_path(state))
    con.execute("UPDATE matches SET title = ?", ("bad\x1b[2Jtitle",))
    con.commit()
    con.close()
    assert MatchReader(store_path(state)).for_item(["conn0"]) == []


def test_status_reports_sources_and_lag(stage):
    log, state = stage
    write_log(log, [_line(i, f"wget x{i}") for i in range(3)])
    rules = _rules()
    rules.status = [{"source_id": "test", "stale": False, "fetched_at": "2026-11-01T00:00:00Z",
                     "last_error": False}]
    out = rulematch.status(_settings(), state, log, rules=rules, now=NOW)
    assert out["lag_bytes"] > 0 and out["rules"] == 1
    run(_settings(), state, log, rules=rules, now=NOW)
    out = rulematch.status(_settings(), state, log, rules=rules, now=NOW)
    assert out["lag_bytes"] == 0
    (src,) = out["sources"]
    assert src["rules"] == 1 and src["matches_last_day"] == 3
    text = rulematch.status_text(out)
    assert "test: 1 loaded, 0 correlation rules, 0 not applicable, 0 left out, 3 matches in the last day" in text
