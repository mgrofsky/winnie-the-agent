"""Suricata alerts (agents/suricata.py): the EVE reader inside the rule match stage. Alerts are
kept for the right source and attached to its record; hostile, malformed and out-of-range
lines are counted and skipped; rotation, truncation and the bounds per call; repeats
collapsed; an alert with no sensor activity; playbooks through the match loop and run-all;
status. Synthetic EVE lines and documentation addresses only; time is injected."""

from __future__ import annotations

import configparser
import datetime
import json
import os
from pathlib import Path

import pytest
from agent_fakes import T0, trap_event, write_log

from agents import matchloop, rulematch, sigmamatch, suricata
from agents import source_state as ss
from agents.rulematch import MatchReader, RulesSettings
from agents.suricata import SuricataSettings
from agents.triage import load_records, run_triage

pytestmark = pytest.mark.usefixtures("public_test_net")

UTC = datetime.timezone.utc
NOW = T0 + datetime.timedelta(hours=1)
LATER = T0 + datetime.timedelta(days=1)
IP = "198.51.100.34"               # the attacker (TEST-NET-2, public for these tests)
OTHER = "198.51.100.77"
SENSOR = "192.0.2.10"              # the sensor's own address (TEST-NET-1)
OUTSIDE = "203.0.113.5"            # neither (TEST-NET-3)
EMPTY = sigmamatch.SigmaRules([])


def eve(sid=2_000_001, src=IP, dest=SENSOR, minutes=0.0, proto="TCP", severity=2,
        signature="ET SCAN Example probe", gid=1, rev=3, metadata=None, **extra) -> dict:
    """One EVE alert line as Suricata writes it (timestamp offset without a colon)."""
    when = T0 + datetime.timedelta(minutes=minutes)
    alert = {"action": "allowed", "gid": gid, "signature_id": sid, "rev": rev,
             "signature": signature, "category": "Attempted Information Leak",
             "severity": severity,
             "metadata": metadata if metadata is not None else
             {"mitre_technique_id": ["T1046"], "signature_severity": ["Major"]}}
    rec = {"timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.%f") + "+0000",
           "flow_id": 1234567890123, "in_iface": "eth0", "event_type": "alert",
           "src_ip": src, "src_port": 40000, "dest_ip": dest, "dest_port": 6379,
           "proto": proto, "app_proto": "redis", "direction": "to_server", "alert": alert}
    rec.update(extra)
    return rec


def _write(path: Path, *lines, mode="a") -> None:
    with open(path, mode, encoding="utf-8") as f:
        for line in lines:
            f.write((line if isinstance(line, str) else json.dumps(line)) + "\n")


def _redis(ip=IP, task="r1", minutes=0.0) -> dict:
    return trap_event("redis", "command", ip, task, minutes=minutes,
                      data={"input": "CONFIG SET dir /root/.ssh"})


class Env:
    def __init__(self, tmp_path: Path, **settings) -> None:
        self.root = tmp_path
        tmp_path.mkdir(parents=True, exist_ok=True)
        self.log = tmp_path / "events.log"
        self.log.touch()
        self.eve = tmp_path / "eve.json"
        self.eve.touch()
        self.state = tmp_path / "state"
        self.reports = tmp_path / "reports"
        settings.setdefault("sensor_networks", (suricata.ipaddress.ip_network(SENSOR),))
        self.alerts = SuricataSettings(enabled=True, eve_file=self.eve, **settings)
        self.settings = RulesSettings(enabled=True, suricata=self.alerts)

    def run(self, now=NOW, **kw) -> dict:
        return rulematch.run(self.settings, self.state, self.log, rules=EMPTY, now=now, **kw)

    def rows(self) -> list[dict]:
        return [r for r in MatchReader(rulematch.store_path(self.state)).after_seq(0, 1000)]

    def records(self, now=LATER):
        reader = MatchReader(rulematch.store_path(self.state), alert_slack_s=self.alerts.slack_s)
        run_triage(self.log, self.reports, None, now=now, state_dir=self.state,
                   rule_matches=reader)
        return load_records(self.reports)


@pytest.fixture
def env(tmp_path) -> Env:
    return Env(tmp_path)


# ---- one line ------------------------------------------------------------------------------

def test_an_alert_line_is_read_field_by_field():
    s = SuricataSettings(sensor_networks=(suricata.ipaddress.ip_network(SENSOR),))
    raw = json.dumps(eve(metadata={"mitre_technique_id": ["t1190", "T1059.004", "x"],
                                   "mitre_tactic_id": ["TA0001"]})).encode()
    alert, why = suricata.parse_alert(raw, s)
    assert why == "" and alert is not None
    assert (alert.rule_id, alert.title, alert.level) == ("1:2000001", "ET SCAN Example probe",
                                                         "medium")
    assert alert.techniques == ("T1190", "T1059.004")
    assert alert.time == "2026-11-01T12:00:00.000000+00:00" and alert.proto == "tcp"
    assert suricata.attacker(alert, s.sensor_networks) == (IP, "")


def test_a_line_of_another_event_type_is_ignored():
    s = SuricataSettings()
    for rec in ({"event_type": "flow", "src_ip": IP, "dest_ip": SENSOR},
                {"event_type": "dns", "dns": {"rrname": "alert.example"}},
                {"event_type": "stats"}):
        assert suricata.parse_alert(json.dumps(rec).encode(), s) == (None, suricata.OTHER_EVENT)


@pytest.mark.parametrize("raw, why", [
    (b'{"event_type": "alert", "alert": ', suricata.MALFORMED),
    (b'["alert"]', suricata.MALFORMED),
    (b'{"event_type": "alert", "x": "\xff\xfe"}', suricata.MALFORMED),
    (b'{"event_type": "alert", "alert": "not a table"}', suricata.INVALID),
    (b'{"event_type": "alert", "n": ' + b'[' * 40 + b']' * 40 + b'}', suricata.TOO_DEEP),
    # The decoder's own recursion limit, or the depth check, whichever comes first.
    (b'{"event_type": "alert", "n": ' + b'[' * 5000 + b']' * 5000 + b'}',
     (suricata.TOO_DEEP, suricata.MALFORMED)),
])
def test_malformed_and_deep_lines_are_counted(raw, why):
    alert, found = suricata.parse_alert(raw, SuricataSettings())
    assert alert is None and found in (why if isinstance(why, tuple) else (why,))


@pytest.mark.parametrize("change", [
    {"signature_id": 0}, {"signature_id": -1}, {"signature_id": 2 ** 32},
    {"signature_id": "2000001"}, {"signature_id": True}, {"signature_id": 1.5},
    {"gid": 0}, {"gid": 2 ** 32}, {"rev": -1}, {"signature": 7}, {"category": ["x"]},
])
def test_ids_out_of_range_leave_the_line_out(change):
    rec = eve()
    rec["alert"].update(change)
    assert suricata.parse_alert(json.dumps(rec).encode(), SuricataSettings()) == \
        (None, suricata.INVALID)


@pytest.mark.parametrize("change", [
    {"timestamp": "yesterday"}, {"src_ip": "999.1.1.1"}, {"dest_ip": ""}, {"src_port": 70000},
    {"dest_port": "80"}, {"flow_id": -5}, {"src_ip": None},
])
def test_other_fields_out_of_range_leave_the_line_out(change):
    rec = {**eve(), **change}
    assert suricata.parse_alert(json.dumps(rec).encode(), SuricataSettings()) == \
        (None, suricata.INVALID)


@pytest.mark.parametrize("severity, level", [(1, "high"), (2, "medium"), (3, "low"),
                                             (4, "informational"), (0, ""), (5, ""),
                                             (255, ""), ("1", ""), (None, ""), (True, "")])
def test_the_level_comes_from_severity_one_to_four_only(severity, level):
    alert, _ = suricata.parse_alert(json.dumps(eve(severity=severity)).encode(),
                                    SuricataSettings())
    assert alert.level == level


def test_control_characters_and_long_signatures_are_cleaned():
    sig = "ET \x1b[31mEXPLOIT\x1b[0m‮ probe\n\t" + "A" * 1000
    alert, _ = suricata.parse_alert(json.dumps(eve(signature=sig)).encode(),
                                    SuricataSettings())
    assert alert.title.isprintable() and len(alert.title) <= sigmamatch.TITLE_MAX
    assert alert.title.startswith("ET [31mEXPLOIT [0m probe AAA")
    assert "\x1b" not in alert.title and "‮" not in alert.title
    nameless = eve()
    del nameless["alert"]["signature"]
    alert, _ = suricata.parse_alert(json.dumps(nameless).encode(), SuricataSettings())
    assert alert.title == "Suricata signature 1:2000001"


def test_technique_ids_come_only_from_the_known_key_and_are_bounded():
    meta = {"mitre_technique_id": [f"T{1000 + i}" for i in range(40)] + ["T1046" * 4],
            "other": ["T1190"], "mitre_tactic_id": ["T1059"]}
    alert, _ = suricata.parse_alert(json.dumps(eve(metadata=meta)).encode(), SuricataSettings())
    assert len(alert.techniques) == sigmamatch.TECHNIQUES_MAX
    assert "T1190" not in alert.techniques and "T1059" not in alert.techniques
    for bad in ("not a table", ["T1046"], {"mitre_technique_id": {"a": 1}}):
        alert, _ = suricata.parse_alert(json.dumps(eve(metadata=bad)).encode(),
                                        SuricataSettings())
        assert alert.techniques == ()


def test_eve_and_iso_times():
    p = suricata.parse_time
    assert p("2026-11-01T12:00:00.123456+0000").isoformat() == "2026-11-01T12:00:00.123456+00:00"
    assert p("2026-11-01T14:00:00.5+0200").isoformat() == "2026-11-01T12:00:00.500000+00:00"
    assert p("2026-11-01T12:00:00Z") == datetime.datetime(2026, 11, 1, 12, tzinfo=UTC)
    for bad in ("2026-13-01T12:00:00+0000", "x", 12, "2026-11-01T12:00:00" + "0" * 40):
        assert p(bad) is None


# ---- direction -----------------------------------------------------------------------------

def _alert(src, dest):
    alert, _ = suricata.parse_alert(json.dumps(eve(src=src, dest=dest)).encode(),
                                    SuricataSettings())
    return alert


def test_the_alert_belongs_to_the_address_that_is_not_the_sensors():
    nets = (suricata.ipaddress.ip_network("192.0.2.0/28"),
            suricata.ipaddress.ip_network("2001:db8::10"))
    assert suricata.attacker(_alert(IP, SENSOR), nets) == (IP, "")
    assert suricata.attacker(_alert(SENSOR, IP), nets) == (IP, "")         # the reply
    assert suricata.attacker(_alert("2001:db8:5::1", "2001:db8::10"), nets) == \
        ("2001:db8:5::1", "")
    assert suricata.attacker(_alert("::ffff:198.51.100.34", SENSOR), nets) == (IP, "")
    assert suricata.attacker(_alert(IP, OUTSIDE), nets) == ("", suricata.NOT_SENSOR)
    assert suricata.attacker(_alert(SENSOR, "192.0.2.11"), nets) == ("", suricata.BOTH_SENSOR)
    assert suricata.attacker(_alert(IP, SENSOR), ()) == ("", suricata.NO_SENSOR)


def test_settings_from_the_config():
    cfg = configparser.ConfigParser()
    cfg.read_string("[suricata]\nenabled = true\neve_file = /x/eve.json\n"
                    "sensor_addresses = 192.0.2.10, 2001:db8::/64\nslack_s = 30\n"
                    "[listeners]\nftp_pasv_address = 192.0.2.20\n")
    s = SuricataSettings.from_config(cfg)
    assert s.enabled and s.eve_file == Path("/x/eve.json") and s.slack_s == 30
    assert [str(n) for n in s.sensor_networks] == ["192.0.2.10/32", "2001:db8::/64",
                                                   "192.0.2.20/32"]
    assert not SuricataSettings.from_config(None).enabled
    for bad in ("sensor_addresses = not-an-address", "slack_s = -1", "enabled = maybe",
                "max_json_depth = 1000"):
        cfg = configparser.ConfigParser()
        cfg.read_string("[suricata]\n" + bad + "\n")
        with pytest.raises(suricata.ConfigError):
            SuricataSettings.from_config(cfg)
        with pytest.raises(rulematch.ConfigError):
            RulesSettings.from_config(cfg, "/nonexistent/s", "/nonexistent/d")


# ---- the stage -----------------------------------------------------------------------------

def test_an_alert_is_kept_and_attached_to_the_record_of_its_source(env):
    _write(env.log, _redis(minutes=0), _redis(minutes=1),
           _redis(ip=OTHER, task="r2", minutes=0))
    _write(env.eve, {"event_type": "flow", "src_ip": IP, "dest_ip": SENSOR},
           eve(minutes=0.5, severity=1))
    out = env.run()
    assert out["suricata"]["alerts"] == 1 and out["suricata"]["kept"] == 1
    (row,) = env.rows()
    assert (row["source_id"], row["format"], row["rule_id"], row["level"], row["kind"]) == (
        "suricata", "suricata", "1:2000001", "high", "event")
    assert (row["src_ip"], row["protocol"], row["session"]) == (IP, "redis", "r1")
    assert row["techniques"] == ["T1046"] and row["author"] == ""
    records = {r.src_ip: r for r in env.records()}
    (m,) = records[IP].rule_matches
    assert (m.format, m.source_id, m.rule_id, m.title, m.count) == (
        "suricata", "suricata", "1:2000001", "ET SCAN Example probe", 1)
    assert not records[OTHER].rule_matches


def test_an_alert_attaches_only_within_the_records_span_and_slack(env):
    _write(env.log, _redis(minutes=0), _redis(minutes=1))
    # 90 s after the last event: inside the 120 s slack. 10 min after: outside.
    _write(env.eve, eve(sid=1, minutes=2.5), eve(sid=2, minutes=11))
    out = env.run()
    assert out["suricata"]["waiting"] == 1               # no activity near minute 11
    env.run(now=NOW + datetime.timedelta(seconds=env.alerts.record_wait_s))
    assert len(env.rows()) == 2
    (record,) = env.records()
    assert [m.rule_id for m in record.rule_matches] == ["1:1"]


def test_an_ssh_session_and_an_ipv6_source(env):
    from agent_fakes import ssh_session

    v6 = "2001:db8:1::5"
    write_log(env.log, ssh_session("session-a", IP, ["uname -a"]))
    _write(env.log, trap_event("redis", "command", v6, "r6", minutes=0,
                               data={"input": "INFO"}))
    _write(env.eve, eve(minutes=0.1, dest_port=22, app_proto="ssh"),
           eve(sid=7, src="2001:db8:1::99", dest="2001:db8::10", minutes=0.2))
    env.alerts = SuricataSettings(enabled=True, eve_file=env.eve, sensor_networks=(
        suricata.ipaddress.ip_network(SENSOR), suricata.ipaddress.ip_network("2001:db8::10")))
    env.settings = RulesSettings(enabled=True, suricata=env.alerts)
    out = env.run()
    assert out["suricata"]["waiting"] == 0
    # The IPv6 alert is tied to the activity of its /64.
    assert {(r["rule_id"], r["protocol"]) for r in env.rows()} == {("1:2000001", "ssh"),
                                                                   ("1:7", "redis")}
    by_kind = {(r.kind, r.protocol): r for r in env.records()}
    session = by_kind[("session", "ssh")]
    assert [m.rule_id for m in session.rule_matches] == ["1:2000001"]
    # The alert's address is in the campaign's /64 (its own address differs).
    campaign = by_kind[("campaign", "redis")]
    assert [m.rule_id for m in campaign.rule_matches] == ["1:7"]


def test_alerts_from_other_directions_and_addresses_are_left_out(env):
    _write(env.log, _redis())
    _write(env.eve, eve(src=SENSOR, dest=IP, sid=5), eve(src=IP, dest=OUTSIDE, sid=6),
           eve(src=SENSOR, dest=SENSOR, sid=8))
    out = env.run()
    assert out["suricata"]["left_out"] == {suricata.BOTH_SENSOR: 1, suricata.NOT_SENSOR: 1}
    assert [r["rule_id"] for r in env.rows()] == ["1:5"]


def test_no_sensor_address_leaves_every_alert_out_and_status_says_so(tmp_path):
    env = Env(tmp_path, sensor_networks=())
    _write(env.log, _redis())
    _write(env.eve, eve())
    out = env.run()
    assert out["suricata"]["left_out"] == {suricata.NO_SENSOR: 1} and env.rows() == []
    st = rulematch.status(env.settings, env.state, env.log, rules=EMPTY, now=NOW,
                          yara_rules=_no_yara())
    assert "NO SENSOR ADDRESS" in rulematch.status_text(st)


def test_old_and_future_alerts_are_left_out(env):
    _write(env.log, _redis())
    _write(env.eve, eve(minutes=-60 * 30), eve(minutes=60 * 5))
    out = env.run()
    assert out["suricata"]["left_out"] == {suricata.TOO_OLD: 1, suricata.AHEAD: 1}


def test_hostile_lines_are_counted_and_skipped_and_the_rest_read(env):
    _write(env.log, _redis())
    huge = json.dumps(eve(signature="X" * 200_000))
    _write(env.eve, '{"event_type": "alert", not json', "{not json either", huge,
           json.dumps({"event_type": "alert", "alert": {}}), "", eve(sid=9))
    out = env.run()
    # A line without the word "alert" is passed over before it is parsed.
    assert out["suricata"]["left_out"] == {suricata.MALFORMED: 1, suricata.OTHER_EVENT: 1,
                                           suricata.TOO_LONG: 1, suricata.INVALID: 1}
    assert [r["rule_id"] for r in env.rows()] == ["1:9"]


def test_a_long_unfinished_last_line_neither_wedges_nor_loses_the_place(env):
    _write(env.log, _redis())
    _write(env.eve, eve(sid=1))
    env.run()
    with open(env.eve, "a", encoding="utf-8") as f:
        f.write('{"event_type": "alert", "x": "' + "A" * (2 * 1024 * 1024))     # no newline
    out = env.run()
    assert out["suricata"]["note"] == "file cannot be read" and "error" not in out
    with open(env.eve, "a", encoding="utf-8") as f:
        f.write('"}\n' + json.dumps(eve(sid=2)) + "\n")
    out = env.run()
    assert out["suricata"]["left_out"] == {suricata.TOO_LONG: 1}
    assert [r["rule_id"] for r in env.rows()] == ["1:1", "1:2"]


def test_a_symlink_or_directory_eve_file_is_not_read(env, tmp_path):
    env.eve.unlink()
    env.eve.mkdir()
    out = env.run()
    assert out["suricata"]["note"] == "file cannot be read" and "error" not in out


def test_rotation_and_truncation_are_read_again_from_the_start_and_count_once(env):
    _write(env.log, _redis(), _redis(minutes=30))
    _write(env.eve, eve(sid=1, minutes=0.1))
    env.run()
    # Rotated: a new file at the path.
    os.rename(env.eve, env.root / "eve.json.1")
    _write(env.eve, eve(sid=2, minutes=0.2), mode="w")
    env.run()
    assert sorted(r["rule_id"] for r in env.rows()) == ["1:1", "1:2"]
    # Truncated in place (copytruncate), then a new line: read from the start.
    with open(env.eve, "w", encoding="utf-8"):
        pass
    _write(env.eve, eve(sid=3, minutes=30.1))
    env.run()
    # Rewritten with the same lines it had: nothing counts twice.
    _write(env.eve, eve(sid=3, minutes=30.1), mode="w")
    env.run()
    rows = {r["rule_id"]: r for r in env.rows()}
    assert sorted(rows) == ["1:1", "1:2", "1:3"]
    assert all(r.get("count", 1) == 1 for r in rows.values())


def test_the_bounds_per_call(tmp_path):
    env = Env(tmp_path, max_lines_per_run=2)
    _write(env.log, _redis())
    _write(env.eve, *(eve(sid=i, minutes=i / 100) for i in range(1, 6)))
    seen = []
    for _ in range(3):
        out = env.run()
        seen.append(out["suricata"]["lines"])
    assert seen == [2, 2, 1] and len(env.rows()) == 5
    env = Env(tmp_path / "rows", max_rows_per_run=2)
    _write(env.log, _redis())
    _write(env.eve, *(eve(sid=i, minutes=i / 100) for i in range(1, 6)))
    out = env.run()
    assert out["suricata"]["more_pending"] and out["more_pending"] and len(env.rows()) == 2


def test_the_time_bound_per_call_uses_the_injected_clock(tmp_path):
    """Each line read moves the clock 4 s; a 10 s bound stops after the third line."""
    env = Env(tmp_path, max_run_seconds=10)
    _write(env.log, _redis())
    _write(env.eve, *(eve(sid=i, minutes=i / 100) for i in range(1, 7)))
    ticks = iter(range(0, 1000, 4))
    reader = suricata.Reader(env.alerts, env.state, NOW, clock=lambda: next(ticks))
    reader.observe({"protocol": "redis", "src_ip": IP, "session": "r1", "transport": "tcp",
                    "time": T0.isoformat()})
    reader.read()
    assert reader.run["time_bound"] and reader.more and reader.run["lines"] == 3
    reader.commit(rulematch.MatchStore(rulematch.store_path(env.state)), NOW.timestamp())
    assert len(env.rows()) == 3
    out = env.run()
    assert out["suricata"]["lines"] == 3 and len(env.rows()) == 6


def test_repeats_are_one_match_with_a_count_and_bounded_per_source(tmp_path):
    env = Env(tmp_path, max_signatures_per_source=2)
    _write(env.log, _redis(), _redis(minutes=5))
    _write(env.eve, *(eve(minutes=m / 10) for m in range(5)))
    env.run()
    _write(env.eve, eve(minutes=1), eve(minutes=2))
    env.run()
    (row,) = env.rows()
    assert row["count"] == 7 and row["seq"] == 1          # one match for the loop
    (record,) = env.records()
    (m,) = record.rule_matches
    assert m.count == 7
    # Another hour is another window: a new match.
    _write(env.log, _redis(minutes=70))
    _write(env.eve, eve(minutes=70))
    env.run(now=NOW + datetime.timedelta(hours=1))
    assert len(env.rows()) == 2
    # Three signatures from one source in one call: two kept, one left out by the bound.
    _write(env.eve, eve(sid=11, minutes=5), eve(sid=12, minutes=5), eve(sid=13, minutes=5))
    out = env.run(now=NOW + datetime.timedelta(hours=1))
    assert out["suricata"]["left_out"] == {suricata.OVER_SOURCE: 1}


def test_a_stop_before_the_cursor_is_saved_counts_nothing_twice(env, monkeypatch):
    _write(env.log, _redis())
    _write(env.eve, *(eve(minutes=m / 10) for m in range(3)))
    real = suricata.save_state

    def fail(*_a, **_k):
        raise OSError("disk full")

    monkeypatch.setattr(suricata, "save_state", fail)
    out = env.run()
    assert "error" in out["suricata"] and "error" not in out
    (row,) = env.rows()
    assert row["count"] == 3                               # stored before the stop
    monkeypatch.setattr(suricata, "save_state", real)
    out = env.run()
    (row,) = env.rows()
    assert row["count"] == 3 and out["suricata"]["lines"] == 3


def test_an_alert_waits_for_its_sources_activity_then_is_tied_to_it(env):
    _write(env.eve, eve(minutes=0.5))
    out = env.run()
    assert out["suricata"]["waiting"] == 1 and env.rows() == []
    _write(env.log, _redis(minutes=0.4))
    out = env.run(now=NOW + datetime.timedelta(seconds=30))
    assert out["suricata"]["waiting"] == 0
    (row,) = env.rows()
    assert (row["protocol"], row["session"]) == ("redis", "r1")


def test_with_show_titles_off_a_signature_is_never_written_even_while_waiting(tmp_path):
    env = Env(tmp_path, show_titles=False)
    _write(env.eve, eve(minutes=0.5, signature="ET SCAN Hidden example probe"))
    assert env.run()["suricata"]["waiting"] == 1
    held = [p for p in env.state.rglob("*") if p.is_file()]
    assert held and all(b"Hidden example" not in p.read_bytes() for p in held)
    _write(env.log, _redis(minutes=0.4))
    env.run(now=NOW + datetime.timedelta(seconds=30))
    (row,) = env.rows()
    assert (row["title"], row["author"], row["rule_id"]) == ("1:2000001", "", "1:2000001")
    assert all(b"Hidden example" not in p.read_bytes()
               for p in env.state.rglob("*") if p.is_file())


def test_an_alert_with_no_record_is_kept_by_source_address_only(env):
    _write(env.eve, eve(minutes=0.5))
    env.run()
    out = env.run(now=NOW + datetime.timedelta(seconds=env.alerts.record_wait_s + 1))
    assert out["suricata"]["stored_waited"] == 1
    (row,) = env.rows()
    assert (row["protocol"], row["session"], row["src_ip"]) == ("", "", IP)
    # A record of that source written later still shows it (any protocol, within the slack).
    _write(env.log, trap_event("http", "request", IP, "h1", minutes=1,
                               data={"method": "GET", "path": "/"}))
    (record,) = env.records()
    assert [m.rule_id for m in record.rule_matches] == ["1:2000001"]


def test_a_repeat_on_another_connection_is_a_match_of_its_own(env):
    _write(env.log, _redis(task="r1", minutes=0), _redis(task="r2", minutes=30))
    _write(env.eve, eve(minutes=0.1), eve(minutes=30.1))
    env.run()
    rows = env.rows()
    assert sorted((r["session"], r.get("count", 1)) for r in rows) == [("r1", 1), ("r2", 1)]
    reader = MatchReader(rulematch.store_path(env.state), alert_slack_s=env.alerts.slack_s)
    at = T0 + datetime.timedelta(minutes=30)
    assert [m["session"] for m in reader.alerts_for(IP, "redis", at, at)] == ["r2"]


def test_a_row_of_repeats_covers_the_span_of_its_alerts(env):
    # Kept by source address only: one row for the window, found by a record at either end.
    _write(env.eve, eve(proto="UDP", minutes=0.1), eve(proto="UDP", minutes=30))
    env.run()
    (row,) = env.rows()
    assert row["count"] == 2
    reader = MatchReader(rulematch.store_path(env.state), alert_slack_s=env.alerts.slack_s)
    for minutes, found in ((0, 1), (15, 1), (30, 1), (40, 0)):
        at = T0 + datetime.timedelta(minutes=minutes)
        assert len(reader.alerts_for(IP, "http", at, at)) == found, minutes


def test_waiting_alerts_keep_to_the_row_bound(tmp_path):
    env = Env(tmp_path, max_pending=2, max_rows_per_run=2)
    _write(env.eve, *(eve(sid=100 + i, minutes=0.1) for i in range(10)))
    out = env.run()
    assert out["suricata"]["rows"] == 2 and out["suricata"]["waiting"] == 2
    assert out["suricata"]["more_pending"] and len(env.rows()) == 2
    # Later calls take the rest, never more than the bound in one call.
    later = NOW + datetime.timedelta(seconds=env.alerts.record_wait_s + 1)
    for i in range(8):
        before = len(env.rows())
        env.run(now=later + datetime.timedelta(seconds=i * (env.alerts.record_wait_s + 1)))
        assert len(env.rows()) - before <= 2
    assert len(env.rows()) == 10


def test_an_alert_not_over_tcp_is_kept_by_address_only_at_once(env):
    _write(env.log, _redis())
    _write(env.eve, eve(proto="UDP", minutes=0.1))
    out = env.run()
    assert out["suricata"]["waiting"] == 0
    (row,) = env.rows()
    assert row["protocol"] == "" and row["session"] == ""


def test_the_waiting_queue_is_bounded(tmp_path):
    env = Env(tmp_path, max_pending=2)
    _write(env.eve, *(eve(sid=i, minutes=i / 10) for i in range(1, 6)))
    out = env.run()
    assert out["suricata"]["waiting"] == 2 and out["suricata"]["stored_waited"] == 3
    assert {r["protocol"] for r in env.rows()} == {""}


def test_a_dry_run_writes_nothing(env):
    _write(env.log, _redis())
    _write(env.eve, eve())
    out = env.run(dry_run=True)
    assert out["suricata"]["kept"] == 1
    assert env.rows() == [] and not suricata.cursor_path(env.state).exists()
    assert not suricata.state_path(env.state).exists()


def test_a_malformed_state_file_starts_empty(env):
    env.state.mkdir(parents=True)
    suricata.state_path(env.state).write_text('{"version": 1, "index": {"x": 1}, '
                                              '"pending": [{"i": "bad"}]}')
    state, note = suricata.load_state(env.state)
    assert state["index"] == {} and state["pending"] == [] and note == ""
    suricata.state_path(env.state).write_text("[")
    _state, note = suricata.load_state(env.state)
    assert "cannot be read" in note


def test_off_by_default_reads_nothing(tmp_path):
    env = Env(tmp_path)
    env.settings = RulesSettings(enabled=True, suricata=SuricataSettings(eve_file=env.eve))
    _write(env.log, _redis())
    _write(env.eve, eve())
    assert "suricata" not in env.run() and env.rows() == []


# ---- status --------------------------------------------------------------------------------

def _no_yara():
    from agents import yaramatch

    return yaramatch.YaraRules([])


def test_status_shows_counts_lag_and_a_missing_or_stale_file(env):
    _write(env.log, _redis())
    _write(env.eve, eve(), {"event_type": "flow"}, eve(src=IP, dest=OUTSIDE))
    env.run()
    _write(env.eve, eve(minutes=1))                       # not read yet: lag
    st = rulematch.status(env.settings, env.state, env.log, rules=EMPTY, now=NOW,
                          yara_rules=_no_yara())
    s = st["suricata"]
    assert s["totals"]["alerts"] == 2 and s["totals"]["kept"] == 1
    assert s["totals"]["left_out"] == {suricata.OTHER_EVENT: 1, suricata.NOT_SENSOR: 1}
    assert s["lag_bytes"] == len(json.dumps(eve(minutes=1))) + 1
    assert s["matches_last_day"] == 1 and s["last_run"]["lines"] == 3
    text = rulematch.status_text(st)
    assert "suricata (alerts): on" in text and "2 alerts read, 1 kept" in text
    assert "neither address is the sensor's: 1" in text
    written = datetime.datetime.fromtimestamp(env.eve.stat().st_mtime, UTC)
    assert suricata.status(env.alerts, env.state, written)["file"] == "ok"
    later = written + datetime.timedelta(hours=env.alerts.stale_hours + 1)
    stale = suricata.status(env.alerts, env.state, later)
    assert stale["file"] == "stale" and "STALE" in suricata.status_text(stale)
    env.eve.unlink()
    assert suricata.status(env.alerts, env.state, NOW)["file"] == "missing"
    off = rulematch.status(RulesSettings(suricata=env.alerts), env.state, env.log,
                           rules=EMPTY, now=NOW, yara_rules=_no_yara())
    assert "NOT READ" in rulematch.status_text(off)


def test_the_rules_status_command_lists_the_suricata_source(env, tmp_path, capsys):
    from agents import __main__ as cli

    cfg = tmp_path / "config.ini"
    cfg.write_text(f"[rules]\nenabled = true\n[suricata]\nenabled = true\n"
                   f"eve_file = {env.eve}\nsensor_addresses = {SENSOR}\n")
    # The command runs at the wall clock: an alert of a minute ago.
    minutes = (datetime.datetime.now(UTC) - T0).total_seconds() / 60 - 1
    _write(env.log, _redis(minutes=minutes))
    _write(env.eve, eve(minutes=minutes))
    out = cli._run(["rules", "match", "--config", str(cfg), "--log", str(env.log),
                    "--state-dir", str(env.state), "--reports-dir", str(env.reports),
                    "--detections-dir", str(tmp_path / "det")])
    assert out["rules"]["suricata"]["kept"] == 1
    out = cli._run(["rules", "status", "--config", str(cfg), "--log", str(env.log),
                    "--state-dir", str(env.state), "--reports-dir", str(env.reports),
                    "--detections-dir", str(tmp_path / "det")])
    assert "suricata (alerts): on" in out["rules"]["text"]


# ---- playbooks ---------------------------------------------------------------------------------

PLAYBOOK = ('name = "suricata_alert"\n[when]\nrule_sources = ["suricata"]\n'
            'rule_level_at_least = "high"\n'
            '[[steps]]\naction = "tarpit"\ndelay_ms = 1500\n'
            '[[steps]]\naction = "tag_source"\ntag = "suricata"\n')


def _loop(env: Env, books: Path, **kw) -> matchloop.MatchLoop:
    from agents.respond import RespondSettings

    kw.setdefault("respond_settings", RespondSettings())
    return matchloop.MatchLoop(env.settings, matchloop.LoopSettings(), env.state, env.log,
                               source_state_file=env.root / "source_state.json",
                               reports_dir=env.reports, playbooks_dir=books, seed="b" * 64,
                               load_rules=lambda _n: EMPTY, now=lambda: NOW, **kw)


def test_an_alert_triggers_a_playbook_through_the_match_loop(env):
    books = env.root / "playbooks"
    books.mkdir()
    (books / "suricata_alert.toml").write_text(PLAYBOOK, encoding="utf-8")
    loop = _loop(env, books)
    _write(env.log, _redis())
    _write(env.eve, eve(severity=1, minutes=0.1),
           eve(severity=1, src=OTHER, minutes=0.1, proto="UDP"))
    loop.turn()
    entries = ss.load(env.root / "source_state.json").entries
    assert entries[IP].tarpit_ms == 1500 and "suricata" in entries[IP].tags
    assert OTHER not in entries                     # not over TCP: its address may be forged
    assert loop.hb["last_turn"]["refused"] == 1
    (note,) = matchloop.read_notes(env.state)
    assert note["rules"] == [{"source_id": "suricata", "rule_id": "1:2000001",
                              "kind": "event"}]
    # Repeats add to the count and never run the playbook again.
    _write(env.eve, eve(severity=1, minutes=0.2))
    loop.turn()
    assert loop.hb["last_turn"]["matches"] == 0 and len(matchloop.read_notes(env.state)) == 1


def test_the_match_loop_takes_no_local_step_against_a_known_source(env):
    """Rows stored before the entry was added (no ``known`` on the stage) still meet the
    gate, which reads [known_sources] through ``runtime.respond_settings``."""
    from configparser import ConfigParser

    from agents import runtime

    books = env.root / "playbooks"
    books.mkdir()
    (books / "suricata_alert.toml").write_text(PLAYBOOK, encoding="utf-8")
    cp = ConfigParser()
    cp.read_string(f"[known_sources]\nscanner = {IP}\n")
    loop = _loop(env, books, respond_settings=runtime.respond_settings(cp, env.root / "state"))
    _write(env.log, _redis(), _redis(ip=OTHER, task="r2"))
    _write(env.eve, eve(severity=1, minutes=0.1), eve(severity=1, src=OTHER, minutes=0.1))
    loop.turn()
    entries = ss.load(env.root / "source_state.json").entries
    assert IP not in entries
    assert entries[OTHER].tarpit_ms == 1500 and "suricata" in entries[OTHER].tags


def test_a_new_alert_wakes_the_loop(env):
    loop = _loop(env, env.root)
    before = loop._eve_signature()
    _write(env.eve, eve())
    assert loop._eve_signature() != before
    env.settings = RulesSettings(enabled=True, suricata=SuricataSettings(eve_file=env.eve))
    assert _loop(env, env.root)._eve_signature() is None


def test_an_alert_triggers_a_playbook_through_run_all(env, tmp_path, monkeypatch):
    from agents import __main__ as cli
    from agents import playbooks

    books = tmp_path / "books"
    books.mkdir()
    (books / "suricata_alert.toml").write_text(PLAYBOOK, encoding="utf-8")
    monkeypatch.setattr(playbooks, "PLAYBOOKS_DIR", books)
    # Old enough that the campaign is finished when run-all runs now, and inside one
    # campaign window whatever the hour.
    start = (datetime.datetime.now(UTC) - datetime.timedelta(hours=3)).replace(
        minute=10, second=0, microsecond=0)
    minutes = (start - T0).total_seconds() / 60
    _write(env.log, _redis(minutes=minutes), _redis(minutes=minutes + 1))
    _write(env.eve, eve(severity=1, minutes=minutes + 0.5))
    cfg = tmp_path / "config.ini"
    cfg.write_text(f"[rules]\nenabled = true\n[suricata]\nenabled = true\n"
                   f"eve_file = {env.eve}\nsensor_addresses = {SENSOR}\n"
                   f"[respond]\nenabled = true\n")
    out = cli._run(["run-all", "--config", str(cfg), "--log", str(env.log), "--no-llm",
                    "--reports-dir", str(env.reports), "--state-dir", str(env.state),
                    "--detections-dir", str(tmp_path / "det"),
                    "--data-dir", str(tmp_path / "data"),
                    "--source-state", str(tmp_path / "source_state.json")])
    assert out["rules"]["suricata"]["kept"] == 1 and "error" not in out["triage"]
    (record,) = [r for r in load_records(env.reports) if r.src_ip == IP]
    assert [(m.format, m.rule_id) for m in record.rule_matches] == [("suricata", "1:2000001")]
    assert out["respond"]["runs"] >= 1
    entry = ss.load(tmp_path / "source_state.json").entries[IP]
    assert entry.tarpit_ms == 1500 and "suricata" in entry.tags


def test_a_playbook_may_name_a_suricata_rule_id():
    from agents.playbooks import Conditions, rule_match_meets

    cond = Conditions(rule_ids=["1:2000001"])
    assert rule_match_meets(cond, {"kind": "event", "rule_id": "1:2000001",
                                   "source_id": "suricata"})
    with pytest.raises(ValueError):
        Conditions(rule_ids=["0:1"])


def test_a_feed_cannot_take_the_suricata_source_id():
    from agents import feeds

    with pytest.raises(feeds.CatalogError, match="kept for Suricata"):
        feeds._feed_def({"id": "suricata", "name": "x", "format": "file", "kind": "sigma",
                         "url": "https://rules.example/x.yml"}, "test", custom=True)


# ---- the console ---------------------------------------------------------------------------

def test_the_console_shows_the_alert_as_rule_source_text_and_filters_on_it(tmp_path):
    import ui_fixture

    from agents.ui.api import Api

    tree = ui_fixture.build_tree(tmp_path / "tree")
    env = Env(tmp_path / "env")
    _write(env.log, _redis(), _redis(minutes=1))
    _write(env.eve, eve(severity=1, minutes=0.5, signature="ET POLICY <b>Example</b>"))
    env.run()
    reader = MatchReader(rulematch.store_path(env.state))
    run_triage(env.log, tree.reports, None, now=LATER, state_dir=env.state,
               rule_matches=reader)
    (record,) = [r for r in load_records(tree.reports) if r.rule_matches]
    api = Api(tree.api_paths(), cache_seconds=0)
    code, body = api.get(f"/api/records/{record.id}", {})
    assert code == 200
    (rule,) = body["findings"]["rules"]
    assert (rule["format"], rule["signal"], rule["title"]) == (
        "suricata", "rule.suricata.1:2000001", "ET POLICY <b>Example</b>")
    code, body = api.get("/api/records", {"signal": "rule.suricata.1:2000001", "per": "200"})
    assert code == 200 and [r["id"] for r in body["items"]] == [record.id]
    code, facets = api.get("/api/records", {"per": "200"})
    labels = json.dumps(facets)
    assert "Suricata rule source says: ET POLICY <b>Example</b>" in labels
