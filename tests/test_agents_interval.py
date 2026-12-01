"""Authentication attempts at a steady short gap: the campaign's attempt times
(``agents.interval``) and the ``regular_interval`` rule."""

import datetime
import json
import random

import pytest
from pydantic import ValidationError

from agent_fakes import T0, trap_event, write_log
from agents import identity, interval
from agents.behaviours import DEFAULT_DIR, BehaviourMatch, RuleFile, RuleSet, load_rules
from agents.sessions import parse_log
from agents.triage import behaviour_report, findings_lines, run_triage

IP = "203.0.113.41"
RULE_ID = "regular-interval-guessing"
FINAL = T0 + datetime.timedelta(hours=3)
SHIPPED = load_rules()
SHIPPED_FILE = DEFAULT_DIR / "interval.toml"


def interval_rules(**overrides) -> RuleSet:
    """The shipped rule, with ``overrides``."""
    rule = next(r for r in SHIPPED.rules if r.id == RULE_ID)
    raw = {**rule.model_dump(), **overrides}
    return RuleSet(RuleFile.model_validate({"rules": [raw]}).rules)


def at(seconds: float) -> str:
    return (T0 + datetime.timedelta(seconds=seconds)).isoformat(timespec="milliseconds")


def attempts(protocol, gaps, ip=IP, users=40, start=0.0, transport="tcp", event_data=None,
             dst_port=23):
    """One auth_attempt per gap (the first at ``start``), cycling through ``users``
    user names, each on its own connection."""
    out, t = [], start
    for i, gap in enumerate(gaps):
        t += gap if i else 0
        rec = trap_event(protocol, "auth_attempt", ip, f"{protocol}-{i}", 0, dst_port=dst_port,
                         username=f"user{i % users}", password=f"pw{i}", success=False,
                         transport=transport, data=dict(event_data or {}))
        rec["timestamp"] = at(t)
        out.append(rec)
    return out


def ssh_attempts(gaps, ip=IP, users=40, per_connection=1, start=1.0):
    """SSH connections that each make ``per_connection`` failed attempts, at ``gaps``."""
    out, t, sid = [], start, None
    for i, gap in enumerate(gaps):
        t += gap if i else 0
        if i % per_connection == 0:
            if sid:
                out.append(dict(base, timestamp=at(t - gap / 2), message="SSH connection closed"))
            sid = f"session-{i}"
            base = {"level": "INFO", "task_name": sid, "src_ip": ip, "src_port": 50000,
                    "dst_ip": "10.0.0.5", "dst_port": 22, "sensor_name": "t",
                    "sensor_protocol": "ssh"}
            out.append(dict(base, timestamp=at(t - 0.05), message="SSH connection received"))
        out.append(dict(base, timestamp=at(t), message="Authentication failed",
                        username=f"user{i % users}", password=f"pw{i}"))
    out.append(dict(base, timestamp=at(t + 0.05), message="SSH connection closed"))
    return out


def steady(n, gap, jitter=0.05, seed=1):
    rnd = random.Random(seed)
    return [gap + rnd.uniform(-jitter, jitter) for _ in range(n)]


def matches(tmp_path, records, rules=None):
    """The regular_interval matches of each campaign, by campaign id."""
    parsed = parse_log(write_log(tmp_path / "log.jsonl", records))
    rules = rules or interval_rules()
    return {cid: rules.evaluate_interval(c) for cid, c in parsed.campaigns.items()
            if not c.unverified_source}


def matched_ids(found):
    return {cid for cid, ms in found.items() if ms}


# ---- the shapes the rule is for ----------------------------------------------------------

def test_a_steady_one_second_run_matches(tmp_path):
    found = matches(tmp_path, attempts("telnet", steady(400, 1.0)))
    (only,) = [m for ms in found.values() for m in ms]
    assert only.id == RULE_ID and only.kind == "regular_interval" and only.count == 400
    v = only.interval
    assert v.service == "telnet" and v.attempts == 400 and v.users == 40
    assert 950 <= v.median_gap_ms <= 1050 and v.tolerance_ms == 500
    assert v.regular_percent == 100 and 390 <= v.span_seconds <= 410


def test_a_steady_two_second_run_matches(tmp_path):
    found = matches(tmp_path, attempts("mysql", steady(300, 2.0, jitter=0.2), dst_port=3306))
    (only,) = [m for ms in found.values() for m in ms]
    assert 1900 <= only.interval.median_gap_ms <= 2100 and only.interval.service == "mysql"


def test_ssh_connections_one_attempt_each_at_a_steady_gap_match(tmp_path):
    found = matches(tmp_path, ssh_attempts(steady(300, 1.5, jitter=0.2)))
    (cid,) = matched_ids(found)
    assert cid.startswith("campaign-ssh-")


def test_several_attempts_per_connection_at_a_steady_gap_match(tmp_path):
    found = matches(tmp_path, ssh_attempts(steady(400, 1.0), per_connection=6))
    assert len(matched_ids(found)) == 1


# ---- shapes that do not match ------------------------------------------------------------

def test_the_same_count_at_irregular_gaps_with_the_same_median_does_not_match(tmp_path):
    rnd = random.Random(7)
    gaps = [rnd.expovariate(0.6931) for _ in range(400)]     # median gap of one second
    records = attempts("telnet", gaps)
    times = sorted(interval._ms(datetime.datetime.fromisoformat(r["timestamp"]))
                   for r in records)
    got = interval.measure(times, 250, 0.5)
    assert 800 <= got["median_ms"] <= 1200 and got["gap_share"] < 0.5
    assert matched_ids(matches(tmp_path, records)) == set()


def test_too_few_user_names_does_not_match(tmp_path):
    assert matched_ids(matches(tmp_path, attempts("telnet", steady(400, 1.0), users=10))) == set()
    assert matched_ids(matches(tmp_path, attempts("telnet", steady(400, 1.0), users=20))) != set()


def test_too_short_a_span_does_not_match(tmp_path):
    # 250 attempts a second apart: just over four minutes.
    assert matched_ids(matches(tmp_path, attempts("telnet", steady(250, 1.0)))) == set()


def test_too_few_attempts_do_not_match(tmp_path):
    assert matched_ids(matches(tmp_path, attempts("telnet", steady(199, 2.0)))) == set()


def test_a_steady_five_second_run_does_not_match_at_the_shipped_median(tmp_path):
    records = attempts("telnet", steady(700, 5.0))
    assert matched_ids(matches(tmp_path, records)) == set()
    assert matched_ids(matches(tmp_path, records,
                               interval_rules(max_median_gap_seconds=6))) != set()


def test_ssh_guessing_in_bursts_with_pauses_does_not_match(tmp_path):
    # Bursts of six attempts 0.3 s apart on one connection, then a pause of 20 to 90 s.
    rnd = random.Random(3)
    gaps = []
    for _ in range(50):
        gaps += [rnd.uniform(20, 50)] + [0.3] * 5
    records = ssh_attempts(gaps, per_connection=6)
    parsed = parse_log(write_log(tmp_path / "log.jsonl", records))
    (camp,) = parsed.campaigns.values()
    assert camp.attempts == 300 and len(camp.usernames) == 40
    got = interval.measure(camp.auth_times.kept(), 250, 0.5)
    assert got["gap_share"] > 0.8 and got["time_share"] < 0.1   # short gaps, little time
    assert interval_rules().evaluate_interval(camp) == []


def test_ssh_guessing_at_a_human_irregular_pace_does_not_match(tmp_path):
    rnd = random.Random(5)
    records = ssh_attempts([rnd.uniform(0.5, 12) for _ in range(300)], per_connection=3)
    assert matched_ids(matches(tmp_path, records)) == set()


def test_a_sip_register_flood_with_a_few_user_names_does_not_match(tmp_path):
    data = {"nonce_verified": True, "source_verified": True}
    flood = attempts("sip", steady(5000, 0.5, jitter=0.02), users=3, transport="udp",
                     event_data=data, dst_port=5060)
    one = attempts("sip", steady(3000, 0.2, jitter=0.01), ip="198.51.100.7", users=1,
                   event_data=data, dst_port=5060)
    assert matched_ids(matches(tmp_path, flood + one)) == set()


def test_an_unverified_udp_source_adds_nothing(tmp_path):
    records = attempts("sip", steady(400, 1.0), transport="udp", dst_port=5060)
    parsed = parse_log(write_log(tmp_path / "log.jsonl", records))
    assert all(c.unverified_source for c in parsed.campaigns.values())
    run_triage(tmp_path / "log.jsonl", tmp_path / "reports", None, now=FINAL,
               rules=interval_rules())
    for p in (tmp_path / "reports" / "campaigns").glob("*.json"):
        assert json.loads(p.read_text())["behaviours"] == []


def test_tens_of_thousands_of_requests_to_one_path_do_not_match(tmp_path):
    reqs = []
    for i in range(20_000):
        rec = trap_event("http", "command", IP, f"http-{i}", 0, dst_port=80,
                         client="Mozilla/5.0",
                         data={"method": "POST" if i % 2 else "GET", "path": "/login",
                               "query": "", "status": 200, "host": "web01"})
        rec["timestamp"] = at(i * 0.15)
        reqs.append(rec)
    # A sign-in form posted over and over with one user name is a flood, not guessing.
    reqs += attempts("http", steady(3000, 1.0), users=1, dst_port=80)
    assert matched_ids(matches(tmp_path, reqs)) == set()


# ---- grouping ----------------------------------------------------------------------------

def test_two_services_from_one_source_are_judged_separately(tmp_path):
    rnd = random.Random(11)
    telnet = attempts("telnet", steady(400, 1.0))
    ftp = attempts("ftp", [rnd.expovariate(0.6931) for _ in range(400)], dst_port=21)
    found = matches(tmp_path, telnet + ftp)
    assert {cid.split("-")[1] for cid in matched_ids(found)} == {"telnet"}
    # Each service's attempts alone are under the count; together they would not be steady.
    half = attempts("telnet", steady(150, 1.0)) + attempts("ftp", steady(150, 1.0, seed=2),
                                                         start=0.5, dst_port=21)
    assert matched_ids(matches(tmp_path, half)) == set()


def test_ipv6_sources_in_one_slash_64_are_one_source(tmp_path):
    records = attempts("telnet", steady(400, 1.0))
    for i, rec in enumerate(records):
        rec["src_ip"] = f"2001:db8:5:7::{i % 50 + 1:x}"
    found = matches(tmp_path, records)
    (cid,) = matched_ids(found)
    assert "2001_db8_5_7" in cid
    other = attempts("telnet", steady(400, 1.0))
    for i, rec in enumerate(other):
        rec["src_ip"] = f"2001:db8:5:{i % 4 + 8:x}::1"       # four /64s, 100 each
    assert matched_ids(matches(tmp_path, other)) == set()


def test_a_run_is_judged_in_each_campaign_window(tmp_path):
    # 30 minutes on each side of an hour boundary: two campaigns, each steady.
    found = matches(tmp_path, attempts("telnet", steady(3600, 1.0), start=1800))
    assert len(matched_ids(found)) == 2


# ---- state bounds ------------------------------------------------------------------------

def test_attempt_times_keep_the_earliest_whatever_the_order():
    times = interval.AttemptTimes()
    values = list(range(0, 3 * interval.TIMES_KEPT * 10, 10))
    random.Random(2).shuffle(values)
    for ms in values:
        times.add_ms(ms)
        assert len(times._times) < 2 * interval.TIMES_KEPT
    assert times.kept() == sorted(values)[:interval.TIMES_KEPT]
    assert times.first == 0 and times.last == max(values) and times.added == len(values)
    other = interval.AttemptTimes()
    other.add_ms(-5)
    other.add_ms(10 ** 9)
    times.merge(other)
    assert times.first == -5 and times.last == 10 ** 9 and times.added == len(values) + 2
    assert times.kept()[0] == -5 and len(times) == interval.TIMES_KEPT


def test_a_fast_run_over_the_cap_is_measured_on_its_earliest_attempts(tmp_path):
    # 6,000 attempts 0.4 s apart: the gaps come from the first 4,096; count and span exact.
    found = matches(tmp_path, attempts("telnet", steady(6000, 0.4, jitter=0.02)))
    (only,) = [m for ms in found.values() for m in ms]
    assert only.interval.attempts == 6000 and only.interval.span_seconds >= 2390


def test_measure_needs_two_times():
    assert interval.measure([], 250, 0.5) is None
    assert interval.measure([5], 250, 0.5) is None
    assert interval.measure([0, 1000, 2000], 250, 0.5)["gap_share"] == 1.0


# ---- rule file ---------------------------------------------------------------------------

def test_the_shipped_rule_has_the_starting_thresholds():
    rule = next(r for r in SHIPPED.rules if r.id == RULE_ID)
    assert (rule.enabled, rule.confidence, rule.min_attempts, rule.min_users,
            rule.max_median_gap_seconds) == (True, "low", 200, 20, 2.0)
    assert rule.label.startswith("machine-regular guessing")
    assert "framework" not in rule.label and all("/blob/v" in s for s in rule.sources)


@pytest.mark.parametrize("bad", [{"min_attempts": interval.TIMES_KEPT + 1},
                                 {"min_attempts": 5}, {"min_users": 1001},
                                 {"max_median_gap_seconds": 0}, {"min_regular_share": 0.4},
                                 {"tolerance_ratio": 1.5}, {"min_minutes": 0},
                                 {"tolerance_seconds": 0}, {"window": 60}])
def test_thresholds_out_of_bounds_are_refused(bad):
    rule = next(r for r in SHIPPED.rules if r.id == RULE_ID)
    with pytest.raises(ValidationError):
        RuleFile.model_validate({"rules": [{**rule.model_dump(), **bad}]})


def test_a_disabled_rule_matches_nothing(tmp_path):
    records = attempts("telnet", steady(400, 1.0))
    assert matched_ids(matches(tmp_path, records, interval_rules(enabled=False))) == set()


# ---- on the record and in the report -----------------------------------------------------

def test_the_match_is_on_the_campaign_record_with_its_measure(tmp_path):
    log = write_log(tmp_path / "log.jsonl", attempts("telnet", steady(400, 1.0)))
    run_triage(log, tmp_path / "reports", None, now=FINAL, rules=SHIPPED)
    (path,) = (tmp_path / "reports" / "campaigns").glob("*.json")
    from agents.triage import TriageRecord

    record = TriageRecord.model_validate_json(path.read_text())
    (b,) = record.behaviours
    assert b.kind == "regular_interval" and b.interval.attempts == 400
    assert record.judgement.value != "" and record.narrative     # no model asked
    (line,) = findings_lines(record)
    assert "400 attempts, 40 user names over 6 min on telnet: median gap 1.00 s" in line
    assert "100% of gaps within 0.50 s of it" in line
    assert identity.of_record(record)["class"] == "behaviour"
    assert identity.of_record(record)["label"].lower().startswith("machine-regular guessing")


def test_a_record_with_an_interval_match_round_trips():
    m = BehaviourMatch(id=RULE_ID, kind="regular_interval", label="x", confidence="low",
                       count=3, interval={"service": "ssh", "attempts": 3, "users": 3,
                                          "span_seconds": 400, "median_gap_ms": 1000,
                                          "tolerance_ms": 500, "regular_percent": 90})
    assert BehaviourMatch.model_validate_json(m.model_dump_json()) == m
    with pytest.raises(ValidationError):
        BehaviourMatch.model_validate({**m.model_dump(), "interval": {
            **m.interval.model_dump(), "service": "<b>ssh</b>"}})


def _guessing_log(tmp_path):
    rnd = random.Random(13)
    return write_log(tmp_path / "log.jsonl",
                     attempts("telnet", steady(400, 1.0))
                     + attempts("telnet", steady(400, 3.0), ip="198.51.100.9")
                     + attempts("ftp", [rnd.uniform(0.5, 9) for _ in range(30)],
                                ip="192.0.2.77", dst_port=21)
                     + ssh_attempts(steady(300, 1.5, jitter=0.2), ip="198.51.100.20"))


def test_the_read_only_report_counts_sources_with_attempts_and_matches(tmp_path):
    report = behaviour_report(_guessing_log(tmp_path), SHIPPED, now=FINAL)
    got = report["regular_interval"][RULE_ID]
    assert (got["sources_with_attempts"], got["sources_matched"], got["share"]) == (4, 2, 0.5)
    assert got["services"]["telnet"] == {"sources_with_attempts": 2, "sources_matched": 1,
                                         "share": 0.5}
    assert got["services"]["ftp"]["sources_matched"] == 0
    assert report["rules"][RULE_ID]["sources"] == 2


def test_the_report_reads_rules_from_another_folder(tmp_path):
    from agents.__main__ import _run

    log = _guessing_log(tmp_path)
    shares = {}
    for gap in (0.5, 2, 4):
        folder = tmp_path / f"rules-{gap}"
        folder.mkdir()
        text = (SHIPPED_FILE.read_text()
                .replace("max_median_gap_seconds = 2.0", f"max_median_gap_seconds = {float(gap)}"))
        (folder / "interval.toml").write_text(text)
        out = _run(["behaviours", "--log", str(log), "--rules", str(folder)])["behaviours"]
        assert "error" not in out and out["rule_errors"] == []
        shares[gap] = json.loads(out["text"])["regular_interval"][RULE_ID]["sources_matched"]
    assert shares == {0.5: 0, 2: 2, 4: 3}
    missing = _run(["behaviours", "--log", str(log), "--rules", str(tmp_path / "nowhere")])
    assert "error" in missing["behaviours"]

