"""MITRE Engage labels (agents/engage.py): the pinned matrix, the feature map, the activities
a record gets, ATT&CK pairing, coverage, refused data and the ``engage`` report. Every record
here is synthetic (documentation addresses)."""

from __future__ import annotations

import configparser
import json
import shutil
from pathlib import Path

import pytest

from agents import engage
from agents.triage import AckProbeInfo, FileEntry, SeqEntry, Technique, TriageRecord, write_record

REPO = Path(__file__).resolve().parents[1]
DATA = REPO / "detections" / "engage"
SHA = "0123456789abcdef" * 4                     # synthetic


def rec(protocol: str = "http", rid: str = "", day: str = "2026-11-30", **kw) -> TriageRecord:
    kw.setdefault("kind", "session" if protocol == "ssh" else "campaign")
    kw.setdefault("src_ip", "203.0.113.7")
    kw.setdefault("intent", "RECONNAISSANCE")
    kw.setdefault("stage", "DISCOVERY")
    kw.setdefault("skill", "AUTOMATED")
    kw.setdefault("judgement", "SUSPICIOUS")
    kw.setdefault("narrative", "synthetic")
    stamp = f"{day}T12:00:00+00:00"
    return TriageRecord(id=rid or f"campaign-{protocol}-{kw['src_ip']}-{day}", protocol=protocol,
                        first_seen=stamp, last_seen=stamp, **kw)


def ids(record) -> list[str]:
    return [a["id"] for a in engage.for_record(record)]


def by_id(record) -> dict:
    return {a["id"]: a for a in engage.for_record(record)}


# ---- the matrix ------------------------------------------------------------------------------

def test_the_matrix_holds_mitre_s_counts():
    d = engage.load()
    assert len(d.goals) == 5 and len(d.approaches) == 9 and len(d.activities) == 31
    assert sum(1 for a in d.activities.values() if a.type == "Engagement") == 23
    assert sum(1 for a in d.activities.values() if a.type == "Strategic") == 8
    raw = json.loads((DATA / "matrix.json").read_text())
    assert len(raw["goal_approaches"]) == 9 and len(raw["approach_activities"]) == 51
    pairs = [(a, t) for a, ts in raw["activity_techniques"].items() for t in ts]
    assert len(pairs) == 596 and len({t for _, t in pairs}) == 175
    assert raw["source"]["commit"] == "5ae09f6f7511ebb6d35d70a9107490900380d3d8"
    assert raw["source"]["license"] == "Apache-2.0"


def test_names_and_mappings_are_mitre_s():
    d = engage.load()
    lures = d.activities["EAC0005"]
    assert lures.name == "Lures"
    assert lures.approaches == ("EAP0002", "EAP0004", "EAP0005")     # Detect, Direct, Disrupt
    assert lures.goals == ("EGO0001", "EGO0002")                     # Expose, Affect
    assert d.goals["EGO0003"][0] == "Elicit" and d.approaches["EAP0006"][0] == "Reassure"
    cti = d.activities["SAC0004"]
    assert cti.type == "Strategic" and cti.approaches == ("SAP0001", "SAP0002")
    assert "T1110" in d.activities["EAC0018"].techniques
    assert not d.activities["SAC0004"].techniques


def test_every_feature_names_matrix_activities_and_a_feature_the_code_knows():
    d = engage.load()
    known = set(engage.RECORD_FEATURES) | engage.SENSOR_FEATURES
    assert set(d.features) == known
    for f in d.features.values():
        assert f.activities and all(a in d.activities for a in f.activities)
        assert f.label and f.why
    assert {f.name for f in d.features.values() if f.scope == "sensor"} == \
        engage.SENSOR_FEATURES


def test_planning_activities_are_left_out():
    d = engage.load()
    mapped = {a for f in d.features.values() for a in f.activities}
    assert {a for a in mapped if a.startswith("SAC")} == {"SAC0004"}


# ---- a record's activities -------------------------------------------------------------------

def test_a_honeytoken_record_gets_lures():
    r = rec("http", honeytokens=["api_key"])
    got = by_id(r)
    assert "EAC0005" in got
    assert [f["name"] for f in got["EAC0005"]["features"]] == ["http_trap", "honeytokens"]
    assert [g["name"] for g in got["EAC0005"]["goals"]] == ["Expose", "Affect"]
    assert [a["name"] for a in got["EAC0005"]["approaches"]] == ["Detect", "Direct", "Disrupt"]
    # A planted S3 key or MCP secret counts as a honeytoken too.
    s3 = by_id(rec("s3", high_signal={"s3_planted_key": 1}))
    assert "honeytokens" in [f["name"] for f in s3["EAC0005"]["features"]]


def test_an_acknowledge_note_is_a_lure():
    r = rec("ssh", ack_probe=AckProbeInfo(notes=2, judgments={"sent": 1}), auth_attempts=1,
            auth_successes=1, commands=3)
    got = by_id(r)
    assert [f["name"] for f in got["EAC0005"]["features"]] == ["ssh_shell", "ack_probe"]
    assert ids(r) == ["EAC0002", "EAC0003", "EAC0005", "EAC0014", "EAC0015"]
    # No note sent: no acknowledge probe feature.
    quiet = rec("ssh", ack_probe=AckProbeInfo(judgments={"sent": 1}))
    assert "ack_probe" not in [f["name"] for f in by_id(quiet)["EAC0005"]["features"]]


def test_a_telnet_session_alone():
    r = rec("telnet", auth_attempts=4)
    assert ids(r) == ["EAC0002", "EAC0003", "EAC0005"]
    assert engage.features_of(r) == ["event_log", "session_log", "telnet_trap"]
    # A connection with nothing sent shows the event log and the trap only.
    assert ids(rec("telnet")) == ["EAC0002", "EAC0005"]
    # A login with commands gets the persona's replies.
    shell = rec("telnet", auth_attempts=1, auth_successes=1, commands=2)
    assert "persona_replies" in engage.features_of(shell)


def test_a_captured_file_is_collected():
    r = rec("ftp", auth_attempts=1, files=[FileEntry(at="2026-11-30T12:00:00+00:00",
                                                    op="write", name="/up/x.bin", size=4,
                                                    service="ftp", sha256=SHA)])
    got = by_id(r)
    assert [f["name"] for f in got["EAC0003"]["features"]] == ["session_log", "captured_files"]
    # A delete alone captures nothing.
    gone = rec("ftp", files=[FileEntry(at="2026-11-30T12:00:00+00:00", op="delete",
                                       name="/up/x.bin", service="ftp")])
    assert "captured_files" not in engage.features_of(gone)
    # MalwareBazaar's answer on a captured upload is threat intelligence.
    known = rec("ftp", files=[FileEntry(at="2026-11-30T12:00:00+00:00", op="write",
                                        name="/up/x.bin", service="ftp", sha256=SHA,
                                        family="Mirai")])
    assert "SAC0004" in ids(known)


def test_lure_files_and_scenario_lures_read_the_request_sequence():
    served = rec("http", request_sequence=[
        SeqEntry(at="2026-11-30T12:00:00+00:00", offset=0, method="GET", path="/.env",
                 status=200),
        SeqEntry(at="2026-11-30T12:00:01+00:00", offset=1, method="GET", path="/x",
                 status=404)])
    assert "lure_files" in engage.features_of(served)
    refused = rec("http", request_sequence=[
        SeqEntry(at="2026-11-30T12:00:00+00:00", offset=0, method="GET", path="/.env",
                 status=404)])
    assert "lure_files" not in engage.features_of(refused)
    planted = rec("http", request_sequence=[
        SeqEntry(at="2026-11-30T12:00:00+00:00", offset=0, method="GET", path="/docs",
                 status=200, lure="openapi")])
    assert "scenario_lures" in engage.features_of(planted)


def test_sites_unprotected_traps_and_sensor_features():
    assert "EAC0006" in ids(rec("http", sites=["portal"]))
    assert "EAC0023" in ids(rec("llm")) and "EAC0023" in ids(rec("mcp"))
    assert "EAC0023" not in ids(rec("redis"))
    # Sensor-wide features are never claimed for a record.
    for r in (rec("http"), rec("ssh", auth_successes=1, commands=1)):
        assert not set(engage.features_of(r)) & engage.SENSOR_FEATURES
    assert "EAC0016" not in ids(rec("sip", auth_attempts=9))


def test_every_trap_protocol_has_its_feature():
    from agents.sessions import TRAP_PROTOCOLS

    for p in TRAP_PROTOCOLS:
        assert f"{p}_trap" in engage.features_of(rec(p))
    assert "ssh_shell" in engage.features_of(rec("ssh"))


# ---- ATT&CK pairing --------------------------------------------------------------------------

def test_a_record_s_techniques_pair_with_the_activities_mitre_maps_them_to():
    r = rec("ssh", auth_attempts=5, auth_successes=1, commands=1,
            techniques=[Technique(id="T1110", name="Brute Force"),
                        Technique(id="T1082", name="System Information Discovery")])
    got = by_id(r)
    paired = {aid: [t["id"] for t in a["techniques"]] for aid, a in got.items()}
    assert paired == {"EAC0002": [], "EAC0003": ["T1110"], "EAC0005": ["T1110"],
                      "EAC0014": ["T1110", "T1082"], "EAC0015": ["T1082"]}
    assert got["EAC0014"]["techniques"][1] == {"id": "T1082",
                                               "name": "System Information Discovery"}


def test_a_sub_technique_pairs_through_its_parent():
    r = rec("ssh", auth_attempts=5,
            techniques=[Technique(id="T1110.001", name="Password Guessing")])
    assert [t["id"] for t in by_id(r)["EAC0005"]["techniques"]] == ["T1110.001"]


# ---- coverage --------------------------------------------------------------------------------

def test_coverage_counts_and_gaps():
    records = [rec("telnet", rid="a", auth_attempts=2),
               rec("http", rid="b", honeytokens=["api_key"],
                   techniques=[Technique(id="T1110", name="Brute Force")]),
               rec("http", rid="c")]
    report = engage.coverage(records)
    assert report["records"] == 3
    acts = {a["id"]: a for a in report["activities"]}
    assert set(acts) == {"EAC0002", "EAC0003", "EAC0005"}
    assert acts["EAC0002"]["records"] == 3 and acts["EAC0003"]["records"] == 1
    assert acts["EAC0005"]["records"] == 3
    assert acts["EAC0005"]["features"] == {"http_trap": 2, "honeytokens": 1, "telnet_trap": 1}
    assert acts["EAC0005"]["techniques"] == {"T1110": 1}
    approaches = {a["name"]: a["records"] for a in report["approaches"]}
    assert approaches == {"Collect": 3, "Detect": 3, "Direct": 3, "Disrupt": 3}
    assert {g["name"]: g["records"] for g in report["goals"]} == {"Expose": 3, "Affect": 3}
    gaps = {a["id"] for a in report["not_carried_out"]}
    assert {"EAC0013", "EAC0001", "SAC0006"} <= gaps
    assert not gaps & {a for f in engage.load().features.values() for a in f.activities}
    assert len(gaps) == 20
    wide = {a["id"]: a["features"] for a in report["sensor_wide"]}
    assert wide["EAC0016"] == ["response_playbooks"] and "stix_export" in wide["SAC0004"]
    assert "EAC0004" in {a["id"] for a in report["not_seen"]}
    assert "EAC0005" not in {a["id"] for a in report["not_seen"]}


def test_coverage_of_nothing_lists_every_record_activity_as_not_seen():
    report = engage.coverage([])
    assert report["records"] == 0 and report["activities"] == []
    assert {a["id"] for a in report["not_seen"]} == {
        "EAC0002", "EAC0003", "EAC0004", "EAC0005", "EAC0006", "EAC0014", "EAC0015",
        "EAC0023", "SAC0004"}
    assert "Not carried out by any feature: EAC0001 API Monitoring" in engage.text(report)


def test_the_digest_line():
    line = engage.digest_line([rec("telnet", auth_attempts=1)])
    assert line == ("Engage activities (records): EAC0002 Network Monitoring (1), "
                    "EAC0003 System Activity Monitoring (1), EAC0005 Lures (1).")
    assert engage.digest_line([]) == ""


def test_the_digest_adds_one_engage_section_only_when_given_the_data(tmp_path):
    from agents.triage import digest

    write_record(rec("telnet", auth_attempts=1), tmp_path)
    plain = digest(tmp_path, day="2026-11-30", dry_run=True)
    assert "MITRE Engage" not in plain
    labelled = digest(tmp_path, day="2026-11-30", dry_run=True, engage=engage.load())
    assert "## MITRE Engage\n\nEngage activities (records): EAC0002" in labelled
    start = labelled.index("\n## MITRE Engage")
    end = labelled.index("\n## ", start + 1)
    assert labelled[:start] + labelled[end:] == plain


# ---- refused data ----------------------------------------------------------------------------

def _copy(tmp_path) -> Path:
    root = tmp_path / "engage"
    shutil.copytree(DATA, root)
    return root


def _matrix(root: Path) -> dict:
    return json.loads((root / "matrix.json").read_text())


@pytest.mark.parametrize("change, words", [
    (lambda m: m.update(extra=1), "Extra inputs"),
    (lambda m: m["activities"][0].update(id="EAC01"), "activities.0.id"),
    (lambda m: m["activities"][0].update(colour="red"), "Extra inputs"),
    (lambda m: m["approach_activities"].append(["EAP0001", "EAC0999"]), "unknown id"),
    (lambda m: m["goal_approaches"].append(["EGO0009", "EAP0001"]), "unknown id"),
    (lambda m: m["activity_techniques"].update(EAC0001=["T10"]), "malformed"),
    (lambda m: m["activity_techniques"].update(EAC0999=["T1001"]), "unknown activity"),
    (lambda m: m["activities"].append(dict(m["activities"][0])), "listed twice"),
    (lambda m: m["activities"][0].update(name="bad\x07name"), "activities.0.name"),
])
def test_a_malformed_matrix_is_refused(tmp_path, change, words):
    root = _copy(tmp_path)
    m = _matrix(root)
    change(m)
    (root / "matrix.json").write_text(json.dumps(m))
    with pytest.raises(engage.DataError, match="matrix.json") as exc:
        engage.load(root)
    assert words in str(exc.value)


def test_an_activity_without_an_approach_is_refused(tmp_path):
    root = _copy(tmp_path)
    m = _matrix(root)
    m["approach_activities"] = [p for p in m["approach_activities"] if p[1] != "EAC0001"]
    (root / "matrix.json").write_text(json.dumps(m))
    with pytest.raises(engage.DataError, match="EAC0001 has no approach"):
        engage.load(root)


@pytest.mark.parametrize("text, words", [
    ('[event_log]\nlabel = "x"\nactivities = ["EAC0999"]\nwhy = "y"\n', "not in the matrix"),
    ('[event_log]\nlabel = "x"\nactivities = ["nope"]\nwhy = "y"\n', "(malformed)"),
    ('[made_up]\nlabel = "x"\nactivities = ["EAC0005"]\nwhy = "y"\n', "unknown feature made_up"),
    ('[event_log]\nlabel = "x"\nactivities = ["EAC0002"]\nwhy = "y"\nnote = "z"\n',
     "Extra inputs"),
    ('[event_log]\nlabel = "x"\nactivities = []\nwhy = "y"\n', "activities"),
    ('[event_log]\nlabel = "x"\nwhy = "y"\n', "activities"),
    ('event_log = 1\n', "not a feature table"),
    ('[event_log\n', "not UTF-8 TOML"),
])
def test_a_malformed_feature_map_is_refused(tmp_path, text, words):
    root = _copy(tmp_path)
    (root / "features.toml").write_text(text)
    with pytest.raises(engage.DataError, match="features.toml") as exc:
        engage.load(root)
    assert words in str(exc.value)


def test_oversized_or_missing_files_are_refused(tmp_path):
    root = _copy(tmp_path)
    (root / "features.toml").write_text("#" * (engage.FEATURES_MAX_BYTES + 1))
    with pytest.raises(engage.DataError, match="larger than"):
        engage.load(root)
    (root / "matrix.json").unlink()
    with pytest.raises(engage.DataError, match="matrix.json: not a file"):
        engage.load(root)
    link = tmp_path / "linked"
    shutil.copytree(DATA, link)
    (link / "matrix.json").unlink()
    (link / "matrix.json").symlink_to(DATA / "matrix.json")
    with pytest.raises(engage.DataError, match="not a file"):
        engage.load(link)


def test_a_feature_map_may_leave_features_out(tmp_path):
    root = _copy(tmp_path)
    (root / "features.toml").write_text(
        '[event_log]\nlabel = "Event log"\nactivities = ["EAC0002"]\nwhy = "logged"\n')
    d = engage.load(root)
    assert engage.features_of(rec("telnet", auth_attempts=1), d) == ["event_log"]
    assert engage.activity_ids(rec("telnet"), d) == frozenset({"EAC0002"})


# ---- settings --------------------------------------------------------------------------------

@pytest.mark.parametrize("text, on", [("", True), ("[engage]\n", True),
                                      ("[engage]\nenabled = true\n", True),
                                      ("[engage]\nenabled = no\n", False),
                                      ("[engage]\nenabled =\n", False)])
def test_the_switch(text, on):
    cp = configparser.ConfigParser()
    cp.read_string(text)
    assert engage.enabled(cp) is on
    data, why = engage.from_config(cp)
    assert (data is not None) is on and (why == "") is on


# ---- the report ------------------------------------------------------------------------------

def _reports(tmp_path) -> Path:
    reports = tmp_path / "reports"
    write_record(rec("telnet", rid="campaign-telnet-a", auth_attempts=3), reports)
    write_record(rec("http", rid="campaign-http-b", day="2026-12-01",
                     honeytokens=["api_key"]), reports)
    return reports


def test_the_report_over_every_record_and_one_day(tmp_path):
    from agents.__main__ import _run

    reports = _reports(tmp_path)
    out = _run(["engage", "--reports-dir", str(reports)])["engage"]
    assert out["records"] == 2 and out["enabled"] is True
    assert {a["id"]: a["records"] for a in out["activities"]} == \
        {"EAC0002": 2, "EAC0003": 1, "EAC0005": 2}
    assert out["text"].startswith("MITRE Engage coverage over 2 record(s).")
    assert "  EAC0005 Lures: 2 (honeytokens 1, http_trap 1, telnet_trap 1)" in out["text"]
    day = _run(["engage", "--reports-dir", str(reports), "--day", "2026-12-01"])["engage"]
    assert day["records"] == 1 and day["day"] == "2026-12-01"
    assert "of 2026-12-01" in day["text"]


def test_the_report_as_json(tmp_path):
    from agents.__main__ import _run

    out = _run(["engage", "--reports-dir", str(_reports(tmp_path)), "--json"])["engage"]
    shown = json.loads(out["text"])
    assert shown["records"] == 2 and shown["source"]["license"] == "Apache-2.0"
    assert shown["not_carried_out"] == out["not_carried_out"]


@pytest.mark.parametrize("day", ["2026-13-01", "yesterday", "2026-1-1", "2026-11-30x"])
def test_a_bad_day_is_an_error(tmp_path, day):
    from agents.__main__ import _run

    out = _run(["engage", "--reports-dir", str(tmp_path), "--day", day])["engage"]
    assert out == {"error": "--day must be YYYY-MM-DD"}


def test_the_report_runs_with_the_labels_off_and_says_so(tmp_path):
    from agents.__main__ import _run

    ini = tmp_path / "config.ini"
    ini.write_text("[engage]\nenabled = false\n")
    out = _run(["engage", "--config", str(ini), "--reports-dir", str(_reports(tmp_path))])
    assert out["engage"]["enabled"] is False and out["engage"]["records"] == 2


def test_the_report_leaves_known_sources_out(tmp_path):
    from agents.__main__ import _run

    ini = tmp_path / "config.ini"
    ini.write_text("[known_sources]\nscanner = 203.0.113.0/24\n")
    out = _run(["engage", "--config", str(ini), "--reports-dir", str(_reports(tmp_path))])
    assert out["engage"]["records"] == 0


def test_the_report_is_read_only(tmp_path):
    from agents import __main__ as cli

    args = type("A", (), {"dry_run": False, "command": "engage", "json": False})()
    assert cli._publishes_known(args) is False
    reports = _reports(tmp_path)
    before = sorted(p.relative_to(tmp_path) for p in tmp_path.rglob("*"))
    cli._run(["engage", "--reports-dir", str(reports)])
    assert sorted(p.relative_to(tmp_path) for p in tmp_path.rglob("*")) == before


def test_json_belongs_to_engage_and_actors_only(tmp_path):
    from agents.__main__ import _run

    with pytest.raises(SystemExit):
        _run(["netclass", "--json", "--reports-dir", str(tmp_path)])
