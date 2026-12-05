"""The file rules: ``incrementing_names`` and ``write_then_delete`` over the files and
objects a campaign's source wrote or deleted on the HTTP, FTP and S3 traps."""

import datetime
import json

import pytest

from agent_fakes import GOOD_TRIAGE, T0, FakeJsonLLM, trap_event, write_log
from agents import identity
from agents.behaviours import BehaviourMatch, RuleFile, RuleSet, load_rules
from agents.sessions import MAX_FILE_OPS_KEPT, FileOp, file_ops, parse_log
from agents.triage import findings_lines, load_records, run_triage

IP = "203.0.113.52"
OTHER = "198.51.100.23"
SEC = 1 / 60                       # one second, in the minutes ``trap_event`` takes
FINAL = T0 + datetime.timedelta(hours=3)
SCRIPT_ID, OTHER_ID, WTD_ID = "incrementing-script-names", "incrementing-file-names", \
    "write-then-delete"


# ---- synthetic events --------------------------------------------------------------------

def http_upload(name, minutes, ip=IP, size=40, task=None):
    return trap_event("http", "command", ip, task or f"http-{name}-{minutes}", minutes,
                      dst_port=80, data={"method": "POST", "path": "/upload", "status": 404,
                                         "host": "web01", "body_bytes": size,
                                         "upload_names": name, "upload_files": 1})


def http_put(path, minutes, ip=IP, size=40):
    return trap_event("http", "command", ip, f"http-put-{minutes}", minutes, dst_port=80,
                      data={"method": "PUT", "path": path, "status": 405, "host": "web01",
                            "body_bytes": size})


def http_get(path, minutes, ip=IP, task=None):
    return trap_event("http", "command", ip, task or f"http-get-{minutes}", minutes,
                      dst_port=80, data={"method": "GET", "path": path, "status": 404,
                                         "host": "web01"})


def ftp_stor(path, minutes, ip=IP, size=40):
    return trap_event("ftp", "command", ip, "ftp-1", minutes, dst_port=21,
                      data={"cmd": "STOR", "path": path, "filename": path.rsplit("/", 1)[1],
                            "size": size, "stored": True, "high_signal": True,
                            "signal": "ftp_upload"})


def ftp_dele(path, minutes, ip=IP):
    return trap_event("ftp", "command", ip, "ftp-1", minutes, dst_port=21,
                      data={"cmd": "DELE", "path": path, "filename": path.rsplit("/", 1)[1],
                            "deleted": True})


def s3(op, key, minutes, ip=IP, bucket="backups", **extra):
    return trap_event("s3", "command", ip, f"s3-{op}-{minutes}", minutes, dst_port=9000,
                      data={"operation": op, "method": "PUT", "status": 200, "bucket": bucket,
                            "key": key, **extra})


def parsed(events, tmp_path):
    return parse_log(write_log(tmp_path / "log.jsonl", events)).campaigns


def found(events, tmp_path, rules=None):
    rs = rules or load_rules()
    out = {}
    for c in parsed(events, tmp_path).values():
        for b in rs.evaluate_files(c.files):
            out.setdefault(b.id, []).append(b)
    return out


def rules(**kw) -> RuleSet:
    return RuleSet(RuleFile.model_validate({"rules": [{"id": "rr", "label": "l",
                                                       "confidence": "low", **kw}]}).rules)


# ---- the shipped rules and their bounds ----------------------------------------------------

def test_shipped_rules():
    rs = load_rules()
    by_id = {r.id: r for r in rs.rules}
    script, other, wtd = by_id[SCRIPT_ID], by_id[OTHER_ID], by_id[WTD_ID]
    assert (script.kind, script.confidence, script.min_files, script.window_seconds,
            script.extensions, script.near_spread) == ("incrementing_names", "medium", 3, 600,
                                                       "script", 100)
    assert script.script_extensions == ["php", "jsp", "jspx", "asp", "aspx", "ashx"]
    assert (other.confidence, other.extensions) == ("low", "other")
    assert (wtd.kind, wtd.confidence, wtd.within_seconds, wtd.max_bytes, wtd.min_pairs) == \
        ("write_then_delete", "low", 2, 1024, 1)
    assert "cameras" in other.label and "write-permission test" in wtd.label
    # 17 shipped rules, the fetched wordlist rule loaded or inactive.
    assert len(rs.rules) + len(rs.inactive) == 17 and rs.errors == []
    assert rs.narrative([BehaviourMatch(id=r, label="x", confidence="low", count=3)
                         for r in (SCRIPT_ID, OTHER_ID, WTD_ID)]) == []


@pytest.mark.parametrize("bad", [
    {"kind": "incrementing_names", "min_files": 1},
    {"kind": "incrementing_names", "min_files": 101},
    {"kind": "incrementing_names", "window_seconds": 0},
    {"kind": "incrementing_names", "window_seconds": 3601},
    {"kind": "incrementing_names", "near_spread": -1},
    {"kind": "incrementing_names", "extensions": "scripts"},
    {"kind": "incrementing_names", "script_extensions": []},
    {"kind": "incrementing_names", "script_extensions": [".php"]},
    {"kind": "incrementing_names", "script_extensions": ["PHP"]},
    {"kind": "incrementing_names", "script_extensions": ["php", "php"]},
    {"kind": "incrementing_names", "script_extensions": ["p" * 17]},
    {"kind": "write_then_delete", "within_seconds": 0},
    {"kind": "write_then_delete", "within_seconds": 301},
    {"kind": "write_then_delete", "max_bytes": -1},
    {"kind": "write_then_delete", "min_pairs": 0},
    {"kind": "write_then_delete", "pairs": 1},
])
def test_rule_bounds_are_enforced_at_load(bad):
    with pytest.raises(Exception):
        rules(**bad)


def test_a_disabled_rule_matches_nothing(tmp_path):
    events = [http_upload(f"shell{i}.php", i) for i in range(1, 4)]
    assert found(events, tmp_path, rules(kind="incrementing_names", enabled=False)) == {}
    assert "rr" in found(events, tmp_path, rules(kind="incrementing_names"))


# ---- what the traps' events give ---------------------------------------------------------

def test_file_ops_from_each_trap():
    ts = T0
    assert file_ops("s3", ts, {"operation": "PutObject", "bucket": "b", "key": "k/x.txt",
                               "size": 5}) == [FileOp(ts, "write", "b/k/x.txt", 5, "s3")]
    # A PutObject refused before its body was read gives the declared length.
    assert file_ops("s3", ts, {"operation": "PutObject", "bucket": "b", "key": "x",
                               "content_length": 9})[0].size == 9
    assert file_ops("s3", ts, {"operation": "CompleteMultipartUpload", "bucket": "b",
                               "key": "x", "size": 7, "parts": 3})[0].op == "write"
    assert file_ops("s3", ts, {"operation": "DeleteObject", "bucket": "b", "key": "x"}) == \
        [FileOp(ts, "delete", "b/x", None, "s3")]
    # Parts of a multipart upload, reads and bulk deletes are not files written.
    for op in ("UploadPart", "GetObject", "DeleteObjects", "ListObjectsV2"):
        assert file_ops("s3", ts, {"operation": op, "bucket": "b", "key": "x", "size": 1}) == []
    assert file_ops("ftp", ts, {"cmd": "STOR", "path": "/up/a.php", "size": 3,
                                "signal": "ftp_upload"})[0].name == "/up/a.php"
    assert file_ops("ftp", ts, {"cmd": "DELE", "path": "/up/a.php", "deleted": False}) == \
        [FileOp(ts, "delete", "/up/a.php", None, "ftp")]
    # The raw command line of either is not a file operation.
    assert file_ops("ftp", ts, {"input": "STOR a.php\r\n", "cmd": "STOR"}) == []
    assert file_ops("ftp", ts, {"input": "DELE a.php\r\n", "cmd": "DELE"}) == []
    two = file_ops("http", ts, {"method": "POST", "path": "/u", "upload_names": "a.php/b.php",
                                "upload_files": 2, "body_bytes": 90})
    assert [(f.op, f.name, f.size) for f in two] == [("write", "a.php", 90),
                                                     ("write", "b.php", 90)]
    assert file_ops("http", ts, {"method": "PUT", "path": "/x.jsp", "body_bytes": 4})[0].name \
        == "/x.jsp"
    assert file_ops("http", ts, {"method": "PUT", "path": "/x.jsp", "body_bytes": 0}) == []
    assert file_ops("http", ts, {"method": "DELETE", "path": "/x.jsp"})[0].op == "delete"
    assert file_ops("http", ts, {"method": "GET", "path": "/shell1.php"}) == []
    # Fields of the wrong type are ignored.
    assert file_ops("s3", ts, {"operation": "PutObject", "bucket": 3, "key": ["x"]}) == []
    assert file_ops("ftp", ts, {"cmd": "STOR", "path": 5, "signal": "ftp_upload"}) == []
    assert file_ops("http", ts, {"method": "POST", "upload_names": 7}) == []


SHA = "0123456789abcdef" * 4                # synthetic: not the hash of any real file
SHA_B = "fedcba9876543210" * 4


def test_a_captured_upload_carries_its_hash():
    ts = T0
    ftp = {"cmd": "STOR", "path": "/up/a.bin", "size": 3, "signal": "ftp_upload"}
    put = {"operation": "PutObject", "bucket": "b", "key": "x.bin", "size": 3}
    assert file_ops("ftp", ts, {**ftp, "sha256": SHA, "stored": True})[0].sha256 == SHA
    assert file_ops("s3", ts, {**put, "sha256": SHA, "stored": True}) == \
        [FileOp(ts, "write", "b/x.bin", 3, "s3", False, SHA)]
    # A duplicate of a file already in the quarantine has the stored file's hash.
    assert file_ops("ftp", ts, {**ftp, "sha256": SHA, "stored": False, "duplicate": True,
                                "quarantine_name": "ab.bin"})[0].sha256 == SHA
    assert file_ops("s3", ts, {**put, "sha256": SHA, "stored": False,
                               "duplicate": True})[0].sha256 == SHA


@pytest.mark.parametrize("extra", [
    {},                                                         # a line from before the hash
    {"sha256": SHA},                                            # no stored or duplicate flag
    {"sha256": SHA, "stored": False, "reason": "quarantine_disabled"},
    {"sha256": SHA, "stored": False, "reason": "quarantine_error"},
    {"stored": False, "reason": "quarantine_per_ip_bytes"},     # a quota: no hash logged
    {"sha256": SHA, "stored": True, "truncated": True, "reason": "quarantine_max_file_bytes"},
    {"sha256": SHA, "stored": "true"},
    {"sha256": SHA[:63], "stored": True},
    {"sha256": SHA + "0", "stored": True},
    {"sha256": SHA[:63] + "g", "stored": True},
    {"sha256": SHA.upper(), "stored": True},
    {"sha256": " " + SHA[1:], "stored": True},
    {"sha256": SHA + "\n", "stored": True},
    {"sha256": int(SHA, 16), "stored": True},
    {"sha256": [SHA], "stored": True},
    {"sha256": None, "stored": True},
    {"sha256": {"v": SHA}, "stored": True},
])
def test_an_upload_without_a_whole_captured_body_has_no_hash(extra):
    ts = T0
    [f] = file_ops("ftp", ts, {"cmd": "STOR", "path": "/a.bin", "size": 3,
                               "signal": "ftp_upload", **extra})
    assert (f.op, f.name, f.size, f.sha256) == ("write", "/a.bin", 3, "")
    [g] = file_ops("s3", ts, {"operation": "PutObject", "bucket": "b", "key": "x", "size": 3,
                              **extra})
    assert (g.name, g.sha256) == ("b/x", "")


def test_other_operations_never_carry_a_hash():
    ts = T0
    flags = {"sha256": SHA, "stored": True}
    # A completed multipart upload has no single captured body.
    assert file_ops("s3", ts, {"operation": "CompleteMultipartUpload", "bucket": "b",
                               "key": "x", "size": 7, **flags})[0].sha256 == ""
    assert file_ops("s3", ts, {"operation": "DeleteObject", "bucket": "b", "key": "x",
                               **flags})[0].sha256 == ""
    assert file_ops("ftp", ts, {"cmd": "DELE", "path": "/a", "deleted": True,
                                **flags})[0].sha256 == ""
    assert all(f.sha256 == "" for f in file_ops(
        "http", ts, {"method": "PUT", "path": "/x.jsp", "body_bytes": 4, **flags}))
    assert all(f.sha256 == "" for f in file_ops(
        "http", ts, {"method": "POST", "upload_names": "a.php", "body_bytes": 4, **flags}))


def test_the_campaign_and_its_record_carry_the_hashes(tmp_path):
    events = [ftp_stor("/up/a.bin", 0), s3("PutObject", "k.bin", SEC, size=8),
              s3("DeleteObject", "k.bin", 2 * SEC), ftp_dele("/up/a.bin", 3 * SEC)]
    events[0]["data"]["sha256"] = SHA
    events[1]["data"].update(sha256=SHA_B, stored=True)
    log = write_log(tmp_path / "log.jsonl", events)
    files = {c.protocol: [(f.op, f.sha256) for f in c.files]
             for c in parse_log(log).campaigns.values()}
    assert files == {"ftp": [("write", SHA), ("delete", "")],
                     "s3": [("write", SHA_B), ("delete", "")]}
    run_triage(log, tmp_path / "reports", None, now=FINAL, rules=load_rules())
    records = {r.protocol: r for r in load_records(tmp_path / "reports")}
    assert [(f.op, f.name, f.size, f.service, f.sha256) for f in records["s3"].files] == \
        [("write", "backups/k.bin", 8, "s3", SHA_B), ("delete", "backups/k.bin", None, "s3", "")]
    assert records["ftp"].files[0].sha256 == SHA
    # The file rules read the same operations as before.
    assert [b.id for b in records["s3"].behaviours] == [WTD_ID]


def test_a_record_keeps_at_most_files_kept_entries_of_long_names(tmp_path):
    from agents.triage import FILES_KEPT

    events = [s3("PutObject", f"{i:04d}" + "k" * 600, i * SEC / 10, size=1,
                 sha256=SHA, stored=True) for i in range(FILES_KEPT + 50)]
    log = write_log(tmp_path / "log.jsonl", events)
    run_triage(log, tmp_path / "reports", None, now=FINAL)
    [r] = load_records(tmp_path / "reports")
    assert len(r.files) == FILES_KEPT
    assert all(len(f.name) <= 500 and f.sha256 == SHA for f in r.files)
    assert r.files[0].name.startswith("backups/0000")


def test_a_record_from_before_the_files_list_reads_back_unchanged(tmp_path):
    from agents.triage import FileEntry, TriageRecord

    log = write_log(tmp_path / "log.jsonl", [http_get("/", 0)])
    run_triage(log, tmp_path / "reports", None, now=FINAL)
    [record] = load_records(tmp_path / "reports")
    raw = record.model_dump(mode="json")
    assert raw.pop("files") == []
    old = TriageRecord.model_validate(raw)
    assert old.files == []
    assert old.model_dump(mode="json", exclude={"files"}) == raw
    for bad in ("A" * 64, "0" * 63, "x" * 64):
        with pytest.raises(Exception):
            FileEntry(at="2026-01-01T00:00:00+00:00", op="write", name="a", sha256=bad)
    with pytest.raises(Exception):
        FileEntry(at="2026-01-01T00:00:00+00:00", op="read", name="a")


def test_file_ops_are_capped_per_campaign_and_merge_bounded(tmp_path):
    events = [s3("PutObject", f"f{i}.bin", i * SEC / 10, size=1) for i in range(1000)]
    [c] = parsed(events, tmp_path).values()
    assert len(c.files) == MAX_FILE_OPS_KEPT
    assert all(len(f.name) <= 500 for f in c.files)
    long = parsed([s3("PutObject", "k" * 5000, 0, size=1)], tmp_path)
    assert len(next(iter(long.values())).files[0].name) <= 500


# ---- incrementing names -------------------------------------------------------------------

@pytest.mark.parametrize("names", [
    ["shell1.php", "shell2.php", "shell3.php"],
    ["cl1217.jsp", "f1219a.jsp", "z1219.jsp"],          # short names around nearby numbers
    ["a.jsp", "b.jsp", "c.jsp"],                        # one changed character
    ["up_7.aspx", "up_19.aspx", "up_23.aspx"],
    ["x1y1.ashx", "x1y2.ashx", "x2y9.ashx"],            # two digit runs
    ["Shell1.PHP", "shell2.php", "SHELL3.php"],         # any case
])
def test_incrementing_script_names_match_on_every_trap(names, tmp_path):
    for make in (lambda n, m: http_upload(n, m), lambda n, m: ftp_stor(f"/www/{n}", m),
                 lambda n, m: s3("PutObject", f"site/{n}", m, size=40),
                 lambda n, m: http_put(f"/uploads/{n}", m)):
        got = found([make(n, i) for i, n in enumerate(names)], tmp_path)
        assert list(got) == [SCRIPT_ID], (names, got)
        [b] = got[SCRIPT_ID]
        assert b.count == 3 and b.kind == "incrementing_names"
        assert [n.lower() for n in b.names] == [n.lower() for n in names]


def test_other_extensions_go_to_the_low_rule_only(tmp_path):
    got = found([ftp_stor(f"/pics/img{i:03d}.jpg", i) for i in range(1, 6)], tmp_path)
    assert list(got) == [OTHER_ID] and got[OTHER_ID][0].count == 5
    assert got[OTHER_ID][0].confidence == "low"


@pytest.mark.parametrize("names", [
    ["shell1.php", "shell2.php"],                                # two files
    ["index.php", "config.php", "upload.php"],                   # unrelated names
    ["shell1.php", "shell1.php", "shell1.php"],                  # one name three times
    ["a8f3e.php", "b71c2.php", "c0d9f.php"],                     # random names
    ["cl1217.jsp", "f5219a.jsp", "z9219.jsp"],                   # numbers far apart
    ["ab.jsp", "cd.jsp", "ef.jsp"],                              # two characters changed
    ["shell1.php", "shell2.jsp", "shell3.aspx"],                 # three shapes
])
def test_non_incrementing_names_do_not_match(names, tmp_path):
    assert found([http_upload(n, i) for i, n in enumerate(names)], tmp_path) == {}


def test_multipart_parts_and_retries_are_not_distinct_files(tmp_path):
    events = []
    for i in range(1, 4):
        events.append(s3("UploadPart", "dump.php", i, part_number=i, size=10))
    events.append(s3("CompleteMultipartUpload", "dump.php", 4, size=30, parts=3))
    events += [s3("PutObject", "shell1.php", 5 + i * SEC, size=40) for i in range(5)]
    assert found(events, tmp_path) == {}


def test_names_spread_over_more_than_the_window_do_not_match(tmp_path):
    events = [http_upload(f"shell{i}.php", i * 6) for i in range(1, 4)]     # 12 minutes
    assert found(events, tmp_path) == {}


def test_requests_for_numbered_scripts_alone_do_not_match(tmp_path):
    # A scanner's wordlist asks for shell1.php, shell2.php, ...: requests, not writes.
    events = [http_get(f"/shell{i}.php", i * SEC) for i in range(1, 50)]
    assert found(events, tmp_path) == {}


def test_long_and_unprintable_names_are_left_out(tmp_path):
    long = [http_upload("a" * 121 + f"{i}.php", i) for i in range(1, 4)]
    assert found(long, tmp_path) == {}
    odd = [http_upload(f"s​{i}.php", i) for i in range(1, 4)]
    assert found(odd, tmp_path) == {}


def test_a_match_lists_at_most_eight_names(tmp_path):
    got = found([http_upload(f"s{i}.php", i * SEC) for i in range(1, 40)], tmp_path)
    [b] = got[SCRIPT_ID]
    assert b.count == 39 and len(b.names) == 8


def test_a_later_burst_after_an_early_write_of_one_name_matches(tmp_path):
    # shell1.php at 0 s and again at 700 s, then shell2 and shell3 at 701 and 702 s.
    events = [http_upload("shell1.php", 0), http_upload("shell1.php", 700 * SEC),
              http_upload("shell2.php", 701 * SEC), http_upload("shell3.php", 702 * SEC)]
    [b] = found(events, tmp_path)[SCRIPT_ID]
    assert b.count == 3 and b.names == ["shell1.php", "shell2.php", "shell3.php"]
    # Without the second write of shell1.php the three names span more than the window.
    assert found([events[0]] + events[2:], tmp_path) == {}


def test_a_name_written_again_inside_the_window_is_one_file(tmp_path):
    events = [http_upload(n, i * SEC) for i, n in
              enumerate(["shell1.php", "shell2.php", "shell1.php", "shell2.php", "shell1.php"])]
    assert found(events, tmp_path) == {}
    [b] = found(events + [http_upload("shell3.php", 6 * SEC)], tmp_path)[SCRIPT_ID]
    assert b.count == 3 and sorted(b.names) == ["shell1.php", "shell2.php", "shell3.php"]


# ---- write then delete --------------------------------------------------------------------

def test_s3_write_then_delete_of_a_small_object_matches(tmp_path):
    events = [s3("PutObject", "perm-test.txt", 0, size=12),
              s3("DeleteObject", "perm-test.txt", 0.35 * SEC, status=204)]
    got = found(events, tmp_path)
    assert list(got) == [WTD_ID]
    [b] = got[WTD_ID]
    assert (b.count, b.names, b.kind) == (1, ["perm-test.txt"], "write_then_delete")


def test_ftp_and_http_write_then_delete_match(tmp_path):
    ftp = [ftp_stor("/pub/t.txt", 0, size=4), ftp_dele("/pub/t.txt", SEC)]
    assert list(found(ftp, tmp_path)) == [WTD_ID]
    http = [http_put("/dav/t.txt", 0, size=4),
            trap_event("http", "command", IP, "h", SEC, dst_port=80,
                       data={"method": "DELETE", "path": "/dav/t.txt", "status": 405})]
    assert list(found(http, tmp_path)) == [WTD_ID]


def http_delete(path, minutes, ip=IP):
    return trap_event("http", "command", ip, f"http-del-{minutes}", minutes, dst_port=80,
                      data={"method": "DELETE", "path": path, "status": 405, "host": "web01"})


@pytest.mark.parametrize("path", ["/t.txt", "/uploads/t.txt", "/a/b/t.txt"])
def test_an_http_delete_pairs_with_a_multipart_upload_by_its_last_segment(path, tmp_path):
    events = [http_upload("t.txt", 0, size=12), http_delete(path, SEC)]
    [b] = found(events, tmp_path)[WTD_ID]
    assert b.count == 1 and b.names == ["t.txt"]


@pytest.mark.parametrize("events", [
    [http_upload("t.txt", 0, size=12), trap_event(
        "http", "command", IP, "d", SEC, dst_port=80,
        data={"method": "DELETE", "path": "/uploads/u.txt", "status": 405})],
    [http_upload("t.txt", 0, size=12), trap_event(
        "http", "command", IP, "d", 3 * SEC, dst_port=80,
        data={"method": "DELETE", "path": "/t.txt", "status": 405})],
    [http_put("/a/t.txt", 0, size=4), trap_event(
        "http", "command", IP, "d", SEC, dst_port=80,
        data={"method": "DELETE", "path": "/b/t.txt", "status": 405})],
    [ftp_stor("/a/t.txt", 0, size=4), ftp_dele("/b/t.txt", SEC)],
    [s3("PutObject", "a/t.txt", 0, size=4), s3("DeleteObject", "b/t.txt", SEC)],
])
def test_other_paths_with_the_same_last_segment_do_not_pair(events, tmp_path):
    assert WTD_ID not in found(events, tmp_path)


def test_one_multipart_upload_pairs_with_one_delete(tmp_path):
    events = [http_upload("t.txt", 0, size=12), http_delete("/t.txt", 0.2 * SEC),
              http_delete("/uploads/t.txt", 0.4 * SEC)]
    assert found(events, tmp_path)[WTD_ID][0].count == 1


@pytest.mark.parametrize("events", [
    [s3("PutObject", "a.txt", 0, size=12), s3("DeleteObject", "b.txt", 0.5 * SEC)],
    [s3("PutObject", "a.txt", 0, size=12), s3("DeleteObject", "a.txt", 2.5 * SEC)],
    [s3("PutObject", "a.txt", 0, size=5000), s3("DeleteObject", "a.txt", 0.5 * SEC)],
    [s3("PutObject", "a.txt", 0), s3("DeleteObject", "a.txt", 0.5 * SEC)],     # size unknown
    [s3("DeleteObject", "a.txt", 0), s3("PutObject", "a.txt", 0.5 * SEC, size=1)],
    [s3("PutObject", "a.txt", 0, bucket="one", size=1),
     s3("DeleteObject", "a.txt", 0.5 * SEC, bucket="two")],
    [s3("PutObject", "a.txt", 0, size=1),
     s3("DeleteObject", "a.txt", 0.5 * SEC, ip=OTHER)],
])
def test_other_write_and_delete_shapes_do_not_match(events, tmp_path):
    assert WTD_ID not in found(events, tmp_path)


def test_each_write_pairs_with_one_delete(tmp_path):
    events = [s3("PutObject", "a.txt", 0, size=1), s3("DeleteObject", "a.txt", 0.2 * SEC),
              s3("DeleteObject", "a.txt", 0.4 * SEC)]
    assert found(events, tmp_path)[WTD_ID][0].count == 1
    two = rules(kind="write_then_delete", min_pairs=2)
    assert found(events, tmp_path, two) == {}


def test_no_size_condition_when_max_bytes_is_zero(tmp_path):
    events = [s3("PutObject", "a.bin", 0), s3("DeleteObject", "a.bin", 0.5 * SEC)]
    assert "rr" in found(events, tmp_path, rules(kind="write_then_delete", max_bytes=0))


# ---- the daily noise ---------------------------------------------------------------------

def test_noise_shapes_stay_quiet(tmp_path):
    sip = [trap_event("sip", "auth_attempt", IP, f"sip-{i}", i / 400, dst_port=5060,
                      transport="udp", client="friendly-scanner", username="100",
                      password=f"p{i}", data={"nonce_verified": True, "method": "digest"})
           for i in range(3000)]
    get = [http_get("/wp-login.php", i / 2500, task=f"h{i}") for i in range(10_000)]
    post = [trap_event("http", "command", IP, f"p{i}", i / 2500, dst_port=80,
                       data={"method": "POST", "path": "/xmlrpc.php", "status": 405,
                             "host": "web01", "body_bytes": 300})
            for i in range(10_000)]
    ssh = []
    for k in range(200):
        base = {"level": "INFO", "task_name": f"session-{k}", "src_ip": IP, "src_port": 5000,
                "dst_ip": "10.0.0.5", "dst_port": 22, "sensor_name": "t",
                "sensor_protocol": "ssh"}
        t = (T0 + datetime.timedelta(seconds=k * 7 + (k % 5) * 13))
        for i in range(5):
            ssh.append(dict(base, timestamp=(t + datetime.timedelta(seconds=i)).isoformat(),
                            message="Authentication failed", username="root",
                            password=f"pw{i}"))
        ssh.append(dict(base, timestamp=(t + datetime.timedelta(seconds=6)).isoformat(),
                        message="SSH connection closed"))
    campaigns = parsed(sip + get + post + ssh, tmp_path)
    assert all(c.files == [] for c in campaigns.values())
    assert found(sip + get + post + ssh, tmp_path) == {}


# ---- triage: records -----------------------------------------------------------------------

def _log():
    return ([http_upload(f"shell{i}.php", i) for i in range(1, 4)]
            + [s3("PutObject", "w.txt", 0, size=8), s3("DeleteObject", "w.txt", 0.4 * SEC)]
            + [http_upload("index.php", 0, ip=OTHER)])


def _matches(reports):
    return {(r.protocol, b.id): b for r in load_records(reports) for b in r.behaviours}


def test_matched_records_carry_the_names(tmp_path):
    log = write_log(tmp_path / "log.jsonl", _log())
    run_triage(log, tmp_path / "reports", None, now=FINAL, rules=load_rules())
    got = _matches(tmp_path / "reports")
    assert sorted(got) == [("http", SCRIPT_ID), ("s3", WTD_ID)]
    assert got[("http", SCRIPT_ID)].names == ["shell1.php", "shell2.php", "shell3.php"]
    records = load_records(tmp_path / "reports")
    r = next(r for r in records if r.protocol == "http" and r.src_ip == IP)
    line = next(x for x in findings_lines(r) if x.startswith("incrementing script"))
    assert line.endswith("medium confidence, 3 files: shell1.php, shell2.php, shell3.php")
    assert identity.of_record(r) == {"class": "behaviour",
                                     "label": "Incrementing script file names written"}
    w = next(r for r in records if r.protocol == "s3")
    assert findings_lines(w)[0].endswith("low confidence, 1 file: w.txt")
    assert not any(r.behaviours for r in records if r.src_ip == OTHER)


@pytest.mark.usefixtures("public_test_net")
def test_a_file_match_changes_nothing_else_and_asks_no_model(tmp_path):
    from agents.detect import blocklist_rows, record_reasons

    runs = {}
    for name, rs in (("plain", None), ("found", load_rules())):
        (tmp_path / name).mkdir()
        llm = FakeJsonLLM(GOOD_TRIAGE)
        log = write_log(tmp_path / name / "log.jsonl", _log())
        run_triage(log, tmp_path / name / "reports", llm, now=FINAL, rules=rs)
        runs[name] = ({r.id: r for r in load_records(tmp_path / name / "reports")}, llm)
    (plain, plain_llm), (found_, found_llm) = runs["plain"], runs["found"]
    assert plain.keys() == found_.keys()
    assert sum(1 for r in found_.values() if r.behaviours) == 2
    # The model is asked exactly as it would be without the rules.
    assert len(found_llm.calls) == len(plain_llm.calls)
    for r in found_.values():
        p = plain[r.id]
        assert r.model_dump(exclude={"behaviours"}) == p.model_dump(exclude={"behaviours"})
        assert record_reasons(r) == record_reasons(p)
    assert blocklist_rows(list(found_.values()), now=FINAL) == \
        blocklist_rows(list(plain.values()), now=FINAL)


def test_the_read_only_report_counts_the_rules(tmp_path):
    from agents.triage import behaviour_report

    log = write_log(tmp_path / "log.jsonl", _log())
    report = behaviour_report(log, load_rules(), now=FINAL)
    assert report["rules"][SCRIPT_ID]["records"] == 1
    assert report["rules"][WTD_ID]["records"] == 1


def test_a_playbook_condition_can_name_the_rule(tmp_path):
    from agents.playbooks import Conditions, derive_facts, matches

    log = write_log(tmp_path / "log.jsonl", _log())
    run_triage(log, tmp_path / "reports", None, now=FINAL, rules=load_rules())
    records = load_records(tmp_path / "reports")
    hit = next(r for r in records if r.protocol == "http" and r.src_ip == IP)
    miss = next(r for r in records if r.src_ip == OTHER)
    cond = Conditions(behaviours_any=[SCRIPT_ID])
    assert matches(cond, hit, derive_facts(hit))
    assert not matches(cond, miss, derive_facts(miss))


def test_names_on_a_match_are_bounded_text():
    with pytest.raises(Exception):
        BehaviourMatch(id=SCRIPT_ID, label="l", confidence="low", count=9,
                       names=[f"s{i}.php" for i in range(9)])
    with pytest.raises(Exception):
        BehaviourMatch(id=SCRIPT_ID, label="l", confidence="low", count=1, names=["x" * 121])
    with pytest.raises(Exception):
        BehaviourMatch(id=SCRIPT_ID, label="l", confidence="low", count=1, names=[""])
    hostile = BehaviourMatch(id=SCRIPT_ID, label="l", confidence="low", count=1,
                             names=["<img src=x onerror=alert(1)>.php"])
    assert json.loads(hostile.model_dump_json())["names"] == ["<img src=x onerror=alert(1)>.php"]
