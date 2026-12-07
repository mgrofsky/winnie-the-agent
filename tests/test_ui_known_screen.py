"""The Settings screen's Known sources part: the list, adding, editing and removing the
console's own entries (``<state>/known_sources.toml``), the audit record of each change,
the refusals, and the console's own views and decisions following a change at once."""

from __future__ import annotations

import datetime
import json
import os
import stat
import threading
from configparser import ConfigParser

import pytest
from test_ui_api_feeds_screen import OPERATOR, serve, snapshot  # noqa: F401
from ui_fixture import FakeGeo, build_tree, map_lines

from agents import knownsources, runtime
from agents.ui import knownscreen
from agents.ui.api import Api

NOW = datetime.datetime(2026, 11, 20, 12, 0, tzinfo=datetime.timezone.utc)
KNOWN_IP = "198.51.100.7"          # session A's source in the fixture tree
CONFIG = knownsources.from_entries([("lab", "192.0.2.0/28")])


@pytest.fixture
def tree(tmp_path):
    return build_tree(tmp_path / "tree")


def make_api(tree, known=CONFIG, **kw):
    kw.setdefault("cache_seconds", 0)
    kw.setdefault("actions", True)
    return Api(tree.api_paths(), operator=OPERATOR, now=lambda: NOW, known_sources=known, **kw)


def settings(api) -> dict:
    status, body = api.get("/api/settings", {})
    assert status == 200, body
    return body["known_sources"]


def console_file(tree):
    return knownsources.console_path(tree.state)


def audit(tree) -> list[dict]:
    paths = sorted((tree.reports / "response").glob("*-known-*.json"),
                   key=lambda p: p.stat().st_mtime_ns)
    return [json.loads(p.read_text()) for p in paths]


def shape(record: dict) -> dict:
    """A record's ``known_source`` without its change id, which is checked here."""
    out = dict(record)
    change = out.pop("change")
    assert isinstance(change, str) and len(change) == 16 and int(change, 16) >= 0
    return out


def save(api, name="scanner", networks="198.51.100.7\n203.0.113.0/24", mode="add",
         confirmed=True, **extra):
    return api.post("/api/settings/known/save", {"name": name, "networks": networks, "mode": mode,
                                                 "confirmed": confirmed, **extra})


# ---- the list ------------------------------------------------------------------------------

def test_the_list_shows_both_lists_and_what_takes_effect_when(tree):
    knownsources.write_console(tree.state, (knownsources.console_entry(
        "scanner", ["198.51.100.7", "2001:db8:5::/48"]),))
    body = settings(make_api(tree, known_published=True))
    assert body["entries"] == [
        {"name": "lab", "networks": ["192.0.2.0/28"], "from": "config"},
        {"name": "scanner", "networks": ["198.51.100.7/32", "2001:db8:5::/48"],
         "from": "console"}]
    assert body["problem"] is None and body["writable"] is True and body["published"] is True
    assert body["limits"] == {"entries": 64, "networks": 256, "widest_ipv4": 16,
                              "widest_ipv6": 48}
    assert settings(make_api(tree))["published"] is False
    assert settings(make_api(tree, actions=False))["writable"] is False


def test_with_no_file_the_list_holds_config_entries_and_nothing_is_written(tree):
    before = snapshot(tree.root)
    body = settings(make_api(tree))
    assert [e["from"] for e in body["entries"]] == ["config"]
    assert snapshot(tree.root) == before


# ---- adding, editing, removing -------------------------------------------------------------

def test_an_add_writes_the_file_and_an_audit_record_first(tree):
    api = make_api(tree)
    status, body = save(api)
    assert (status, body) == (200, {"ok": True, "name": "scanner",
                                    "networks": ["198.51.100.7/32", "203.0.113.0/24"],
                                    "changed": True})
    path = console_file(tree)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert knownsources.read_console(tree.state)[0][0] == "scanner"
    (record,) = audit(tree)
    assert record["timestamp"] == NOW.isoformat(timespec="seconds")
    assert shape(record["known_source"]) == {"action": "add", "name": "scanner", "before": None,
                                             "after": ["198.51.100.7/32", "203.0.113.0/24"],
                                             "by": "ui:" + OPERATOR}
    assert settings(api)["entries"][-1]["name"] == "scanner"
    assert save(api)[0] == 409                                  # exists: edit it instead
    assert len(audit(tree)) == 1


def test_an_add_or_widening_waits_for_the_confirmation(tree):
    api = make_api(tree)
    status, body = save(api, confirmed=False)
    assert status == 409 and body["needs_confirmation"] is True
    assert "never triaged" in body["error"] and "after the entry is removed" in body["error"]
    assert not console_file(tree).exists() and audit(tree) == []
    assert save(api)[0] == 200
    # Narrowing needs no confirmation; widening does.
    assert save(api, networks="198.51.100.7", mode="replace", confirmed=False)[0] == 200
    status, body = save(api, networks="198.51.100.0/24", mode="replace", confirmed=False)
    assert status == 409 and body["needs_confirmation"] is True
    assert save(api, networks="198.51.100.0/24", mode="replace")[0] == 200
    assert [(a["known_source"]["action"], a["known_source"]["before"],
             a["known_source"]["after"]) for a in audit(tree)] == [
        ("add", None, ["198.51.100.7/32", "203.0.113.0/24"]),
        ("replace", ["198.51.100.7/32", "203.0.113.0/24"], ["198.51.100.7/32"]),
        ("replace", ["198.51.100.7/32"], ["198.51.100.0/24"])]
    # The same list again changes nothing.
    assert save(api, networks="198.51.100.0/24", mode="replace")[1]["changed"] is False
    assert len(audit(tree)) == 3


def test_a_removal_is_audited_and_leaves_the_others(tree):
    api = make_api(tree)
    save(api)
    save(api, name="monitor", networks="2001:db8:7::/48")
    assert api.post("/api/settings/known/remove", {"name": "scanner"}) == (
        200, {"ok": True, "name": "scanner", "removed": True})
    assert [n for n, _ in knownsources.read_console(tree.state)] == ["monitor"]
    assert shape(audit(tree)[-1]["known_source"]) == {
        "action": "remove", "name": "scanner",
        "before": ["198.51.100.7/32", "203.0.113.0/24"], "after": None, "by": "ui:" + OPERATOR}
    assert api.post("/api/settings/known/remove", {"name": "scanner"})[0] == 404
    assert api.post("/api/settings/known/remove", {"name": "monitor"})[0] == 200
    assert knownsources.read_console(tree.state) == ()


def test_config_entries_are_never_changed_here(tree):
    api = make_api(tree)
    for status, body in (save(api, name="lab", networks="192.0.2.0/28"),
                         save(api, name="lab", networks="192.0.2.0/28", mode="replace"),
                         api.post("/api/settings/known/remove", {"name": "lab"})):
        assert status == 409 and "config.ini" in body["error"]
    assert not console_file(tree).exists() and audit(tree) == []


@pytest.mark.parametrize("payload,field", [
    ({"name": "Bad Name", "networks": "198.51.100.7"}, "name"),
    ({"name": "x" * 33, "networks": "198.51.100.7"}, "name"),
    ({"name": "scanner", "networks": "not-an-address"}, "networks"),
    ({"name": "scanner", "networks": "198.51.100.7/24"}, "networks"),        # host bits
    ({"name": "scanner", "networks": "10.0.0.0/15"}, "networks"),            # too wide here
    ({"name": "scanner", "networks": "2001:db8::/47"}, "networks"),
    ({"name": "scanner", "networks": "::ffff:10.0.0.0/104"}, "networks"),    # an IPv4 /8
    ({"name": "scanner", "networks": "\n".join(f"203.0.113.{i}" for i in range(256))
      + "\n198.51.100.1"}, "networks"),                                     # 257 items
    ({"name": "scanner", "networks": ""}, "networks"),
    ({"name": "scanner", "networks": ["198.51.100.7"]}, "networks"),
    ({"name": "scanner", "networks": "198.51.100.7", "extra": 1}, None),
    ({"name": "scanner", "networks": "198.51.100.7", "mode": "upsert"}, "mode"),
    ({"name": "scanner", "networks": "198.51.100.7", "confirmed": "yes"}, "confirmed"),
    ({"name": "scanner", "networks": "198.51.100.7", "replace_file": 1}, "replace_file"),
])
def test_each_refusal_writes_nothing(tree, payload, field):
    api = make_api(tree)
    status, body = api.post("/api/settings/known/save", {"confirmed": True, **payload})
    assert status == 400, body
    assert body.get("field") == field
    for value in ("not-an-address", "10.0.0.0", "2001:db8::", "::ffff:"):
        assert value not in body["error"]
    assert not console_file(tree).exists() and audit(tree) == []


def test_a_too_wide_range_says_to_use_config_ini(tree):
    status, body = save(make_api(tree), networks="10.0.0.0/15")
    assert status == 400 and "/16" in body["error"] and "config.ini" in body["error"]


def test_entries_are_counted_with_config_ini(tree, monkeypatch):
    monkeypatch.setattr(knownsources, "MAX_ENTRIES", 3)
    api = make_api(tree)
    assert save(api, name="one", networks="203.0.113.1")[0] == 200
    assert save(api, name="two", networks="203.0.113.2")[0] == 200
    status, body = save(api, name="three", networks="203.0.113.3")
    assert status == 400 and "more than 3 entries" in body["error"]
    assert len(audit(tree)) == 2


def test_replacing_a_missing_entry_is_not_found(tree):
    assert save(make_api(tree), mode="replace")[0] == 404
    assert not console_file(tree).exists()


# ---- the file on disk ----------------------------------------------------------------------

def test_a_refused_file_is_shown_and_a_save_replaces_it(tree):
    console_file(tree).parent.mkdir(parents=True, exist_ok=True)
    console_file(tree).write_text('[known_sources]\nscanner = ["10.0.0.0/4"]\n')
    api = make_api(tree)
    body = settings(api)
    assert body["problem"] and knownsources.CONSOLE_FILE in body["problem"]
    assert "10.0.0.0" not in body["problem"]
    assert [e["from"] for e in body["entries"]] == ["config"] and body["writable"] is True
    # The console's views use config.ini's entries; its decisions refuse.
    assert not api.known_sources.holds("10.1.2.3")
    with pytest.raises(ValueError):
        runtime.respond_settings(ConfigParser(), tree.state)
    assert body["read_failed"] is False
    # Replacing the file needs its own confirmation and flag, also when the addresses are
    # confirmed.
    for confirmed in (False, True):
        status, answer = save(api, networks="198.51.100.7", confirmed=confirmed)
        assert status == 409 and answer["needs_confirmation"] is True
        assert answer["replaces_file"] is True
        assert knownscreen.REPLACES_FILE in answer["error"]
        assert answer["networks"] == ["198.51.100.7/32"] and "10.0.0.0" not in answer["error"]
    assert "10.0.0.0" in console_file(tree).read_text() and audit(tree) == []
    assert save(api, networks="198.51.100.7", replace_file="yes")[0] == 400
    assert save(api, networks="198.51.100.7", replace_file=True)[0] == 200
    assert settings(api)["problem"] is None
    (record,) = audit(tree)
    assert record["known_source"]["before"] is None
    assert knownsources.CONSOLE_FILE in record["known_source"]["replaced_unreadable_file"]
    # A readable file is never answered with the replacement confirmation.
    status, answer = save(api, name="other", networks="203.0.113.8", confirmed=False)
    assert status == 409 and "replaces_file" not in answer


def _read_fails(monkeypatch, errno_value=24):
    """Make every read of a known sources file fail as a passing error does (EMFILE)."""
    def broken(path, cap):
        raise OSError(errno_value, "Too many open files")

    monkeypatch.setattr(knownsources, "read_regular", broken)


def test_a_read_error_refuses_every_change_and_hides_no_entry(tree, monkeypatch):
    api = make_api(tree)
    assert save(api, networks="198.51.100.7")[0] == 200
    assert save(api, name="monitor", networks="203.0.113.9")[0] == 200
    before = console_file(tree).read_bytes()
    with monkeypatch.context() as m:
        _read_fails(m)
        for status, body in (save(api, name="third", networks="203.0.113.10"),
                             save(api, name="third", networks="203.0.113.10",
                                  replace_file=True),
                             save(api, networks="198.51.100.8", mode="replace"),
                             api.post("/api/settings/known/remove", {"name": "monitor"})):
            assert (status, body) == knownscreen.READ_FAILED
            assert "198.51.100" not in body["error"] and "could not be read" in body["error"]
        # The list keeps the entries last read, says the file could not be read, and the
        # console still leaves them out.
        body = settings(api)
        assert body["read_failed"] is True and "cannot be read" in body["problem"]
        assert [e["name"] for e in body["entries"]] == ["lab", "scanner", "monitor"]
        assert api.known_sources.holds("198.51.100.7")
    assert console_file(tree).read_bytes() == before and len(audit(tree)) == 2
    # Read again, the change goes through.
    assert save(api, name="third", networks="203.0.113.10")[0] == 200
    assert settings(api)["read_failed"] is False


def test_the_audit_record_is_on_disk_before_the_change(tree, monkeypatch):
    api = make_api(tree)
    steps = []
    real_replace, real_sync = os.replace, knownsources._sync_folder
    monkeypatch.setattr(knownsources.os, "replace",
                        lambda src, dst: (steps.append(("replace", str(dst))),
                                          real_replace(src, dst))[1])
    monkeypatch.setattr(knownsources, "_sync_folder",
                        lambda folder: (steps.append(("sync", str(folder))), real_sync(folder))[1])
    assert save(api)[0] == 200
    (record_path,) = (tree.reports / "response").glob("*-known-*.json")
    assert steps == [("replace", str(record_path)), ("sync", str(record_path.parent)),
                     ("replace", str(console_file(tree))), ("sync", str(tree.state))]
    assert stat.S_IMODE(record_path.stat().st_mode) == 0o600


def test_a_folder_that_cannot_be_synced_is_answered_truly(tree, monkeypatch):
    api = make_api(tree)
    real = knownsources._sync_folder
    broken_folder = []

    def sync(folder):
        if str(folder) in broken_folder:
            raise OSError(5, "I/O error")
        real(folder)

    monkeypatch.setattr(knownsources, "_sync_folder", sync)
    # The audit record's folder: the change stops before the file is touched.
    broken_folder[:] = [str(tree.reports / "response")]
    assert save(api) == knownscreen.WRITE_FAILED
    assert not console_file(tree).exists() and audit(tree) == []
    # The console file's folder, after the rename: the change is made and answered so.
    broken_folder[:] = [str(tree.state)]
    assert save(api)[0] == 200
    assert [n for n, _ in knownsources.read_console(tree.state)] == ["scanner"]
    assert [a["known_source"].get("result") for a in audit(tree)
            if a["known_source"]["name"] == "scanner"].count("failed") == 0


def test_a_link_in_place_of_the_file_or_its_lock_is_refused(tree, tmp_path):
    other = tmp_path / "elsewhere.toml"
    other.write_text("[known_sources]\n")
    console_file(tree).parent.mkdir(parents=True, exist_ok=True)
    console_file(tree).symlink_to(other)
    api = make_api(tree)
    body = settings(api)
    assert body["writable"] is False and body["problem"]
    assert save(api)[0] == 409
    assert api.post("/api/settings/known/remove", {"name": "scanner"})[0] in (404, 409)
    assert other.read_text() == "[known_sources]\n" and audit(tree) == []
    console_file(tree).unlink()
    lock = console_file(tree).with_name(knownsources.CONSOLE_FILE + ".lock")
    lock.unlink(missing_ok=True)
    lock.symlink_to(tmp_path / "lock-elsewhere")
    assert save(api)[0] == 409
    assert not console_file(tree).exists() and not (tmp_path / "lock-elsewhere").exists()
    assert audit(tree) == []


def test_two_consoles_writing_at_once_lose_no_entry(tree):
    apis = [make_api(tree), make_api(tree)]
    errors = []

    def add(i):
        status, body = save(apis[i % 2], name=f"e{i}", networks=f"203.0.113.{i}")
        if status != 200:
            errors.append(body)

    threads = [threading.Thread(target=add, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert sorted(n for n, _ in knownsources.read_console(tree.state)) == sorted(
        f"e{i}" for i in range(20))
    assert len(audit(tree)) == 20


def test_a_name_config_ini_takes_later_is_a_problem_until_one_is_removed(tree):
    api = make_api(tree, known=knownsources.NONE)
    save(api, name="lab", networks="203.0.113.5")
    later = make_api(tree)                          # config.ini now has "lab" too
    body = settings(later)
    assert "config.ini" in body["problem"]
    cp = ConfigParser()
    cp.read_string("[known_sources]\nlab = 192.0.2.0/28\n")
    with pytest.raises(knownsources.ConfigError):
        knownsources.union(cp, tree.state)
    # The clash is marked on the console entry, which Remove clears; the config.ini entry
    # is untouched, and editing the console entry stays refused.
    assert body["entries"] == [
        {"name": "lab", "networks": ["192.0.2.0/28"], "from": "config"},
        {"name": "lab", "networks": ["203.0.113.5/32"], "from": "console", "clash": True}]
    assert save(later, name="lab", networks="203.0.113.6", mode="replace")[0] == 409
    # Saving another entry does not clear the clash: it is refused until Remove.
    status, refused = save(later, name="other", networks="203.0.113.7")
    assert status == 400 and "config.ini" in refused["error"]
    assert later.post("/api/settings/known/remove", {"name": "lab"}) == (
        200, {"ok": True, "name": "lab", "removed": True})
    assert knownsources.read_console(tree.state) == ()
    assert knownsources.union(cp, tree.state).names() == ["lab"]
    body = settings(later)
    assert body["problem"] is None and body["entries"] == [
        {"name": "lab", "networks": ["192.0.2.0/28"], "from": "config"}]
    assert sorted(a["known_source"]["action"] for a in audit(tree)) == ["add", "remove"]
    # With no console entry of that name, removing it is refused as config.ini's.
    assert later.post("/api/settings/known/remove", {"name": "lab"})[0] == 409


def test_a_name_added_to_config_ini_after_start_is_seen_without_a_restart(tree, tmp_path):
    cfg = tmp_path / "config.ini"
    cfg.write_text("[known_sources]\nlab = 192.0.2.0/28\n")
    api = make_api(tree, known_config=knownsources.config_reader(cfg))      # starts with lab
    assert save(api, name="probe", networks="203.0.113.5")[0] == 200
    assert settings(api)["problem"] is None
    cfg.write_text("[known_sources]\nlab = 192.0.2.0/28\nprobe = 198.51.100.0/24\n")
    body = settings(api)
    assert "config.ini" in body["problem"] and body["read_failed"] is False
    assert body["entries"] == [
        {"name": "lab", "networks": ["192.0.2.0/28"], "from": "config"},
        {"name": "probe", "networks": ["198.51.100.0/24"], "from": "config"},
        {"name": "probe", "networks": ["203.0.113.5/32"], "from": "console", "clash": True}]
    # A save checks against config.ini as it is now; Remove clears the clash.
    assert save(api, name="other", networks="203.0.113.7")[0] == 400
    assert save(api, name="probe", networks="203.0.113.6", mode="replace")[0] == 409
    assert api.post("/api/settings/known/remove", {"name": "probe"})[0] == 200
    assert settings(api)["problem"] is None
    # The console's own views keep the section as read at start: lab, and no probe.
    assert api.known_sources.holds("192.0.2.3") and not api.known_sources.holds("198.51.100.9")
    # A config file that cannot be read or parsed keeps the start copy for this screen.
    start = [{"name": "lab", "networks": ["192.0.2.0/28"], "from": "config"}]
    cfg.write_text("not an ini file\n")
    assert settings(api)["entries"] == start
    cfg.unlink()
    assert settings(api)["entries"] == start


def test_a_name_removed_from_config_ini_after_start_is_refused_until_a_restart(tree, tmp_path):
    cfg = tmp_path / "config.ini"
    cfg.write_text("[known_sources]\nlab = 192.0.2.0/28\n")
    api = make_api(tree, known_config=knownsources.config_reader(cfg))      # starts with lab
    assert save(api, name="probe", networks="203.0.113.5")[0] == 200
    cfg.write_text("[known_sources]\n")
    status, refused = save(api, name="lab", networks="198.51.100.7")
    assert status == 409 and "restart the console" in refused["error"]
    # Nothing was written, and the console's view keeps its entries.
    assert [n for n, _ in knownsources.read_console(tree.state)] == ["probe"]
    assert api.known_sources.holds("203.0.113.5") and api.known_sources.holds("192.0.2.3")
    assert settings(api)["problem"] is None


def test_the_config_reader_answers_none_when_it_cannot_read(tmp_path):
    cfg = tmp_path / "config.ini"
    read = knownsources.config_reader(cfg)
    assert read() is None                                       # no file
    cfg.write_text("[known_sources]\nlab = 10.0.0.0/4\n")
    assert read() is None                                       # a malformed section
    cfg.write_text("[known_sources]\nlab = 192.0.2.0/28\n")
    assert read().names() == ["lab"]


def test_a_refusal_found_before_writing_leaves_no_audit_record(tree, monkeypatch):
    api = make_api(tree)
    monkeypatch.setattr(knownsources, "console_text", lambda entries: "[known_sources]\n")
    status, body = save(api)
    assert status == 400 and knownsources.CONSOLE_FILE in body["error"]
    assert "198.51.100" not in body["error"]
    assert not console_file(tree).exists() and audit(tree) == []


def test_a_write_that_fails_after_the_audit_record_leaves_a_failed_record(tree, monkeypatch):
    api = make_api(tree)
    assert save(api, name="monitor", networks="203.0.113.9")[0] == 200
    before = console_file(tree).read_bytes()

    def broken(path, body):
        raise OSError("disk full")

    monkeypatch.setattr(knownsources, "_write_atomic", broken)
    status, body = save(api)
    assert status == 500 and body == knownscreen.WRITE_FAILED[1]
    assert console_file(tree).read_bytes() == before
    # Records of one change can share a timestamp; they are told apart by content.
    records = [a["known_source"] for a in audit(tree) if a["known_source"]["name"] == "scanner"]
    first = {"action": "add", "name": "scanner", "before": None,
             "after": ["198.51.100.7/32", "203.0.113.0/24"], "by": "ui:" + OPERATOR}
    failed = {**first, "result": "failed", "reason": "OSError"}
    records.sort(key=lambda r: "result" in r)
    assert [shape(r) for r in records] == [first, failed]
    # The failed record carries the change id of the record written before the change.
    assert records[0]["change"] == records[1]["change"]
    status, _ = api.post("/api/settings/known/remove", {"name": "monitor"})
    removes = [a["known_source"] for a in audit(tree)
               if a["known_source"]["action"] == "remove"]
    assert status == 500 and sorted(r.get("result", "") for r in removes) == ["", "failed"]
    assert len({r["change"] for r in removes}) == 1
    # Each change has its own id.
    assert len({a["known_source"]["change"] for a in audit(tree)}) == 3


def test_the_confirmation_lists_what_the_server_parsed(tree):
    api = make_api(tree)
    status, body = save(api, networks="198.51.100.7, 10.20.0.0/16\n2001:db8:5::/48\n"
                                      "203.0.113.0/26, 198.51.100.7", confirmed=False)
    assert status == 409 and body["needs_confirmation"] is True
    assert body["networks"] == ["198.51.100.7/32", "10.20.0.0/16", "2001:db8:5::/48",
                                "203.0.113.0/26"]
    assert body["more"] == 0 and body["widest"] == ["10.20.0.0/16", "2001:db8:5::/48"]
    many = "\n".join(f"203.0.113.{i}" for i in range(30))
    status, body = save(api, name="many", networks=many, confirmed=False)
    assert status == 409 and len(body["networks"]) == knownscreen.CONFIRM_SHOWN
    assert body["more"] == 30 - knownscreen.CONFIRM_SHOWN
    assert body["widest"] == ["203.0.113.0/32"]
    # A widening edit answers the same way, with the whole new list.
    assert save(api, name="many", networks=many)[0] == 200
    status, body = save(api, name="many", networks=many + "\n203.0.113.128/25",
                        mode="replace", confirmed=False)
    assert status == 409 and body["widest"] == ["203.0.113.128/25"] and body["more"] == 11


# ---- the console follows a change ------------------------------------------------------------

def _with_lines(tree):
    with open(tree.log, "a", encoding="utf-8") as f:
        for line in map_lines(tree.now - datetime.timedelta(seconds=40), 40,
                              sources=[KNOWN_IP, "203.0.113.10", "203.0.113.11"]):
            f.write(json.dumps(line) + "\n")


def _srcs(items, key="src_ip"):
    return {i.get(key) for i in items}


def test_the_console_hides_a_source_at_once_after_a_save(tree):
    _with_lines(tree)
    api = Api(tree.api_paths(), cache_seconds=3600, now=lambda: tree.now, geo=FakeGeo(),
              operator=OPERATOR, actions=True)
    records = api.get("/api/records", {"per": "200"})[1]
    assert KNOWN_IP in _srcs(records["items"]) and "known_sources" not in records
    activity = api.get("/api/activity", {"window": "7d"})[1]
    assert KNOWN_IP in _srcs(activity["items"], "src")
    overview = api.get("/api/overview", {})[1]
    assert save(api, networks=KNOWN_IP)[0] == 200
    records = api.get("/api/records", {"per": "200"})[1]
    assert KNOWN_IP not in _srcs(records["items"])
    assert records["known_sources"] == {"entries": ["scanner"], "shown": False}
    assert KNOWN_IP not in _srcs(api.get("/api/activity", {"window": "7d"})[1]["items"], "src")
    after = api.get("/api/overview", {})[1]
    assert after["totals"]["records"] < overview["totals"]["records"]
    shown = api.get("/api/records", {"per": "200", "known": "1"})[1]
    assert any(i.get("known_source") == "scanner" for i in shown["items"])
    # Removed again, the source is back.
    assert api.post("/api/settings/known/remove", {"name": "scanner"})[0] == 200
    assert KNOWN_IP in _srcs(api.get("/api/records", {"per": "200"})[1]["items"])


def test_long_window_counts_leave_out_a_source_added_to_a_console_started_with_none(tree):
    _with_lines(tree)
    api = Api(tree.api_paths(), cache_seconds=0, now=lambda: tree.now, geo=FakeGeo(),
              operator=OPERATOR, actions=True)
    for win in ("1d", "7d", "30d"):
        before = api.get("/api/map", {"window": win})[1]
        assert KNOWN_IP in _srcs(before["sources"], "src")
    assert save(api, networks=KNOWN_IP)[0] == 200
    for win in ("1d", "7d", "30d"):
        hidden = api.get("/api/map", {"window": win})[1]
        shown = api.get("/api/map", {"window": win, "known": "1"})[1]
        assert KNOWN_IP not in _srcs(hidden["sources"], "src"), win
        mine = sum(s["events"] for s in shown["sources"] if s["src"] == KNOWN_IP)
        assert mine > 0, win
        assert hidden["totals"]["events"] == shown["totals"]["events"] - mine, win
        assert sum(s["events"] for s in hidden["sources"]) == hidden["totals"]["events"], win


def test_the_console_follows_a_file_changed_elsewhere(tree):
    api = Api(tree.api_paths(), cache_seconds=3600, now=lambda: tree.now)
    assert KNOWN_IP in _srcs(api.get("/api/records", {"per": "200"})[1]["items"])
    knownsources.write_console(tree.state, (knownsources.console_entry("scanner", [KNOWN_IP]),))
    assert KNOWN_IP not in _srcs(api.get("/api/records", {"per": "200"})[1]["items"])
    os.unlink(console_file(tree))
    assert KNOWN_IP in _srcs(api.get("/api/records", {"per": "200"})[1]["items"])


def test_a_queued_item_is_refused_once_its_source_is_added_with_no_restart(tree):
    cp = ConfigParser()
    api = make_api(tree, known=knownsources.NONE,
                   respond_settings=lambda: runtime.respond_settings(cp, tree.state))
    aid = tree.ids["pending"]
    item = {i["approval"]["id"]: i for i in api.get(
        "/api/queue", {"all": "1", "per": "200"})[1]["items"]}[aid]
    subject = item["approval"]["subject"]
    assert save(api, name="owned", networks=subject)[0] == 200
    # Hidden now, as a known source's item; shown on request, and refused when approved.
    assert aid not in json.dumps(api.get("/api/queue", {"all": "1", "per": "200"})[1])
    item = {i["approval"]["id"]: i for i in api.get(
        "/api/queue", {"all": "1", "per": "200", "known": "1"})[1]["items"]}[aid]
    assert item["known_source"] == "owned"
    status, body = api.post(f"/api/queue/{aid}/approve", {"view_hash": item["view_hash"]})
    assert status == 200 and body["approval"]["result"]["ok"] is False
    assert body["approval"]["result"]["status"].startswith("refused: ")
    blocklist = tree.reports / "blocklist" / "approved.txt"
    assert not blocklist.exists() or subject not in blocklist.read_text()


# ---- permissions -------------------------------------------------------------------------

WRITES = (("/api/settings/known/save", {"name": "scanner", "networks": "198.51.100.7",
                                        "confirmed": True}),
          ("/api/settings/known/remove", {"name": "scanner"}))


def test_every_known_write_is_refused_by_a_read_only_server(tree, serve):  # noqa: F811
    c = serve(make_api(tree), actions=False)
    before = snapshot(tree.root)
    for target, payload in WRITES:
        assert c.post(target, payload) == (403, {"error": "read-only"})
    assert snapshot(tree.root) == before


def test_every_known_write_needs_the_cookie_and_the_csrf_header(tree, serve):  # noqa: F811
    c = serve(make_api(tree))
    before = snapshot(tree.root)
    for target, payload in WRITES:
        assert c.post(target, payload, cookie=False) == (401, {"error": "not signed in"})
        assert c.post(target, payload, csrf=False) == (403, {"error": "bad csrf token"})
    assert snapshot(tree.root) == before
    assert c.post(*WRITES[0])[0] == 200


def test_an_oversized_body_is_refused_before_it_is_read(tree, serve):  # noqa: F811
    c = serve(make_api(tree))
    big = {"name": "scanner", "networks": "198.51.100.7," * 2000, "confirmed": True}
    status, _, _ = c.request("POST", "/api/settings/known/save", headers={
        "Origin": f"http://{c.host}", "Content-Type": "application/json",
        "X-Winnie-CSRF": c.csrf()}, body=json.dumps(big).encode())
    assert status == 413
    status, _, _ = c.request("POST", "/api/settings/known/remove", headers={
        "Origin": f"http://{c.host}", "Content-Type": "application/json",
        "X-Winnie-CSRF": c.csrf()}, body=json.dumps({"name": "x" * 2000}).encode())
    assert status == 413
    assert not console_file(tree).exists()
    # The largest entry the form takes fits.
    full = "\n".join(f"2001:db8:{i:x}:ffff:ffff:ffff:ffff:ff00/120" for i in range(256))
    assert c.post("/api/settings/known/save", {"name": "wide", "networks": full,
                                               "confirmed": True})[0] == 200


def test_the_module_states_the_confirmation_text():
    assert "never triaged" in knownscreen.CONFIRM
