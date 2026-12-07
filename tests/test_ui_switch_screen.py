"""The Settings screen's Feature switches part (``agents.ui.switchscreen``): the view, the
save route and each refusal, the confirmation and its two bindings, the audit record, two
consoles, read-only, CSRF and the body cap, and the Configuration part's marks."""

from __future__ import annotations

import configparser
import datetime
import hashlib
import json
import os
import threading

import pytest
from test_ui_api_feeds_screen import OPERATOR, serve, snapshot  # noqa: F401
from ui_fixture import build_tree

from agents import statefile, switches
from agents.ui import settingsscreen
from agents.ui.api import Api
from agents.ui.server import ROUTE_MAX_BODY

NOW = datetime.datetime(2026, 11, 20, 12, 0, tzinfo=datetime.timezone.utc)
ROUTE = "/api/settings/switches/save"
ROUTE_CAP = ROUTE_MAX_BODY[ROUTE]
CONFIG = ("[indicators]\nenabled = true\n[behaviours]\nenabled = false\n"
          "[rules]\nyara_scan_events = banana\n")


@pytest.fixture
def tree(tmp_path):
    t = build_tree(tmp_path / "tree")
    ini_path(t).write_text(CONFIG)
    return t


def ini_path(tree):
    return tree.root.parent / "config.ini"


def reader(target):
    """config.ini as it is now, read the way every command reads it; None when it cannot be
    read."""
    def read():
        cp = configparser.ConfigParser()
        try:
            with open(target) as handle:
                cp.read_file(handle)
        except (OSError, UnicodeDecodeError, configparser.Error):
            return None
        return cp
    return read


def make_api(tree, **kw):
    kw.setdefault("cache_seconds", 0)
    kw.setdefault("actions", True)
    kw.setdefault("switch_config", reader(ini_path(tree)))
    kw.setdefault("configuration", settingsscreen.configuration(
        _parser("[indicators]\nenabled = true\n[behaviours]\nenabled = false\n")))
    return Api(tree.api_paths(), operator=OPERATOR, now=lambda: NOW, **kw)


def _parser(text):
    cp = configparser.ConfigParser()
    cp.read_string(text)
    return settingsscreen.from_running(cp)


def part(api) -> dict:
    status, body = api.get("/api/settings", {})
    assert status == 200, body
    return body["switches"]


def rows(api) -> dict:
    return {r["id"]: r for r in part(api)["switches"]}


def path(tree):
    return switches.path(tree.state)


def audit(tree) -> list[dict]:
    paths = sorted((tree.reports / "response").glob("*-switches-*.json"),
                   key=lambda p: p.stat().st_mtime_ns)
    return [json.loads(p.read_text())["switches"] for p in paths]


def save(api, values, confirm=True):
    """The console's flow: the request, then the confirmation it is answered with."""
    status, body = api.post(ROUTE, {"values": values})
    if status != 409 or not confirm:
        return status, body
    return api.post(ROUTE, confirming(values, body))


def confirming(values, body):
    """The confirmed request for the confirmation ``body``."""
    return {"values": values, "confirmed": True, "confirm_hash": body["confirm_hash"],
            "file_sha256": body["file_sha256"], "config_sha256": body["config_sha256"]}


# ---- the view ------------------------------------------------------------------------------

def test_each_switch_shows_config_ini_the_override_and_the_effective_value(tree):
    r = rows(make_api(tree))
    assert list(r) == [s.id for s in switches.SWITCHES]
    assert r["indicators.enabled"] == {
        "id": "indicators.enabled", "section": "indicators", "key": "enabled",
        "label": "Indicators", "effect": switches.BY_ID["indicators.enabled"].effect,
        "default": "on", "config": "true", "config_effective": "on", "override": None,
        "effective": "on", "origin": "config.ini", "running": "on", "held": None,
        "context": None, "pickup": list(switches.BY_ID["indicators.enabled"].readers)}
    assert r["behaviours.enabled"]["effective"] == "off"
    assert r["netclass.enabled"]["origin"] == "default" and r["netclass.enabled"]["config"] is None
    # A value the module's parser refuses: the feature does not run on it.
    assert r["rules.yara_scan_events"]["config_effective"] == "refused"
    assert r["rules.yara_scan_events"]["effective"] == "refused"
    p = part(make_api(tree))
    assert p["file"] == "none" and p["writable"] is True and p["ignored"] == []
    assert p["config_problem"] is None
    assert part(make_api(tree, actions=False))["writable"] is False


def test_with_no_file_nothing_is_written_and_the_configuration_is_as_before(tree):
    before = snapshot(tree.root)
    api = make_api(tree)
    status, body = api.get("/api/settings", {})
    assert body["configuration"] == api.configuration
    assert snapshot(tree.root) == before


def test_the_configuration_part_marks_an_overridden_key(tree):
    api = make_api(tree)
    save(api, {"indicators.enabled": "off", "netclass.names": "off"})
    conf = api.get("/api/settings", {})[1]["configuration"]
    ind = next(s for s in conf["sections"] if s["name"] == "indicators")
    assert ind["keys"] == [{"key": "enabled", "set": True, "value": "true",
                            "override": {"effective": "off", "origin": "settings.toml"}}]
    net = next(s for s in conf["sections"] if s["name"] == "netclass")
    assert net["added"] is True and net["keys"][0]["override"]["effective"] == "off"
    # The start copy is left as it was.
    assert all("override" not in k for s in api.configuration["sections"] for k in s["keys"])


# ---- saving --------------------------------------------------------------------------------

def test_any_change_waits_for_the_confirmation_which_lists_each_key(tree):
    api = make_api(tree)
    status, body = api.post(ROUTE, {"values": {"behaviours.enabled": "on",
                                               "indicators.enabled": "off"}})
    assert status == 409 and body["needs_confirmation"] is True and not path(tree).exists()
    assert body["file_sha256"] == "none" and body["dropped"] == []
    assert body["replaces_refused_file"] is False
    by = {k["id"]: k for k in body["switches"]}
    assert by["behaviours.enabled"]["before"] == "off" and by["behaviours.enabled"]["after"] == "on"
    assert by["behaviours.enabled"]["note"] == switches.BY_ID["behaviours.enabled"].on_note
    assert "behaviours_any" in by["behaviours.enabled"]["note"]
    assert "connectors" in by["behaviours.enabled"]["note"]
    assert by["indicators.enabled"]["note"] == switches.BY_ID["indicators.enabled"].off_note
    assert by["indicators.enabled"]["pickup"] == list(switches.BY_ID["indicators.enabled"].readers)
    assert body["confirm_hash"] == hashlib.sha256(switches.render(
        {"behaviours.enabled": True, "indicators.enabled": False}).encode()).hexdigest()
    assert audit(tree) == []


def test_a_confirmed_save_writes_the_file_and_an_audit_record_first(tree):
    api = make_api(tree)
    status, body = save(api, {"behaviours.enabled": "on"})
    assert status == 200 and body == {"ok": True, "changed": True, "removed": False,
                                      "keys": ["[behaviours] enabled"]}
    assert switches.read(tree.state).values == {"behaviours.enabled": True}
    assert oct(os.stat(path(tree)).st_mode & 0o777) == "0o600"
    (record,) = audit(tree)
    assert record["action"] == "save" and record["by"] == "ui:" + OPERATOR
    assert record["change"].startswith("c-") and record["added"] == ["behaviours.enabled"]
    assert record["keys"] == [{"key": "[behaviours] enabled", "before": "off", "after": "on",
                               "override_before": None, "override_after": "on"}]
    assert record["sha256_before"] is None
    assert record["sha256_after"] == hashlib.sha256(path(tree).read_bytes()).hexdigest()
    r = rows(api)["behaviours.enabled"]
    assert r["override"] == "on" and r["effective"] == "on" and r["origin"] == "settings.toml"
    assert r["running"] == "on"                     # this console's start value is unchanged


def test_no_change_answers_200_at_once_every_time(tree):
    api = make_api(tree)
    for _ in range(3):
        assert api.post(ROUTE, {"values": {"behaviours.enabled": "config"}}) == \
            (200, {"ok": True, "changed": False})
    save(api, {"behaviours.enabled": "off"})
    assert api.post(ROUTE, {"values": {"behaviours.enabled": "off"}}) == \
        (200, {"ok": True, "changed": False})
    assert len(audit(tree)) == 1


def test_setting_every_key_back_to_config_ini_removes_the_file(tree):
    api = make_api(tree)
    save(api, {"behaviours.enabled": "on", "netclass.names": "off"})
    before = hashlib.sha256(path(tree).read_bytes()).hexdigest()
    status, body = save(api, {"behaviours.enabled": "config", "netclass.names": "config"})
    assert status == 200 and body["removed"] is True and not path(tree).exists()
    last = audit(tree)[-1]
    # In the order of the allowlist, as the file holds them.
    assert last["action"] == "remove" and last["removed"] == ["behaviours.enabled", "netclass.names"]
    assert last["sha256_before"] == before and last["sha256_after"] is None


@pytest.mark.parametrize("payload, field", [
    ({}, "values"),
    ({"values": {}}, "values"),
    ({"values": []}, "values"),
    ({"values": {"rules.enabled": "on"}}, "values"),
    ({"values": {"ui.actions": "on"}}, "values"),
    ({"values": {"respond.enabled": "off"}}, "values"),
    ({"values": {"connector.otx.enabled": "on"}}, "values"),
    ({"values": {"behaviours.enabled": True}}, "values"),
    ({"values": {"behaviours.enabled": "true"}}, "values"),
    ({"values": {"behaviours.enabled": "on"}, "confirmed": "yes"}, "confirmed"),
    ({"values": {"behaviours.enabled": "on"}, "confirm_hash": "x" * 64}, "confirm_hash"),
    ({"values": {"behaviours.enabled": "on"}, "file_sha256": "NONE"}, "file_sha256"),
    ({"values": {"behaviours.enabled": "on"}, "file_sha256": 1}, "file_sha256"),
])
def test_a_malformed_request_is_refused_and_writes_nothing(tree, payload, field):
    api = make_api(tree)
    before = snapshot(tree.root)
    status, body = api.post(ROUTE, payload)
    assert status == 400 and body.get("field") == field, body
    assert snapshot(tree.root) == before


def test_an_unknown_field_is_refused(tree):
    status, body = make_api(tree).post(ROUTE, {"values": {"behaviours.enabled": "on"}, "path": "x"})
    assert status == 400 and "field" not in body


@pytest.mark.parametrize("hostile", ["<script>", "a‮b", "../../etc", "x" * 5000])
def test_hostile_ids_are_refused_without_being_echoed(tree, hostile):
    status, body = make_api(tree).post(ROUTE, {"values": {hostile: "on"}})
    assert status == 400 and hostile not in json.dumps(body)


def test_a_file_that_cannot_be_read_refuses_the_save(tree, tmp_path):
    tree.state.mkdir(parents=True, exist_ok=True)
    (tmp_path / "elsewhere.toml").write_text("[behaviours]\nenabled = true\n")
    os.symlink(tmp_path / "elsewhere.toml", path(tree))
    api = make_api(tree)
    p = part(api)
    assert p["file"] == "unreadable" and p["writable"] is False
    status, body = save(api, {"behaviours.enabled": "off"})
    assert status == 503 and "cannot be read" in body["error"]
    assert (tmp_path / "elsewhere.toml").read_text() == "[behaviours]\nenabled = true\n"
    assert audit(tree) == []


def test_a_link_at_the_lock_refuses_the_save(tree, tmp_path):
    tree.state.mkdir(parents=True, exist_ok=True)
    os.symlink(tmp_path / "target", tree.state / (switches.FILE_NAME + ".lock"))
    status, body = save(make_api(tree), {"behaviours.enabled": "off"})
    assert status == 503 and "lock" in body["error"]
    assert not (tmp_path / "target").exists() and not path(tree).exists()


@pytest.mark.parametrize("content", [b"[behaviours]\nenabled = true\nnot toml",
                                     b"enabled = true\n", b"\xff\xfe"])
def test_replacing_a_refused_file_always_asks(tree, content):
    tree.state.mkdir(parents=True, exist_ok=True)
    path(tree).write_bytes(content)
    api = make_api(tree)
    p = part(api)
    assert p["file"] == "refused" and p["problem"]
    assert all(r["override"] is None and r["origin"] != "settings.toml"
               for r in p["switches"])
    # Even "as config.ini" for a key the refused file cannot hold asks.
    status, body = api.post(ROUTE, {"values": {"behaviours.enabled": "config"}})
    assert status == 409 and body["replaces_refused_file"] is True and body["switches"] == []
    status, body = save(api, {"behaviours.enabled": "config"})
    assert status == 200 and body["removed"] is True and not path(tree).exists()
    assert audit(tree)[-1]["replaced_refused_file"] is True


def test_a_save_drops_what_a_hand_edited_file_holds_and_says_so(tree):
    tree.state.mkdir(parents=True, exist_ok=True)
    path(tree).write_text("[behaviours]\nenabled = false\n[ui]\nactions = true\n")
    api = make_api(tree)
    assert part(api)["ignored"] == ["[ui] actions: not a feature switch"]
    status, body = api.post(ROUTE, {"values": {"netclass.names": "off"}})
    assert status == 409 and body["dropped"] == ["[ui] actions: not a feature switch"]
    assert save(api, {"netclass.names": "off"})[0] == 200
    assert "[ui]" not in path(tree).read_text()
    assert switches.read(tree.state).values == {"behaviours.enabled": False, "netclass.names": False}
    assert audit(tree)[-1]["dropped"] == ["[ui] actions: not a feature switch"]


def test_the_confirmation_is_bound_to_the_requested_set(tree):
    api = make_api(tree)
    _, first = api.post(ROUTE, {"values": {"behaviours.enabled": "on"}})
    status, again = api.post(ROUTE, confirming(
        {"behaviours.enabled": "on", "netclass.names": "off"}, first))
    assert status == 409 and not path(tree).exists()
    assert again["confirm_hash"] != first["confirm_hash"]


def test_the_confirmation_is_bound_to_the_file_on_disk(tree):
    api, other = make_api(tree), make_api(tree)
    _, shown = api.post(ROUTE, {"values": {"behaviours.enabled": "on"}})
    assert save(other, {"netclass.names": "off"})[0] == 200        # the file changes
    status, again = api.post(ROUTE, confirming({"behaviours.enabled": "on"}, shown))
    assert status == 409 and again["file_sha256"] != "none"
    assert switches.read(tree.state).values == {"netclass.names": False}
    status, _ = api.post(ROUTE, confirming({"behaviours.enabled": "on"}, again))
    assert status == 200
    assert switches.read(tree.state).values == {"netclass.names": False, "behaviours.enabled": True}


def test_the_confirmation_is_bound_to_config_ini_as_it_showed_it(tree):
    api = make_api(tree)
    _, shown = api.post(ROUTE, {"values": {"behaviours.enabled": "on"}})
    assert part(api)["config_sha256"] == shown["config_sha256"]
    by = {k["id"]: k for k in shown["switches"]}
    assert by["behaviours.enabled"]["before"] == "off"
    # config.ini changes between asking and confirming: the confirmation is asked again.
    ini_path(tree).write_text(CONFIG.replace("[behaviours]\nenabled = false",
                                             "[behaviours]\nenabled = true"))
    status, again = api.post(ROUTE, confirming({"behaviours.enabled": "on"}, shown))
    assert status == 409 and not path(tree).exists() and audit(tree) == []
    assert again["config_sha256"] != shown["config_sha256"]
    by = {k["id"]: k for k in again["switches"]}
    # The new confirmation describes config.ini as it is now.
    assert by["behaviours.enabled"]["before"] == "on" and by["behaviours.enabled"]["note"] == ""
    assert api.post(ROUTE, confirming({"behaviours.enabled": "on"}, again))[0] == 200
    (record,) = audit(tree)
    assert record["config_sha256"] == again["config_sha256"]
    assert record["keys"][0]["before"] == "on"


def test_the_actor_row_and_confirmation_say_whether_actor_model_is_on_now(tree):
    ini_path(tree).write_text(CONFIG + "[actor]\nenabled = false\nmodel = false\n")
    api = make_api(tree)
    assert "[actor] model is off" in rows(api)["actor.enabled"]["context"]
    _, shown = api.post(ROUTE, {"values": {"actor.enabled": "on"}})
    (key,) = shown["switches"]
    assert key["note"] == switches.BY_ID["actor.enabled"].on_note
    assert "[actor] model is off" in key["context"] and "asks the analyst model nothing" in \
        key["context"]
    # [actor] model turned on in config.ini before the confirmation: it is asked again,
    # saying so.
    ini_path(tree).write_text(CONFIG + "[actor]\nenabled = false\nmodel = true\n")
    assert "[actor] model is on" in rows(api)["actor.enabled"]["context"]
    status, again = api.post(ROUTE, confirming({"actor.enabled": "on"}, shown))
    assert status == 409 and not path(tree).exists()
    assert "[actor] model is on" in again["switches"][0]["context"]
    assert api.post(ROUTE, confirming({"actor.enabled": "on"}, again))[0] == 200
    assert switches.read(tree.state).values == {"actor.enabled": True}


def test_turning_suricata_titles_on_asks_with_the_sentence_on_what_is_sent(tree):
    ini_path(tree).write_text(CONFIG + "[suricata]\nshow_titles = false\n")
    api = make_api(tree)
    _, shown = api.post(ROUTE, {"values": {"suricata.show_titles": "on"}})
    (key,) = shown["switches"]
    assert (key["before"], key["after"]) == ("off", "on")
    assert key["note"] == switches.BY_ID["suricata.show_titles"].on_note
    assert "licence" in key["note"] and key["context"] == ""
    assert api.post(ROUTE, confirming({"suricata.show_titles": "on"}, shown))[0] == 200
    _, off = api.post(ROUTE, {"values": {"suricata.show_titles": "off"}})
    assert off["switches"][0]["note"] == switches.BY_ID["suricata.show_titles"].off_note


def test_a_confirmation_without_the_config_binding_asks_again(tree):
    api = make_api(tree)
    _, shown = api.post(ROUTE, {"values": {"behaviours.enabled": "on"}})
    body = confirming({"behaviours.enabled": "on"}, shown)
    del body["config_sha256"]
    assert api.post(ROUTE, body)[0] == 409 and not path(tree).exists()
    assert api.post(ROUTE, {**body, "config_sha256": "x" * 64})[1]["field"] == "config_sha256"


def test_the_rows_follow_config_ini_as_it_is_now(tree):
    api = make_api(tree)
    assert rows(api)["behaviours.enabled"]["config_effective"] == "off"
    ini_path(tree).write_text("[behaviours]\nenabled = yes\n")
    r = rows(api)
    assert r["behaviours.enabled"]["config"] == "yes"
    assert r["behaviours.enabled"]["config_effective"] == "on"
    assert r["indicators.enabled"]["origin"] == "default"


def test_config_ini_that_cannot_be_read_is_stated_and_refuses_the_save(tree):
    api = make_api(tree)
    ini_path(tree).unlink()
    ini_path(tree).mkdir()
    p = part(api)
    assert p["config_problem"] and "cannot be read" in p["config_problem"]
    assert p["writable"] is False
    assert all(r["config_effective"] is None and r["effective"] is None for r in p["switches"])
    status, body = api.post(ROUTE, {"values": {"behaviours.enabled": "on"}})
    assert status == 503 and "config.ini cannot be read" in body["error"]
    assert not path(tree).exists() and audit(tree) == []


DEFAULTS_NO_RULES = "[DEFAULT]\nenabled = true\n[indicators]\nenabled = true\n"


def test_a_switch_config_ini_keeps_from_applying_shows_why_and_cannot_be_set(tree):
    ini_path(tree).write_text(DEFAULTS_NO_RULES)
    api = make_api(tree)
    r = rows(api)["rules.yara_scan_events"]
    assert "[rules]" in r["held"] and "must exist in config.ini" in r["held"]
    assert rows(api)["indicators.enabled"]["held"] is None
    status, body = api.post(ROUTE, {"values": {"rules.yara_scan_events": "off"}})
    assert status == 400 and body["field"] == "values" and "must exist" in body["error"]
    assert not path(tree).exists() and audit(tree) == []


def test_a_held_switch_left_in_the_file_is_not_shown_as_applied_and_can_be_cleared(tree):
    tree.state.mkdir(parents=True, exist_ok=True)
    path(tree).write_text("[rules]\nyara_scan_events = false\n")
    ini_path(tree).write_text(DEFAULTS_NO_RULES)
    api = make_api(tree)
    r = rows(api)["rules.yara_scan_events"]
    assert r["override"] == "off" and r["origin"] != "settings.toml" and r["effective"] == "on"
    conf = api.get("/api/settings", {})[1]["configuration"]
    assert not [k for s in conf["sections"] for k in s["keys"] if "override" in k]
    assert save(api, {"rules.yara_scan_events": "config"})[0] == 200
    assert not path(tree).exists()


def test_two_consoles_saving_at_once_keep_every_key(tree):
    apis = [make_api(tree), make_api(tree)]
    ids = [s.id for s in switches.SWITCHES]
    answers = []

    def go(i):
        body = {"values": {ids[i]: "off"}}
        for _ in range(100):
            status, answer = apis[i % 2].post(ROUTE, body)
            if status != 409:
                break
            body = confirming(body["values"], answer)
        answers.append(status)

    threads = [threading.Thread(target=go, args=(i,)) for i in range(len(ids))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert answers.count(200) == len(ids)
    assert switches.read(tree.state).values == {i: False for i in ids}
    records = audit(tree)
    assert len(records) == len(ids) and len({r["change"] for r in records}) == len(ids)


def test_a_write_that_fails_after_the_audit_record_leaves_a_failed_record(tree, monkeypatch):
    api = make_api(tree)
    save(api, {"behaviours.enabled": "on"})
    before = path(tree).read_bytes()

    def broken(target, text, check):
        raise OSError("disk full")

    monkeypatch.setattr(statefile, "write", broken)
    status, body = save(api, {"netclass.names": "off"})
    assert status == 500 and "could not be written" in body["error"]
    assert path(tree).read_bytes() == before
    first, failed = [r for r in audit(tree) if r["added"] == ["netclass.names"]]
    assert first["change"] == failed["change"] and "result" not in first
    assert failed["result"] == "failed" and failed["reason"] == "OSError"


def test_an_audit_record_that_cannot_be_written_stops_the_change(tree, monkeypatch):
    api = make_api(tree)

    def broken(target, record):
        raise OSError("read-only file system")

    monkeypatch.setattr(statefile, "write_audit", broken)
    status, _ = save(api, {"behaviours.enabled": "on"})
    assert status == 500 and not path(tree).exists()


def test_the_stored_file_is_parsed_back_before_the_swap(tree, monkeypatch):
    api = make_api(tree)
    real = statefile.read_regular

    def garbled(p, cap):
        data = real(p, cap)
        return data.replace(b"enabled = true", b"enabled = 7") if ".tmp" in str(p) else data

    monkeypatch.setattr(statefile, "read_regular", garbled)
    status, _ = save(api, {"behaviours.enabled": "on"})
    assert status == 500 and not path(tree).exists()
    assert [r.get("result") for r in audit(tree)] in ([None, "failed"], ["failed", None])
    assert not [p for p in tree.state.iterdir() if p.name.endswith(".tmp")]


# ---- permissions -----------------------------------------------------------------------------

def test_a_save_is_refused_by_a_read_only_server(tree, serve):  # noqa: F811
    c = serve(make_api(tree, actions=False), actions=False)
    before = snapshot(tree.root)
    assert c.post(ROUTE, {"values": {"behaviours.enabled": "on"}}) == (403, {"error": "read-only"})
    assert snapshot(tree.root) == before


def test_a_save_needs_the_origin_cookie_and_the_csrf_header(tree, serve):  # noqa: F811
    c = serve(make_api(tree))
    payload = {"values": {"behaviours.enabled": "on"}}
    before = snapshot(tree.root)
    assert c.post(ROUTE, payload, cookie=False) == (401, {"error": "not signed in"})
    assert c.post(ROUTE, payload, csrf=False) == (403, {"error": "bad csrf token"})
    status, _, _ = c.request("POST", ROUTE, body=json.dumps(payload).encode(), headers={
        "Origin": "http://evil.example", "Content-Type": "application/json",
        "X-Winnie-CSRF": c.csrf()})
    assert status == 403
    assert snapshot(tree.root) == before
    status, body = c.post(ROUTE, payload)
    assert status == 409 and body["needs_confirmation"] is True


def test_an_oversized_body_is_refused_before_it_is_read(tree, serve):  # noqa: F811
    c = serve(make_api(tree))
    for length in (3 * 1024 * 1024, ROUTE_CAP + 1):
        status, _, _ = c.request("POST", ROUTE, headers={
            "Origin": f"http://{c.host}", "Content-Type": "application/json",
            "X-Winnie-CSRF": c.csrf(), "Content-Length": str(length)})
        assert status == 413
    assert not path(tree).exists()
    # The largest request the form sends fits.
    values = {s.id: "config" for s in switches.SWITCHES}
    body = {"values": values, "confirmed": True, "confirm_hash": "0" * 64,
            "file_sha256": "0" * 64, "config_sha256": "0" * 64}
    assert len(json.dumps(body)) < ROUTE_CAP
    assert c.post(ROUTE, body)[0] == 200
