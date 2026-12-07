"""The Settings screen's Feature switches part (``agents.ui.switchscreen``): the view, the
save route and each refusal, the confirmation and its two bindings, the audit record, two
consoles, read-only, CSRF and the body cap, and the Configuration part's marks."""

from __future__ import annotations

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
CONFIG = {"indicators.enabled": "true", "actor.enabled": "false", "netclass.enabled": None,
          "suricata.show_titles": "banana"}


@pytest.fixture
def tree(tmp_path):
    return build_tree(tmp_path / "tree")


def make_api(tree, **kw):
    kw.setdefault("cache_seconds", 0)
    kw.setdefault("actions", True)
    kw.setdefault("switch_config", CONFIG)
    kw.setdefault("configuration", settingsscreen.configuration(
        _parser("[indicators]\nenabled = true\n[actor]\nenabled = false\n")))
    return Api(tree.api_paths(), operator=OPERATOR, now=lambda: NOW, **kw)


def _parser(text):
    import configparser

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
    return api.post(ROUTE, {"values": values, "confirmed": True,
                            "confirm_hash": body["confirm_hash"],
                            "file_sha256": body["file_sha256"]})


# ---- the view ------------------------------------------------------------------------------

def test_each_switch_shows_config_ini_the_override_and_the_effective_value(tree):
    r = rows(make_api(tree))
    assert list(r) == [s.id for s in switches.SWITCHES]
    assert r["indicators.enabled"] == {
        "id": "indicators.enabled", "section": "indicators", "key": "enabled",
        "label": "Indicators", "effect": switches.BY_ID["indicators.enabled"].effect,
        "default": "on", "config": "true", "config_effective": "on", "override": None,
        "effective": "on", "origin": "config.ini", "running": "on",
        "pickup": list(switches.BY_ID["indicators.enabled"].readers)}
    assert r["actor.enabled"]["effective"] == "off"
    assert r["netclass.enabled"]["origin"] == "default" and r["netclass.enabled"]["config"] is None
    # A value the strict parser refuses: not valid in config.ini.
    assert r["suricata.show_titles"]["config_effective"] is None
    p = part(make_api(tree))
    assert p["file"] == "none" and p["writable"] is True and p["ignored"] == []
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
    status, body = api.post(ROUTE, {"values": {"actor.enabled": "on",
                                               "indicators.enabled": "off"}})
    assert status == 409 and body["needs_confirmation"] is True and not path(tree).exists()
    assert body["file_sha256"] == "none" and body["dropped"] == []
    assert body["replaces_refused_file"] is False
    by = {k["id"]: k for k in body["switches"]}
    assert by["actor.enabled"]["before"] == "off" and by["actor.enabled"]["after"] == "on"
    assert by["actor.enabled"]["note"] == switches.BY_ID["actor.enabled"].on_note
    assert "[actor] model" in by["actor.enabled"]["note"]
    assert by["indicators.enabled"]["note"] == ""             # turned off: nothing made possible
    assert by["indicators.enabled"]["pickup"] == list(switches.BY_ID["indicators.enabled"].readers)
    assert body["confirm_hash"] == hashlib.sha256(switches.render(
        {"actor.enabled": True, "indicators.enabled": False}).encode()).hexdigest()
    assert audit(tree) == []


def test_a_confirmed_save_writes_the_file_and_an_audit_record_first(tree):
    api = make_api(tree)
    status, body = save(api, {"actor.enabled": "on"})
    assert status == 200 and body == {"ok": True, "changed": True, "removed": False,
                                      "keys": ["[actor] enabled"]}
    assert switches.read(tree.state).values == {"actor.enabled": True}
    assert oct(os.stat(path(tree)).st_mode & 0o777) == "0o600"
    (record,) = audit(tree)
    assert record["action"] == "save" and record["by"] == "ui:" + OPERATOR
    assert record["change"].startswith("c-") and record["added"] == ["actor.enabled"]
    assert record["keys"] == [{"key": "[actor] enabled", "before": "off", "after": "on",
                               "override_before": None, "override_after": "on"}]
    assert record["sha256_before"] is None
    assert record["sha256_after"] == hashlib.sha256(path(tree).read_bytes()).hexdigest()
    r = rows(api)["actor.enabled"]
    assert r["override"] == "on" and r["effective"] == "on" and r["origin"] == "settings.toml"
    assert r["running"] == "on"                     # this console's start value is unchanged


def test_no_change_answers_200_at_once_every_time(tree):
    api = make_api(tree)
    for _ in range(3):
        assert api.post(ROUTE, {"values": {"actor.enabled": "config"}}) == \
            (200, {"ok": True, "changed": False})
    save(api, {"actor.enabled": "off"})
    assert api.post(ROUTE, {"values": {"actor.enabled": "off"}}) == \
        (200, {"ok": True, "changed": False})
    assert len(audit(tree)) == 1


def test_setting_every_key_back_to_config_ini_removes_the_file(tree):
    api = make_api(tree)
    save(api, {"actor.enabled": "on", "netclass.names": "off"})
    before = hashlib.sha256(path(tree).read_bytes()).hexdigest()
    status, body = save(api, {"actor.enabled": "config", "netclass.names": "config"})
    assert status == 200 and body["removed"] is True and not path(tree).exists()
    last = audit(tree)[-1]
    # In the order of the allowlist, as the file holds them.
    assert last["action"] == "remove" and last["removed"] == ["netclass.names", "actor.enabled"]
    assert last["sha256_before"] == before and last["sha256_after"] is None


@pytest.mark.parametrize("payload, field", [
    ({}, "values"),
    ({"values": {}}, "values"),
    ({"values": []}, "values"),
    ({"values": {"rules.enabled": "on"}}, "values"),
    ({"values": {"ui.actions": "on"}}, "values"),
    ({"values": {"respond.enabled": "off"}}, "values"),
    ({"values": {"connector.otx.enabled": "on"}}, "values"),
    ({"values": {"actor.enabled": True}}, "values"),
    ({"values": {"actor.enabled": "true"}}, "values"),
    ({"values": {"actor.enabled": "on"}, "confirmed": "yes"}, "confirmed"),
    ({"values": {"actor.enabled": "on"}, "confirm_hash": "x" * 64}, "confirm_hash"),
    ({"values": {"actor.enabled": "on"}, "file_sha256": "NONE"}, "file_sha256"),
    ({"values": {"actor.enabled": "on"}, "file_sha256": 1}, "file_sha256"),
])
def test_a_malformed_request_is_refused_and_writes_nothing(tree, payload, field):
    api = make_api(tree)
    before = snapshot(tree.root)
    status, body = api.post(ROUTE, payload)
    assert status == 400 and body.get("field") == field, body
    assert snapshot(tree.root) == before


def test_an_unknown_field_is_refused(tree):
    status, body = make_api(tree).post(ROUTE, {"values": {"actor.enabled": "on"}, "path": "x"})
    assert status == 400 and "field" not in body


@pytest.mark.parametrize("hostile", ["<script>", "a‮b", "../../etc", "x" * 5000])
def test_hostile_ids_are_refused_without_being_echoed(tree, hostile):
    status, body = make_api(tree).post(ROUTE, {"values": {hostile: "on"}})
    assert status == 400 and hostile not in json.dumps(body)


def test_a_file_that_cannot_be_read_refuses_the_save(tree, tmp_path):
    tree.state.mkdir(parents=True, exist_ok=True)
    (tmp_path / "elsewhere.toml").write_text("[actor]\nenabled = true\n")
    os.symlink(tmp_path / "elsewhere.toml", path(tree))
    api = make_api(tree)
    p = part(api)
    assert p["file"] == "unreadable" and p["writable"] is False
    status, body = save(api, {"actor.enabled": "off"})
    assert status == 503 and "cannot be read" in body["error"]
    assert (tmp_path / "elsewhere.toml").read_text() == "[actor]\nenabled = true\n"
    assert audit(tree) == []


def test_a_link_at_the_lock_refuses_the_save(tree, tmp_path):
    tree.state.mkdir(parents=True, exist_ok=True)
    os.symlink(tmp_path / "target", tree.state / (switches.FILE_NAME + ".lock"))
    status, body = save(make_api(tree), {"actor.enabled": "off"})
    assert status == 503 and "lock" in body["error"]
    assert not (tmp_path / "target").exists() and not path(tree).exists()


@pytest.mark.parametrize("content", [b"[actor]\nenabled = true\nnot toml",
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
    status, body = api.post(ROUTE, {"values": {"actor.enabled": "config"}})
    assert status == 409 and body["replaces_refused_file"] is True and body["switches"] == []
    status, body = save(api, {"actor.enabled": "config"})
    assert status == 200 and body["removed"] is True and not path(tree).exists()
    assert audit(tree)[-1]["replaced_refused_file"] is True


def test_a_save_drops_what_a_hand_edited_file_holds_and_says_so(tree):
    tree.state.mkdir(parents=True, exist_ok=True)
    path(tree).write_text("[actor]\nenabled = false\n[ui]\nactions = true\n")
    api = make_api(tree)
    assert part(api)["ignored"] == ["[ui] actions: not a feature switch"]
    status, body = api.post(ROUTE, {"values": {"netclass.names": "off"}})
    assert status == 409 and body["dropped"] == ["[ui] actions: not a feature switch"]
    assert save(api, {"netclass.names": "off"})[0] == 200
    assert "[ui]" not in path(tree).read_text()
    assert switches.read(tree.state).values == {"actor.enabled": False, "netclass.names": False}
    assert audit(tree)[-1]["dropped"] == ["[ui] actions: not a feature switch"]


def test_the_confirmation_is_bound_to_the_requested_set(tree):
    api = make_api(tree)
    _, first = api.post(ROUTE, {"values": {"actor.enabled": "on"}})
    status, again = api.post(ROUTE, {"values": {"actor.enabled": "on", "netclass.names": "off"},
                                     "confirmed": True, "confirm_hash": first["confirm_hash"],
                                     "file_sha256": first["file_sha256"]})
    assert status == 409 and not path(tree).exists()
    assert again["confirm_hash"] != first["confirm_hash"]


def test_the_confirmation_is_bound_to_the_file_on_disk(tree):
    api, other = make_api(tree), make_api(tree)
    _, shown = api.post(ROUTE, {"values": {"actor.enabled": "on"}})
    assert save(other, {"netclass.names": "off"})[0] == 200        # the file changes
    status, again = api.post(ROUTE, {"values": {"actor.enabled": "on"}, "confirmed": True,
                                     "confirm_hash": shown["confirm_hash"],
                                     "file_sha256": shown["file_sha256"]})
    assert status == 409 and again["file_sha256"] != "none"
    assert switches.read(tree.state).values == {"netclass.names": False}
    status, _ = api.post(ROUTE, {"values": {"actor.enabled": "on"}, "confirmed": True,
                                 "confirm_hash": again["confirm_hash"],
                                 "file_sha256": again["file_sha256"]})
    assert status == 200
    assert switches.read(tree.state).values == {"netclass.names": False, "actor.enabled": True}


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
            body = {**body, "confirmed": True, "confirm_hash": answer["confirm_hash"],
                    "file_sha256": answer["file_sha256"]}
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
    save(api, {"actor.enabled": "on"})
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
    status, _ = save(api, {"actor.enabled": "on"})
    assert status == 500 and not path(tree).exists()


def test_the_stored_file_is_parsed_back_before_the_swap(tree, monkeypatch):
    api = make_api(tree)
    real = statefile.read_regular

    def garbled(p, cap):
        data = real(p, cap)
        return data.replace(b"enabled = true", b"enabled = 7") if ".tmp" in str(p) else data

    monkeypatch.setattr(statefile, "read_regular", garbled)
    status, _ = save(api, {"actor.enabled": "on"})
    assert status == 500 and not path(tree).exists()
    assert [r.get("result") for r in audit(tree)] in ([None, "failed"], ["failed", None])
    assert not [p for p in tree.state.iterdir() if p.name.endswith(".tmp")]


# ---- permissions -----------------------------------------------------------------------------

def test_a_save_is_refused_by_a_read_only_server(tree, serve):  # noqa: F811
    c = serve(make_api(tree, actions=False), actions=False)
    before = snapshot(tree.root)
    assert c.post(ROUTE, {"values": {"actor.enabled": "on"}}) == (403, {"error": "read-only"})
    assert snapshot(tree.root) == before


def test_a_save_needs_the_origin_cookie_and_the_csrf_header(tree, serve):  # noqa: F811
    c = serve(make_api(tree))
    payload = {"values": {"actor.enabled": "on"}}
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
            "file_sha256": "0" * 64}
    assert len(json.dumps(body)) < ROUTE_CAP
    assert c.post(ROUTE, body)[0] == 200
