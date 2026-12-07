"""The Settings screen's Behaviour rules part: the operator's behaviour rule file
(``<state>/behaviours.toml``) shown and saved as whole text, each refusal, the confirmation
and its hash, the audit record of each change, and the console's own copy (the Rules
screen, the counts, the rules in force) following a change."""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import stat
import threading

import pytest
from test_ui_api_feeds_screen import OPERATOR, serve, snapshot  # noqa: F401
from ui_fixture import build_tree

from agents import behaviours, statefile
from agents.ui import behaviourscreen
from agents.ui.api import Api
from agents.ui.server import ROUTE_MAX_BODY

NOW = datetime.datetime(2026, 11, 20, 12, 0, tzinfo=datetime.timezone.utc)
ROUTE = "/api/settings/behaviours/save"
ROUTE_CAP = ROUTE_MAX_BODY[ROUTE]

RULE = """
[[rules]]
id = "{id}"
kind = "path_set"
enabled = {enabled}
label = "{label}"
confidence = "{confidence}"
description = "{description}"
notes = "{notes}"
sources = {sources}
techniques = {techniques}
paths = ["/lab-admin", "/lab-console", "/lab-manage"]
distinctive = ["/lab-console"]
min_paths = {min_paths}
min_distinctive = 1
window_seconds = {window}
"""

SEQUENCE = """
[[rules]]
id = "{id}"
kind = "ordered_sequence"
label = "Our lab login, then an export"
confidence = "medium"
window_seconds = 30
steps = [
  {{ path = "/lab/login", methods = ["POST"] }},
  {{ path = "/lab/export", methods = ["GET"] }},
]
"""


def rule(rid="op-lab", confidence="medium", enabled="true", label="Our lab paths",
         description="Two of the lab admin paths.", notes="", min_paths=2, window=600,
         sources='["https://example.com/labpaths"]', techniques='["T1083"]') -> str:
    return RULE.format(id=rid, confidence=confidence, enabled=enabled, label=label,
                       description=description, notes=notes, min_paths=min_paths,
                       window=window, sources=sources, techniques=techniques)


def sequence(rid="op-seq") -> str:
    return SEQUENCE.format(id=rid)


@pytest.fixture
def tree(tmp_path):
    return build_tree(tmp_path / "tree")


SHIPPED = behaviours.load_rules()
SHIPPED_ID = sorted(SHIPPED.kinds())[0]


def make_api(tree, **kw):
    kw.setdefault("cache_seconds", 0)
    kw.setdefault("actions", True)
    kw.setdefault("behaviours", SHIPPED)
    return Api(tree.api_paths(), operator=OPERATOR, now=lambda: NOW, **kw)


def part(api) -> dict:
    status, body = api.get("/api/settings", {})
    assert status == 200, body
    return body["behaviours"]


def path(tree):
    return behaviours.operator_path(tree.state)


def audit(tree) -> list[dict]:
    paths = sorted((tree.reports / "response").glob("*-behaviours-*.json"),
                   key=lambda p: p.stat().st_mtime_ns)
    return [json.loads(p.read_text())["behaviours"] for p in paths]


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def on_disk(api) -> str:
    """The ``file_sha256`` a confirmation shown now carries."""
    try:
        return hashlib.sha256(
            behaviours.operator_path(api.paths.state).read_bytes()).hexdigest()
    except FileNotFoundError:
        return "none"


def save(api, text, confirm=True, **extra):
    body = {"text": text, **extra}
    if confirm:
        body = {"confirmed": True, "confirm_hash": sha(text), "file_sha256": on_disk(api),
                **body}
    return api.post(ROUTE, body)


def in_force(api) -> dict:
    return {r.id: r for r in api.behaviours.current.rules}


# ---- the view ------------------------------------------------------------------------------

def test_the_part_counts_both_sets_and_carries_the_example_and_limits(tree):
    body = part(make_api(tree))
    assert body["file"] == "none" and body["text"] == "" and body["problems"] == []
    assert body["enabled"] is True and body["writable"] is True
    assert body["shipped"] == len(SHIPPED.rules) + len(SHIPPED.inactive)
    assert body["operator"] == 0 and body["over_cap"] is None
    assert body["max_rules"] == behaviours.MAX_RULES
    assert body["limits"] == {"bytes": 256 * 1024, "entries": 50}
    assert body["example"] == behaviours.OPERATOR_EXAMPLE
    assert body["format"] == "detections/README.md" and "next pipeline run" in body["effect"]
    assert part(make_api(tree, actions=False))["writable"] is False
    off = part(make_api(tree, behaviours=None))
    assert off["enabled"] is False


def test_the_example_is_a_text_the_save_accepts(tree):
    api = make_api(tree)
    assert behaviours.save_problems(behaviours.OPERATOR_EXAMPLE, set(SHIPPED.kinds())) == []
    assert save(api, behaviours.OPERATOR_EXAMPLE)[0] == 200
    assert part(api)["operator"] == 2


def test_with_no_file_nothing_is_written_and_answers_are_as_before(tree):
    before = snapshot(tree.root)
    api = make_api(tree)
    part(api)
    status, rules = api.get("/api/rules", {})
    assert status == 200 and all("origin" not in r for r in rules["rules"])
    assert snapshot(tree.root) == before


# ---- saving --------------------------------------------------------------------------------

def test_a_valid_save_writes_the_text_as_sent_and_an_audit_record_first(tree):
    api = make_api(tree)
    text = "# our behaviour rules\n" + rule() + sequence()
    status, body = save(api, text)
    assert status == 200 and body["changed"] is True and body["added"] == 2
    assert path(tree).read_text() == text                     # comments are kept
    assert stat.S_IMODE(path(tree).stat().st_mode) == 0o600
    (record,) = audit(tree)
    assert record["action"] == "save" and record["by"] == "ui:" + OPERATOR
    assert record["added"] == ["op-lab", "op-seq"]
    assert record["changed"] == [] and record["removed"] == []
    assert record["sha256_before"] is None and record["sha256_after"] == sha(text)
    assert record["change"].startswith("c-")
    view = part(api)
    assert view["file"] == "loaded" and view["text"] == text and view["operator"] == 2
    assert view["sha256"] == sha(text)
    # The same text again changes nothing and writes no record.
    assert save(api, text) == (200, {"ok": True, "changed": False})
    assert len(audit(tree)) == 1


def test_the_audit_record_has_before_and_after_hashes_and_the_ids(tree):
    api = make_api(tree)
    one = rule("op-a") + rule("op-b")
    save(api, one)
    two = rule("op-a", confidence="high") + rule("op-c")
    assert save(api, two)[0] == 200
    record = audit(tree)[-1]
    assert record["added"] == ["op-c"] and record["changed"] == ["op-a"]
    assert record["removed"] == ["op-b"]
    assert record["sha256_before"] == sha(one) and record["sha256_after"] == sha(two)


@pytest.mark.parametrize("text,needle", [
    ("[[rules]\n", "not valid TOML"),
    ("[[rules]]\nid = " + "7" * 5000 + "\n", "not valid TOML"),
    (rule() + "[other]\nx = 1\n", "other than [[rules]]"),
    (rule() + "extra = 1\n", "rule 1 (id op-lab): field extra"),
    (rule() + rule("op-two", confidence="sure"), "rule 2 (id op-two): field confidence"),
    (rule().replace('"path_set"', '"made_up"'), "rule 1 (id op-lab): field kind"),
    (rule().replace('"path_set"', '"made_up"'), "kind must be one of the rule kinds"),
    (rule(min_paths=9), "rule 1 (id op-lab): the rule"),
    (rule(min_paths=9), "min_paths is larger than paths"),
    (rule(window=0), "rule 1 (id op-lab): field window_seconds"),
    (sequence().replace('"GET"', '"get"'), "rule 1 (id op-seq): field steps"),
    (rule() + 'paths_file = "lab.txt"\n',
     "rule 1 (id op-lab): field paths_file: an operator rule lists its paths in paths"),
    (rule() + rule(), "rule 2 (id op-lab): field id: the id is used by rule 1"),
    (rule(SHIPPED_ID), "used by a shipped rule"),
    ("#" + "x" * (256 * 1024) + "\n", "larger than"),
    ("".join(rule(f"op-{i}") for i in range(51)), "more than 50 rules"),
    (rule(notes="a\x1bb"), "control or invisible character"),
    (rule(notes="a\rb"), "control or invisible character"),
    (rule(notes="a\\u202eb"), "rule 1 (id op-lab): field notes: a control or invisible"),
])
def test_each_refusal_names_the_problem_and_writes_nothing(tree, text, needle):
    api = make_api(tree)
    status, body = save(api, text)
    assert status == 400 and body["field"] == "text", body
    assert any(needle in p for p in body["problems"]), body["problems"]
    assert not path(tree).exists() and audit(tree) == []


@pytest.mark.parametrize("payload,field", [
    ({"text": 1}, "text"),
    ({"text": rule(), "confirmed": "yes"}, "confirmed"),
    ({"text": rule(), "confirm_hash": "x" * 64}, "confirm_hash"),
    ({"text": rule(), "extra": 1}, None),
])
def test_a_malformed_request_is_refused(tree, payload, field):
    status, body = make_api(tree).post(ROUTE, payload)
    assert status == 400 and body.get("field") == field
    assert not path(tree).exists() and audit(tree) == []


# ---- the confirmation ----------------------------------------------------------------------

def test_an_added_rule_waits_for_the_confirmation(tree):
    api = make_api(tree)
    text = rule()
    status, body = save(api, text, confirm=False)
    assert status == 409 and body["needs_confirmation"] is True
    assert body["confirm_hash"] == sha(text)
    assert body["added"] == ["op-lab"] and body["changed"] == [] and body["removed"] == []
    assert body["more"] == {"added": 0, "changed": 0, "removed": 0}
    assert body["replaces_refused_file"] is False
    for needle in ("next pipeline run", "analyst model", "behaviours_any"):
        assert needle in body["error"]
    assert not path(tree).exists() and audit(tree) == []
    # A hash of another text is refused; the answer carries the right one again.
    status, body = api.post(ROUTE, {"text": text, "confirmed": True,
                                    "confirm_hash": sha(text + "\n")})
    assert status == 409 and body["confirm_hash"] == sha(text) and not path(tree).exists()
    status, _ = api.post(ROUTE, {"text": text, "confirmed": False, "confirm_hash": sha(text)})
    assert status == 409
    assert save(api, text)[0] == 200


@pytest.mark.parametrize("before,change", [
    ({}, {"enabled": "false"}), ({"enabled": "false"}, {"enabled": "true"}),
    ({}, {"confidence": "high"}), ({}, {"techniques": '["T1595"]'}),
    ({}, {"techniques": "[]"}), ({}, {"min_paths": 3}), ({}, {"window": 300})])
def test_a_change_of_what_a_rule_matches_waits_for_the_confirmation(tree, before, change):
    api = make_api(tree)
    assert save(api, rule(**before))[0] == 200
    status, body = save(api, rule(**{**before, **change}), confirm=False)
    assert status == 409 and body["changed"] == ["op-lab"] and body["added"] == []
    assert "behaviours_any" in body["error"]


def test_a_change_of_kind_under_the_same_id_waits_for_the_confirmation(tree):
    api = make_api(tree)
    assert save(api, rule("op-lab"))[0] == 200
    status, body = save(api, sequence("op-lab"), confirm=False)
    assert status == 409 and body["changed"] == ["op-lab"] and body["added"] == []


@pytest.mark.parametrize("change", [
    {"label": "Our lab paths, renamed"}, {"description": "Other words for it."},
    {"notes": "A note of ours."}, {"sources": '["https://example.com/other"]'},
    {"sources": "[]"}])
def test_a_wording_change_needs_no_confirmation(tree, change):
    api = make_api(tree)
    assert save(api, rule())[0] == 200
    assert save(api, rule(**change), confirm=False)[0] == 200
    assert audit(tree)[-1]["changed"] == ["op-lab"]


def test_a_comment_or_removal_change_needs_no_confirmation(tree):
    api = make_api(tree)
    save(api, rule("op-a") + sequence("op-b"))
    text = "# a comment\n" + rule("op-a") + sequence("op-b")
    assert save(api, text, confirm=False)[0] == 200
    assert save(api, rule("op-a"), confirm=False)[0] == 200
    assert audit(tree)[-1]["removed"] == ["op-b"]


def test_a_long_confirmation_is_bounded(tree):
    text = "".join(rule(f"op-{i:03d}") for i in range(45))
    status, body = save(make_api(tree), text, confirm=False)
    assert status == 409 and len(body["added"]) == 20 and body["more"]["added"] == 25


def test_an_empty_text_removes_the_file(tree):
    api = make_api(tree)
    save(api, rule())
    status, body = save(api, "  \n", confirm=False)
    assert status == 200 and body["removed"] is True
    assert not path(tree).exists()
    record = audit(tree)[-1]
    assert record["action"] == "remove" and record["removed"] == ["op-lab"]
    assert record["sha256_after"] is None
    assert part(api)["file"] == "none"
    assert "op-lab" not in in_force(api)
    assert save(api, "", confirm=False) == (200, {"ok": True, "changed": False,
                                                  "removed": False})


# ---- the file on disk ----------------------------------------------------------------------

def test_an_unreadable_file_refuses_the_save(tree, tmp_path):
    other = tmp_path / "elsewhere.toml"
    other.write_text(rule())
    path(tree).parent.mkdir(parents=True, exist_ok=True)
    path(tree).symlink_to(other)
    api = make_api(tree)
    view = part(api)
    assert view["file"] == "unreadable" and view["writable"] is False and view["text"] == ""
    assert "op-lab" not in in_force(api)
    status, body = save(api, rule("op-x"))
    assert status == 503 and "cannot be read" in body["error"]
    assert other.read_text() == rule() and audit(tree) == []
    assert os.path.islink(path(tree))


def test_a_link_at_the_lock_refuses_the_save(tree, tmp_path):
    lock = path(tree).with_name(behaviours.OPERATOR_FILE + ".lock")
    lock.parent.mkdir(parents=True, exist_ok=True)
    lock.symlink_to(tmp_path / "lock-elsewhere")
    status, _ = save(make_api(tree), rule())
    assert status == 503
    assert not path(tree).exists() and not (tmp_path / "lock-elsewhere").exists()
    assert audit(tree) == []


def test_a_refused_file_is_shown_and_replaced_under_the_confirmation(tree):
    hostile = rule() + '[x]\nlabel = "<script>alert(1)</script>\x1b[31m"\n'
    path(tree).parent.mkdir(parents=True, exist_ok=True)
    path(tree).write_text(hostile)
    api = make_api(tree)
    view = part(api)
    assert view["file"] == "refused" and view["problems"] and view["operator"] == 0
    assert "<script>alert(1)</script>" in view["text"]          # as text, drawn as text
    assert "\x1b" not in view["text"] and "�" in view["text"]
    assert "op-lab" not in in_force(api)
    status, body = save(api, rule(), confirm=False)
    assert status == 409 and body["replaces_refused_file"] is True
    assert body["added"] == ["op-lab"]
    assert save(api, rule())[0] == 200
    record = audit(tree)[-1]
    assert record["replaced_refused_file"] is True
    assert record["sha256_before"] == sha(hostile)
    assert part(api)["file"] == "loaded"


@pytest.mark.parametrize("text", ["", "  \n", "# only a comment\n"])
def test_replacing_a_refused_file_always_asks(tree, text):
    hostile = rule() + "[x]\ny = 1\n"
    path(tree).parent.mkdir(parents=True, exist_ok=True)
    path(tree).write_text(hostile)
    api = make_api(tree)
    status, body = save(api, text, confirm=False)
    assert status == 409 and body["replaces_refused_file"] is True
    assert body["added"] == [] and body["file_sha256"] == sha(hostile)
    assert path(tree).read_text() == hostile and audit(tree) == []
    assert save(api, text)[0] == 200
    record = audit(tree)[-1]
    assert record["replaced_refused_file"] is True and record["sha256_before"] == sha(hostile)


def test_a_file_with_a_paths_file_rule_is_refused_whole(tree):
    text = rule() + rule("op-file").replace(
        'paths = ["/lab-admin", "/lab-console", "/lab-manage"]',
        'paths_file = "lab.txt"\npaths_url = "https://example.com/lab.txt"')
    path(tree).parent.mkdir(parents=True, exist_ok=True)
    path(tree).write_text(text)
    api = make_api(tree)
    view = part(api)
    # The paths_file rule is left out and named; the other rule loads.
    assert view["file"] == "loaded" and view["operator"] == 1
    assert any("paths_file" in p for p in view["problems"])
    assert "op-file" not in in_force(api) and "op-lab" in in_force(api)
    # The same text is refused at save.
    status, body = save(api, text + "# again\n")
    assert status == 400 and any("paths_file" in p for p in body["problems"])
    assert path(tree).read_text() == text and audit(tree) == []


# ---- the confirmation and the file it was shown against ------------------------------------

def test_the_confirmation_names_the_file_it_was_shown_against(tree):
    api = make_api(tree)
    status, body = save(api, rule(), confirm=False)
    assert status == 409 and body["file_sha256"] == "none"
    assert save(api, rule())[0] == 200
    status, body = save(api, rule() + rule("op-b"), confirm=False)
    assert status == 409 and body["file_sha256"] == sha(rule())
    # A confirmed save without the file's hash is asked again.
    status, _ = api.post(ROUTE, {"text": rule() + rule("op-b"), "confirmed": True,
                                 "confirm_hash": sha(rule() + rule("op-b"))})
    assert status == 409


def test_a_confirmed_save_over_a_file_changed_since_is_asked_again_when_it_only_removes(tree):
    a, b = make_api(tree), make_api(tree)
    assert save(a, rule("op-a"))[0] == 200
    text_a = rule("op-a") + rule("op-c")
    status, first = save(a, text_a, confirm=False)
    assert status == 409 and first["added"] == ["op-c"]
    # B adds op-c and op-d; A's text now only leaves op-d out.
    text_b = rule("op-a") + rule("op-c") + rule("op-d")
    assert save(b, text_b)[0] == 200
    status, second = a.post(ROUTE, {"text": text_a, "confirmed": True,
                                    "confirm_hash": first["confirm_hash"],
                                    "file_sha256": first["file_sha256"]})
    assert status == 409 and second["removed"] == ["op-d"] and second["added"] == []
    assert path(tree).read_text() == text_b


@pytest.mark.parametrize("value", ["x" * 64, "NONE", 1, ""])
def test_a_malformed_file_hash_is_refused(tree, value):
    status, body = make_api(tree).post(ROUTE, {"text": rule(), "file_sha256": value})
    assert status == 400 and body.get("field") == "file_sha256"


def test_a_file_changed_after_the_confirmation_is_asked_again(tree):
    a, b = make_api(tree), make_api(tree)
    assert save(a, rule("op-a") + rule("op-b"))[0] == 200
    # A asks to add op-c and is shown the confirmation over the file as it is.
    text_a = rule("op-a") + rule("op-b") + rule("op-c")
    status, first = save(a, text_a, confirm=False)
    assert status == 409 and first["added"] == ["op-c"] and first["changed"] == []
    # B turns op-b off before A confirms.
    text_b = rule("op-a") + rule("op-b", enabled="false")
    assert save(b, text_b)[0] == 200
    # A's confirmation was shown against the earlier file: asked again, with B's change.
    status, second = a.post(ROUTE, {"text": text_a, "confirmed": True,
                                    "confirm_hash": first["confirm_hash"],
                                    "file_sha256": first["file_sha256"]})
    assert status == 409
    assert second["added"] == ["op-c"] and second["changed"] == ["op-b"]
    assert second["file_sha256"] == sha(text_b) != first["file_sha256"]
    assert path(tree).read_text() == text_b
    status, _ = a.post(ROUTE, {"text": text_a, "confirmed": True,
                               "confirm_hash": second["confirm_hash"],
                               "file_sha256": second["file_sha256"]})
    assert status == 200 and path(tree).read_text() == text_a


def test_two_consoles_saving_at_once_leave_one_whole_text(tree):
    apis = [make_api(tree), make_api(tree)]
    texts = [rule(f"op-{i}") for i in range(10)]
    answers = []

    def go(i):
        # The console's own flow: the save, then the confirmation it is answered with,
        # again while another console's save keeps changing the file under it.
        body = {"text": texts[i]}
        for _ in range(100):
            status, answer = apis[i % 2].post(ROUTE, body)
            if status != 409:
                break
            body = {"text": texts[i], "confirmed": True,
                    "confirm_hash": answer["confirm_hash"],
                    "file_sha256": answer["file_sha256"]}
        answers.append(status)

    threads = [threading.Thread(target=go, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert answers.count(200) == 10
    assert path(tree).read_text() in texts
    records = audit(tree)
    assert len(records) == 10 and len({r["change"] for r in records}) == 10


def test_a_write_that_fails_after_the_audit_record_leaves_a_failed_record(tree, monkeypatch):
    api = make_api(tree)
    save(api, rule("op-a"))
    before = path(tree).read_bytes()

    def broken(target, text, check):
        raise OSError("disk full")

    monkeypatch.setattr(statefile, "write", broken)
    status, body = save(api, rule("op-a") + rule("op-b"))
    assert status == 500 and "could not be written" in body["error"]
    assert path(tree).read_bytes() == before
    first, failed = [r for r in audit(tree) if r["added"] == ["op-b"]]
    assert first["change"] == failed["change"] and "result" not in first
    assert failed["result"] == "failed" and failed["reason"] == "OSError"
    assert "op-b" not in in_force(api)


def test_the_stored_file_is_parsed_back_before_the_swap(tree, monkeypatch):
    api = make_api(tree)
    real = statefile.read_regular

    def garbled(p, cap):
        data = real(p, cap)
        return data.replace(b"/lab-admin", b"/lab\x1badmin") if ".tmp" in str(p) else data

    monkeypatch.setattr(statefile, "read_regular", garbled)
    status, _ = save(api, rule())
    assert status == 500 and not path(tree).exists()
    assert [r.get("result") for r in audit(tree)] in ([None, "failed"], ["failed", None])
    assert not [p for p in tree.state.iterdir() if p.name.endswith(".tmp")]


# ---- the console follows a change ------------------------------------------------------------

def test_the_rules_screen_and_the_rules_in_force_follow_a_save(tree):
    api = make_api(tree)
    save(api, rule() + sequence())
    rules = api.get("/api/rules", {})[1]["rules"]
    mine = {r["id"]: r for r in rules if r.get("origin") == "operator"}
    assert set(mine) == {"op-lab", "op-seq"}
    assert all(r["kind"] == "behaviour" and r["on"] is True for r in mine.values())
    assert mine["op-lab"]["type"] == "path_set" and mine["op-seq"]["type"] == "ordered_sequence"
    assert in_force(api)["op-lab"].origin == "operator"
    assert api.behaviours.kinds()["op-seq"] == "ordered_sequence"
    # The same on/off choice as a shipped rule.
    assert api.post("/api/rules/switch", {"kind": "behaviour", "id": "op-lab", "on": False}
                    )[0] == 200
    rules = api.get("/api/rules", {})[1]["rules"]
    assert next(r for r in rules if r["id"] == "op-lab")["on"] is False
    assert next(r for r in rules if r["id"] == "op-seq")["on"] is True


def test_a_rule_saved_off_is_listed_off_and_switched_on(tree):
    api = make_api(tree)
    save(api, rule(enabled="false"))
    rules = api.get("/api/rules", {})[1]["rules"]
    mine = next(r for r in rules if r["id"] == "op-lab")
    assert mine["origin"] == "operator" and mine["on"] is False
    assert mine["default_on"] is False
    assert api.post("/api/rules/switch", {"kind": "behaviour", "id": "op-lab", "on": True}
                    )[0] == 200
    rules = api.get("/api/rules", {})[1]["rules"]
    assert next(r for r in rules if r["id"] == "op-lab")["on"] is True


def test_the_console_follows_a_file_changed_elsewhere(tree):
    api = make_api(tree)
    assert part(api)["operator"] == 0
    path(tree).parent.mkdir(parents=True, exist_ok=True)
    path(tree).write_text(rule())
    assert part(api)["operator"] == 1
    assert "op-lab" in in_force(api)
    os.unlink(path(tree))
    assert part(api)["operator"] == 0 and "op-lab" not in in_force(api)


def test_the_module_states_the_confirmation_text():
    assert "behaviours_any" in behaviourscreen.CONFIRM
    assert set(behaviourscreen.WORDING) == {"label", "description", "notes", "sources"}


# ---- permissions -----------------------------------------------------------------------------

def test_a_save_is_refused_by_a_read_only_server(tree, serve):  # noqa: F811
    c = serve(make_api(tree), actions=False)
    before = snapshot(tree.root)
    assert c.post(ROUTE, {"text": rule(), "confirmed": True, "confirm_hash": sha(rule())}
                  ) == (403, {"error": "read-only"})
    assert snapshot(tree.root) == before


def test_a_save_needs_the_cookie_and_the_csrf_header(tree, serve):  # noqa: F811
    c = serve(make_api(tree))
    payload = {"text": rule(), "confirmed": True, "confirm_hash": sha(rule()),
               "file_sha256": "none"}
    before = snapshot(tree.root)
    assert c.post(ROUTE, payload, cookie=False) == (401, {"error": "not signed in"})
    assert c.post(ROUTE, payload, csrf=False) == (403, {"error": "bad csrf token"})
    assert snapshot(tree.root) == before
    assert c.post(ROUTE, payload)[0] == 200


def test_a_save_from_another_origin_is_refused(tree, serve):  # noqa: F811
    c = serve(make_api(tree))
    body = json.dumps({"text": rule(), "confirmed": True, "confirm_hash": sha(rule()),
                       "file_sha256": "none"}).encode()
    before = snapshot(tree.root)
    status, _, _ = c.request("POST", ROUTE, body=body, headers={
        "Origin": "http://evil.example.com", "Content-Type": "application/json",
        "X-Winnie-CSRF": c.csrf()})
    assert status == 403
    assert snapshot(tree.root) == before


def test_an_oversized_body_is_refused_before_it_is_read(tree, serve):  # noqa: F811
    c = serve(make_api(tree))
    for length in (3 * 1024 * 1024, ROUTE_CAP + 1):        # a multi-megabyte body; one over
        status, _, _ = c.request("POST", ROUTE, headers={
            "Origin": f"http://{c.host}", "Content-Type": "application/json",
            "X-Winnie-CSRF": c.csrf(), "Content-Length": str(length)})
        assert status == 413
    assert not path(tree).exists()
    # The largest text the file takes fits, quotes and all.
    text = '# "' + '"' * (256 * 1024 - 8) + '\n'
    assert len(text.encode()) <= 256 * 1024
    status, body = c.post(ROUTE, {"text": text, "confirmed": True, "confirm_hash": sha(text)})
    assert status == 200, body
