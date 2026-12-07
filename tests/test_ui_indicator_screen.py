"""The Settings screen's Indicators part: the operator's indicator file
(``<state>/indicators.toml``) shown and saved as whole text, each refusal, the
confirmation and its hash, the audit record of each change, and the console's own copy
(provenance, the Rules screen, the counts) following a change."""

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

from agents import indicators, statefile
from agents.ui import indicatorscreen
from agents.ui.api import Api
from agents.ui.server import ROUTE_MAX_BODY

NOW = datetime.datetime(2026, 11, 20, 12, 0, tzinfo=datetime.timezone.utc)
ROUTE = "/api/settings/indicators/save"
ROUTE_CAP = ROUTE_MAX_BODY[ROUTE]

ENTRY = """
[[indicators]]
id = "{id}"
type = "user_agent"
match = "prefix"
value = "{value}"
tool = "{tool}"
framework = "{framework}"
techniques = {techniques}
class = "{cls}"
label = "Our lab scanner"
confidence = "{confidence}"
sources = ["https://example.com/labscan"]
reported = "2026-01-15"
"""


def entry(rid="op-lab", value="LabScan/", cls="tool", confidence="medium", tool="LabScan",
          framework="", techniques='["T1046"]') -> str:
    return ENTRY.format(id=rid, value=value, cls=cls, confidence=confidence, tool=tool,
                        framework=framework, techniques=techniques)


@pytest.fixture
def tree(tmp_path):
    return build_tree(tmp_path / "tree")


SHIPPED = indicators.load_indicators()


def make_api(tree, **kw):
    kw.setdefault("cache_seconds", 0)
    kw.setdefault("actions", True)
    kw.setdefault("indicators", SHIPPED)
    return Api(tree.api_paths(), operator=OPERATOR, now=lambda: NOW, **kw)


def part(api) -> dict:
    status, body = api.get("/api/settings", {})
    assert status == 200, body
    return body["indicators"]


def path(tree):
    return indicators.operator_path(tree.state)


def audit(tree) -> list[dict]:
    paths = sorted((tree.reports / "response").glob("*-indicators-*.json"),
                   key=lambda p: p.stat().st_mtime_ns)
    return [json.loads(p.read_text())["indicators"] for p in paths]


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def on_disk(api) -> str:
    """The ``file_sha256`` a confirmation shown now carries."""
    try:
        return hashlib.sha256(
            indicators.operator_path(api.paths.state).read_bytes()).hexdigest()
    except FileNotFoundError:
        return "none"


def save(api, text, confirm=True, **extra):
    body = {"text": text, **extra}
    if confirm:
        body = {"confirmed": True, "confirm_hash": sha(text), "file_sha256": on_disk(api),
                **body}
    return api.post(ROUTE, body)


# ---- the view ------------------------------------------------------------------------------

def test_the_part_counts_both_sets_and_carries_the_example_and_limits(tree):
    body = part(make_api(tree))
    assert body["file"] == "none" and body["text"] == "" and body["problems"] == []
    assert body["enabled"] is True and body["writable"] is True
    assert body["shipped"] == len(SHIPPED.entries) and body["operator"] == 0
    assert body["limits"] == {"bytes": 256 * 1024, "entries": 200}
    assert body["example"] == indicators.OPERATOR_EXAMPLE
    assert body["format"] == "detections/README.md" and "next pipeline run" in body["effect"]
    assert part(make_api(tree, actions=False))["writable"] is False
    off = part(make_api(tree, indicators=None))
    assert off["enabled"] is False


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
    text = "# our indicators\n" + entry()
    status, body = save(api, text)
    assert status == 200 and body["changed"] is True and body["added"] == 1
    assert path(tree).read_text() == text                     # comments are kept
    assert stat.S_IMODE(path(tree).stat().st_mode) == 0o600
    (record,) = audit(tree)
    assert record["action"] == "save" and record["by"] == "ui:" + OPERATOR
    assert record["added"] == ["op-lab"] and record["changed"] == [] and record["removed"] == []
    assert record["sha256_before"] is None and record["sha256_after"] == sha(text)
    assert record["change"].startswith("c-")
    view = part(api)
    assert view["file"] == "loaded" and view["text"] == text and view["operator"] == 1
    assert view["sha256"] == sha(text)
    # The same text again changes nothing and writes no record.
    assert save(api, text) == (200, {"ok": True, "changed": False})
    assert len(audit(tree)) == 1


def test_the_audit_record_has_before_and_after_hashes_and_the_ids(tree):
    api = make_api(tree)
    one = entry("op-a") + entry("op-b")
    save(api, one)
    two = entry("op-a", confidence="high") + entry("op-c")
    assert save(api, two)[0] == 200
    record = audit(tree)[-1]
    assert record["added"] == ["op-c"] and record["changed"] == ["op-a"]
    assert record["removed"] == ["op-b"]
    assert record["sha256_before"] == sha(one) and record["sha256_after"] == sha(two)


@pytest.mark.parametrize("text,needle", [
    ("[[indicators]\n", "not valid TOML"),
    ("[[indicators]]\nid = " + "7" * 5000 + "\n", "not valid TOML"),
    (entry() + "[other]\nx = 1\n", "other than [[indicators]]"),
    (entry() + "extra = 1\n", "entry 1 (id op-lab): field extra"),
    (entry() + entry("op-two").replace('"medium"', '"sure"'), "entry 2 (id op-two): field "
                                                                "confidence"),
    (entry() + entry(), "entry 2 (id op-lab): field id: the id is used by entry 1"),
    (entry(SHIPPED.entries[0].id), "used by a shipped indicator"),
    ("#" + "x" * (256 * 1024) + "\n", "larger than"),
    ("".join(entry(f"op-{i}") for i in range(201)), "more than 200 entries"),
    (entry() + "notes = \"a\x1bb\"\n", "control or invisible character"),
    (entry() + "notes = \"a\rb\"\n", "control or invisible character"),
])
def test_each_refusal_names_the_problem_and_writes_nothing(tree, text, needle):
    api = make_api(tree)
    status, body = save(api, text)
    assert status == 400 and body["field"] == "text", body
    assert any(needle in p for p in body["problems"]), body["problems"]
    assert not path(tree).exists() and audit(tree) == []


@pytest.mark.parametrize("payload,field", [
    ({"text": 1}, "text"),
    ({"text": entry(), "confirmed": "yes"}, "confirmed"),
    ({"text": entry(), "confirm_hash": "x" * 64}, "confirm_hash"),
    ({"text": entry(), "extra": 1}, None),
])
def test_a_malformed_request_is_refused(tree, payload, field):
    status, body = make_api(tree).post(ROUTE, payload)
    assert status == 400 and body.get("field") == field
    assert not path(tree).exists() and audit(tree) == []


# ---- the confirmation ----------------------------------------------------------------------

def test_an_added_entry_waits_for_the_confirmation(tree):
    api = make_api(tree)
    text = entry()
    status, body = save(api, text, confirm=False)
    assert status == 409 and body["needs_confirmation"] is True
    assert body["confirm_hash"] == sha(text)
    assert body["added"] == ["op-lab"] and body["changed"] == [] and body["removed"] == []
    assert body["more"] == {"added": 0, "changed": 0, "removed": 0}
    assert body["replaces_refused_file"] is False
    for needle in ("next triage run", "Research scanner", "indicator_confidence_at_least"):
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
    ({}, {"value": "OtherScan/"}), ({}, {"cls": "research"}), ({}, {"confidence": "high"}),
    ({}, {"tool": "OtherScan"}), ({}, {"tool": ""}), ({"tool": ""}, {"tool": "LabScan"}),
    ({}, {"framework": "Example Framework"}),
    ({"framework": "Example Framework"}, {"framework": ""}),
    ({}, {"techniques": '["T1595"]'}), ({}, {"techniques": "[]"})])
def test_a_change_of_what_an_entry_matches_waits_for_the_confirmation(tree, before, change):
    api = make_api(tree)
    assert save(api, entry(**before))[0] == 200
    status, body = save(api, entry(**{**before, **change}), confirm=False)
    assert status == 409 and body["changed"] == ["op-lab"] and body["added"] == []
    assert "chain and client-mix rules" in body["error"]


def test_a_comment_label_or_removal_change_needs_no_confirmation(tree):
    api = make_api(tree)
    save(api, entry("op-a") + entry("op-b"))
    text = "# a comment\n" + entry("op-a") + entry("op-b")
    assert save(api, text, confirm=False)[0] == 200
    relabelled = text.replace("Our lab scanner", "Our lab scanner, renamed")
    assert save(api, relabelled, confirm=False)[0] == 200
    assert save(api, entry("op-a"), confirm=False)[0] == 200
    assert audit(tree)[-1]["removed"] == ["op-b"]


def test_a_long_confirmation_is_bounded(tree):
    text = "".join(entry(f"op-{i:03d}") for i in range(45))
    status, body = save(make_api(tree), text, confirm=False)
    assert status == 409 and len(body["added"]) == 20 and body["more"]["added"] == 25


def test_an_empty_text_removes_the_file(tree):
    api = make_api(tree)
    save(api, entry())
    status, body = save(api, "  \n", confirm=False)
    assert status == 200 and body["removed"] is True
    assert not path(tree).exists()
    record = audit(tree)[-1]
    assert record["action"] == "remove" and record["removed"] == ["op-lab"]
    assert record["sha256_after"] is None
    assert part(api)["file"] == "none"
    assert save(api, "", confirm=False) == (200, {"ok": True, "changed": False,
                                                  "removed": False})


# ---- the file on disk ----------------------------------------------------------------------

def test_an_unreadable_file_refuses_the_save(tree, tmp_path):
    other = tmp_path / "elsewhere.toml"
    other.write_text(entry())
    path(tree).parent.mkdir(parents=True, exist_ok=True)
    path(tree).symlink_to(other)
    api = make_api(tree)
    view = part(api)
    assert view["file"] == "unreadable" and view["writable"] is False and view["text"] == ""
    status, body = save(api, entry("op-x"))
    assert status == 503 and "cannot be read" in body["error"]
    assert other.read_text() == entry() and audit(tree) == []
    assert os.path.islink(path(tree))


def test_a_link_at_the_lock_refuses_the_save(tree, tmp_path):
    lock = path(tree).with_name(indicators.OPERATOR_FILE + ".lock")
    lock.parent.mkdir(parents=True, exist_ok=True)
    lock.symlink_to(tmp_path / "lock-elsewhere")
    status, _ = save(make_api(tree), entry())
    assert status == 503
    assert not path(tree).exists() and not (tmp_path / "lock-elsewhere").exists()
    assert audit(tree) == []


def test_a_refused_file_is_shown_and_replaced_under_the_confirmation(tree):
    hostile = entry() + '[x]\nlabel = "<script>alert(1)</script>\x1b[31m"\n'
    path(tree).parent.mkdir(parents=True, exist_ok=True)
    path(tree).write_text(hostile)
    api = make_api(tree)
    view = part(api)
    assert view["file"] == "refused" and view["problems"] and view["operator"] == 0
    assert "<script>alert(1)</script>" in view["text"]          # as text, drawn as text
    assert "\x1b" not in view["text"] and "�" in view["text"]
    status, body = save(api, entry(), confirm=False)
    assert status == 409 and body["replaces_refused_file"] is True
    assert body["added"] == ["op-lab"]
    assert save(api, entry())[0] == 200
    record = audit(tree)[-1]
    assert record["replaced_refused_file"] is True
    assert record["sha256_before"] == sha(hostile)
    assert part(api)["file"] == "loaded"


@pytest.mark.parametrize("text", ["", "  \n", "# only a comment\n"])
def test_replacing_a_refused_file_always_asks(tree, text):
    hostile = entry() + "[x]\ny = 1\n"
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


# ---- the confirmation and the file it was shown against ------------------------------------

def test_the_confirmation_names_the_file_it_was_shown_against(tree):
    api = make_api(tree)
    status, body = save(api, entry(), confirm=False)
    assert status == 409 and body["file_sha256"] == "none"
    assert save(api, entry())[0] == 200
    status, body = save(api, entry() + entry("op-b"), confirm=False)
    assert status == 409 and body["file_sha256"] == sha(entry())
    # A confirmed save without the file's hash is asked again.
    status, _ = api.post(ROUTE, {"text": entry() + entry("op-b"), "confirmed": True,
                                 "confirm_hash": sha(entry() + entry("op-b"))})
    assert status == 409


def test_a_confirmed_save_over_a_file_changed_since_is_asked_again_when_it_only_removes(tree):
    a, b = make_api(tree), make_api(tree)
    assert save(a, entry("op-a"))[0] == 200
    text_a = entry("op-a") + entry("op-c")
    status, first = save(a, text_a, confirm=False)
    assert status == 409 and first["added"] == ["op-c"]
    # B adds op-c and op-d; A's text now only leaves op-d out.
    text_b = entry("op-a") + entry("op-c") + entry("op-d")
    assert save(b, text_b)[0] == 200
    status, second = a.post(ROUTE, {"text": text_a, "confirmed": True,
                                    "confirm_hash": first["confirm_hash"],
                                    "file_sha256": first["file_sha256"]})
    assert status == 409 and second["removed"] == ["op-d"] and second["added"] == []
    assert path(tree).read_text() == text_b


@pytest.mark.parametrize("value", ["x" * 64, "NONE", 1, ""])
def test_a_malformed_file_hash_is_refused(tree, value):
    status, body = make_api(tree).post(ROUTE, {"text": entry(), "file_sha256": value})
    assert status == 400 and body.get("field") == "file_sha256"


def test_a_file_changed_after_the_confirmation_is_asked_again(tree):
    a, b = make_api(tree), make_api(tree)
    assert save(a, entry("op-a") + entry("op-b"))[0] == 200
    # A asks to add op-c and is shown the confirmation over the file as it is.
    text_a = entry("op-a") + entry("op-b") + entry("op-c")
    status, first = save(a, text_a, confirm=False)
    assert status == 409 and first["added"] == ["op-c"] and first["changed"] == []
    # B changes what op-b matches before A confirms.
    text_b = entry("op-a") + entry("op-b", value="OtherScan/")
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
    texts = [entry(f"op-{i}") for i in range(10)]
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
    save(api, entry("op-a"))
    before = path(tree).read_bytes()

    def broken(target, text, check):
        raise OSError("disk full")

    monkeypatch.setattr(statefile, "write", broken)
    status, body = save(api, entry("op-b"))
    assert status == 500 and "could not be written" in body["error"]
    assert path(tree).read_bytes() == before
    first, failed = [r for r in audit(tree) if r["added"] == ["op-b"]]
    assert first["change"] == failed["change"] and "result" not in first
    assert failed["result"] == "failed" and failed["reason"] == "OSError"


def test_the_stored_file_is_parsed_back_before_the_swap(tree, monkeypatch):
    api = make_api(tree)
    real = statefile.read_regular

    def garbled(p, cap):
        data = real(p, cap)
        return data.replace(b"LabScan/", b"Lab\x1bScan") if ".tmp" in str(p) else data

    monkeypatch.setattr(statefile, "read_regular", garbled)
    status, _ = save(api, entry())
    assert status == 500 and not path(tree).exists()
    assert [r.get("result") for r in audit(tree)] in ([None, "failed"], ["failed", None])
    assert not [p for p in tree.state.iterdir() if p.name.endswith(".tmp")]


# ---- the console follows a change ------------------------------------------------------------

def test_the_rules_screen_and_provenance_follow_a_save(tree):
    api = make_api(tree)
    save(api, entry())
    rules = api.get("/api/rules", {})[1]["rules"]
    mine = [r for r in rules if r["id"] == "op-lab"]
    assert mine and mine[0]["origin"] == "operator" and mine[0]["on"] is True
    assert api.indicators.provenance("op-lab")["origin"] == "operator"
    # The same on/off choice as a shipped indicator.
    assert api.post("/api/rules/switch", {"kind": "indicator", "id": "op-lab", "on": False}
                    )[0] == 200
    rules = api.get("/api/rules", {})[1]["rules"]
    assert next(r for r in rules if r["id"] == "op-lab")["on"] is False


def test_the_console_follows_a_file_changed_elsewhere(tree):
    api = make_api(tree)
    assert part(api)["operator"] == 0
    path(tree).parent.mkdir(parents=True, exist_ok=True)
    path(tree).write_text(entry())
    assert part(api)["operator"] == 1
    assert api.indicators.provenance("op-lab") is not None
    os.unlink(path(tree))
    assert part(api)["operator"] == 0 and api.indicators.provenance("op-lab") is None


def test_the_module_states_the_confirmation_text():
    assert "Research scanner" in indicatorscreen.CONFIRM


# ---- permissions -----------------------------------------------------------------------------

def test_a_save_is_refused_by_a_read_only_server(tree, serve):  # noqa: F811
    c = serve(make_api(tree), actions=False)
    before = snapshot(tree.root)
    assert c.post(ROUTE, {"text": entry(), "confirmed": True, "confirm_hash": sha(entry())}
                  ) == (403, {"error": "read-only"})
    assert snapshot(tree.root) == before


def test_a_save_needs_the_cookie_and_the_csrf_header(tree, serve):  # noqa: F811
    c = serve(make_api(tree))
    payload = {"text": entry(), "confirmed": True, "confirm_hash": sha(entry()),
               "file_sha256": "none"}
    before = snapshot(tree.root)
    assert c.post(ROUTE, payload, cookie=False) == (401, {"error": "not signed in"})
    assert c.post(ROUTE, payload, csrf=False) == (403, {"error": "bad csrf token"})
    assert snapshot(tree.root) == before
    assert c.post(ROUTE, payload)[0] == 200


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
