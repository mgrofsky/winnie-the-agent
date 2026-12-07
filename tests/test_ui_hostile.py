"""Operator console against hostile files: every GET route survives each file it reads being
deeply nested, a list instead of an object, or an object with wrong-typed fields; oversize
and malformed event-log lines; symlinks out of their directories; and the response
boundary's caps."""

from __future__ import annotations

import configparser
import json
from pathlib import Path

import pytest

from test_ui_api import all_requests
from ui_fixture import build_tree

from agents import respond, sessions, triage
from agents.llm import DailyCallCounter
from agents.tuner import history as tuner_history
from agents.ui import api as api_mod
from agents.ui import logindex, settingsscreen
from agents.ui.api import Api

DEEP = "[" * 100_000 + "]" * 100_000
DEEP_OBJECT = '{"a":' * 50_000 + "1" + "}" * 50_000


@pytest.fixture
def tree(tmp_path):
    return build_tree(tmp_path / "tree")


def _swap(value):
    """A value of another JSON type."""
    if isinstance(value, bool):
        return "yes"
    if isinstance(value, (int, float)):
        return "x"
    if isinstance(value, str):
        return [1, {"a": None}]
    if isinstance(value, list):
        return {"a": [1]}
    if isinstance(value, dict):
        return ["a", 7]
    return {"x": []}


def wrong_top(value):
    """Every top-level field of an object given another type."""
    return {k: _swap(v) for k, v in value.items()} if isinstance(value, dict) else _swap(value)


def wrong_nested(value):
    """Every field one level down given another type (the shape above it kept)."""
    if not isinstance(value, dict):
        return _swap(value)
    out = {}
    for k, v in value.items():
        if isinstance(v, dict):
            out[k] = {kk: _swap(vv) for kk, vv in v.items()}
        elif isinstance(v, list):
            out[k] = [_swap(x) for x in v] or [None, "x", 3]
        else:
            out[k] = _swap(v)
    return out


def json_files(tree) -> list[str]:
    """Every JSON file a GET route reads, relative to the tree root."""
    root = tree.root
    picks = [
        f"reports/state/approvals/{tree.ids['pending']}.json",
        f"reports/state/approvals/{tree.ids['done'][0]}.json",
        "reports/state/approved_blocklist.json",
        "reports/state/respond_state.json",
        "reports/state/analyst_calls.json",
        "data/budget_state.json",
        "reports/honeytokens.json",
        "decoy/overlay.json",
        "decoy/source_state.json",
        "reports/state/tuner/overlay-snapshots/000001.json",
        f"reports/sensor/{tree.now.date().isoformat()}.json",
    ]
    for sub in ("sessions", "campaigns", "tuner"):
        picks += [str(p.relative_to(root)) for p in sorted((tree.reports / sub).glob("*.json"))
                  if p.name not in ("broken.json", "wrong-shape.json")]
    return picks


VARIANTS = {
    "deep": lambda text: DEEP,
    "deep_object": lambda text: DEEP_OBJECT,
    "list": lambda text: json.dumps([json.loads(text)]),
    "wrong_top": lambda text: json.dumps(wrong_top(json.loads(text))),
    "wrong_nested": lambda text: json.dumps(wrong_nested(json.loads(text))),
}


def assert_no_route_fails(tree, label):
    api = Api(tree.api_paths(), cache_seconds=0)
    for path, query in all_requests(tree):
        status, body = api.get(path, query)
        assert status != 500, (label, path, query, body)
        json.dumps(body, allow_nan=False)
    # A decision on a damaged approval is refused, never a crash.
    status, _ = api.post(f"/api/queue/{tree.ids['pending']}/approve", {"view_hash": "0" * 64})
    assert status in (400, 409), label


@pytest.mark.parametrize("variant", sorted(VARIANTS))
def test_every_json_file_damaged_in_turn_never_fails_a_route(tmp_path, variant):
    count = len(json_files(build_tree(tmp_path / "probe")))
    for i in range(count):
        tree = build_tree(tmp_path / f"t{i}")   # approval ids differ per tree: index by role
        rel = json_files(tree)[i]
        path = tree.root / rel
        assert path.is_file(), rel
        path.write_text(VARIANTS[variant](path.read_text(encoding="utf-8")), encoding="utf-8")
        assert_no_route_fails(tree, (variant, rel))


@pytest.mark.parametrize("line", [DEEP, DEEP_OBJECT, "[1, 2]", '"text"', "{corrupt",
                                  json.dumps({"timestamp": [1], "task_name": {"a": 1},
                                              "sensor_protocol": ["ssh"], "src_ip": {},
                                              "message": 7, "details": [None]}),
                                  json.dumps({"timestamp": "2026-01-01T00:00:00",
                                              "task_name": "session-x", "sensor_protocol": "ssh",
                                              "message": "User input", "details": {"a": 1},
                                              "interactive": "yes", "username": [1]})])
@pytest.mark.parametrize("rel", ["data/ssh_log.log", "reports/state/ship_events.jsonl"])
def test_bad_lines_in_line_files_never_fail_a_route(tree, rel, line):
    path = tree.root / rel
    original = path.read_text(encoding="utf-8")
    path.write_text(line + "\n" + original + line + "\n", encoding="utf-8")
    assert_no_route_fails(tree, (rel, line[:40]))


def test_deeply_nested_playbook_file_is_a_listed_error(tree):
    (tree.playbooks / "deep.toml").write_text("a = " + "[" * 100_000 + "]" * 100_000 + "\n")
    assert_no_route_fails(tree, "playbook")
    status, body = Api(tree.api_paths(), cache_seconds=0).get("/api/playbooks", {})
    assert status == 200 and any(e.startswith("deep.toml") for e in body["errors"])


def test_sensor_pool_that_is_not_a_string_does_not_fail_the_overview(tree):
    day = tree.now.date().isoformat()
    path = tree.reports / "sensor" / f"{day}.json"
    path.write_text(json.dumps({"t1": ["sip", "inbound_drop", ["udp"], 3],
                                "t2": ["sip", "inbound_drop", {"a": 1}, 4],
                                "t3": ["http", "rate_limited", None, 5]}))
    status, body = Api(tree.api_paths(), cache_seconds=0).get("/api/overview", {})
    assert status == 200
    limits = {(x["protocol"], x["pool"]): x["count"] for x in body["health"]["sensor_limits"]}
    assert limits == {("sip", None): 7, ("http", None): 5}


# ---- the readers themselves ------------------------------------------------------------------

def test_engine_readers_treat_deep_nesting_as_corrupt(tmp_path):
    deep = tmp_path / "deep.json"
    deep.write_text(DEEP)
    assert respond._read_json(deep, {}) == {}
    assert api_mod._read_json(deep, {}) == {}
    assert DailyCallCounter(deep, 10).peek()["calls"] == 0
    assert triage.sensor_limit_totals(tmp_path, "x") == {}
    (tmp_path / "sensor").mkdir()
    (tmp_path / "sensor" / "x.json").write_text(DEEP)
    assert triage.sensor_limit_totals(tmp_path, "x") == {}
    for sub in ("sessions", "campaigns"):
        (tmp_path / sub).mkdir()
        (tmp_path / sub / "deep.json").write_text(DEEP)
    assert triage.load_records(tmp_path) == []
    snaps = tmp_path / "tuner" / "overlay-snapshots"
    snaps.mkdir(parents=True)
    (snaps / "000001.json").write_text(DEEP)
    (snaps / "000002.json").write_text("[1]")
    assert tuner_history(tmp_path / "tuner") == []
    log = tmp_path / "log"
    log.write_text(DEEP + "\n" + json.dumps({"a": 1}) + "\n")
    assert [rec for _, _, rec in sessions.iter_records(log)] == [None, {"a": 1}]
    assert sessions.parse_log(log).malformed == 2


# ---- the event-log index: bad and oversize lines -----------------------------------------------

def _session_lines(tree, sid: str, ip: str) -> list[str]:
    from ui_fixture import ssh_lines
    return [json.dumps(x) for x in ssh_lines(sid, ip, tree.now, [("root", "pw", True)],
                                             ["id", "uname -a"])]


def test_deep_line_is_skipped_and_the_offset_moves_past_it(tree):
    index = logindex.SessionIndex(tree.log, min_interval=0)
    index.refresh(force=True)
    before = index.stats()
    sid = "session-" + "c" * 32
    with open(tree.log, "a", encoding="utf-8") as f:
        f.write(DEEP + "\n")
        f.write("\n".join(_session_lines(tree, sid, "198.51.100.30")) + "\n")
    index.refresh(force=True)
    after = index.stats()
    assert after["offset"] == tree.log.stat().st_size > before["offset"]
    assert index.range_of(sid) is not None and after["rebuilds"] == before["rebuilds"]


def test_oversize_line_is_skipped_without_reading_it_whole(tree, monkeypatch):
    monkeypatch.setattr(logindex, "MAX_LINE_BYTES", 4096)
    monkeypatch.setattr(logindex, "SKIP_CHUNK", 1024)
    reads = []
    real_open = open

    class Spy:
        def __init__(self, f):
            self.f = f

        def readline(self, size=-1):
            assert size != -1 and size <= 4097, "a line was read without a limit"
            out = self.f.readline(size)
            reads.append(len(out))
            return out

        def __getattr__(self, name):
            return getattr(self.f, name)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.f.close()

    def spy_open(path, mode="r", *a, **k):
        f = real_open(path, mode, *a, **k)
        return Spy(f) if Path(path) == tree.log and "b" in mode else f

    sid_before, sid_after = "session-" + "d" * 32, "session-" + "e" * 32
    with open(tree.log, "a", encoding="utf-8") as f:
        f.write("\n".join(_session_lines(tree, sid_before, "198.51.100.31")) + "\n")
        f.write(json.dumps({"task_name": sid_before, "sensor_protocol": "ssh",
                            "pad": "x" * 200_000}) + "\n")
        f.write("\n".join(_session_lines(tree, sid_after, "198.51.100.32")) + "\n")
    monkeypatch.setattr("builtins.open", spy_open)
    index = logindex.SessionIndex(tree.log, min_interval=0)
    index.refresh(force=True)
    monkeypatch.setattr("builtins.open", real_open)
    assert max(reads) <= 4097
    assert index.stats()["offset"] == tree.log.stat().st_size
    start, end = index.range_of(sid_before)
    assert end - start < 4096 * 4   # the oversize line did not extend the session's range
    assert index.range_of(sid_after) is not None


def test_iter_lines_matches_iter_records_on_normal_lines_and_waits_on_a_partial_line(tmp_path):
    log = tmp_path / "log"
    lines = [json.dumps({"n": i}) for i in range(5)] + ["", "[1]", "{bad"]
    log.write_text("\n".join(lines) + "\n" + '{"partial": ')
    assert list(logindex.iter_lines(log)) == list(sessions.iter_records(log))
    big = tmp_path / "big"
    big.write_text("y" * 50 + "\n" + "z" * 50)   # an oversize line still being written
    assert list(logindex.iter_lines(big, max_line=10)) == [(0, 51, None)]


def _hostile_configuration(text: str) -> dict:
    cp = configparser.ConfigParser()
    cp.read_string(text)
    state, problem = settingsscreen.file_state(cp, None)
    return settingsscreen.configuration(settingsscreen.from_running(cp), state, problem,
                                        {"feeds": "bad\x1b[31m‮ <script>"})


def test_hostile_names_and_values_in_config_ini_come_back_as_clean_text(tree):
    controls = "\x07\x1b[31m‮⁦"
    text = (f"[ui]\nmap_label = <script>alert(1)</script>{controls}\n"
            f"operator = {'o' * 100_000}\n"
            f"key<img src=x onerror=1>{controls} = v\n\n"
            f"[sec<b>{controls}]\nenabled = 1\n\n[feeds]\nenabled = no\n\n"
            "[known_sources]\nscanner = 192.0.2.10\n")
    api = Api(tree.api_paths(), cache_seconds=0, configuration=_hostile_configuration(text))
    status, body = api.get("/api/settings", {})
    assert status == 200
    blob = json.dumps(body, ensure_ascii=False)
    for ch in "\x07\x1b‮⁦":
        assert ch not in blob
    ui = {k["key"]: k for s in body["configuration"]["sections"] if s["name"] == "ui"
          for k in s["keys"]}
    assert ui["map_label"]["value"].startswith("<script>alert(1)</script>")
    assert len(ui["operator"]["value"]) == settingsscreen.VALUE_CAP
    assert all(len(k) <= settingsscreen.NAME_CAP for k in ui)
    assert "192.0.2.10" not in blob


@pytest.mark.parametrize("text", [
    '[known_sources]\n"<script>alert(1)</script>\x1b[31m" = ["198.51.100.1"]\n',
    '[known_sources]\nscanner = ["<img src=x onerror=1>‮"]\n',
    '[known_sources]\nscanner = ["198.51.100.1"]\n[x<b>]\ny = 1\n',
    "\x07\x1b[31m‮ = = <script>\n",
])
def test_a_hostile_known_sources_file_comes_back_as_fixed_text(tree, text):
    from agents import knownsources

    knownsources.console_path(tree.state).write_text(text)
    api = Api(tree.api_paths(), cache_seconds=0, actions=True)
    status, body = api.get("/api/settings", {})
    assert status == 200
    known = body["known_sources"]
    assert known["problem"] and known["entries"] == []
    blob = json.dumps(known, ensure_ascii=False)
    for bad in ("<script>", "<img", "<b>", "\x07", "\x1b", "‮", "onerror"):
        assert bad not in blob
    # A save puts a clean file in its place, once the replacement is confirmed.
    status, _ = api.post("/api/settings/known/save", {"name": "scanner",
                                                      "networks": "198.51.100.1",
                                                      "confirmed": True,
                                                      "replace_file": True})
    assert status == 200 and api.get("/api/settings", {})[1]["known_sources"]["problem"] is None


def test_hostile_known_sources_form_values_are_refused_without_echo(tree):
    api = Api(tree.api_paths(), cache_seconds=0, actions=True)
    for name, nets in (("<script>", "198.51.100.1"), ("ok", "<script>alert(1)</script>"),
                       ("ok", "198.51.100.1\x1b[31m"), ("ok‮", "198.51.100.1")):
        status, body = api.post("/api/settings/known/save", {"name": name, "networks": nets,
                                                             "confirmed": True})
        assert status == 400
        assert "<script>" not in body["error"] and "\x1b" not in body["error"]


HOSTILE_INDICATOR_TEXTS = [
    "a = " + "[" * 5000 + "]" * 5000 + "\n",                     # deep nesting
    "a = " + "{b = " * 3000 + "1" + "}" * 3000 + "\n",
    'x = "' + "y" * 300_000 + '"\n',                             # a huge string
    "[[indicators]]\n" * 5000,                                   # thousands of entries
    '[[indicators]]\nid = "op-аdmin"\n',                    # a look-alike in an id
    '[[indicators]]\nid = "op-a"\nlabel = "\x07\x1b[31m‮"\n',  # control characters
]


@pytest.mark.parametrize("text", HOSTILE_INDICATOR_TEXTS)
def test_a_hostile_indicator_text_is_refused_without_a_write(tree, text):
    from agents import indicators

    api = Api(tree.api_paths(), cache_seconds=0, actions=True)
    status, body = api.post("/api/settings/indicators/save", {"text": text,
                                                              "confirmed": True})
    assert status == 400 and body["problems"]
    blob = json.dumps(body, ensure_ascii=False)
    assert len(blob) < 20_000
    for bad in ("\x07", "\x1b", "‮"):
        assert bad not in blob
    assert not indicators.operator_path(tree.state).exists()
    assert not (tree.reports / "response").exists() or not list(
        (tree.reports / "response").glob("*-indicators-*.json"))


@pytest.mark.parametrize("text", HOSTILE_INDICATOR_TEXTS + [
    '[[indicators]]\nid = "op-a"\nlabel = "<script>alert(1)</script><img src=x onerror=1>"\n'])
def test_a_hostile_indicator_file_comes_back_bounded_without_hidden_characters(tree, text):
    from agents import indicators

    indicators.operator_path(tree.state).write_text(text)
    api = Api(tree.api_paths(), cache_seconds=0, actions=True)
    status, body = api.get("/api/settings", {})
    assert status == 200
    part = body["indicators"]
    assert part["file"] == "refused" and part["problems"] and part["operator"] == 0
    assert len(part["text"]) <= indicators.OPERATOR_MAX_BYTES
    for bad in ("\x07", "\x1b", "‮"):
        assert bad not in json.dumps(part, ensure_ascii=False)


HOSTILE_BEHAVIOUR_TEXTS = [
    "a = " + "[" * 5000 + "]" * 5000 + "\n",                     # deep nesting
    "a = " + "{b = " * 3000 + "1" + "}" * 3000 + "\n",
    'x = "' + "y" * 300_000 + '"\n',                             # a huge string
    "[[rules]]\n" * 5000,                                        # thousands of rules
    '[[rules]]\nid = "op-аdmin"\n',                         # a look-alike in an id
    '[[rules]]\nid = "op-a"\nlabel = "\x07\x1b[31m‮"\n',    # control characters
    '[[rules]]\nid = "op-a"\nkind = "<script>alert(1)</script>"\n',
]
# An escaped hidden character: refused at save; a file holding it loads with that rule left
# out.
ESCAPED_HIDDEN = '[[rules]]\nid = "op-a"\nlabel = "a\\u202eb"\n'
HOSTILE_LABEL = "<script>alert(1)</script><img src=x onerror=1>"
HOSTILE_RULE = f"""\
[[rules]]
id = "op-hostile"
kind = "path_set"
label = "{HOSTILE_LABEL}"
description = "<b onmouseover=alert(1)>{{{{x}}}}</b> &amp; ${{x}}"
confidence = "low"
paths = ["/lab-admin", "/lab-console"]
min_paths = 2
"""


@pytest.mark.parametrize("text", HOSTILE_BEHAVIOUR_TEXTS + [ESCAPED_HIDDEN])
def test_a_hostile_behaviour_text_is_refused_without_a_write(tree, text):
    from agents import behaviours

    api = Api(tree.api_paths(), cache_seconds=0, actions=True)
    status, body = api.post("/api/settings/behaviours/save", {"text": text,
                                                              "confirmed": True})
    assert status == 400 and body["problems"]
    blob = json.dumps(body, ensure_ascii=False)
    assert len(blob) < 20_000
    for bad in ("\x07", "\x1b", "‮", "<script>"):
        assert bad not in blob
    assert not behaviours.operator_path(tree.state).exists()
    assert not (tree.reports / "response").exists() or not list(
        (tree.reports / "response").glob("*-behaviours-*.json"))


@pytest.mark.parametrize("text", HOSTILE_BEHAVIOUR_TEXTS + [
    HOSTILE_RULE + '[x]\nlabel = "<script>alert(1)</script>"\n'])
def test_a_hostile_behaviour_file_comes_back_bounded_without_hidden_characters(tree, text):
    from agents import behaviours

    behaviours.operator_path(tree.state).write_text(text)
    api = Api(tree.api_paths(), cache_seconds=0, actions=True)
    status, body = api.get("/api/settings", {})
    assert status == 200
    part = body["behaviours"]
    assert part["file"] == "refused" and part["problems"] and part["operator"] == 0
    assert len(part["text"]) <= behaviours.OPERATOR_MAX_BYTES
    for bad in ("\x07", "\x1b", "‮"):
        assert bad not in json.dumps(part, ensure_ascii=False)
    status, rules = api.get("/api/rules", {})
    assert status == 200 and all("origin" not in r for r in rules["rules"])


def test_a_file_with_an_escaped_hidden_character_leaves_that_rule_out(tree):
    from agents import behaviours

    behaviours.operator_path(tree.state).write_text(ESCAPED_HIDDEN)
    api = Api(tree.api_paths(), cache_seconds=0, actions=True)
    part = api.get("/api/settings", {})[1]["behaviours"]
    assert part["operator"] == 0 and part["problems"]
    assert "‮" not in json.dumps(part, ensure_ascii=False)


def test_a_hostile_label_in_an_operator_rule_is_served_as_text(tree):
    from agents import behaviours

    behaviours.operator_path(tree.state).write_text(HOSTILE_RULE)
    api = Api(tree.api_paths(), cache_seconds=0, actions=True)
    status, body = api.get("/api/settings", {})
    assert status == 200
    part = body["behaviours"]
    # A rule may hold markup as plain words: it loads, and comes back as the same text.
    assert part["file"] == "loaded" and part["operator"] == 1
    assert part["text"] == HOSTILE_RULE
    status, rules = api.get("/api/rules", {})
    mine = next(r for r in rules["rules"] if r["id"] == "op-hostile")
    assert mine["origin"] == "operator" and mine["name"] == HOSTILE_LABEL


def test_oversize_line_in_a_session_range_still_replays(tree, monkeypatch):
    monkeypatch.setattr(logindex, "MAX_LINE_BYTES", 1024)
    with open(tree.log, "a", encoding="utf-8") as f:
        f.write(json.dumps({"pad": "x" * 5000}) + "\n")
    api = Api(tree.api_paths(), cache_seconds=0)
    status, body = api.get(f"/api/records/{tree.ids['session_a']}/transcript", {})
    assert status == 200 and body["turns"]["total"] == 12
