"""The console's Settings screen (``GET /api/settings``): config.ini as the console read it,
with a value only for allowlisted keys, ``[DEFAULT]`` listed once, known sources by entry
name and count, and fixed text for a file or section that cannot be read."""

from __future__ import annotations

import configparser
import http.client
import json
import re
import secrets
import threading
import urllib.parse
from pathlib import Path

import pytest

from ui_fixture import build_tree

from agents.__main__ import _load_config
from agents.ui import settingsscreen
from agents.ui.api import Api
from agents.ui.server import UiSettings, build_server

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "SSH" / "config.ini.TEMPLATE"

_SECTION_RE = re.compile(r"^#?\[([a-z0-9_.]+)\]\s*$")
_KEY_RE = re.compile(r"^#?([a-z_][a-z0-9_]*)\s*=")

# The never-shown rules, written out here rather than read from the module under test.
SECRET_WORDS = ("secret", "token", "password", "key", "credential", "header", "url",
                "endpoint")
PATH_KEYS = {"log_file", "data_dir", "host_priv_key", "overlay", "state_file",
             "quarantine_dir", "http_env_lines", "path", "data_path", "blocklist_file",
             "catalog", "store", "operator_file", "secret_dir", "rules_dir", "eve_file",
             "city_db", "asn_db", "ranges", "type_db", "wanted_file", "answers_file",
             "candidates_file", "addresses_file", "output_file", "prompt_file", "file"}
MODEL_WORDS = ("endpoint", "profile", "prompt")


def template_pairs() -> list[tuple[str, str]]:
    """Every (section, key) the template names, commented out or not, first one kept. Prose
    lines (``#   key = ...`` with a space after the ``#``) and continuation lines are not
    keys."""
    pairs: list[tuple[str, str]] = []
    section = None
    for line in TEMPLATE.read_text(encoding="utf-8").splitlines():
        if m := _SECTION_RE.match(line):
            section = m.group(1)
        elif section and (m := _KEY_RE.match(line)):
            if (section, m.group(1)) not in pairs:
                pairs.append((section, m.group(1)))
    return pairs


def marker(n: int) -> str:
    return f"MARK{n:04d}X"


def marked_config(extra: str = "") -> tuple[str, dict[tuple[str, str], str]]:
    """The template with every key on and every value a unique marker, a ``[DEFAULT]`` key,
    and ``extra`` appended."""
    markers: dict[tuple[str, str], str] = {("DEFAULT", "inherited_setting"): marker(0)}
    by_section: dict[str, list[str]] = {}
    for n, (section, key) in enumerate(template_pairs(), start=1):
        markers[(section, key)] = marker(n)
        by_section.setdefault(section, []).append(f"{key} = {marker(n)}")
    lines = ["[DEFAULT]", f"inherited_setting = {marker(0)}", ""]
    for section, keys in by_section.items():
        lines += [f"[{section}]", *keys, ""]
    return "\n".join(lines) + extra, markers


def view_of(text: str, error=None, problems=None) -> dict:
    """The Configuration answer the console builds for ``text``, read as it reads config.ini."""
    cp = configparser.ConfigParser()
    cp.read_string(text)
    state, problem = settingsscreen.file_state(cp, error)
    return settingsscreen.configuration(settingsscreen.from_running(cp), state, problem,
                                        problems)


def keys_of(view: dict, section: str) -> dict[str, dict]:
    [item] = [s for s in view["sections"] if s["name"] == section]
    return {k["key"]: k for k in item["keys"]}


# ---- the allowlist, checked on its own ---------------------------------------------------------

def test_the_template_parser_finds_the_keys_it_must():
    pairs = template_pairs()
    assert len(pairs) > 300
    for pair in (("ssh", "host_priv_key"), ("ui", "port"), ("user_accounts", "root"),
                 ("connector.otx", "enabled"), ("feeds", "catalog"), ("llm", "system_prompt"),
                 ("llm", "azure_endpoint"), ("known_sources", "scanner"), ("scenario", "seed"),
                 ("rules", "stix_feed_min_rewrite_s"), ("netclass", "path")):
        assert pair in pairs, pair
    # Prose that looks like a key is not one.
    assert ("ui", "max_per_day") not in pairs and ("connector.tracked_export", "kind") in pairs


def test_every_allowlisted_pair_is_in_the_template_and_breaks_no_never_shown_rule():
    pairs = set(template_pairs())
    for section, keys in settingsscreen.SHOWN.items():
        assert section not in ("user_accounts", "known_sources", "DEFAULT"), section
        assert not section.startswith("connector."), section
        for key in keys:
            assert (section, key) in pairs, (section, key)
            assert not any(w in key for w in SECRET_WORDS), (section, key)
            assert key not in PATH_KEYS, (section, key)
            assert not key.endswith(("_file", "_dir", "_db")), (section, key)
            if section in ("llm", "agents"):
                assert not any(w in key for w in MODEL_WORDS), (section, key)
    assert "seed" not in settingsscreen.SHOWN["scenario"]
    assert "host_priv_key" not in settingsscreen.SHOWN["ssh"]


def test_the_name_rules_hold_even_for_a_pair_put_on_the_list(monkeypatch):
    monkeypatch.setitem(settingsscreen.SHOWN, "ui", frozenset({"api_token", "port"}))
    monkeypatch.setitem(settingsscreen.SHOWN, "user_accounts", frozenset({"root"}))
    monkeypatch.setitem(settingsscreen.SHOWN, "connector.webhook", frozenset({"url"}))
    assert not settingsscreen.value_shown("ui", "api_token")
    assert not settingsscreen.value_shown("user_accounts", "root")
    assert not settingsscreen.value_shown("connector.webhook", "url")
    assert settingsscreen.value_shown("connector.webhook", "enabled")
    assert settingsscreen.value_shown("ui", "port")


# ---- the marker test ---------------------------------------------------------------------------

def test_a_value_is_shown_only_for_an_allowlisted_pair(monkeypatch):
    monkeypatch.setenv("WINNIE_SETTINGS_ENV_MARKER", "ENVMARK-7f3a")
    text, markers = marked_config()
    view = view_of(text)
    blob = json.dumps(view)
    assert "ENVMARK-7f3a" not in blob
    shown = {pair for pair in markers if settingsscreen.value_shown(*pair)}
    assert len(shown) > 150 and ("ui", "port") in shown
    for pair, mark in markers.items():
        if pair in shown:
            assert keys_of(view, pair[0])[pair[1]]["value"] == mark, pair
            assert blob.count(mark) == 1, pair
        else:
            assert mark not in blob, pair
    # Every listed key says whether it is set; hidden ones carry no value at all.
    root = keys_of(view, "user_accounts")["root"]
    assert root == {"key": "root", "set": True}
    assert view["file"] == "read" and view["error"] is None and view["cut"] is False


def test_a_default_key_is_listed_once_under_default():
    text, _ = marked_config()
    view = view_of(text)
    names = [s["name"] for s in view["sections"]]
    assert names[0] == "DEFAULT" and names.count("DEFAULT") == 1
    holding = [s["name"] for s in view["sections"]
               if any(k["key"] == "inherited_setting" for k in s["keys"])]
    assert holding == ["DEFAULT"]
    assert keys_of(view, "DEFAULT")["inherited_setting"] == {"key": "inherited_setting",
                                                             "set": True}


def test_a_section_that_sets_a_default_key_differently_lists_its_own_value():
    view = view_of("[DEFAULT]\nport = 1\n\n[ui]\nport = 8480\n\n[ssh]\nlogin_timeout = 60\n")
    assert keys_of(view, "ui")["port"]["value"] == "8480"
    assert "port" not in keys_of(view, "ssh")


def test_a_key_or_section_added_to_the_template_later_is_hidden_until_listed():
    text, _ = marked_config("\n[brand_new_section]\nenabled = NEWMARK1X\n")
    text = text.replace("[ui]\n", "[ui]\nbrand_new_setting = NEWMARK2X\n", 1)
    view = view_of(text)
    blob = json.dumps(view)
    assert "NEWMARK1X" not in blob and "NEWMARK2X" not in blob
    assert keys_of(view, "ui")["brand_new_setting"] == {"key": "brand_new_setting", "set": True}
    assert keys_of(view, "brand_new_section")["enabled"] == {"key": "enabled", "set": True}


def test_values_are_read_raw_without_interpolation():
    view = view_of("[DEFAULT]\nbase = x\n\n[ui]\noperator = %(base)s-oncall\nmap_label = 100%\n")
    ui = keys_of(view, "ui")
    assert ui["operator"]["value"] == "%(base)s-oncall" and ui["map_label"]["value"] == "100%"


def test_an_empty_secret_shows_not_set():
    view = view_of("[user_accounts]\nguest =\nroot = *\n")
    accounts = keys_of(view, "user_accounts")
    assert accounts["guest"] == {"key": "guest", "set": False}
    assert accounts["root"] == {"key": "root", "set": True}


def test_sections_link_to_their_docs_from_a_fixed_table():
    view = view_of("[known_sources]\n\n[ui]\nport = 1\n\n[connector.webhook]\nenabled = no\n"
                   "\n[made_up]\na = b\n")
    docs = {s["name"]: s["doc"] for s in view["sections"]}
    assert docs == {"known_sources": "configuration.md#known-sources", "ui": None,
                    "connector.webhook": "configuration.md", "made_up": None}
    urls = {s["name"]: s["doc_url"] for s in view["sections"]}
    assert urls["known_sources"] == ("https://github.com/mgrofsky/winnie-the-agent/blob/main/"
                                     "docs/configuration.md#known-sources")
    assert urls["ui"] is None and urls["made_up"] is None


# ---- known sources -----------------------------------------------------------------------------

def test_known_sources_are_listed_by_name_and_count_without_addresses():
    view = view_of("[known_sources]\nscanner = 192.0.2.10, 198.51.100.0/28\n"
                   "probe = 2001:db8:10::/64\n")
    assert view["known_sources"] == {"entries": [{"name": "scanner", "networks": 2},
                                                 {"name": "probe", "networks": 1}],
                                     "error": None}
    [section] = view["sections"]
    assert section == {"name": "known_sources", "doc": "configuration.md#known-sources",
                       "doc_url": settingsscreen.DOCS_BASE + "configuration.md#known-sources",
                       "problem": None, "keys": [], "count": 2}
    blob = json.dumps(view)
    assert "192.0.2.10" not in blob and "198.51.100.0" not in blob and "2001:db8" not in blob


def test_a_malformed_known_sources_still_answers_and_names_the_problem_not_the_value():
    view = view_of("[known_sources]\nscanner = 192.0.2.10, VALUEMARK-not-an-address\n"
                   "\n[ui]\nport = 8480\n")
    assert view["known_sources"]["entries"] == []
    assert view["known_sources"]["error"].startswith("[known_sources] scanner:")
    assert "VALUEMARK" not in json.dumps(view) and "192.0.2.10" not in json.dumps(view)
    assert keys_of(view, "ui")["port"]["value"] == "8480"


# ---- files and sections that cannot be read ---------------------------------------------------

def test_an_unreadable_file_gives_fixed_text_without_its_lines(tmp_path):
    path = tmp_path / "config.ini"
    path.write_text("[ui]\nport = 8480\nthis line VALUEMARK-9 is not a setting\n")
    cp, _, error = _load_config(str(path))
    assert error and "ParsingError" in error
    state, problem = settingsscreen.file_state(cp, error)
    assert state == "unreadable" and "VALUEMARK" not in problem
    assert problem == "a line is neither a [section], a key = value nor a comment (ParsingError)"
    view = settingsscreen.configuration(settingsscreen.from_running(cp), state, problem)
    assert view["file"] == "unreadable" and view["sections"] == []


def test_a_missing_file_gives_no_path(tmp_path):
    cp, _, error = _load_config(str(tmp_path / "PATHMARK" / "config.ini"))
    state, problem = settingsscreen.file_state(cp, error)
    view = settingsscreen.configuration(settingsscreen.from_running(cp), state, problem)
    assert view["file"] == "missing" and "PATHMARK" not in json.dumps(view)


def test_no_file_and_an_empty_file():
    assert settingsscreen.file_state(configparser.ConfigParser(), None) == ("empty", "")
    assert settingsscreen.configuration(None, "none")["file"] == "none"


def test_an_unusable_section_names_its_problem():
    view = view_of("[feeds]\nenabled = sometimes\n", problems={
        "feeds": "[feeds] enabled must be true or false"})
    [feeds] = view["sections"]
    assert feeds["problem"] == "[feeds] enabled must be true or false"
    assert feeds["keys"] == [{"key": "enabled", "set": True, "value": "sometimes"}]


def test_the_answer_is_bounded():
    many = "".join(f"[s{n}]\nk = v\n" for n in range(settingsscreen.MAX_SECTIONS + 5))
    wide = "[ui]\n" + "".join(f"k{n} = v\n" for n in range(settingsscreen.MAX_KEYS + 5))
    long = "[ui]\nmap_label = " + "x" * 5000 + "\n"
    assert len(view_of(many)["sections"]) == settingsscreen.MAX_SECTIONS
    assert view_of(many)["cut"] is True
    assert len(keys_of(view_of(wide), "ui")) == settingsscreen.MAX_KEYS
    assert len(keys_of(view_of(long), "ui")["map_label"]["value"]) == settingsscreen.VALUE_CAP


# ---- the console's start -----------------------------------------------------------------------

def test_the_console_builds_the_answer_from_what_it_read(tmp_path, monkeypatch):
    """``python -m agents ui`` passes its actions setting and the configuration, with the
    sections it could not use named, to the API."""
    from agents import __main__ as cli
    from agents.ui import server

    served = {}
    monkeypatch.setattr(server, "serve", lambda settings, api: served.update(
        settings=settings, api=api))
    config = tmp_path / "config.ini"
    config.write_text("[ui]\nport = 8480\n\n[feeds]\nenabled = sometimes\n\n"
                      "[user_accounts]\nroot = SECRETMARK-4c\n", encoding="utf-8")
    out = cli._run(["ui", "--config", str(config), "--actions",
                    "--reports-dir", str(tmp_path / "reports"),
                    "--state-dir", str(tmp_path / "state"), "--data-dir", str(tmp_path / "d"),
                    "--log", str(tmp_path / "log"), "--overlay", str(tmp_path / "o.json"),
                    "--source-state", str(tmp_path / "s.json")])
    assert out["ui"] == {"status": "stopped"}
    api = served["api"]
    assert api.actions is True and served["settings"].actions is True
    status, body = api.get("/api/settings", {})
    view = body["configuration"]
    assert status == 200 and view["file"] == "read"
    [feeds] = [s for s in view["sections"] if s["name"] == "feeds"]
    assert feeds["problem"] == "[feeds] enabled must be true or false"
    assert keys_of(view, "ui")["port"]["value"] == "8480"
    assert "SECRETMARK" not in json.dumps(body)
    assert api.get("/api/feeds", {})[1]["add_form"]["reasons"] == ["feeds_unreadable"]


# ---- the route ---------------------------------------------------------------------------------

@pytest.fixture
def tree(tmp_path):
    return build_tree(tmp_path / "tree")


def test_the_route_answers_the_configuration_it_was_given_and_nothing_writes_it(tree):
    built = view_of("[ui]\nport = 8480\n")
    api = Api(tree.api_paths(), cache_seconds=0, configuration=built)
    status, body = api.get("/api/settings", {})
    assert status == 200 and body["configuration"] == built
    assert set(body) == {"configuration", "switches", "known_sources", "indicators",
                         "behaviours"}
    assert api.post("/api/settings", {}) == (404, {"error": "not found"})
    bare = Api(tree.api_paths(), cache_seconds=0)
    status, body = bare.get("/api/settings", {})
    assert status == 200 and body["configuration"]["file"] == "none"
    assert body["configuration"]["sections"] == []


def test_the_route_needs_a_session_and_refuses_a_post(tree):
    token = secrets.token_urlsafe(32)
    api = Api(tree.api_paths(), cache_seconds=0, configuration=view_of("[ui]\nport = 8480\n"))
    srv = build_server(UiSettings(port=0, token=token, actions=True), api)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05},
                     daemon=True).start()
    port = srv.server_address[1]

    def request(method, target, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request(method, target, body=b"{}" if method == "POST" else None,
                     headers={"Host": f"127.0.0.1:{port}", **(headers or {})})
        resp = conn.getresponse()
        out = resp.status, resp.getheader("Set-Cookie"), resp.read()
        conn.close()
        return out

    try:
        assert request("GET", "/api/settings")[0] == 401
        status, set_cookie, _ = request("GET", "/?token=" + urllib.parse.quote(token, safe=""))
        cookie = set_cookie.split(";")[0]
        status, _, raw = request("GET", "/api/settings", {"Cookie": cookie})
        assert status == 200
        assert json.loads(raw)["configuration"]["sections"][0]["name"] == "ui"
        _, _, raw = request("GET", "/api/session", {"Cookie": cookie})
        csrf = json.loads(raw)["csrf"]
        status, _, _ = request("POST", "/api/settings", {
            "Cookie": cookie, "X-Winnie-CSRF": csrf, "Origin": f"http://127.0.0.1:{port}",
            "Content-Type": "application/json", "Content-Length": "2"})
        assert status == 404
    finally:
        srv.shutdown()
        srv.server_close()


def test_every_docs_entry_names_a_page_that_exists_and_passes_the_link_check():
    from pathlib import Path
    docs = Path(__file__).resolve().parent.parent / "docs"
    for section, doc in settingsscreen.DOCS.items():
        assert settingsscreen._DOC_RE.fullmatch(doc), (section, doc)
        assert (docs / doc.split("#", 1)[0]).is_file(), (section, doc)
    assert settingsscreen.DOCS["actor"] == "actor-assessment.md"
