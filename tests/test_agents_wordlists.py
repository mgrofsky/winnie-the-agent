"""Rule data files: ``path_set`` rules that read their paths from a pinned file, and the
``wordlists fetch`` / ``wordlists verify`` command. Synthetic paths only; no network."""

import datetime
import json
import logging
import socket
import tomllib
from configparser import ConfigParser
from pathlib import Path

import pytest
from pydantic import ValidationError

from agents import __main__ as cli
from agents import wordlists
from agents.behaviours import (
    DEFAULT_DIR,
    MAX_PATHS_FILE_BYTES,
    MAX_PATHS_FILE_LINES,
    RuleFile,
    RuleSet,
    load_rules,
)
from agents.connectors.http import DeadlineExceeded, ResponseTooLarge
from agents.sessions import HttpRequest
from wordlist_fixture import (
    FILE_NAME,
    RULE_ID,
    SYNTHETIC_PATHS,
    SYNTHETIC_RARE,
    digest,
    wordlist_bytes,
    wordlist_dirs,
    wordlist_rules,
)

T0 = datetime.datetime(2026, 11, 1, 12, 0, tzinfo=datetime.timezone.utc)
URL = "https://raw.githubusercontent.com/example/tool/" + "0" * 40 + "/lists/paths.txt"
# The rules in the shipped files; the wordlist rule is one of them.
SHIPPED_RULES = sum(len(tomllib.loads(p.read_text())["rules"])
                    for p in sorted(DEFAULT_DIR.glob("*.toml")))


def run_of(paths, spacing=0.05):
    return [HttpRequest(ts=T0 + datetime.timedelta(seconds=i * spacing), conn=f"w{i}",
                        method="GET", path=p, status=404, host="web01", dst_port=80,
                        seq=i + 1) for i, p in enumerate(paths)]


def file_rule(body: bytes, name="list.txt", rare=("/b",), **kw) -> dict:
    return {"id": "from-file", "kind": "path_set", "label": "from a file",
            "confidence": "medium", "paths_file": name, "paths_url": URL,
            "paths_sha256": digest(body), "distinctive_sha256": [digest(p) for p in rare],
            "min_paths": 2, "min_distinctive": 1, "window_seconds": 60, **kw}


def write_rule(folder: Path, rule: dict) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    lines = ["[[rules]]"]
    for key, value in rule.items():
        lines.append(f"{key} = {json.dumps(value)}")
    (folder / "rules.toml").write_text("\n".join(lines) + "\n")
    return folder


def load_one(tmp_path, body: bytes, name="list.txt", rare=("/b",), write=True,
             **kw) -> RuleSet:
    rules_dir = write_rule(tmp_path / "rules", file_rule(body, name=name, rare=rare, **kw))
    data = tmp_path / "data"
    data.mkdir(exist_ok=True)
    if write:
        target = data / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(body)
    return load_rules(rules_dir, data)


# ---- loading from a file -----------------------------------------------------------------

def test_a_file_rule_matches_exactly_as_the_same_inline_rule(tmp_path):
    paths = SYNTHETIC_PATHS
    inline = RuleSet(RuleFile.model_validate({"rules": [{
        "id": "from-file", "kind": "path_set", "label": "from a file", "confidence": "medium",
        "paths": paths, "distinctive": SYNTHETIC_RARE, "min_paths": 40, "min_distinctive": 5,
        "window_seconds": 600}]}).rules)
    loaded = load_one(tmp_path, wordlist_bytes(paths), rare=SYNTHETIC_RARE, min_paths=40,
                      min_distinctive=5, window_seconds=600)
    assert loaded.errors == [] and loaded.inactive == []
    [a], [b] = inline.rules, loaded.rules
    assert (a.paths, a.distinctive) == (b.paths, b.distinctive)
    common = [p for p in paths if p not in SYNTHETIC_RARE]
    runs = [run_of(paths), run_of(paths, spacing=4), run_of(paths, spacing=16),
            run_of(common), run_of(common + SYNTHETIC_RARE[:4]),
            run_of(common + SYNTHETIC_RARE[:5]), run_of([p + "/" for p in paths]),
            run_of(SYNTHETIC_RARE + common[:29]), run_of(["/elsewhere"] * 50)]
    for run in runs:
        assert inline.evaluate(run) == loaded.evaluate(run)
    assert any(inline.evaluate(run) for run in runs)


def test_the_shipped_rule_files_load_with_the_wordlist_inactive_when_it_is_absent(
        tmp_path, caplog):
    with caplog.at_level(logging.WARNING, logger="agents.behaviours"):
        rs = load_rules(DEFAULT_DIR, tmp_path / "empty")
    assert rs.errors == []
    assert len(rs.rules) == SHIPPED_RULES - 1 and RULE_ID not in {r.id for r in rs.rules}
    [entry] = rs.inactive
    assert (entry["id"], entry["kind"], entry["state"]) == (RULE_ID, "path_set", "missing")
    assert entry["file"].endswith("/empty/" + FILE_NAME)
    assert "wordlists fetch" in entry["fix"]
    assert rs.kinds()[RULE_ID] == "path_set"
    [line] = [r.getMessage() for r in caplog.records]
    assert RULE_ID in line and FILE_NAME in line and "missing" in line \
        and "python -m agents wordlists fetch" in line


def test_a_missing_file_leaves_every_other_rule_loading_and_logs_once(tmp_path, caplog):
    rules_dir, data_dir = wordlist_dirs(tmp_path, write_file=False)
    with caplog.at_level(logging.WARNING, logger="agents.behaviours"):
        first = load_rules(rules_dir, data_dir)
        again = load_rules(rules_dir, data_dir)
    assert [r.id for r in first.rules] == [r.id for r in again.rules]
    assert len(first.rules) == SHIPPED_RULES - 1 and first.errors == []
    assert [e["id"] for e in first.inactive] == [RULE_ID]
    assert len([r for r in caplog.records if RULE_ID in r.getMessage()]) == 1
    # Once the file is there, the rule loads.
    (data_dir / FILE_NAME).write_bytes(wordlist_bytes())
    assert len(load_rules(rules_dir, data_dir).rules) == SHIPPED_RULES


@pytest.mark.parametrize("call", ["resolve", "exists", "is_file"])
def test_a_data_folder_that_cannot_be_read_leaves_every_other_rule_loading(
        tmp_path, monkeypatch, call):
    rules_dir, data_dir = wordlist_dirs(tmp_path)
    assert len(load_rules(rules_dir, data_dir).rules) == SHIPPED_RULES
    real = getattr(Path, call)

    def refused(self, *args, **kwargs):
        if self.name == FILE_NAME:
            raise PermissionError(13, "Permission denied")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, call, refused)
    loaded = load_rules(rules_dir, data_dir)
    assert len(loaded.rules) == SHIPPED_RULES - 1 and loaded.errors == []
    [entry] = loaded.inactive
    assert entry["id"] == RULE_ID and entry["state"] == "invalid"
    assert "PermissionError" in entry["reason"]
    assert not wordlists.verify(rules_dir, data_dir)["ok"]


@pytest.mark.parametrize("name", ["../list.txt", "a/../list.txt", "/etc/passwd",
                                  "a\\list.txt", ".", "..", "a//b", "", " list.txt",
                                  "-list.txt", "a" * 201])
def test_a_paths_file_name_that_could_leave_the_data_folder_is_refused(name):
    body = wordlist_bytes(["/a", "/b"])
    with pytest.raises(ValidationError):
        RuleFile.model_validate({"rules": [file_rule(body, name=name)]})


def test_a_symbolic_link_out_of_the_data_folder_is_refused(tmp_path):
    body = wordlist_bytes(["/a", "/b"])
    outside = tmp_path / "outside.txt"
    outside.write_bytes(body)
    data = tmp_path / "data"
    data.mkdir()
    (data / "list.txt").symlink_to(outside)
    rs = load_one(tmp_path, body, write=False)
    assert rs.rules == []
    [entry] = rs.inactive
    assert entry["state"] == "invalid" and "outside the data folder" in entry["reason"]
    # A link that stays inside the folder is followed.
    (data / "list.txt").unlink()
    (data / "real.txt").write_bytes(body)
    (data / "list.txt").symlink_to(data / "real.txt")
    assert [r.id for r in load_one(tmp_path, body, write=False).rules] == ["from-file"]


def test_a_relative_name_in_a_subfolder_loads(tmp_path):
    body = wordlist_bytes(["/a", "/b"])
    rs = load_one(tmp_path, body, name="tool/list.txt")
    assert [r.paths for r in rs.rules] == [["/a", "/b"]]


@pytest.mark.parametrize("body, why", [
    (b"/a\n" * (MAX_PATHS_FILE_LINES + 1), f"more than {MAX_PATHS_FILE_LINES} lines"),
    (b"#" * (MAX_PATHS_FILE_BYTES + 1), f"larger than {MAX_PATHS_FILE_BYTES} bytes"),
    ("/a\n/café\n/b\n".encode(), "not printable ASCII"),
    (b"/a\r\n/b\r\n", "not printable ASCII"),
    (b"/a\x00\n/b\n", "not printable ASCII"),
    (b"/a\nb\n/b\n", "line 2 is not a path starting with /"),
    (b"/a\n\n/b\n", "line 2 is not a path starting with /"),
    (b"/a\n/a b\n/b\n", "line 2 is not a path starting with /"),
    (b"/a\n/b?x=1\n", "line 2 is not a path starting with /"),
    (b"/a\n/b\n/a/\n", "a path is listed twice"),
    (b"# only a comment\n", "holds no paths"),
])
def test_a_malformed_file_makes_the_rule_inactive(tmp_path, body, why):
    rs = load_one(tmp_path, body)
    assert rs.rules == [] and rs.errors == []
    [entry] = rs.inactive
    assert entry["state"] == "invalid" and why in entry["reason"], entry


def test_the_file_format_comments_and_an_optional_last_line_end(tmp_path):
    body = b"# a comment line\n/a\n# another\n/b/"
    [rule] = load_one(tmp_path, body).rules
    assert rule.paths == ["/a", "/b"] and rule.distinctive == ["/b"]


def test_a_file_that_differs_from_its_digest_makes_the_rule_inactive(tmp_path):
    body = wordlist_bytes(["/a", "/b"])
    rules_dir = write_rule(tmp_path / "rules", file_rule(body))
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "list.txt").write_bytes(body + b"/c\n")
    rs = load_rules(rules_dir, tmp_path / "data")
    [entry] = rs.inactive
    assert rs.rules == [] and entry["state"] == "mismatched" and "paths_sha256" in entry["reason"]


def test_a_distinctive_digest_that_names_no_path_makes_the_rule_inactive(tmp_path):
    body = wordlist_bytes(["/a", "/b"])
    rules_dir = write_rule(tmp_path / "rules", {**file_rule(body), "distinctive_sha256": [
        digest("/b"), digest("/not-in-the-file")]})
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "list.txt").write_bytes(body)
    rs = load_rules(rules_dir, tmp_path / "data")
    [entry] = rs.inactive
    assert entry["state"] == "invalid" and "1 distinctive_sha256 entry matches no path" \
        in entry["reason"]


def test_counts_are_checked_against_the_loaded_file(tmp_path):
    rs = load_one(tmp_path, wordlist_bytes(["/a", "/b"]), min_paths=3, min_distinctive=1)
    [entry] = rs.inactive
    assert "min_paths is larger than paths" in entry["reason"]


@pytest.mark.parametrize("change", [
    {"paths": ["/a", "/b"]},                                 # both paths and paths_file
    {"paths_url": ""},
    {"paths_sha256": ""},
    {"paths_sha256": "A" * 64},
    {"paths_url": "http://raw.githubusercontent.com/o/r/" + "0" * 40 + "/x.txt"},
    {"paths_url": "https://raw.githubusercontent.com/o/r/main/x.txt"},
    {"paths_url": "https://github.com/o/r/blob/main/x.txt"},
    {"paths_url": URL + "?x=1"},
    {"distinctive": ["/b"]},                                 # inline subset with a file
    {"distinctive_sha256": ["0" * 63]},
    {"distinctive_sha256": [digest("/b"), digest("/b")]},
    {"distinctive_sha256": []},                              # min_distinctive 1 needs one
    {"min_distinctive": 3, "min_paths": 2},
])
def test_file_rule_schema_refuses(change):
    good = file_rule(wordlist_bytes(["/a", "/b"]))
    RuleFile.model_validate({"rules": [good]})
    with pytest.raises(ValidationError):
        RuleFile.model_validate({"rules": [{**good, **change}]})


@pytest.mark.parametrize("change", [
    {"paths_url": URL},
    {"paths_sha256": "0" * 64},
    {"distinctive_sha256": ["0" * 64]},
    {"distinctive": [], "distinctive_sha256": ["0" * 64]},
])
def test_inline_rule_refuses_the_file_keys(change):
    good = {"id": "inline", "kind": "path_set", "label": "x", "confidence": "low",
            "paths": ["/a", "/b"], "distinctive": ["/b"], "min_paths": 1, "min_distinctive": 1}
    RuleFile.model_validate({"rules": [good]})
    with pytest.raises(ValidationError):
        RuleFile.model_validate({"rules": [{**good, **change}]})


def test_the_data_folder_comes_from_the_configuration(tmp_path):
    from agents.behaviours import from_config

    rules_dir, data_dir = wordlist_dirs(tmp_path)
    cp = ConfigParser()
    cp.read_string(f"[behaviours]\npath = {rules_dir}\ndata_path = {data_dir}\n")
    assert len(from_config(cp).rules) == SHIPPED_RULES
    cp.read_string(f"[behaviours]\ndata_path = {tmp_path / 'none'}\n")
    assert len(from_config(cp).inactive) == 1


# ---- fetch and verify --------------------------------------------------------------------

class FakeTransport:
    """Answers each request with ``answer`` (a (status, body) pair or an exception)."""

    def __init__(self, answer):
        self.answer = answer
        self.calls = []

    def request(self, method, url, headers, body, timeout, address, max_bytes=64 * 1024):
        self.calls.append({"method": method, "url": url, "address": address,
                           "max_bytes": max_bytes, "timeout": timeout})
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer


def resolver(host, port, proto=None):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.10", port))]


@pytest.fixture
def pinned(tmp_path, public_test_net):
    """A rule folder pinning one synthetic file at ``URL``, and an empty data folder."""
    body = wordlist_bytes(["/a", "/b"])
    rules_dir = write_rule(tmp_path / "rules", file_rule(body))
    data = tmp_path / "data"
    data.mkdir()
    return rules_dir, data, body


def test_fetch_writes_the_file_byte_for_byte(pinned):
    rules_dir, data, body = pinned
    transport = FakeTransport((200, body))
    out = wordlists.fetch(rules_dir, data, transport=transport, resolver=resolver)
    assert out["ok"] and out["files"][0]["state"] == "written"
    assert (data / "list.txt").read_bytes() == body
    assert (data / "list.txt").stat().st_mode & 0o777 == 0o644
    [call] = transport.calls
    assert (call["method"], call["url"], call["address"]) == ("GET", URL, "198.51.100.10")
    assert call["max_bytes"] == MAX_PATHS_FILE_BYTES and call["timeout"] == wordlists.TIMEOUT
    assert sorted(p.name for p in data.iterdir()) == ["list.txt"]
    assert wordlists.verify(rules_dir, data)["ok"]
    assert [r.id for r in load_rules(rules_dir, data).rules] == ["from-file"]


@pytest.mark.parametrize("answer, why", [
    ((200, b"/a\n/b\n/c\n"), "differs from paths_sha256"),
    ((302, b""), "redirect"),
    ((301, b""), "redirect"),
    ((404, b"not found"), "answered 404"),
    (ResponseTooLarge(), "larger than"),
    (DeadlineExceeded(), "no complete answer within"),
    (socket.timeout(), "no complete answer within"),
    (ConnectionResetError(), "the request failed"),
])
def test_a_failed_download_leaves_no_file_and_keeps_a_good_one(pinned, answer, why):
    rules_dir, data, body = pinned
    out = wordlists.fetch(rules_dir, data, transport=FakeTransport(answer), resolver=resolver)
    assert not out["ok"] and why in out["files"][0]["reason"]
    assert list(data.iterdir()) == []
    (data / "list.txt").write_bytes(body)
    out = wordlists.fetch(rules_dir, data, transport=FakeTransport(answer), resolver=resolver)
    assert not out["ok"]
    assert sorted(p.name for p in data.iterdir()) == ["list.txt"]
    assert (data / "list.txt").read_bytes() == body


def test_an_oversize_body_is_refused_even_if_the_transport_returns_it(pinned):
    rules_dir, data, _ = pinned
    big = b"/a\n" * (MAX_PATHS_FILE_BYTES // 3 + 1)
    out = wordlists.fetch(rules_dir, data, transport=FakeTransport((200, big)),
                          resolver=resolver)
    assert "larger than" in out["files"][0]["reason"] and list(data.iterdir()) == []


@pytest.mark.parametrize("url, why", [
    ("http://raw.githubusercontent.com/o/r/" + "0" * 40 + "/x.txt", "not https"),
    ("https://example.org/o/r/" + "0" * 40 + "/x.txt", "host is not one of"),
    ("https://raw.githubusercontent.com:8443/o/r/" + "0" * 40 + "/x.txt", "port"),
    ("https://u:p" + "@raw.githubusercontent.com/o/r/" + "0" * 40 + "/x.txt", "credentials"),
])
def test_a_url_off_the_rules_is_refused_before_any_request(public_test_net, url, why):
    pin = wordlists.Pin("r", "x.txt", url, "0" * 64)
    transport = FakeTransport((200, b"/a\n"))
    with pytest.raises(ValueError, match=why):
        wordlists.download(pin, transport, resolver)
    assert transport.calls == []


def test_a_host_resolving_to_a_private_address_is_refused(pinned):
    rules_dir, data, body = pinned

    def private(host, port, proto=None):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port))]

    transport = FakeTransport((200, body))
    out = wordlists.fetch(rules_dir, data, transport=transport, resolver=private)
    assert not out["ok"] and "non-public" in out["files"][0]["reason"]
    assert transport.calls == [] and list(data.iterdir()) == []


def test_the_real_transport_refuses_redirects_and_reads_no_proxy(monkeypatch):
    # The default transport never follows a 3xx and ignores proxy settings: a redirect
    # comes back as its status, which download refuses.
    from agents.connectors.http import UrlTransport

    class Resp:
        status = 302

        def read(self, n):
            return b""

    class Conn:
        sock = None

        def request(self, *a, **k):
            pass

        def getresponse(self):
            return Resp()

        def close(self):
            pass

    monkeypatch.setenv("HTTPS_PROXY", "http://192.0.2.1:3128")
    transport = UrlTransport(connection_factory=lambda *a: Conn())
    status, _ = transport.request("GET", URL, {}, None, 5, "198.51.100.10")
    assert status == 302


def test_verify_reports_each_state_and_makes_no_request(pinned, monkeypatch):
    rules_dir, data, body = pinned
    monkeypatch.setattr(wordlists, "UrlTransport", None)     # any request would fail
    out = wordlists.verify(rules_dir, data)
    assert not out["ok"] and out["files"][0]["state"] == "missing"
    (data / "list.txt").write_bytes(body + b"/c\n")
    out = wordlists.verify(rules_dir, data)
    assert not out["ok"] and out["files"][0]["state"] == "mismatched"
    (data / "list.txt").write_bytes(body)
    out = wordlists.verify(rules_dir, data)
    assert out["ok"] and out["files"][0]["state"] == "ok" and out["files"][0]["paths"] == 2


def test_fetch_reads_the_shipped_rule_and_pins_its_host():
    found, errors = wordlists.pins()
    assert errors == []
    [pin] = found
    assert (pin.rule_id, pin.paths_file) == (RULE_ID, FILE_NAME)
    assert wordlists.check_url(pin.paths_url) in wordlists.ALLOWED_HOSTS


def test_cli_wordlists_verify_and_fetch(tmp_path, capsys, monkeypatch, public_test_net):
    rules_dir, data_dir = wordlist_dirs(tmp_path, write_file=False)
    cfg = tmp_path / "config.ini"
    cfg.write_text(f"[behaviours]\npath = {rules_dir}\ndata_path = {data_dir}\n")
    assert cli.main(["wordlists", "verify", "--config", str(cfg)]) == 2
    out = capsys.readouterr().out
    assert f"{RULE_ID}: missing:" in out and "wordlists fetch" in out
    body = wordlist_bytes()
    seen = {}

    def fake(cp, action, transport=None, resolver=None):
        seen["action"] = action
        return real(cp, action, transport=FakeTransport((200, body)),
                    resolver=globals()["resolver"])

    real = cli._wordlists
    monkeypatch.setattr(cli, "_wordlists", fake)
    assert cli.main(["wordlists", "fetch", "--config", str(cfg)]) == 0
    assert seen["action"] == "fetch"
    assert f"{RULE_ID}: written:" in capsys.readouterr().out
    assert (data_dir / FILE_NAME).read_bytes() == body
    monkeypatch.setattr(cli, "_wordlists", real)
    assert cli.main(["wordlists", "verify", "--config", str(cfg)]) == 0
    assert f"{RULE_ID}: ok:" in capsys.readouterr().out
    assert cli.main(["wordlists", "--config", str(cfg)]) == 2


def test_cli_behaviours_validate_lists_the_inactive_rule_and_exits_zero(tmp_path, capsys):
    cfg = tmp_path / "config.ini"
    cfg.write_text(f"[behaviours]\ndata_path = {tmp_path / 'empty'}\n"
                   f"[honeypot]\nlog_file = {tmp_path / 'none.log'}\n")
    assert cli.main(["behaviours", "--validate", "--config", str(cfg)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["rule_errors"] == [] and report["rules_loaded"] == SHIPPED_RULES - 1
    [entry] = report["inactive_rules"]
    assert entry["id"] == RULE_ID and entry["state"] == "missing"
    # A refused rule file is an error.
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "x.toml").write_text("[[rules]]\nid = 1\n")
    cfg.write_text(f"[behaviours]\npath = {bad}\n[honeypot]\nlog_file = none.log\n")
    assert cli.main(["behaviours", "--validate", "--config", str(cfg)]) == 2


def test_nothing_but_the_command_calls_the_fetch():
    root = Path(__file__).resolve().parent.parent
    callers = []
    for path in root.rglob("*.py"):
        rel = path.relative_to(root).as_posix()
        if rel.startswith((".venv/", "tests/")) or rel == "agents/wordlists.py":
            continue
        text = path.read_text(errors="replace")
        if "wordlists" in text and ("import wordlists" in text or "agents.wordlists" in text):
            callers.append(rel)
    assert callers == ["agents/__main__.py"]
