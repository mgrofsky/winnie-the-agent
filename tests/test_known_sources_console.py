"""The console's known sources file, the union with ``[known_sources]``, and the file each
pipeline run publishes beside the overlay for the traps, which re-read it on their periodic
overlay check. Synthetic data only."""

from __future__ import annotations

import asyncio
import configparser
import errno
import json
import os
import stat

import pytest
from agent_fakes import ssh_session, write_log

import agents.__main__ as cli
from agents import hooks, knownsources, runtime

KNOWN_IP = "198.51.100.10"
ORDINARY_IP = "198.51.100.34"
SEED = "a" * 64


def _config(text: str = "") -> configparser.ConfigParser:
    cp = configparser.ConfigParser()
    cp.read_string(text)
    return cp


def _entry(name="scanner", *items):
    return knownsources.console_entry(name, list(items or [KNOWN_IP]))


# ---- the console file and the union ----------------------------------------------------------

def test_the_file_round_trips_and_is_owner_only(tmp_path):
    entries = (_entry(), _entry("monitor", "2001:db8:5::/48", "203.0.113.0/24"))
    knownsources.write_console(tmp_path, entries)
    path = knownsources.console_path(tmp_path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert knownsources.read_console(tmp_path) == entries
    assert 'monitor = ["2001:db8:5::/48", "203.0.113.0/24"]' in path.read_text()


def test_the_union_puts_config_ini_first_and_refuses_a_reused_name(tmp_path):
    knownsources.write_console(tmp_path, (_entry(),))
    known = knownsources.union(_config("[known_sources]\nlab = 192.0.2.0/28\n"), tmp_path)
    assert known.names() == ["lab", "scanner"] and known.entry_for(KNOWN_IP) == "scanner"
    with pytest.raises(knownsources.ConfigError) as exc:
        knownsources.union(_config("[known_sources]\nscanner = 192.0.2.0/28\n"), tmp_path)
    assert "config.ini" in str(exc.value) and "192.0.2" not in str(exc.value)
    assert not knownsources.union(_config(), tmp_path / "nothing-here")


@pytest.mark.parametrize("text", [
    "not toml = = =",
    '[known_sources]\nscanner = "198.51.100.10"\n',          # a string, not a list
    '[known_sources]\nscanner = []\n',
    '[known_sources]\nScanner = ["198.51.100.10"]\n',
    '[known_sources]\nscanner = ["10.0.0.0/15"]\n',          # wider than the console takes
    '[known_sources]\nscanner = ["2001:db8::/47"]\n',
    '[known_sources]\nscanner = ["::ffff:10.0.0.0/104"]\n',  # an IPv4 /8, mapped
    '[other]\nx = 1\n',
    "\xff\xfe",
])
def test_a_malformed_file_is_a_configuration_error_naming_the_file_only(tmp_path, text):
    knownsources.console_path(tmp_path).write_bytes(text.encode("utf-8", "surrogateescape")
                                                    if text != "\xff\xfe" else b"\xff\xfe")
    with pytest.raises(knownsources.ConfigError) as exc:
        knownsources.union(_config(), tmp_path)
    message = str(exc.value)
    assert knownsources.CONSOLE_FILE in message
    for value in ("198.51.100.10", "10.0.0.0", "2001:db8", "::ffff"):
        assert value not in message


def test_a_link_or_an_oversized_file_is_refused(tmp_path):
    other = tmp_path / "other.toml"
    other.write_text('[known_sources]\nscanner = ["198.51.100.10"]\n')
    state = tmp_path / "state"
    state.mkdir()
    knownsources.console_path(state).symlink_to(other)
    with pytest.raises(knownsources.ConfigError) as exc:
        knownsources.union(_config(), state)
    assert not isinstance(exc.value, knownsources.ReadError)       # refused, not passing
    with pytest.raises(knownsources.ConfigError):
        knownsources.write_console(state, (_entry(),))
    assert other.read_text().count("scanner") == 1
    knownsources.console_path(state).unlink()
    knownsources.console_path(state).mkdir()
    with pytest.raises(knownsources.ConfigError) as exc:
        knownsources.union(_config(), state)
    assert not isinstance(exc.value, knownsources.ReadError)
    knownsources.console_path(state).rmdir()
    knownsources.console_path(state).write_text(" " * (knownsources.MAX_FILE_BYTES + 1))
    with pytest.raises(knownsources.ConfigError) as exc:
        knownsources.union(_config(), state)
    assert "larger" in str(exc.value) and not isinstance(exc.value, knownsources.ReadError)


def _read_fails(monkeypatch, errno_value=errno.EMFILE):
    """Make each read of a known sources file fail as a passing error does."""
    def broken(path, cap):
        raise OSError(errno_value, os.strerror(errno_value))

    monkeypatch.setattr(knownsources, "read_regular", broken)


@pytest.mark.parametrize("code", [errno.EMFILE, errno.EIO, errno.EACCES])
def test_a_file_that_cannot_be_read_is_a_read_error_with_the_same_message(tmp_path,
                                                                           monkeypatch, code):
    state = tmp_path / "state"
    knownsources.write_console(state, (_entry(),))
    _read_fails(monkeypatch, code)
    with pytest.raises(knownsources.ReadError) as exc:
        knownsources.union(_config(), state)
    kind = "PermissionError" if code == errno.EACCES else "OSError"
    assert str(exc.value) == f"{knownsources.CONSOLE_FILE} in the state folder cannot be " \
                             f"read ({kind})"
    assert isinstance(exc.value, knownsources.ConfigError)        # callers that refuse
    assert isinstance(exc.value, ValueError)                      # still refuse


def test_with_no_file_every_reader_is_as_before(tmp_path):
    cp = _config("[known_sources]\nlab = 192.0.2.0/28\n")
    assert knownsources.union(cp, tmp_path) == knownsources.from_config(cp)
    assert runtime.respond_settings(cp, tmp_path).never_act_on == ("192.0.2.0/28",)
    assert knownsources.publish_console(cp, tmp_path) is None
    assert list(tmp_path.iterdir()) == []


# ---- the published file ------------------------------------------------------------------------

def _overlay_config(tmp_path, extra=""):
    overlay = tmp_path / "overlay" / "overlay.json"
    return _config(f"[scenario]\noverlay = {overlay}\n{extra}"), overlay.parent / \
        knownsources.PUBLISHED_FILE


def test_a_run_publishes_the_console_entries_only(tmp_path):
    cp, published = _overlay_config(tmp_path, "[known_sources]\nlab = 192.0.2.0/28\n")
    state = tmp_path / "state"
    knownsources.write_console(state, (_entry(),))
    assert knownsources.publish_console(cp, state) == {"status": "written", "entries": 1}
    doc = json.loads(published.read_text())
    assert doc == {"version": 1, "entries": [{"name": "scanner",
                                              "networks": [f"{KNOWN_IP}/32"]}]}
    assert stat.S_IMODE(published.stat().st_mode) == 0o600
    before = published.stat().st_mtime_ns
    assert knownsources.publish_console(cp, state)["status"] == "unchanged"
    assert published.stat().st_mtime_ns == before
    # Removing every console entry writes an empty list, so the traps drop the entry.
    knownsources.write_console(state, ())
    assert knownsources.publish_console(cp, state)["status"] == "written"
    assert json.loads(published.read_text())["entries"] == []
    # With no console file left, a published file is still emptied.
    knownsources.write_console(state, (_entry(),))
    knownsources.publish_console(cp, state)
    knownsources.console_path(state).unlink()
    knownsources.publish_console(cp, state)
    assert json.loads(published.read_text())["entries"] == []


def test_nothing_is_published_without_a_configured_overlay(tmp_path, monkeypatch):
    monkeypatch.delenv(runtime.OVERLAY_ENV, raising=False)
    state = tmp_path / "state"
    knownsources.write_console(state, (_entry(),))
    assert knownsources.published_path(_config()) is None
    assert knownsources.publish_console(_config(), state) is None
    monkeypatch.setenv(runtime.OVERLAY_ENV, str(tmp_path / "env" / "overlay.json"))
    assert knownsources.published_path(_config()) == tmp_path / "env" / knownsources.PUBLISHED_FILE
    assert knownsources.publish_console(_config(), state)["status"] == "written"


@pytest.mark.parametrize("raw", [
    b"not json",
    b'{"version": 2, "entries": []}',
    b'{"version": 1, "entries": [], "extra": 1}',
    b'{"version": 1, "entries": [{"name": "scanner"}]}',
    b'{"version": 1, "entries": [{"name": "scanner", "networks": ["10.0.0.0/8"]}]}',
    b'{"version": 1, "entries": [{"name": "a", "networks": ["198.51.100.10"]}, '
    b'{"name": "a", "networks": ["198.51.100.11"]}]}',
])
def test_a_malformed_published_file_is_refused(tmp_path, raw):
    path = tmp_path / knownsources.PUBLISHED_FILE
    path.write_bytes(raw)
    with pytest.raises(knownsources.ConfigError) as exc:
        knownsources.read_published(path)
    assert "10.0.0.0" not in str(exc.value) and "198.51" not in str(exc.value)


def test_the_published_file_is_bounded(tmp_path):
    path = tmp_path / knownsources.PUBLISHED_FILE
    path.write_bytes(b" " * (knownsources.MAX_FILE_BYTES + 1))
    with pytest.raises(knownsources.ConfigError):
        knownsources.read_published(path)
    entries = tuple(_entry(f"e{i}", *[f"2001:db8:{i:x}:{j:x}::/64" for j in range(256)])
                    for i in range(knownsources.MAX_ENTRIES))
    assert len(knownsources.published_text(entries)) < knownsources.MAX_FILE_BYTES
    assert len(knownsources.console_text(entries)) < knownsources.MAX_FILE_BYTES


# ---- the traps -----------------------------------------------------------------------------------

def test_the_traps_take_a_published_entry_on_their_next_check(tmp_path, caplog):
    cp, published = _overlay_config(tmp_path, "[known_sources]\nlab = 192.0.2.0/28\n")
    state = tmp_path / "state"
    try:
        known = hooks.known_from_config(cp)
        assert hooks.known_source("192.0.2.3") == "lab" and hooks.known_source(KNOWN_IP) is None
        assert known.error is None                                  # nothing published yet
        knownsources.write_console(state, (_entry(),))
        knownsources.publish_console(cp, state)
        assert hooks.refresh_known() is True
        assert hooks.known_source(KNOWN_IP) == "scanner" and known.holds(KNOWN_IP)
        assert hooks.refresh_known() is False                       # unchanged: not re-read
        # The entry is removed in the console and the next run publishes an empty list.
        knownsources.write_console(state, ())
        knownsources.publish_console(cp, state)
        hooks.refresh_known()
        assert hooks.known_source(KNOWN_IP) is None and hooks.known_source("192.0.2.3") == "lab"
        # A malformed file leaves config.ini's entries, logged once without values.
        caplog.clear()
        published.write_text('{"version": 1, "entries": [{"name": "scanner", '
                             '"networks": ["203.0.113.0/8"]}]}')
        hooks.refresh_known()
        hooks.refresh_known()
        assert hooks.known_source("192.0.2.3") == "lab" and hooks.known_source(KNOWN_IP) is None
        errors = [r for r in caplog.records if r.levelname == "ERROR"]
        assert len(errors) == 1 and "203.0.113" not in errors[0].getMessage()
    finally:
        hooks.reset()


def test_a_trap_starts_quietly_when_nothing_was_ever_published(tmp_path, caplog):
    cp, published = _overlay_config(tmp_path, "[known_sources]\nlab = 192.0.2.0/28\n")
    caplog.set_level("DEBUG")
    try:
        known = hooks.known_from_config(cp)
        hooks.refresh_known()
        assert not published.exists() and known.path == published
        assert known.error is None and known.names() == ["lab"]
        assert hooks.known_source("192.0.2.3") == "lab"
        assert [r for r in caplog.records if r.levelno >= 30] == []
    finally:
        hooks.reset()


def test_the_traps_keep_their_entries_through_a_read_error_and_read_again(tmp_path,
                                                                          monkeypatch, caplog):
    cp, published = _overlay_config(tmp_path, "[known_sources]\nlab = 192.0.2.0/28\n")
    state = tmp_path / "state"
    knownsources.write_console(state, (_entry(),))
    knownsources.publish_console(cp, state)
    known = knownsources.for_traps(cp)
    assert known.holds(KNOWN_IP) and known.error is None
    # The next run publishes a second entry; the trap's read of it fails this time.
    knownsources.write_console(state, (_entry(), _entry("monitor", "203.0.113.9")))
    knownsources.publish_console(cp, state)
    caplog.clear()
    with monkeypatch.context() as m:
        _read_fails(m)
        assert known.refresh() is False
        assert known.refresh() is False
        assert known.holds(KNOWN_IP) and known.holds("192.0.2.3")
        assert not known.holds("203.0.113.9") and known.error
    errors = [r for r in caplog.records if r.levelname == "ERROR"]
    assert len(errors) == 1 and "198.51.100" not in errors[0].getMessage()
    assert "last read stay in force" in errors[0].getMessage()
    # The file has not changed since, and the next check still reads it.
    assert known.refresh() is True
    assert known.holds("203.0.113.9") and known.holds(KNOWN_IP) and known.error is None


def test_the_console_view_reads_again_after_a_read_error_even_on_its_first_read(
        tmp_path, monkeypatch):
    state = tmp_path / "state"
    knownsources.write_console(state, (_entry(),))
    base = knownsources.from_entries([("lab", "192.0.2.0/28")])
    with monkeypatch.context() as m:
        _read_fails(m, errno.EIO)
        view = knownsources.console_view(base, state)
        assert view.names() == ["lab"] and view.error and view.generation == 0
        assert view.refresh() is False
    assert view.refresh() is True
    assert view.names() == ["lab", "scanner"] and view.error is None
    # Refused content leaves config.ini's entries alone in force, and is read once.
    knownsources.console_path(state).write_text("not toml = = =\n")
    assert view.refresh() is True and view.names() == ["lab"] and view.error
    with monkeypatch.context() as m:
        calls = []
        real = knownsources.read_regular
        m.setattr(knownsources, "read_regular",
                  lambda path, cap: (calls.append(path), real(path, cap))[1])
        assert view.refresh() is False and calls == []          # unchanged: not read again


def test_a_read_error_stops_a_run_without_withdrawing(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv(runtime.OVERLAY_ENV, raising=False)
    args = _cli(tmp_path)
    state = tmp_path / "reports" / "state"
    published = tmp_path / "overlay" / knownsources.PUBLISHED_FILE
    knownsources.write_console(state, (_entry(),))
    cli.run(["digest", *args])
    before = published.read_bytes()
    with monkeypatch.context() as m:
        _read_fails(m)
        out = cli.run(["digest", *args])
    assert "cannot be read" in out["digest"]["error"]               # the run still refuses
    assert "known_sources_published" not in out
    assert published.read_bytes() == before
    assert json.loads(published.read_text())["entries"][0]["name"] == "scanner"


@pytest.mark.parametrize("argv", [["rules", "status"], ["rules"], ["actors", "--json"],
                                  ["actors", "--source", "198.51.100.40"],
                                  ["ship", "--dry-run"], ["tune", "--history"],
                                  ["digest", "--dry-run"]])
def test_a_command_that_only_reads_publishes_nothing(tmp_path, monkeypatch, argv):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv(runtime.OVERLAY_ENV, raising=False)
    knownsources.write_console(tmp_path / "reports" / "state", (_entry(),))
    out = cli.run([*argv, *_cli(tmp_path)])
    assert "known_sources_published" not in out
    assert not (tmp_path / "overlay" / knownsources.PUBLISHED_FILE).exists()
    # The same with a refused console file: nothing is withdrawn either.
    knownsources.console_path(tmp_path / "reports" / "state").write_text("not toml = = =\n")
    out = cli.run([*argv, *_cli(tmp_path)])
    assert "known_sources_published" not in out
    assert not (tmp_path / "overlay" / knownsources.PUBLISHED_FILE).exists()


@pytest.mark.parametrize("argv", [["rules", "match"], ["actors"], ["ship"], ["tune"]])
def test_a_stage_that_writes_still_publishes(tmp_path, monkeypatch, argv):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv(runtime.OVERLAY_ENV, raising=False)
    knownsources.write_console(tmp_path / "reports" / "state", (_entry(),))
    out = cli.run([*argv, *_cli(tmp_path), "--no-llm"])
    assert out["known_sources_published"] == {"status": "written", "entries": 1}


def test_the_ssh_trap_checks_on_its_account_reload(tmp_path):
    cp, _ = _overlay_config(tmp_path)
    state = tmp_path / "state"
    try:
        hooks.known_from_config(cp)
        knownsources.write_console(state, (_entry(),))
        knownsources.publish_console(cp, state)
        hooks.reload_accounts_if_changed({})
        assert hooks.known_source(KNOWN_IP) == "scanner"
        knownsources.write_console(state, ())
        knownsources.publish_console(cp, state)
        hooks.get_scenario()
        assert hooks.known_source(KNOWN_IP) is None
    finally:
        hooks.reset()


def test_the_listeners_check_on_their_overlay_beat_with_no_scenario(tmp_path):
    from listeners.__main__ import _reload_overlay, build_context

    cp, _ = _overlay_config(tmp_path)
    cp.read_string(f"[honeypot]\nlog_file = {tmp_path / 'events.jsonl'}\n"
                   f"[listeners]\nbind_host = 127.0.0.1\nquarantine_dir = {tmp_path / 'q'}\n")
    state = tmp_path / "state"
    try:
        ctx = build_context(cp, tmp_path, None, data_dir=str(tmp_path / "data"))
        assert ctx.scenario is None and not ctx.known.holds(KNOWN_IP)
        knownsources.write_console(state, (_entry(),))
        knownsources.publish_console(cp, state)

        async def one_beat():
            task = asyncio.create_task(_reload_overlay(ctx, cp, interval=0.01))
            for _ in range(200):
                await asyncio.sleep(0.01)
                if ctx.known.holds(KNOWN_IP):
                    break
            task.cancel()

        asyncio.run(one_beat())
        assert ctx.known.holds(KNOWN_IP) and hooks.known_source(KNOWN_IP) == "scanner"
    finally:
        hooks.reset()


def test_with_no_overlay_the_traps_honor_config_ini_only(tmp_path, monkeypatch, caplog):
    monkeypatch.delenv(runtime.OVERLAY_ENV, raising=False)
    try:
        known = hooks.known_from_config(_config("[known_sources]\nlab = 192.0.2.0/28\n"))
        assert known.path is None and known.error is None and known.names() == ["lab"]
        assert hooks.refresh_known() is False
        assert "ERROR" not in caplog.text
    finally:
        hooks.reset()


# ---- the command line ----------------------------------------------------------------------

def _cli(tmp_path, section=""):
    write_log(tmp_path / "log.jsonl", ssh_session("plain-s", ORDINARY_IP, ["id"]))
    cfg = tmp_path / "config.ini"
    cfg.write_text(f"[honeypot]\nlog_file = log.jsonl\n[scenario]\nseed = {SEED}\n"
                   f"overlay = {tmp_path / 'overlay' / 'overlay.json'}\n{section}")
    return ["--config", str(cfg), "--reports-dir", str(tmp_path / "reports"),
            "--detections-dir", str(tmp_path / "det"), "--data-dir", str(tmp_path / "data")]


def test_a_pipeline_run_publishes_and_a_dry_run_does_not(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv(runtime.OVERLAY_ENV, raising=False)
    args = _cli(tmp_path)
    knownsources.write_console(tmp_path / "reports" / "state", (_entry(),))
    published = tmp_path / "overlay" / knownsources.PUBLISHED_FILE
    cli.run(["digest", *args, "--dry-run"])
    assert not published.exists()
    out = cli.run(["digest", *args])
    assert out["known_sources_published"] == {"status": "written", "entries": 1}
    assert json.loads(published.read_text())["entries"][0]["name"] == "scanner"


def test_a_malformed_file_stops_the_agents_but_not_the_console(tmp_path, monkeypatch):
    from agents.ui import server

    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("WINNIE_UI_TOKEN", raising=False)
    args = _cli(tmp_path)
    state = tmp_path / "reports" / "state"
    state.mkdir(parents=True)
    knownsources.console_path(state).write_text('[known_sources]\nscanner = ["10.0.0.0/4"]\n')
    for command in ("triage", "respond", "run-all", "queue", "known"):
        out = cli.run([command, *args])[command]
        assert knownsources.CONSOLE_FILE in out["error"] and "10.0.0.0" not in out["error"]
    seen = {}
    monkeypatch.setattr(server, "serve", lambda s, routes: seen.update(api=routes))
    assert cli.run(["ui", *args]) == {"ui": {"status": "stopped"}}
    body = seen["api"].get("/api/settings", {})[1]["known_sources"]
    assert body["problem"] and "10.0.0.0" not in body["problem"]
    assert body["writable"] is False                   # this console runs without actions
    published = tmp_path / "overlay" / knownsources.PUBLISHED_FILE
    assert json.loads(published.read_text())["entries"] == []


def test_a_malformed_file_withdraws_what_was_published(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv(runtime.OVERLAY_ENV, raising=False)
    args = _cli(tmp_path)
    state = tmp_path / "reports" / "state"
    published = tmp_path / "overlay" / knownsources.PUBLISHED_FILE
    knownsources.write_console(state, (_entry(),))
    cli.run(["digest", *args])
    assert json.loads(published.read_text())["entries"][0]["name"] == "scanner"
    knownsources.console_path(state).write_text("not toml = = =\n")
    cli.run(["digest", *args, "--dry-run"])                 # a dry run changes nothing
    assert json.loads(published.read_text())["entries"][0]["name"] == "scanner"
    out = cli.run(["digest", *args])
    assert knownsources.CONSOLE_FILE in out["digest"]["error"]      # the run still refuses
    assert out["known_sources_published"] == {"status": "withdrawn", "entries": 0}
    assert json.loads(published.read_text())["entries"] == []
    assert cli.run(["digest", *args])["known_sources_published"]["status"] == "unchanged"



def test_a_name_clash_with_config_ini_withdraws_what_was_published(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv(runtime.OVERLAY_ENV, raising=False)
    state = tmp_path / "reports" / "state"
    published = tmp_path / "overlay" / knownsources.PUBLISHED_FILE
    knownsources.write_console(state, (_entry(), _entry("lab", "203.0.113.5")))
    cli.run(["digest", *_cli(tmp_path)])
    assert [e["name"] for e in json.loads(published.read_text())["entries"]] == ["scanner",
                                                                                 "lab"]
    # config.ini now names "lab" too: the file reads, but the union cannot be built.
    clash = _cli(tmp_path, "[known_sources]\nlab = 192.0.2.0/28\n")
    cli.run(["digest", *clash, "--dry-run"])                # a dry run changes nothing
    assert len(json.loads(published.read_text())["entries"]) == 2
    out = cli.run(["digest", *clash])
    assert "config.ini" in out["digest"]["error"]                  # the run still refuses
    assert out["known_sources_published"] == {"status": "withdrawn", "entries": 0}
    assert json.loads(published.read_text())["entries"] == []
    # Removing the clashing entry publishes the rest again on the next run.
    knownsources.write_console(state, (_entry(),))
    out = cli.run(["digest", *clash])
    assert out["known_sources_published"] == {"status": "written", "entries": 1}


def test_with_no_file_a_refused_run_writes_nothing(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv(runtime.OVERLAY_ENV, raising=False)
    out = cli.run(["digest", *_cli(tmp_path, "[known_sources]\nlab = 10.0.0.0/4\n")])
    assert "error" in out["digest"] and "known_sources_published" not in out
    assert not (tmp_path / "overlay").exists()


def test_the_console_saves_over_a_malformed_file(tmp_path, monkeypatch):
    from agents.ui import server

    monkeypatch.delenv("WINNIE_UI_TOKEN", raising=False)
    args = _cli(tmp_path)
    state = tmp_path / "reports" / "state"
    state.mkdir(parents=True)
    knownsources.console_path(state).write_text("not toml = = =\n")
    seen = {}
    monkeypatch.setattr(server, "serve", lambda s, routes: seen.update(api=routes))
    cli.run(["ui", *args, "--actions"])
    status, body = seen["api"].post("/api/settings/known/save", {
        "name": "scanner", "networks": KNOWN_IP, "confirmed": True})
    assert status == 409 and body["replaces_file"] is True
    status, body = seen["api"].post("/api/settings/known/save", {
        "name": "scanner", "networks": KNOWN_IP, "confirmed": True, "replace_file": True})
    assert status == 200, body
    assert knownsources.union(_config(), state).names() == ["scanner"]
    assert seen["api"].get("/api/settings", {})[1]["known_sources"]["problem"] is None
    assert "error" not in cli.run(["known", *args])["known"]


def test_the_console_sees_a_name_added_to_config_ini_after_it_started(tmp_path, monkeypatch):
    from agents.ui import server

    monkeypatch.delenv("WINNIE_UI_TOKEN", raising=False)
    args = _cli(tmp_path, "[known_sources]\nlab = 192.0.2.0/28\n")
    seen = {}
    monkeypatch.setattr(server, "serve", lambda s, routes: seen.update(api=routes))
    cli.run(["ui", *args, "--actions"])
    api = seen["api"]
    assert api.post("/api/settings/known/save", {"name": "scanner", "networks": KNOWN_IP,
                                                 "confirmed": True})[0] == 200
    cfg = tmp_path / "config.ini"
    cfg.write_text(cfg.read_text().replace("lab = 192.0.2.0/28",
                                           "lab = 192.0.2.0/28\nscanner = 203.0.113.0/24"))
    body = api.get("/api/settings", {})[1]["known_sources"]
    assert "config.ini" in body["problem"]
    assert [(e["name"], e["from"], e.get("clash")) for e in body["entries"]] == [
        ("lab", "config", None), ("scanner", "config", None), ("scanner", "console", True)]
    # A config file that no longer parses keeps the start copy (lab only) for the screen.
    cfg.write_text("[known_sources\n")
    body = api.get("/api/settings", {})[1]["known_sources"]
    assert body["problem"] is None
    assert [(e["name"], e["from"]) for e in body["entries"]] == [("lab", "config"),
                                                                  ("scanner", "console")]


def test_the_console_says_whether_the_traps_get_its_entries(tmp_path, monkeypatch):
    from agents.ui import server

    monkeypatch.delenv("WINNIE_UI_TOKEN", raising=False)
    monkeypatch.delenv(runtime.OVERLAY_ENV, raising=False)
    seen = {}
    monkeypatch.setattr(server, "serve", lambda s, routes: seen.update(api=routes))
    cli.run(["ui", *_cli(tmp_path)])
    assert seen["api"].get("/api/settings", {})[1]["known_sources"]["published"] is True
    cfg = tmp_path / "bare.ini"
    cfg.write_text("[honeypot]\nlog_file = log.jsonl\n")
    cli.run(["ui", "--config", str(cfg), "--reports-dir", str(tmp_path / "r2")])
    assert seen["api"].get("/api/settings", {})[1]["known_sources"]["published"] is False


def test_published_paths_are_beside_the_overlay(tmp_path):
    cp, published = _overlay_config(tmp_path)
    assert knownsources.published_path(cp) == published
    assert os.path.dirname(published) == str(tmp_path / "overlay")
