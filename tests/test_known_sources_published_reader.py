"""A process without the console's file (an exporter with its own state folder) takes the
console entries from the published file named by ``WINNIE_KNOWN_PUBLISHED``, and never
publishes or withdraws. Synthetic data only."""

from __future__ import annotations

import errno
import json
import logging
import os

import pytest
from agent_fakes import trap_event, write_log

import agents.__main__ as cli
from agents import knownsources, runtime, ship

PUBLISHED_IP = "198.51.100.10"      # in a published console entry
CONFIG_IP = "192.0.2.20"            # in [known_sources] of the exporter's config
ORDINARY_IP = "203.0.113.34"
SEED = "0123456789abcdef0123456789abcdef"


class FakeS3:
    def __init__(self) -> None:
        self.puts: list[dict] = []

    def put_object(self, **params):
        self.puts.append(params)
        return {}


class Factory:
    def __init__(self, client) -> None:
        self.client = client
        self.created = 0

    def __call__(self, settings):
        self.created += 1
        return self.client


def _setup(tmp_path, monkeypatch, known_section: str = ""):
    """An exporter: its own config, its own state folder, the overlay folder beside it."""
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    monkeypatch.delenv(runtime.OVERLAY_ENV, raising=False)
    monkeypatch.delenv(runtime.KNOWN_PUBLISHED_ENV, raising=False)
    write_log(tmp_path / "log.jsonl", [
        trap_event("ftp", "auth_attempt", ip, f"f{i}", minutes=i, username="admin",
                   password="pw", success=False)
        for i, ip in enumerate((PUBLISHED_IP, CONFIG_IP, ORDINARY_IP))])
    cfg = tmp_path / "config-ship.ini"
    cfg.write_text("[honeypot]\nlog_file = log.jsonl\nsensor_name = lab\n"
                   f"[scenario]\nseed = {SEED}\n"
                   "[connector.s3_events]\nenabled = true\nbucket = example-honeypot-events\n"
                   + known_section)
    (tmp_path / "overlay").mkdir()
    (tmp_path / "overlay" / "overlay.json").write_text("{}\n")
    s3 = FakeS3()
    monkeypatch.setattr(ship, "default_client_factory", Factory(s3))
    args = ["--config", str(cfg), "--reports-dir", str(tmp_path / "reports"),
            "--state-dir", str(tmp_path / "exportstate"),
            "--detections-dir", str(tmp_path / "det"),
            "--overlay", str(tmp_path / "overlay" / "overlay.json"),
            "--data-dir", str(tmp_path / "data")]
    return args, s3, tmp_path / "overlay" / knownsources.PUBLISHED_FILE


def _publish(path, *entries):
    knownsources.publish(path, tuple(knownsources.console_entry(n, list(i))
                                     for n, i in entries))


def _shipped(s3) -> set:
    return {json.loads(line)["detail"]["src_ip"]
            for put in s3.puts for line in put["Body"].decode().splitlines()}


def _snapshot(path):
    st = os.stat(path)
    return path.read_bytes(), st.st_mtime_ns, st.st_ino


def _read_fails(monkeypatch):
    def broken(path, cap):
        raise OSError(errno.EMFILE, os.strerror(errno.EMFILE))

    monkeypatch.setattr(knownsources, "read_regular", broken)


# ---- the union -------------------------------------------------------------------------------

def test_with_the_variable_unset_the_published_file_is_not_read(tmp_path, monkeypatch):
    monkeypatch.delenv(runtime.KNOWN_PUBLISHED_ENV, raising=False)
    published = tmp_path / knownsources.PUBLISHED_FILE
    _publish(published, ("scanner", [PUBLISHED_IP]))
    assert runtime.known_published() is None
    assert knownsources.published_reader() is None
    assert not knownsources.union(None, tmp_path / "state")


def test_the_union_takes_the_published_entries_after_config_ini(tmp_path, monkeypatch):
    published = tmp_path / knownsources.PUBLISHED_FILE
    _publish(published, ("scanner", [PUBLISHED_IP]))
    monkeypatch.setenv(runtime.KNOWN_PUBLISHED_ENV, str(published))
    import configparser
    cp = configparser.ConfigParser()
    cp.read_string(f"[known_sources]\nmonitor = {CONFIG_IP}\n")
    known = knownsources.union(cp, tmp_path / "state")
    assert known.names() == ["monitor", "scanner"]
    assert known.entry_for(PUBLISHED_IP) == "scanner"
    assert known.entry_for(CONFIG_IP) == "monitor"
    assert known.entry_for(ORDINARY_IP) is None


def test_a_name_used_in_both_is_refused_without_a_value(tmp_path, monkeypatch):
    published = tmp_path / knownsources.PUBLISHED_FILE
    _publish(published, ("scanner", [PUBLISHED_IP]))
    monkeypatch.setenv(runtime.KNOWN_PUBLISHED_ENV, str(published))
    import configparser
    cp = configparser.ConfigParser()
    cp.read_string(f"[known_sources]\nscanner = {CONFIG_IP}\n")
    with pytest.raises(knownsources.ConfigError) as exc:
        knownsources.union(cp, tmp_path / "state")
    assert "scanner" in str(exc.value) and knownsources.PUBLISHED_FILE in str(exc.value)
    assert PUBLISHED_IP not in str(exc.value) and CONFIG_IP not in str(exc.value)
    assert not isinstance(exc.value, knownsources.ReadError)


def test_a_missing_file_holds_no_entries_and_is_said_once(tmp_path, monkeypatch, caplog):
    missing = tmp_path / "never" / knownsources.PUBLISHED_FILE
    monkeypatch.setenv(runtime.KNOWN_PUBLISHED_ENV, str(missing))
    monkeypatch.setattr(knownsources, "_ABSENT_LOGGED", set())
    with caplog.at_level(logging.INFO, logger="agents.knownsources"):
        for _ in range(3):
            assert not knownsources.union(None, tmp_path / "state")
    said = [r for r in caplog.records if "published yet" in r.getMessage()]
    assert len(said) == 1 and said[0].levelno == logging.INFO


@pytest.mark.parametrize("raw", [b"not json", b'{"version": 2, "entries": []}',
                                 b'{"version": 1, "entries": [{"name": "x", '
                                 b'"networks": ["10.0.0.0/8"]}]}'])
def test_a_malformed_published_file_is_refused(tmp_path, monkeypatch, raw):
    published = tmp_path / knownsources.PUBLISHED_FILE
    published.write_bytes(raw)
    monkeypatch.setenv(runtime.KNOWN_PUBLISHED_ENV, str(published))
    with pytest.raises(knownsources.ConfigError) as exc:
        knownsources.union(None, tmp_path / "state")
    assert not isinstance(exc.value, knownsources.ReadError)
    assert knownsources.PUBLISHED_FILE in str(exc.value)


def test_a_file_that_cannot_be_read_is_a_read_error(tmp_path, monkeypatch):
    published = tmp_path / knownsources.PUBLISHED_FILE
    _publish(published, ("scanner", [PUBLISHED_IP]))
    monkeypatch.setenv(runtime.KNOWN_PUBLISHED_ENV, str(published))
    _read_fails(monkeypatch)
    with pytest.raises(knownsources.ReadError):
        knownsources.union(None, tmp_path / "state")


def test_the_state_folder_is_not_read_and_a_console_file_there_is_refused(tmp_path,
                                                                           monkeypatch):
    published = tmp_path / knownsources.PUBLISHED_FILE
    _publish(published, ("scanner", [PUBLISHED_IP]))
    state = tmp_path / "state"
    state.mkdir()
    # Malformed on purpose: the refusal comes from its presence, not its content.
    knownsources.console_path(state).write_text("not toml = = =\n")
    monkeypatch.setenv(runtime.KNOWN_PUBLISHED_ENV, str(published))
    conflict = knownsources.reader_conflict(state)
    assert conflict and runtime.KNOWN_PUBLISHED_ENV in conflict
    assert "not valid TOML" not in conflict
    with pytest.raises(knownsources.ConfigError) as exc:
        knownsources.union(None, state)
    assert str(exc.value) == conflict
    monkeypatch.delenv(runtime.KNOWN_PUBLISHED_ENV)
    assert knownsources.reader_conflict(state) is None


# ---- the command line ------------------------------------------------------------------------

@pytest.mark.parametrize("argv", [["ship"], ["known"], ["ui"], ["playbooks", "--validate"]])
def test_a_console_file_beside_the_variable_is_refused_at_start(tmp_path, monkeypatch, argv):
    args, s3, published = _setup(tmp_path, monkeypatch)
    _publish(published, ("scanner", [PUBLISHED_IP]))
    knownsources.write_console(tmp_path / "exportstate", (
        knownsources.console_entry("other", [ORDINARY_IP]),))
    monkeypatch.setenv(runtime.KNOWN_PUBLISHED_ENV, str(published))
    before = _snapshot(published)
    out = cli.run([*argv, *args])
    assert runtime.KNOWN_PUBLISHED_ENV in out[argv[0]]["error"]
    assert s3.puts == [] and _snapshot(published) == before


def test_a_published_entry_is_left_out_of_the_export_with_the_variable(tmp_path,
                                                                       monkeypatch):
    args, s3, published = _setup(tmp_path, monkeypatch,
                                 f"[known_sources]\nmonitor = {CONFIG_IP}\n")
    _publish(published, ("scanner", [PUBLISHED_IP]))
    monkeypatch.setenv(runtime.KNOWN_PUBLISHED_ENV, str(published))
    out = cli.run(["ship", *args])
    assert out["ship"]["skipped_known"] == 2
    assert _shipped(s3) == {ORDINARY_IP}          # [known_sources] still applies too
    assert "known_sources_published" not in out


def test_without_the_variable_the_published_entry_is_exported(tmp_path, monkeypatch):
    args, s3, published = _setup(tmp_path, monkeypatch,
                                 f"[known_sources]\nmonitor = {CONFIG_IP}\n")
    _publish(published, ("scanner", [PUBLISHED_IP]))
    out = cli.run(["ship", *args])
    assert _shipped(s3) == {PUBLISHED_IP, ORDINARY_IP}
    assert out["ship"]["skipped_known"] == 1


def test_with_no_published_file_the_export_runs_on_config_ini_alone(tmp_path, monkeypatch):
    args, s3, published = _setup(tmp_path, monkeypatch,
                                 f"[known_sources]\nmonitor = {CONFIG_IP}\n")
    monkeypatch.setenv(runtime.KNOWN_PUBLISHED_ENV, str(published))
    out = cli.run(["ship", *args])
    assert _shipped(s3) == {PUBLISHED_IP, ORDINARY_IP}
    assert not published.exists()                  # nothing published in its place
    assert "known_sources_published" not in out


@pytest.mark.parametrize("argv", [["ship"], ["run-all", "--no-llm"], ["triage", "--no-llm"],
                                  ["rules", "match"], ["actors"], ["tune", "--no-llm"]])
def test_a_reader_never_writes_or_removes_the_published_file(tmp_path, monkeypatch, argv):
    args, _s3, published = _setup(tmp_path, monkeypatch)
    _publish(published, ("scanner", [PUBLISHED_IP]))
    monkeypatch.setenv(runtime.KNOWN_PUBLISHED_ENV, str(published))
    before = _snapshot(published)
    out = cli.run([*argv, *args])
    assert "known_sources_published" not in out
    assert _snapshot(published) == before


def test_a_reader_with_no_published_file_creates_none(tmp_path, monkeypatch):
    args, _s3, published = _setup(tmp_path, monkeypatch)
    monkeypatch.setenv(runtime.KNOWN_PUBLISHED_ENV, str(published))
    for argv in (["ship"], ["run-all", "--no-llm"]):
        out = cli.run([*argv, *args])
        assert "known_sources_published" not in out and not published.exists()


def test_the_publish_functions_do_nothing_for_a_reader(tmp_path, monkeypatch):
    import configparser
    overlay = tmp_path / "overlay" / "overlay.json"
    overlay.parent.mkdir()
    published = overlay.parent / knownsources.PUBLISHED_FILE
    _publish(published, ("scanner", [PUBLISHED_IP]))
    state = tmp_path / "state"
    monkeypatch.setenv(runtime.KNOWN_PUBLISHED_ENV, str(published))
    before = _snapshot(published)
    cp = configparser.ConfigParser()
    assert knownsources.publish_console(cp, state, override=str(overlay)) is None
    assert knownsources.withdraw_console(cp, state, override=str(overlay)) is None
    assert _snapshot(published) == before


@pytest.mark.parametrize("raw", [b"not json", b'{"version": 1}'])
def test_a_malformed_published_file_stops_the_export_and_is_left_alone(tmp_path,
                                                                       monkeypatch, raw):
    args, s3, published = _setup(tmp_path, monkeypatch)
    published.write_bytes(raw)
    monkeypatch.setenv(runtime.KNOWN_PUBLISHED_ENV, str(published))
    before = _snapshot(published)
    out = cli.run(["ship", *args])
    assert knownsources.PUBLISHED_FILE in out["ship"]["error"]
    assert s3.puts == [] and "known_sources_published" not in out
    assert _snapshot(published) == before
    assert not (tmp_path / "exportstate" / ship.CURSOR_FILE).exists()


def test_a_read_error_stops_this_pass_and_the_events_go_out_on_the_next(tmp_path,
                                                                       monkeypatch):
    args, s3, published = _setup(tmp_path, monkeypatch)
    _publish(published, ("scanner", [PUBLISHED_IP]))
    monkeypatch.setenv(runtime.KNOWN_PUBLISHED_ENV, str(published))
    before = _snapshot(published)
    cursor = tmp_path / "exportstate" / ship.CURSOR_FILE
    with monkeypatch.context() as m:
        _read_fails(m)
        out = cli.run(["ship", *args])
    assert "cannot be read" in out["ship"]["error"]
    assert s3.puts == [] and not cursor.exists()    # the cursor stays where it was
    assert "known_sources_published" not in out and _snapshot(published) == before
    out = cli.run(["ship", *args])                   # the next pass reads again
    assert out["ship"]["objects"] == 1 and cursor.exists()
    assert _shipped(s3) == {CONFIG_IP, ORDINARY_IP}
    assert _snapshot(published) == before


def test_a_read_error_after_a_pass_leaves_the_cursor_where_it_was(tmp_path, monkeypatch):
    args, s3, published = _setup(tmp_path, monkeypatch)
    _publish(published, ("scanner", [PUBLISHED_IP]))
    monkeypatch.setenv(runtime.KNOWN_PUBLISHED_ENV, str(published))
    cursor = tmp_path / "exportstate" / ship.CURSOR_FILE
    cli.run(["ship", *args])
    shipped = cursor.read_bytes()
    with open(tmp_path / "log.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(trap_event("ftp", "auth_attempt", ORDINARY_IP, "late", minutes=9,
                                      username="admin", password="pw", success=False)) + "\n")
    with monkeypatch.context() as m:
        _read_fails(m)
        assert "error" in cli.run(["ship", *args])["ship"]
    assert cursor.read_bytes() == shipped and len(s3.puts) == 1
    assert cli.run(["ship", *args])["ship"]["objects"] == 1
    assert len(s3.puts) == 2 and cursor.read_bytes() != shipped
