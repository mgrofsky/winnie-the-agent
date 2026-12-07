"""Operator lines for the HTTP trap's environment lures ([listeners] http_env_lines)."""

import logging
import os
from configparser import ConfigParser

import pytest

from listeners import envfile
from listeners.base import resolve_settings

SECRET = "cn-7f3a-example-value"


def write(tmp_path, data, name="env_lines"):
    path = tmp_path / name
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    return str(path)


def config(path):
    cfg = ConfigParser()
    cfg.read_dict({"listeners": {"http_env_lines": path}})
    return cfg


def test_valid_lines_are_read_with_comments_and_blanks_skipped(tmp_path):
    path = write(tmp_path, f"# planted\n\nCANARY_TOKEN={SECRET}\r\nSENTRY_DSN=\nX_1=a b=c\n")
    assert envfile.read_env_lines(path) == (f"CANARY_TOKEN={SECRET}", "SENTRY_DSN=", "X_1=a b=c")


def test_resolve_settings_reads_the_file_for_http_only(tmp_path):
    path = write(tmp_path, f"CANARY_TOKEN={SECRET}\n")
    settings = resolve_settings(config(path))
    assert settings["http"].env_lines == (f"CANARY_TOKEN={SECRET}",)
    assert all(s.env_lines == () for name, s in settings.items() if name != "http")
    assert resolve_settings(ConfigParser())["http"].env_lines == ()
    assert resolve_settings(config(path), read_files=False)["http"].env_lines == ()
    assert SECRET not in repr(settings["http"])


BAD = {
    "lower-case key": f"canary={SECRET}\n",
    "no equals sign": f"CANARY {SECRET}\n",
    "key starts with a digit": f"1KEY={SECRET}\n",
    "control byte": f"KEY={SECRET}\x07\n",
    "tab": f"KEY=\t{SECRET}\n",
    "not ascii": f"KEY={SECRET}é\n",
    "export prefix": f"export KEY={SECRET}\n",
    "long key": "K" * 65 + f"={SECRET}\n",
    "long line": f"KEY={SECRET}" + "x" * envfile.MAX_LINE_CHARS + "\n",
    "too many lines": "".join(f"K{i}={SECRET}\n" for i in range(envfile.MAX_LINES + 1)),
    "too large": "# " + "x" * envfile.MAX_FILE_BYTES + f"\nKEY={SECRET}\n",
}


@pytest.mark.parametrize("case", sorted(BAD))
def test_malformed_file_is_skipped_with_one_error_and_no_value(case, tmp_path, caplog):
    path = write(tmp_path, BAD[case])
    with caplog.at_level(logging.DEBUG):
        assert envfile.read_env_lines(path) == ()
    errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert len(errors) == 1 and "skipped" in errors[0].getMessage()
    assert SECRET not in caplog.text and "xxxx" not in caplog.text


def test_symlink_is_not_followed(tmp_path, caplog):
    target = write(tmp_path, f"KEY={SECRET}\n", "real")
    link = tmp_path / "link"
    os.symlink(target, link)
    with caplog.at_level(logging.ERROR):
        assert envfile.read_env_lines(str(link)) == ()
    assert "symlink" in caplog.text and SECRET not in caplog.text
    assert resolve_settings(config(str(link)))["http"].env_lines == ()


def test_missing_directory_and_unreadable_files_are_skipped(tmp_path, caplog):
    unreadable = write(tmp_path, f"KEY={SECRET}\n")
    os.chmod(unreadable, 0)
    with caplog.at_level(logging.ERROR):
        assert envfile.read_env_lines(str(tmp_path / "missing")) == ()
        assert envfile.read_env_lines(str(tmp_path)) == ()
        if os.geteuid() != 0:
            assert envfile.read_env_lines(unreadable) == ()
    assert len([r for r in caplog.records if r.levelno >= logging.ERROR]) == \
        (3 if os.geteuid() != 0 else 2)
    assert SECRET not in caplog.text


def test_fifo_is_skipped_without_blocking(tmp_path, caplog):
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    with caplog.at_level(logging.ERROR):
        assert envfile.read_env_lines(str(fifo)) == ()
    assert "not a regular file" in caplog.text
