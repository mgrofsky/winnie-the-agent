"""Operator lines for the HTTP trap's environment file lures (``[listeners] http_env_lines``).

The file holds ``KEY=value`` lines the operator wants planted in every environment file the
HTTP trap serves, for example a canary value the operator watches through a service of
their own choice. It is read once at start, without following a symlink, and bounded in
size, line count and line length. Blank lines and lines starting with ``#`` are skipped.
Any other line that is not a strict ``KEY=value`` line of printable ASCII makes the whole
file be skipped, with one logged error that names the reason and the line number and never
a value.
"""

from __future__ import annotations

import logging
import os
import re
import stat

MAX_FILE_BYTES = 16384
MAX_LINES = 64
MAX_LINE_CHARS = 512
LINE_RE = re.compile(r"[A-Z][A-Z0-9_]{0,63}=[ -~]*")

log = logging.getLogger(__name__)


def read_env_lines(path: str) -> tuple[str, ...]:
    """The ``KEY=value`` lines of the file at ``path``, or ``()`` with one logged error when
    it is a symlink, not a regular file, unreadable, too large or malformed."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        reason = "a symlink" if os.path.islink(path) else (exc.strerror or "unreadable")
        log.error("http_env_lines %s skipped: %s", path, reason)
        return ()
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            log.error("http_env_lines %s skipped: not a regular file", path)
            return ()
        data = os.read(fd, MAX_FILE_BYTES + 1)
    except OSError as exc:
        log.error("http_env_lines %s skipped: %s", path, exc.strerror or "unreadable")
        return ()
    finally:
        os.close(fd)
    lines, reason = parse_env_lines(data)
    if reason:
        log.error("http_env_lines %s skipped: %s", path, reason)
        return ()
    return lines


def parse_env_lines(data: bytes) -> tuple[tuple[str, ...], str]:
    """The ``KEY=value`` lines of ``data`` and ``""``, or ``()`` and the reason the data is
    refused. The reason never holds any part of a line."""
    if len(data) > MAX_FILE_BYTES:
        return (), f"larger than {MAX_FILE_BYTES} bytes"
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return (), "not ASCII"
    out: list[str] = []
    for number, raw in enumerate(text.split("\n"), start=1):
        line = raw[:-1] if raw.endswith("\r") else raw
        if not line.strip() or line.startswith("#"):
            continue
        if len(line) > MAX_LINE_CHARS:
            return (), f"line {number} longer than {MAX_LINE_CHARS} characters"
        if not LINE_RE.fullmatch(line):
            return (), f"line {number} is not a KEY=value line of printable ASCII"
        out.append(line)
        if len(out) > MAX_LINES:
            return (), f"more than {MAX_LINES} lines"
    return tuple(out), ""
