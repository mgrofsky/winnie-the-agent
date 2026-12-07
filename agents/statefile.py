"""An operator's text file in the state folder, written by the console and read by every
run: reading it without following a link, telling a file that cannot be read from one
whose content is refused, writing it atomically after reading the new text back, a lock
beside it, its signature for a live view, and the synced audit record of a change.

The operator indicators (``agents.indicators``, ``<state dir>/indicators.toml``) use it;
any other operator file of the same shape can.

- ``read`` returns the text, None when there is no file, and raises ``Unreadable`` when
  the file is there but cannot be read (a link, not a regular file, a read error). A file
  over the cap or not UTF-8 is read and refused by the caller's parser, so it can still be
  shown and replaced.
- ``write`` writes a temporary file beside the target (owner-only, 0600), flushes and
  syncs it, reads it back through the caller's check, then renames it over the target
  and syncs the folder.
- ``write_audit`` writes one JSON record the same way, so the record and its folder are on
  disk before the change it describes.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from agents.localfile import read_regular


def _hidden_pattern() -> re.Pattern:
    """Characters that make text render other than it reads, or not at all: every C0
    control except \\t and \\n, DEL, C1 controls, every format character (category Cf:
    bidi marks and overrides, zero-width characters, soft hyphen, tag characters, ...),
    the line and paragraph separators, variation selectors, the whole tag block and the
    Hangul fillers that render as blank space. Built from ``unicodedata`` once at import
    (about 1.1M lookups, a few tens of milliseconds)."""
    points = set(range(0x00, 0x09)) | set(range(0x0B, 0x20)) | set(range(0x7F, 0xA0))
    points |= {c for c in range(sys.maxunicode + 1) if unicodedata.category(chr(c)) == "Cf"}
    points |= {0x2028, 0x2029, 0x115F, 0x1160, 0x3164, 0xFFA0}
    points |= set(range(0x180B, 0x1810))      # Mongolian free variation selectors
    points |= set(range(0xFE00, 0xFE10))      # variation selectors 1-16
    points |= set(range(0xE0100, 0xE01F0))    # variation selectors 17-256
    points |= set(range(0xE0000, 0xE0080))    # tag block, unassigned code points included
    ranges, start, prev = [], None, None
    for c in sorted(points):
        if start is None:
            start = prev = c
        elif c == prev + 1:
            prev = c
        else:
            ranges.append((start, prev))
            start = prev = c
    ranges.append((start, prev))
    body = "".join(f"\\U{a:08x}" if a == b else f"\\U{a:08x}-\\U{b:08x}" for a, b in ranges)
    return re.compile(f"[{body}]")


# The characters the console removes from every answer (``agents.ui.api.clean_text``). A
# file the console stores never holds one, so the text it shows is the text stored.
HIDDEN_RE = _hidden_pattern()


class Unreadable(OSError):
    """The file is there but cannot be read: a link, not a regular file, or a read error."""


@dataclass(frozen=True)
class Text:
    """A file's text as read: ``raw`` the bytes (at most ``cap + 1``), ``text`` the
    decoded text or None when the bytes are not UTF-8, ``over`` whether the file is larger
    than the cap."""
    raw: bytes
    text: Optional[str]
    over: bool
    stamp: bytes = b""

    @property
    def sha256(self) -> str:
        """A digest that changes when the file does. For a file over the cap, of which
        only the start is read, it also covers the file's size, change time and inode
        (``stamp``), so a change past the cap is seen."""
        return hashlib.sha256(self.raw + self.stamp).hexdigest()


def read(path: Path, cap: int) -> Optional[Text]:
    """The file at ``path``, or None when there is none. Raises ``Unreadable``."""
    try:
        raw = read_regular(path, cap)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise Unreadable(type(exc).__name__) from None
    try:
        text: Optional[str] = raw[:cap].decode("utf-8")
    except UnicodeDecodeError:
        text = None
    over = len(raw) > cap
    stamp = b""
    if over:
        try:
            st = os.lstat(path)
        except OSError as exc:
            raise Unreadable(type(exc).__name__) from None
        stamp = b"\0%d:%d:%d" % (st.st_size, st.st_mtime_ns, st.st_ino)
    return Text(raw, text, over, stamp)


def hidden_character(text: str) -> Optional[tuple[int, int]]:
    """(line, column) of the first character a stored file never holds, or None."""
    m = HIDDEN_RE.search(text)
    if m is None:
        return None
    line = text.count("\n", 0, m.start()) + 1
    return line, m.start() - (text.rfind("\n", 0, m.start()) + 1) + 1


def shown(text: str) -> str:
    """``text`` with the characters a stored file never holds replaced by U+FFFD, for a
    refused file shown as it is on disk."""
    return HIDDEN_RE.sub("�", text)


def text_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def target_refused(path: Path) -> Optional[str]:
    """Why ``path`` cannot be replaced (a link or anything but a regular file); None when
    it is a regular file or absent."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"cannot be checked ({type(exc).__name__})"
    if stat.S_ISLNK(st.st_mode):
        return "is a link"
    if not stat.S_ISREG(st.st_mode):
        return "is not a regular file"
    return None


def signature(path: Path) -> Optional[tuple]:
    """What changes when the file is replaced, edited or removed; None when absent."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return st.st_mtime_ns, st.st_size, st.st_ino, st.st_mode


def _sync_folder(folder: Path) -> None:
    fd = os.open(str(folder), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_synced(path: Path, data: bytes, check: Optional[Callable[[bytes], None]]) -> None:
    """Write ``data`` to ``path`` atomically and sync it, its folder and, for each folder
    this write creates, that folder's parent, so the new entry survives a crash too."""
    created = []
    folder = path.parent
    while not folder.exists() and folder != folder.parent:
        created.append(folder)
        folder = folder.parent
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        if check is not None:
            back = read_regular(tmp, len(data))
            if back != data:
                raise OSError("the file does not read back as written")
            check(back)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    _sync_folder(path.parent)
    for made in created:          # deepest first: each new folder's entry in its parent
        _sync_folder(made.parent)


def write(path: Path, text: str, check: Callable[[bytes], None]) -> None:
    """Replace ``path`` with ``text`` atomically. ``check`` gets the bytes read back from
    the temporary file and raises to stop the swap. Raises OSError when writing fails, or
    what ``check`` raises."""
    refused = target_refused(path)
    if refused:
        raise OSError(f"{path.name} {refused}")
    _write_synced(path, text.encode("utf-8"), check)


def remove(path: Path) -> bool:
    """Remove ``path`` (a regular file, never a link's target) and sync its folder. True
    when a file was removed. Raises OSError."""
    refused = target_refused(path)
    if refused:
        raise OSError(f"{path.name} {refused}")
    try:
        os.unlink(path)
    except FileNotFoundError:
        return False
    _sync_folder(path.parent)
    return True


def write_audit(path: Path, record: dict) -> None:
    """Write one audit record (JSON, 0600), synced with its folder. Raises OSError."""
    _write_synced(path, (json.dumps(record, indent=2) + "\n").encode("utf-8"), None)


@contextlib.contextmanager
def lock(path: Path):
    """An exclusive lock beside ``path`` (``<name>.lock``), opened without following a
    link, so two consoles never interleave a change. Raises OSError when it cannot be
    opened."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path.with_name(path.name + ".lock")),
                 os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "r+") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield
