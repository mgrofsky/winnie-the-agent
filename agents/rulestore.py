"""Rule sources: the files a ``sigma``, ``yara`` or ``stix`` feed brings, kept on disk.

A rule source is a feed whose kind is a rule kind. Its format says how the rules arrive:

- ``file``: the download is one rule file.
- ``archive``: the download is a ``.zip`` or a ``.tar.gz`` (or plain ``.tar``) of rule files,
  told apart by content, never by name.
- ``folder``: nothing is downloaded; a local folder of rule files is read.

Every entry passes the same checks. An entry is left out, and counted by reason, when its
name is absolute, holds ``..`` or control characters, or repeats an earlier name; when it is
a link, a device or another special entry; when it is an archive itself; when its extension
is not one its kind keeps (sigma ``.yml`` ``.yaml``, yara ``.yar`` ``.yara``, stix
``.json``); when it is larger than ``MAX_FILE_BYTES``, its size differs from the size the
archive declares, it does not decode as UTF-8, or it repeats a kept file's content. The
whole download is refused when it has more than ``MAX_ENTRIES`` entries, more than
``MAX_TOTAL_BYTES`` once decompressed, or a compression ratio above ``MAX_RATIO``.
Entries are read one at a time from memory with a cap on every read; nothing is extracted
by the archive's own paths.

The store, ``<state dir>/rules/<source id>``, is a link to a sibling folder
``.<source id>.<16 hex>`` (0700) holding the kept files (0600) under names Winnie derives
from their content (32 hex digits of the SHA-256 plus the kept extension) and a
``manifest.json``: source id, kind, format, fetched and expiry times, file count, total
bytes, a digest of the content, the files left out by reason, and the last error. A
refresh builds a new folder and swaps the link in one ``rename``, so a reader sees the old
copy or the new one, never a mix. The folder it replaced stays until the next refresh, so a
read that started before the swap finishes on the old copy. A failed or refused refresh
leaves the last good copy as it was and records the error in its manifest.

Rule text never leaves this module's files: no message, count or name here carries any of
it, and entry names from an archive are never kept or shown.

Readers for later steps: ``rule_files(state_dir, source_id)`` yields ``(name, bytes)`` for
a source that is fetched and not stale, and ``sources(state_dir, kind)`` lists the sources
of a kind. Both take ``only``, the ids of the sources that are on (``agents.feeds`` passes
them; see ``feeds.rule_files``).
"""

from __future__ import annotations

import contextlib
import datetime
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import stat
import struct
import tarfile
import tempfile
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterator, Optional

UTC = datetime.timezone.utc

RULE_KINDS = ("sigma", "yara", "stix")
RULE_FORMATS = ("file", "archive", "folder", "taxii")
EXTENSIONS = {"sigma": (".yml", ".yaml"), "yara": (".yar", ".yara"), "stix": (".json",)}
RULES_DIR = "rules"
MANIFEST = "manifest.json"

# Caps. A download larger than the fetch's byte cap never reaches this module.
MAX_ENTRIES = 20_000                   # entries in one archive or folder, directories included
MAX_FILE_BYTES = 16 * 1024 * 1024      # one rule file
MAX_TOTAL_BYTES = 256 * 1024 * 1024    # everything decompressed from one archive
MAX_RATIO = 100                        # decompressed bytes per compressed byte
RATIO_FLOOR = 1024 * 1024              # the ratio is checked once this much is decompressed
MAX_NAME_LEN = 1024
MAX_DEPTH = 16                         # folder levels read below a folder source
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_PATH_LEN = 1024
MAX_ERROR_LEN = 300

# Why an entry is left out. Fixed text: nothing from the entry reaches a count.
UNSAFE_PATH = "unsafe path"
CONTROL = "control characters in name"
LINK = "link"
SPECIAL = "device or special entry"
NESTED = "archive inside the archive"
EXTENSION = "extension not kept"
TOO_LARGE = "too large"
SIZE_MISMATCH = "size differs from the declared size"
NOT_UTF8 = "not UTF-8"
DUPLICATE_NAME = "duplicate name"
DUPLICATE_CONTENT = "duplicate content"
ENCRYPTED = "encrypted"
DAMAGED = "damaged"
TOO_DEEP = "too deep"
REASONS = (UNSAFE_PATH, CONTROL, LINK, SPECIAL, NESTED, EXTENSION, TOO_LARGE, SIZE_MISMATCH,
           NOT_UTF8, DUPLICATE_NAME, DUPLICATE_CONTENT, ENCRYPTED, DAMAGED, TOO_DEEP)

ARCHIVE_EXTENSIONS = (".zip", ".gz", ".tgz", ".tar", ".bz2", ".xz", ".7z", ".rar", ".zst",
                      ".jar", ".lz", ".lzma", ".z")
_MAGIC = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00",
          b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"\x28\xb5\x2f\xfd", b"\x5d\x00\x00")

_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,47}")
_VERSION = re.compile(r"\.([a-z0-9][a-z0-9_-]{0,47})\.([0-9a-f]{16})")
_STORED_NAME = re.compile(r"([0-9a-f]{32})(\.[a-z]{3,4})")
_LOCAL_HEADER = struct.Struct("<4s2B4HL2L2H")


class RuleSourceError(ValueError):
    """A download or folder is refused as a whole, or the store cannot be written. Messages
    are fixed text and numbers only."""


def is_rule_kind(kind: object) -> bool:
    return kind in RULE_KINDS


def default_extension(kind: str) -> str:
    return EXTENSIONS[kind][0]


def check_folder_path(path: object) -> str:
    """The path when it may name a folder source: absolute, printable, no ``..`` part.
    Raises ``ValueError`` with fixed text."""
    if not (isinstance(path, str) and 0 < len(path) <= MAX_PATH_LEN and path.isprintable()
            and path.strip() == path and os.path.isabs(path)):
        raise ValueError("path must be an absolute folder path")
    if ".." in Path(path).parts:
        raise ValueError("path must not hold ..")
    return path


# ---- what is kept --------------------------------------------------------------------------

@dataclass
class Tally:
    """What a download or folder yielded: kept files by Winnie's name with their size, and
    the files left out by reason."""
    kind: str
    kept: dict = field(default_factory=dict)          # name -> size, in the order kept
    left_out: Counter = field(default_factory=Counter)
    entries: int = 0
    read_bytes: int = 0
    _names: set = field(default_factory=set)
    _digests: set = field(default_factory=set)

    @property
    def total_bytes(self) -> int:
        return sum(self.kept.values())

    def digest(self) -> str:
        """The content digest: SHA-256 over the sorted kept names, which are content
        hashes themselves."""
        return hashlib.sha256("\n".join(sorted(self.kept)).encode("ascii")).hexdigest()

    def drop(self, reason: str) -> None:
        self.left_out[reason] += 1

    def count_entry(self) -> None:
        self.entries += 1
        if self.entries > MAX_ENTRIES:
            raise RuleSourceError(f"more than {MAX_ENTRIES} entries")

    def count_read(self, n: int) -> None:
        self.read_bytes += n
        if self.read_bytes > MAX_TOTAL_BYTES:
            raise RuleSourceError(f"more than {MAX_TOTAL_BYTES} bytes once decompressed")

    def name_check(self, name: object) -> Optional[str]:
        """The reason an entry's name leaves it out, or None (its extension is checked in
        ``extension_check``). Remembers the name for the duplicate check."""
        if not isinstance(name, str) or not name:
            return CONTROL
        if len(name) > MAX_NAME_LEN:
            return UNSAFE_PATH
        if not name.isprintable():
            return CONTROL
        plain = name.replace("\\", "/")
        if plain.startswith("/") or re.match(r"[A-Za-z]:", plain):
            return UNSAFE_PATH
        parts = [p for p in plain.split("/") if p not in ("", ".")]
        if not parts or ".." in parts:
            return UNSAFE_PATH
        key = "/".join(parts)
        if key in self._names:
            return DUPLICATE_NAME
        self._names.add(key)
        return None

    def extension_check(self, name: str) -> tuple[Optional[str], str]:
        base = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
        ext = os.path.splitext(base)[1]
        if ext in ARCHIVE_EXTENSIONS:
            return NESTED, ext
        if ext not in EXTENSIONS[self.kind]:
            return EXTENSION, ext
        return None, ext

    def content_check(self, data: bytes, ext: str,
                      declared: Optional[int]) -> tuple[Optional[str], str]:
        """The reason the bytes are left out, or None and Winnie's name for them."""
        if len(data) > MAX_FILE_BYTES:
            return TOO_LARGE, ""
        if declared is not None and len(data) != declared:
            return SIZE_MISMATCH, ""
        if data.startswith(_MAGIC) or data[257:262] == b"ustar":
            return NESTED, ""
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            return NOT_UTF8, ""
        digest = hashlib.sha256(data).hexdigest()
        if digest in self._digests:
            return DUPLICATE_CONTENT, ""
        self._digests.add(digest)
        return None, digest[:32] + ext

    def keep(self, name: str, size: int) -> None:
        self.kept[name] = size


Sink = Callable[[str, bytes], None]


def _entry(tally: Tally, sink: Sink, name: object, *, regular: bool, link: bool,
           declared: Optional[int], read: Callable[[int], bytes]) -> None:
    """One file entry through every check; kept bytes go to ``sink``."""
    reason = tally.name_check(name)
    if reason is None and link:
        reason = LINK
    if reason is None and not regular:
        reason = SPECIAL
    ext = ""
    if reason is None:
        reason, ext = tally.extension_check(str(name))
    if reason is None and declared is not None and declared > MAX_FILE_BYTES:
        reason = TOO_LARGE
    if reason is not None:
        tally.drop(reason)
        return
    limit = MAX_FILE_BYTES if declared is None else min(MAX_FILE_BYTES, declared)
    data = read(limit + 1)
    if data is None:            # the reader recorded its own reason
        return
    reason, stored = tally.content_check(data, ext, declared)
    if reason is not None:
        tally.drop(reason)
        return
    sink(stored, data)
    tally.keep(stored, len(data))


# ---- archives ------------------------------------------------------------------------------

def _ratio_check(out: int, compressed: int) -> None:
    if out > RATIO_FLOOR and out > MAX_RATIO * max(compressed, 1):
        raise RuleSourceError(f"the compression ratio is above {MAX_RATIO} to 1")


def _zip_local_sizes(body: bytes, info: zipfile.ZipInfo) -> Optional[tuple[int, int]]:
    """The sizes the entry's local header declares, or None when it defers them to a data
    descriptor (or the header cannot be read)."""
    off = info.header_offset
    if off < 0 or off + _LOCAL_HEADER.size > len(body):
        return None
    head = _LOCAL_HEADER.unpack_from(body, off)
    if head[0] != b"PK\x03\x04":
        return None
    flags, csize, usize = head[3], head[8], head[9]
    if flags & 0x08 or csize == 0xFFFFFFFF or usize == 0xFFFFFFFF:
        return None
    return csize, usize


def _read_zip(body: bytes, tally: Tally, sink: Sink) -> None:
    try:
        zf = zipfile.ZipFile(io.BytesIO(body))
        infos = zf.infolist()
    except (zipfile.BadZipFile, zipfile.LargeZipFile, ValueError, EOFError, OSError,
            NotImplementedError, struct.error):
        raise RuleSourceError("the zip archive does not read") from None
    if len(infos) > MAX_ENTRIES:
        raise RuleSourceError(f"more than {MAX_ENTRIES} entries")
    declared_total = sum(max(i.file_size, 0) for i in infos)
    if declared_total > MAX_TOTAL_BYTES:
        raise RuleSourceError(f"more than {MAX_TOTAL_BYTES} bytes once decompressed")
    _ratio_check(declared_total, len(body))
    with zf:
        for info in infos:
            tally.count_entry()
            _ratio_check(info.file_size, info.compress_size)
            if info.is_dir():
                continue
            mode = (info.external_attr >> 16) & 0xFFFF
            ftype = stat.S_IFMT(mode)
            link = ftype == stat.S_IFLNK
            regular = ftype in (0, stat.S_IFREG)
            local = _zip_local_sizes(body, info)

            def read(limit: int, info=info, local=local) -> Optional[bytes]:
                if info.flag_bits & 0x1:
                    tally.drop(ENCRYPTED)
                    return None
                if local is not None and local != (info.compress_size, info.file_size):
                    tally.drop(SIZE_MISMATCH)
                    return None
                try:
                    with zf.open(info) as f:
                        data = f.read(limit)
                except EOFError:
                    tally.drop(SIZE_MISMATCH)
                    return None
                except (zipfile.BadZipFile, zlib.error, NotImplementedError, RuntimeError,
                        ValueError, OSError):
                    tally.drop(DAMAGED)       # the type only: messages carry entry names
                    return None
                tally.count_read(len(data))
                return data

            _entry(tally, sink, info.filename, regular=regular, link=link,
                   declared=info.file_size, read=read)


class _CountingGunzip(io.RawIOBase):
    """A gzip stream decompressed on demand, never past ``MAX_TOTAL_BYTES`` nor above
    ``MAX_RATIO``. Plain bytes pass through, counted the same way."""

    def __init__(self, body: bytes, gzipped: bool) -> None:
        self.body = body
        self.size = len(body)
        self.pos = 0
        self.out = 0
        self.d = zlib.decompressobj(16 + zlib.MAX_WBITS) if gzipped else None

    def readable(self) -> bool:
        return True

    def _more(self, want: int) -> bytes:
        if self.d is None:
            chunk = self.body[self.pos:self.pos + want]
            self.pos += len(chunk)
            return chunk
        while True:
            if self.d.unconsumed_tail:
                src = self.d.unconsumed_tail
            else:
                src = self.body[self.pos:self.pos + 65536]
                self.pos += len(src)
            if not src:
                if self.d.eof and self.pos < len(self.body):
                    # Another gzip member follows.
                    rest = self.d.unused_data
                    self.d = zlib.decompressobj(16 + zlib.MAX_WBITS)
                    self.body, self.pos = rest + self.body[self.pos:], 0
                    continue
                if not self.d.eof:
                    # The body ends inside a gzip member: a cut download, not an archive end.
                    raise RuleSourceError("the gzip stream is cut short")
                return b""
            try:
                chunk = self.d.decompress(src, want)
            except zlib.error:
                raise RuleSourceError("the gzip stream does not decompress") from None
            if self.d.eof and self.d.unused_data:
                rest = self.d.unused_data
                self.d = zlib.decompressobj(16 + zlib.MAX_WBITS)
                self.body, self.pos = rest + self.body[self.pos:], 0
            if chunk:
                return chunk

    def readinto(self, buf) -> int:
        want = len(buf)
        if not want:
            return 0
        chunk = self._more(min(want, 65536))
        self.out += len(chunk)
        if self.out > MAX_TOTAL_BYTES:
            raise RuleSourceError(f"more than {MAX_TOTAL_BYTES} bytes once decompressed")
        if self.d is not None:
            # Compressed bytes consumed so far, across gzip members.
            _ratio_check(self.out, self.size - (len(self.body) - self.pos))
        buf[:len(chunk)] = chunk
        return len(chunk)


def _read_tar(body: bytes, gzipped: bool, tally: Tally, sink: Sink) -> None:
    stream = io.BufferedReader(_CountingGunzip(body, gzipped), buffer_size=65536)
    try:
        with tarfile.open(fileobj=stream, mode="r|") as tf:
            for member in tf:
                tally.count_entry()
                if member.isdir():
                    continue
                link = member.issym() or member.islnk()
                regular = member.isreg() and not member.issparse()

                def read(limit: int, member=member) -> Optional[bytes]:
                    f = tf.extractfile(member)
                    if f is None:
                        tally.drop(SPECIAL)
                        return None
                    data = f.read(limit)
                    tally.count_read(len(data))
                    return data

                _entry(tally, sink, member.name, regular=regular, link=link,
                       declared=member.size, read=read)
            # Read to the end of the body: a gzip stream cut after the last entry, or
            # missing its trailer, is a cut download and is refused whole.
            while stream.read(65536):
                pass
    except RuleSourceError:
        raise
    except (tarfile.TarError, EOFError, OSError, ValueError, UnicodeError, zlib.error,
            OverflowError, MemoryError):
        raise RuleSourceError("the tar archive does not read") from None


def archive_type(body: bytes) -> Optional[str]:
    """``zip``, ``tar.gz`` or ``tar`` from the body's first bytes, or None."""
    if body.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip"
    if body.startswith(b"\x1f\x8b"):
        return "tar.gz"
    if body[257:262] == b"ustar":
        return "tar"
    return None


# ---- folders -------------------------------------------------------------------------------

_O_DIR = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
_O_FILE = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)


def _read_folder(path: str, tally: Tally, sink: Sink) -> None:
    try:
        check_folder_path(path)
    except ValueError as exc:
        raise RuleSourceError(str(exc)) from None
    try:
        root = os.open(path, _O_DIR)
    except OSError:
        raise RuleSourceError("the folder cannot be opened as a folder (a link is not "
                              "followed)") from None
    try:
        _walk(root, "", 0, tally, sink)
    finally:
        os.close(root)


def _walk(dir_fd: int, prefix: str, depth: int, tally: Tally, sink: Sink) -> None:
    try:
        with os.scandir(dir_fd) as it:
            names = sorted(e.name for e in it)
    except OSError:
        raise RuleSourceError("the folder cannot be listed") from None
    for name in names:
        if name.startswith("."):
            continue                     # hidden files and folders (.git) are skipped
        tally.count_entry()
        rel = f"{prefix}{name}"
        try:
            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except OSError:
            tally.drop(DAMAGED)
            continue
        if stat.S_ISDIR(st.st_mode):
            if depth + 1 > MAX_DEPTH:
                tally.drop(TOO_DEEP)
                continue
            try:
                sub = os.open(name, _O_DIR, dir_fd=dir_fd)
            except OSError:
                tally.drop(DAMAGED)
                continue
            try:
                _walk(sub, rel + "/", depth + 1, tally, sink)
            finally:
                os.close(sub)
            continue

        def read(limit: int, name=name) -> Optional[bytes]:
            try:
                fd = os.open(name, _O_FILE, dir_fd=dir_fd)
            except OSError:
                tally.drop(LINK)             # replaced by a link after it was listed
                return None
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    tally.drop(SPECIAL)
                    return None
                chunks, size = [], 0
                while size < limit:
                    chunk = os.read(fd, min(65536, limit - size))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    size += len(chunk)
            except OSError:
                tally.drop(DAMAGED)
                return None
            finally:
                os.close(fd)
            tally.count_read(size)
            return b"".join(chunks)

        _entry(tally, sink, rel, regular=stat.S_ISREG(st.st_mode),
               link=stat.S_ISLNK(st.st_mode), declared=None, read=read)


# ---- reading a download or folder ----------------------------------------------------------

def collect(kind: str, fmt: str, *, body: Optional[bytes] = None,
            folder: Optional[str] = None, sink: Optional[Sink] = None,
            parts: Optional[list] = None) -> Tally:
    """Every entry of a download (``file`` or ``archive``), a folder, or the bundle files a
    TAXII fetch made (``taxii``, ``parts``) through the checks; each kept file goes to
    ``sink`` (nothing when None). Raises ``RuleSourceError``."""
    if kind not in RULE_KINDS:
        raise RuleSourceError("not a rule kind")
    tally = Tally(kind)
    sink = sink or (lambda _name, _data: None)
    if fmt == "folder":
        if folder is None:
            raise RuleSourceError("a folder source needs a path")
        _read_folder(folder, tally, sink)
    elif fmt in ("file", "taxii"):
        if fmt == "taxii" and kind != "stix":
            raise RuleSourceError("a TAXII source is of kind stix")
        ext = default_extension(kind)
        for data in (parts or []) if fmt == "taxii" else [body or b""]:
            tally.count_entry()
            reason, stored = tally.content_check(data, ext, None)
            if reason is not None:
                tally.drop(reason)
            else:
                sink(stored, data)
                tally.keep(stored, len(data))
    elif fmt == "archive":
        data = body or b""
        found = archive_type(data)
        if found == "zip":
            _read_zip(data, tally, sink)
        elif found in ("tar.gz", "tar"):
            _read_tar(data, found == "tar.gz", tally, sink)
        else:
            raise RuleSourceError("the download is neither a zip nor a tar.gz archive")
    else:
        raise RuleSourceError("not a rule format")
    return tally


def left_out_text(left_out: dict) -> str:
    return ", ".join(f"{r}: {n}" for r, n in sorted(left_out.items())) or "none"


# ---- the store -----------------------------------------------------------------------------

@dataclass(frozen=True)
class SourceInfo:
    source_id: str
    kind: str
    format: str
    fetched_at: Optional[str]
    expires_at: Optional[str]
    file_count: int
    total_bytes: int
    digest: Optional[str]
    left_out: dict
    last_error: Optional[str]
    error_at: Optional[str]
    stale: bool


def _iso(dt: Optional[datetime.datetime]) -> Optional[str]:
    return dt.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z") \
        if dt else None


def _parse_time(value: object) -> Optional[datetime.datetime]:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        dt = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.astimezone(UTC) if dt.tzinfo else None


def root_of(state_dir) -> Path:
    return Path(state_dir) / RULES_DIR


def _ensure_root(root: Path) -> None:
    if root.is_symlink():
        raise RuleSourceError("the rule store folder is a link")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(root, 0o700)


def _current(root: Path, source_id: str) -> Optional[Path]:
    """The folder the source's link names, when it is one of the store's own folders."""
    if not _ID.fullmatch(source_id):
        return None
    link = root / source_id
    try:
        target = os.readlink(link)
    except OSError:
        return None
    m = _VERSION.fullmatch(target)
    if not m or m.group(1) != source_id:
        return None
    folder = root / target
    try:
        st = os.lstat(folder)
    except OSError:
        return None
    return folder if stat.S_ISDIR(st.st_mode) else None


def _write_file(dir_fd: int, name: str, data: bytes) -> None:
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                 0o600, dir_fd=dir_fd)
    try:
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            view = view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)


def _manifest_bytes(doc: dict) -> bytes:
    return (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode("utf-8")


def _read_manifest(folder: Path) -> Optional[dict]:
    try:
        fd = os.open(folder / MANIFEST, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as f:
            raw = f.read(MAX_MANIFEST_BYTES + 1)
    except OSError:
        return None
    if len(raw) > MAX_MANIFEST_BYTES:
        return None
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    return doc if isinstance(doc, dict) and doc.get("version") == 1 else None


def _new_folder(root: Path, source_id: str) -> Path:
    for _ in range(8):
        folder = root / f".{source_id}.{secrets.token_hex(8)}"
        try:
            folder.mkdir(mode=0o700)
        except FileExistsError:
            continue
        os.chmod(folder, 0o700)
        return folder
    raise RuleSourceError("the rule store cannot make a folder")


def _swap(root: Path, source_id: str, folder: Path) -> None:
    """Point the source's link at ``folder`` in one rename (removing ``folder`` when that
    fails), then remove every older folder of the source except the one just replaced.
    Nothing after the rename can undo it: a failed clean-up is left to the next swap."""
    try:
        previous = _link(root, source_id, folder)
    except BaseException:
        shutil.rmtree(folder, ignore_errors=True)
        raise
    with contextlib.suppress(OSError):
        _prune(root, source_id, {folder.name, previous.name if previous else None})


def _link(root: Path, source_id: str, folder: Path) -> Optional[Path]:
    """The rename itself; returns the folder the link named before."""
    previous = _current(root, source_id)
    link = root / source_id
    if link.exists() and not link.is_symlink():
        # Not the store's own layout: set it aside so the swap can go ahead.
        shutil.rmtree(link, ignore_errors=True)
    tmp = root / f".{source_id}.link-{secrets.token_hex(8)}"
    os.symlink(folder.name, tmp)
    try:
        os.replace(tmp, link)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    with contextlib.suppress(OSError):
        dir_fd = os.open(root, _O_DIR)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    return previous


def _prune(root: Path, source_id: str, keep: set) -> None:
    for entry in os.scandir(root):
        m = _VERSION.fullmatch(entry.name)
        stray_link = entry.name.startswith(f".{source_id}.link-")
        if (m and m.group(1) == source_id and entry.name not in keep) or stray_link:
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                with contextlib.suppress(OSError):
                    os.unlink(entry.path)
            else:
                shutil.rmtree(entry.path, ignore_errors=True)


def build(root, source_id: str, kind: str, fmt: str, *, fetched_at: datetime.datetime,
          expires_at: datetime.datetime, body: Optional[bytes] = None,
          folder: Optional[str] = None, allow_empty: bool = False,
          parts: Optional[list] = None) -> Tally:
    """Read a download, folder or TAXII fetch into a new copy of the source and swap it
    in. Raises ``RuleSourceError``; the last good copy stays as it was."""
    if not _ID.fullmatch(source_id):
        raise RuleSourceError("the source id is not valid")
    root = Path(root)
    _ensure_root(root)
    new = _new_folder(root, source_id)
    try:
        dir_fd = os.open(new, _O_DIR)
        try:
            tally = collect(kind, fmt, body=body, folder=folder, parts=parts,
                            sink=lambda name, data: _write_file(dir_fd, name, data))
            if not tally.kept and not allow_empty:
                raise RuleSourceError("no rule file was kept (left out: "
                                      f"{left_out_text(tally.left_out)})")
            doc = {"version": 1, "source_id": source_id, "kind": kind, "format": fmt,
                   "fetched_at": _iso(fetched_at), "expires_at": _iso(expires_at),
                   "file_count": len(tally.kept), "total_bytes": tally.total_bytes,
                   "digest": tally.digest(), "left_out": dict(sorted(tally.left_out.items())),
                   "files": [[n, s] for n, s in sorted(tally.kept.items())],
                   "last_error": None, "error_at": None}
            _write_file(dir_fd, MANIFEST, _manifest_bytes(doc))
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except BaseException:
        shutil.rmtree(new, ignore_errors=True)
        raise
    _swap(root, source_id, new)
    return tally


def _rewrite_manifest(folder: Path, doc: dict) -> None:
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".manifest.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(_manifest_bytes(doc))
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, folder / MANIFEST)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def touch(root, source_id: str, *, fetched_at: datetime.datetime,
          expires_at: datetime.datetime) -> None:
    """A not-modified answer: the stored copy is current again. Raises
    ``RuleSourceError`` when there is no fetched copy."""
    folder = _current(Path(root), source_id)
    doc = _read_manifest(folder) if folder else None
    if doc is None or not doc.get("fetched_at"):
        raise RuleSourceError("there is no stored copy")
    doc.update(fetched_at=_iso(fetched_at), expires_at=_iso(expires_at), last_error=None,
               error_at=None)
    try:
        _rewrite_manifest(folder, doc)
    except OSError:
        raise RuleSourceError("the manifest cannot be written") from None


def record_error(root, source_id: str, kind: str, fmt: str, message: str,
                 now: datetime.datetime) -> None:
    """Keep a failed refresh's message (fixed text) beside the last good copy, or in an
    empty copy when there is none yet. Raises ``RuleSourceError``."""
    root = Path(root)
    message = str(message)[:MAX_ERROR_LEN]
    try:
        folder = _current(root, source_id)
        doc = _read_manifest(folder) if folder else None
        if folder is not None and doc is not None:
            doc.update(last_error=message, error_at=_iso(now))
            _rewrite_manifest(folder, doc)
            return
        if not _ID.fullmatch(source_id):
            raise RuleSourceError("the source id is not valid")
        _ensure_root(root)
        new = _new_folder(root, source_id)
        doc = {"version": 1, "source_id": source_id, "kind": kind, "format": fmt,
               "fetched_at": None, "expires_at": None, "file_count": 0, "total_bytes": 0,
               "digest": None, "left_out": {}, "files": [], "last_error": message,
               "error_at": _iso(now)}
        try:
            _rewrite_manifest(new, doc)
        except BaseException:
            shutil.rmtree(new, ignore_errors=True)
            raise
        _swap(root, source_id, new)
    except OSError:
        raise RuleSourceError("the error cannot be recorded") from None


def remove_source(root, source_id: str) -> None:
    """Remove a source's link and every folder of it."""
    root = Path(root)
    if not _ID.fullmatch(source_id) or not root.is_dir():
        return
    link = root / source_id
    with contextlib.suppress(OSError):
        if link.is_symlink():
            os.unlink(link)
        elif link.is_dir():
            shutil.rmtree(link, ignore_errors=True)
    _prune(root, source_id, set())


def stored_ids(root) -> list[str]:
    """The ids of every source in the store (links only)."""
    root = Path(root)
    try:
        entries = list(os.scandir(root))
    except OSError:
        return []
    return sorted(e.name for e in entries if _ID.fullmatch(e.name) and e.is_symlink())


def _info(source_id: str, doc: dict, now: datetime.datetime) -> Optional[SourceInfo]:
    kind, fmt = doc.get("kind"), doc.get("format")
    if doc.get("source_id") != source_id or kind not in RULE_KINDS or fmt not in RULE_FORMATS:
        return None
    count, total = doc.get("file_count"), doc.get("total_bytes")
    if not (isinstance(count, int) and 0 <= count <= MAX_ENTRIES
            and isinstance(total, int) and 0 <= total <= MAX_TOTAL_BYTES):
        return None
    left = doc.get("left_out")
    left = {r: n for r, n in left.items() if r in REASONS and isinstance(n, int) and n >= 0} \
        if isinstance(left, dict) else {}
    fetched, expires = _parse_time(doc.get("fetched_at")), _parse_time(doc.get("expires_at"))
    error = doc.get("last_error")
    digest = doc.get("digest")
    return SourceInfo(
        source_id=source_id, kind=kind, format=fmt, fetched_at=_iso(fetched),
        expires_at=_iso(expires), file_count=count, total_bytes=total,
        digest=digest if isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)
        else None,
        left_out=left, last_error=error[:MAX_ERROR_LEN] if isinstance(error, str) else None,
        error_at=_iso(_parse_time(doc.get("error_at"))),
        stale=bool(fetched and (expires is None or expires <= now)))


def source_info(root, source_id: str,
                now: Optional[datetime.datetime] = None) -> Optional[SourceInfo]:
    """The manifest of one source in the store at ``root``, or None."""
    folder = _current(Path(root), source_id)
    doc = _read_manifest(folder) if folder else None
    return _info(source_id, doc, now or datetime.datetime.now(UTC)) if doc else None


def sources(state_dir, kind: Optional[str] = None, *, only=None,
            now: Optional[datetime.datetime] = None) -> list[SourceInfo]:
    """Every source of ``kind`` (every kind when None) in ``<state_dir>/rules``. With
    ``only``, just those ids (the sources that are on)."""
    root = root_of(state_dir)
    allowed = frozenset(only) if only is not None else None
    now = now or datetime.datetime.now(UTC)
    out = []
    for sid in stored_ids(root):
        if allowed is not None and sid not in allowed:
            continue
        info = source_info(root, sid, now)
        if info is not None and (kind is None or info.kind == kind):
            out.append(info)
    return out


def rule_files(state_dir, source_id: str, *, only=None,
               now: Optional[datetime.datetime] = None) -> Iterator[tuple[str, bytes]]:
    """``(name, bytes)`` for each stored file of a source that is fetched, not stale and
    (with ``only``) on. Names are Winnie's; a file whose content does not match its name
    is skipped. Yields nothing for anything else."""
    if not isinstance(source_id, str) or not _ID.fullmatch(source_id):
        return
    if only is not None and source_id not in frozenset(only):
        return
    root = root_of(state_dir)
    folder = _current(root, source_id)
    doc = _read_manifest(folder) if folder else None
    if folder is None or doc is None:
        return
    info = _info(source_id, doc, now or datetime.datetime.now(UTC))
    if info is None or info.fetched_at is None or info.stale:
        return
    files = doc.get("files")
    if not isinstance(files, list):
        return
    for item in files[:MAX_ENTRIES]:
        if not (isinstance(item, list) and len(item) == 2 and isinstance(item[0], str)
                and isinstance(item[1], int)):
            continue
        name, size = item
        m = _STORED_NAME.fullmatch(name)
        if not m or m.group(2) not in EXTENSIONS[info.kind] or not 0 <= size <= MAX_FILE_BYTES:
            continue
        try:
            fd = os.open(folder / name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError:
            continue
        try:
            with os.fdopen(fd, "rb") as f:
                data = f.read(size + 1)
        except OSError:
            continue
        if len(data) != size or hashlib.sha256(data).hexdigest()[:32] != m.group(1):
            continue
        yield name, data
