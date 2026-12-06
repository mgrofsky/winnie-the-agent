"""YARA rules from the operator's rule sources, matched against the files this sensor
captured.

Rules and captured files are both hostile input:

- Loading: the files of every ``yara`` rule source that is on and not stale
  (``feeds.rule_sources`` and ``feeds.rule_files``). Each file is compiled on its own by
  yara-x, in its own namespace, with includes disabled; a file with an ``include`` line is
  left out. Modules: only those that read nothing but the scanned bytes are allowed
  (``ALLOWED_MODULES``); a rule that uses any other module (``console``, ``cuckoo``, ``vt``,
  ``time``, ``zip``, ``crx`` and any this version does not know) is left out and the rest
  of its file loads, and a file whose compiled rules still import another module is left
  out whole. Bounds (``Limits``): a rule file's size, rules per source and overall, and
  the time to compile one source (checked between files; past it the files compiled so far
  are kept). A file or rule that fails is left out and counted by reason; yara-x's messages
  quote rule text, so only the reason is kept. A source's compiled set is cached by its
  content digest.
- Scanning: a captured file in the quarantine (``listeners.base.QuarantineStore``: an
  upload stored as ``<name>.bin`` beside a ``<name>.bin.json`` sidecar naming its SHA-256)
  is opened without following a link, only when it is a regular file, read up to
  ``max_scan_bytes``, checked to hash to the SHA-256 it is filed under, and passed to the
  scanner as bytes. Nothing is executed or unpacked. Each scan has a timeout
  (``scan_timeout_s``); a scan cut short is recorded as ``incomplete``.
- What is kept: a ``sigmamatch.RuleMatch`` of format ``yara``: the source id, the rule's
  name as its id, the title, author, level and ATT&CK technique ids its metadata gives
  (validated and bounded), the file's SHA-256 and when and from where it was captured. No
  rule text, matched string or file content is kept, logged or returned.

yara-x is imported when rules are first loaded, so a host without it loses YARA matching
only.
"""

from __future__ import annotations

import datetime
import hashlib
import heapq
import json
import logging
import os
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from agents import sigmamatch
from agents.localfile import read_regular

log = logging.getLogger(__name__)

UTC = datetime.timezone.utc
FORMAT = sigmamatch.YARA_FORMAT

# Modules whose functions read only the scanned bytes. Everything else is refused.
ALLOWED_MODULES = frozenset({"pe", "elf", "macho", "dotnet", "dex", "lnk", "hash", "math",
                             "string"})
IMPORT_RE = re.compile(r'\bimport\s*"([^"\n]{0,128})"')
INCLUDE_RE = re.compile(r'(?m)^\s*include\s*"')
QUARANTINE_NAME_RE = re.compile(r"[0-9a-f]{32}\.bin")
SIDECAR_SUFFIX = ".json"
MAX_SIDECAR_BYTES = 4096
META_ENTRIES_MAX = 64             # metadata entries of one rule looked at
META_TEXT_MAX = 4096              # characters of one metadata value looked at
TECHNIQUE_META_KEYS = ("attack", "mitre", "technique", "tactic", "ttp")
TITLE_META_KEYS = ("title", "description")
LEVEL_META_KEYS = ("severity", "level")
LEVEL_WORDS = {**{lv: lv for lv in sigmamatch.LEVELS}, "info": "informational"}
MATCHES_PER_FILE_MAX = 64
# The normalized event fields scanned as text: a typed or decoded command and an HTTP body.
TEXT_FIELDS = ("command", "http_body")

# ---- why a file or rule was left out -------------------------------------------------------

FILE_TOO_LARGE = sigmamatch.FILE_TOO_LARGE
NOT_UTF8 = sigmamatch.NOT_UTF8
INCLUDE = "include refused"
REFUSED_MODULE = "module refused"
FILE_ERROR = "file does not compile"
RULE_ERROR = "rule does not compile"
OVER_SOURCE_CAP = sigmamatch.OVER_SOURCE_CAP
OVER_TOTAL_CAP = sigmamatch.OVER_TOTAL_CAP
NO_ENGINE = "yara-x not installed"
REASONS = (FILE_TOO_LARGE, NOT_UTF8, INCLUDE, REFUSED_MODULE, FILE_ERROR, RULE_ERROR,
           OVER_SOURCE_CAP, OVER_TOTAL_CAP, NO_ENGINE)

# How a captured file's scan ended.
COMPLETE = "complete"
INCOMPLETE = "incomplete"          # a timeout or engine error cut it short
UNREADABLE = "unreadable"          # not a regular file, a link, too large, or gone
MISMATCH = "mismatch"              # its bytes do not hash to the SHA-256 it is filed under
SCAN_STATUSES = (COMPLETE, INCOMPLETE, UNREADABLE, MISMATCH)


@dataclass(frozen=True)
class Limits:
    """YARA bounds (``[rules] yara_*``, see ``agents.rulematch``)."""
    max_file_bytes: int = 1024 * 1024            # one rule file
    max_rules_per_source: int = 5_000
    max_rules: int = 20_000
    compile_time_s: float = 30.0                 # one source, checked between its files
    max_scan_bytes: int = 16 * 1024 * 1024       # one captured file
    scan_timeout_s: int = 5                      # one scan, whole seconds (yara-x)
    max_files_per_run: int = 200                 # captured files scanned in one run
    max_matches_per_pattern: int = 1_000         # bounds the engine's match memory
    max_sidecars: int = 20_000                   # quarantine sidecars read in one run
    # Event text: a normalized event's decoded command and HTTP request body are scanned
    # too, each up to max_event_chars, with a timeout of its own.
    scan_events: bool = True
    max_event_chars: int = 4096
    event_timeout_s: int = 1


def engine_version() -> str:
    try:
        from importlib.metadata import version

        return version("yara-x")
    except Exception:  # noqa: BLE001 - not installed
        return ""


def _engine():
    """The yara_x module, or None when it is not installed."""
    try:
        import yara_x
    except ImportError:
        return None
    return yara_x


# ---- compiling -----------------------------------------------------------------------------

def imported_modules(text: str) -> set:
    """Every name an ``import "..."`` in the text names (comments and strings included, so
    nothing imported is missed)."""
    return {m.group(1) for m in IMPORT_RE.finditer(text)}


def _compiler(yx, text_modules: set):
    c = yx.Compiler(relaxed_re_syntax=True, includes_enabled=False)
    c.ignore_invalid_rules(True)
    for name in sorted(text_modules - ALLOWED_MODULES):
        c.ignore_module(name)
    return c


def _imports_allowed(rules) -> bool:
    try:
        return set(rules.imports()) <= ALLOWED_MODULES
    except Exception:  # noqa: BLE001 - unknown: refused
        return False


@dataclass
class _FileResult:
    rules: int = 0
    left_out: Counter = field(default_factory=Counter)
    ok: bool = False


def compile_file(yx, namespace: str, text: str) -> _FileResult:
    """One rule file compiled alone: how many rules it gives and what was left out. Never
    raises."""
    out = _FileResult()
    if INCLUDE_RE.search(text):
        out.left_out[INCLUDE] += 1
        return out
    try:
        c = _compiler(yx, imported_modules(text))
        c.new_namespace(namespace)
        c.add_source(text)
        ignored = list(c.ignored_rules())
        errors = len(c.errors())
        rules = c.build()
        count = sum(1 for _ in rules)
    except Exception:  # noqa: BLE001 - the type only; messages quote rule text
        out.left_out[FILE_ERROR] += 1
        return out
    if not _imports_allowed(rules):
        out.left_out[REFUSED_MODULE] += 1
        return out
    module_reason = getattr(getattr(yx, "IgnoredRuleReason", None), "IgnoredModule", None)
    refused = sum(1 for r in ignored if r.reason == module_reason)
    failed = max(errors, len(ignored) - refused)
    if refused:
        out.left_out[REFUSED_MODULE] += refused
    if count == 0:
        if failed or not refused:
            out.left_out[FILE_ERROR] += 1
        return out
    if failed:
        out.left_out[RULE_ERROR] += failed
    out.rules = count
    out.ok = True
    return out


@dataclass
class CompiledSource:
    """One source's rules, compiled into one set (a namespace per file), with its counts."""
    source_id: str
    digest: str = ""
    rules: object = None               # yara_x.Rules, or None when no rule loaded
    rule_count: int = 0
    files: int = 0
    left_out: Counter = field(default_factory=Counter)
    load_cut_short: bool = False
    key: tuple = ()
    content: str = ""                  # digest of the rule text compiled into ``rules``


def _namespace(index: int) -> str:
    """A file's namespace: its place in the source. A rule's id is its name alone, so a
    namespace is never shown or stored."""
    return f"f{index:05d}"


def compile_source(source_id: str, files: Iterable[tuple[str, bytes]], limits: Limits,
                   room: int, digest: str = "", clock=time.monotonic) -> CompiledSource:
    """One source's files, each compiled alone and then together, with at most ``room``
    rules (the overall cap left). Never raises."""
    out = CompiledSource(source_id=source_id, digest=digest)
    yx = _engine()
    if yx is None:
        out.left_out[NO_ENGINE] += 1
        return out
    start = clock()
    cap = min(limits.max_rules_per_source, room)
    accepted: list[tuple[str, str]] = []
    modules: set = set()
    for index, (_name, data) in enumerate(files):
        if clock() - start > limits.compile_time_s:
            out.load_cut_short = True
            break
        out.files += 1
        if len(data) > limits.max_file_bytes:
            out.left_out[FILE_TOO_LARGE] += 1
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            out.left_out[NOT_UTF8] += 1
            continue
        namespace = _namespace(index)
        res = compile_file(yx, namespace, text)
        out.left_out.update(res.left_out)
        if not res.ok:
            continue
        if out.rule_count + res.rules > cap:
            reason = OVER_SOURCE_CAP if cap == limits.max_rules_per_source else OVER_TOTAL_CAP
            out.left_out[reason] += res.rules
            continue
        out.rule_count += res.rules
        accepted.append((namespace, text))
        modules |= imported_modules(text)
    if accepted:
        try:
            c = _compiler(yx, modules)
            for namespace, text in accepted:
                c.new_namespace(namespace)
                c.add_source(text)
            rules = c.build()
            if not _imports_allowed(rules):
                raise ValueError("module refused")
            out.rules = rules
            out.rule_count = sum(1 for _ in rules)
            h = hashlib.sha256()
            for namespace, text in accepted:
                h.update(f"\x1f{namespace}\x1e".encode() + text.encode())
            out.content = h.hexdigest()
        except Exception:  # noqa: BLE001 - the type only
            out.left_out[FILE_ERROR] += len(accepted)
            out.rules, out.rule_count = None, 0
    return out


# ---- what a match keeps ----------------------------------------------------------------------

def _meta_text(value) -> str:
    return value[:META_TEXT_MAX] if isinstance(value, str) else ""


def rule_meta(source_id: str, rule) -> Optional[sigmamatch.RuleMeta]:
    """What a match keeps of a matching yara-x rule: its name as the id; title (``title``
    or ``description`` metadata, else the name), ``author``, level (``severity`` or
    ``level`` metadata naming a Sigma level) and ATT&CK technique ids (in metadata whose key
    names attack, mitre, technique, tactic or ttp, and in tags). None when the name is not
    a valid id. Never raises."""
    try:
        rule_id = str(rule.identifier)
        if not sigmamatch.YARA_RULE_ID_RE.fullmatch(rule_id):
            return None
        meta = [(str(k)[:64].lower(), v) for k, v in list(rule.metadata)[:META_ENTRIES_MAX]]
        tags = [str(t)[:64] for t in list(rule.tags)[:META_ENTRIES_MAX]]
    except Exception:  # noqa: BLE001
        return None
    title = author = level = ""
    techniques: list[str] = []
    for key, value in meta:
        text = _meta_text(value)
        if not title and key in TITLE_META_KEYS:
            title = sigmamatch.clean_label(text, sigmamatch.TITLE_MAX)
        elif not author and key == "author":
            author = sigmamatch.clean_label(text, sigmamatch.AUTHOR_MAX)
        elif not level and key in LEVEL_META_KEYS:
            level = LEVEL_WORDS.get(text.strip().lower(), "")
        if text and any(k in key for k in TECHNIQUE_META_KEYS):
            for m in re.finditer(r"(?i)\bT\d{4}(?:\.\d{3})?\b", text):
                techniques.append(m.group(0).upper())
    techniques += [t.upper() for t in tags if sigmamatch.TECHNIQUE_RE.fullmatch(t.upper())]
    techniques = list(dict.fromkeys(techniques))[:sigmamatch.TECHNIQUES_MAX]
    return sigmamatch.RuleMeta(source_id=source_id, rule_id=rule_id, title=title or rule_id,
                               author=author, level=level, techniques=tuple(techniques))


# ---- the loaded set --------------------------------------------------------------------------

class YaraRules:
    """The compiled rules of every source, and the scanner. ``set_digest`` names the whole
    set (engine version, allowed modules, bounds and each source's content), so a captured
    file is scanned again when it changes."""

    def __init__(self, sources: Iterable[CompiledSource], limits: Optional[Limits] = None,
                 status: Optional[list] = None) -> None:
        self.limits = limits or Limits()
        self.sources = sorted(sources, key=lambda s: s.source_id)
        self.status = status if status is not None else []
        self.stats: Counter = Counter()
        self._scanners: dict = {}
        h = hashlib.sha256()
        # The bounds that change what a scan can find; not the per-run ones.
        scan_bounds = {k: v for k, v in self.limits.__dict__.items()
                       if k not in ("max_files_per_run", "max_sidecars", "compile_time_s",
                                    "scan_events", "max_event_chars", "event_timeout_s")}
        h.update(json.dumps([engine_version(), sorted(ALLOWED_MODULES),
                             sorted(scan_bounds.items())], default=str).encode())
        for s in self.sources:
            if s.rules is not None:
                h.update(f"\x1f{s.source_id}\x1e{s.content}\x1e{s.rule_count}".encode())
        self.set_digest = h.hexdigest()

    @property
    def rule_count(self) -> int:
        return sum(s.rule_count for s in self.sources if s.rules is not None)

    def _scanner(self, src: CompiledSource, text: bool = False):
        sc = self._scanners.get((src.source_id, text))
        if sc is None:
            yx = _engine()
            sc = yx.Scanner(src.rules)
            timeout = self.limits.event_timeout_s if text else self.limits.scan_timeout_s
            sc.set_timeout(max(1, int(timeout)))
            # Matches are tracked only where a condition needs them (a count or an offset),
            # and then at most max_matches_per_pattern per pattern: the engine's memory stays
            # small however often the bytes repeat a pattern.
            sc.fast_scan(True)
            sc.max_matches_per_pattern(self.limits.max_matches_per_pattern)
            self._scanners[(src.source_id, text)] = sc
        return sc

    def scan(self, data: bytes, text: bool = False) -> tuple[list[sigmamatch.RuleMeta], bool]:
        """The rules (as ``RuleMeta``) that match ``data``, at most
        ``MATCHES_PER_FILE_MAX``, and whether every source's scan finished. With ``text``
        (an event field, not a file) the scan has ``event_timeout_s``, and a rule counts
        only when one of its strings was found: a condition that needs no string (``true``,
        ``filesize < 100``) would hold for every event. Never raises."""
        found: list[sigmamatch.RuleMeta] = []
        complete = True
        yx = _engine()
        timeout_error = getattr(yx, "TimeoutError", None) if yx is not None else None
        for src in self.sources:
            if src.rules is None:
                continue
            try:
                results = self._scanner(src, text).scan(data)
                matching = list(results.matching_rules)
                if text:
                    matching = [r for r in matching
                                if any(p.matches for p in r.patterns)]
            except Exception as exc:  # noqa: BLE001 - one source's failure never stops the rest
                complete = False
                self.stats["timeouts" if timeout_error is not None
                           and isinstance(exc, timeout_error) else "scan_errors"] += 1
                continue
            for rule in matching:
                meta = rule_meta(src.source_id, rule)
                if meta is not None and len(found) < MATCHES_PER_FILE_MAX and \
                        meta not in found:
                    found.append(meta)
        self.stats["scans"] += 1
        return found, complete

    def source_status(self) -> list[dict]:
        out = []
        for src in self.sources:
            entry = {"source_id": src.source_id, "format": FORMAT,
                     "rules": src.rule_count if src.rules is not None else 0,
                     "files": src.files,
                     "left_out": {k: src.left_out[k] for k in REASONS if src.left_out.get(k)}}
            if src.load_cut_short:
                entry["load_cut_short"] = True
            out.append(entry)
        return out


_CACHE: dict[str, CompiledSource] = {}


def load(feeds_settings, limits: Optional[Limits] = None, *,
         now: Optional[datetime.datetime] = None) -> YaraRules:
    """The ``yara`` rule sources that are on and not stale, compiled. Nothing is on while
    ``[feeds] enabled`` is off. Raises what ``feeds.rule_sources`` raises."""
    from agents import feeds

    limits = limits or Limits()
    compiled = []
    status = []
    total = 0
    if feeds_settings is None:
        return YaraRules([], limits, [])
    infos = feeds.rule_sources(feeds_settings, "yara", now=now)
    for info in sorted(infos, key=lambda i: i.source_id):
        status.append({"source_id": info.source_id, "stale": info.stale,
                       "fetched_at": info.fetched_at, "last_error": bool(info.last_error)})
        if info.stale or not info.digest or info.fetched_at is None:
            continue
        room = max(0, limits.max_rules - total)
        key = (info.digest, limits, room, engine_version())
        cached = _CACHE.get(info.source_id)
        if cached is None or cached.key != key:
            cached = compile_source(info.source_id,
                                    feeds.rule_files(feeds_settings, info.source_id, now=now),
                                    limits, room, digest=info.digest)
            cached.key = key
            _CACHE[info.source_id] = cached
        total += cached.rule_count if cached.rules is not None else 0
        compiled.append(cached)
    for sid in set(_CACHE) - {i.source_id for i in infos}:
        del _CACHE[sid]
    return YaraRules(compiled, limits, status)


# ---- captured files ------------------------------------------------------------------------

@dataclass
class FileScan:
    """One captured file's scan: how it ended and the matches to store (each of kind
    ``file``, or one ``incomplete`` when it did not finish)."""
    sha256: str
    status: str
    matches: list = field(default_factory=list)


def _sidecar_time(value) -> str:
    if not isinstance(value, str) or len(value) > 40 or not sigmamatch.TIME_RE.fullmatch(value):
        return ""
    return value


def read_sidecars(directory, limit: int) -> dict[str, dict]:
    """The quarantine's sidecars, newest first, at most ``limit`` read: SHA-256 -> ``{"name",
    "src", "time"}``, ``name`` the stored file's name. Anything malformed is skipped. Never
    raises."""
    found: list[tuple[float, str]] = []
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                name = entry.name
                if not name.endswith(".bin" + SIDECAR_SUFFIX) or \
                        not QUARANTINE_NAME_RE.fullmatch(name[:-len(SIDECAR_SUFFIX)]):
                    continue
                try:
                    found.append((entry.stat(follow_symlinks=False).st_mtime, name))
                except OSError:
                    continue
    except OSError:
        return {}
    out: dict[str, dict] = {}
    for _mtime, name in heapq.nlargest(limit, found):
        try:
            body = read_regular(Path(directory) / name, MAX_SIDECAR_BYTES)
            if len(body) > MAX_SIDECAR_BYTES:
                continue
            meta = json.loads(body.decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError, RecursionError):
            continue
        if not isinstance(meta, dict):
            continue
        sha = meta.get("sha256")
        if not (isinstance(sha, str) and sigmamatch.SHA256_RE.fullmatch(sha)) or sha in out:
            continue
        src = meta.get("src")
        out[sha] = {"name": name[:-len(SIDECAR_SUFFIX)],
                    "src": src if isinstance(src, str) and len(src) <= 64 else "",
                    "time": _sidecar_time(meta.get("stored_at"))}
    return out


def read_captured(directory, name: str, sha256: str, cap: int) -> tuple[Optional[bytes], str]:
    """(bytes, "") of the captured file ``name``, or (None, why not): not a quarantine name,
    not a regular file, a link, over ``cap`` bytes, unreadable, or not hashing to
    ``sha256``. Never raises."""
    if not QUARANTINE_NAME_RE.fullmatch(name):
        return None, UNREADABLE
    try:
        data = read_regular(Path(directory) / name, cap)
    except OSError:
        return None, UNREADABLE
    if len(data) > cap:
        return None, UNREADABLE
    if hashlib.sha256(data).hexdigest() != sha256:
        return None, MISMATCH
    return data, ""


class FileStage:
    """The captured files one run of the match stage scans. ``for_event`` scans the file a
    log line names (an FTP or S3 upload's ``file_sha256``) before the line counts as done,
    so triage never writes the record first; ``sweep`` then scans files of the quarantine
    not yet scanned with this rule set (new ones, or all again after the set changed),
    newest first. Each file is scanned once per rule set; at most ``max_files_per_run`` per
    run. ``scans`` holds the results for the store. Without a quarantine no file is scanned.
    ``for_text`` scans an event's command and request body. Never raises."""

    def __init__(self, rules: YaraRules, quarantine_dir, store, *,
                 limits: Optional[Limits] = None, clock=time.monotonic) -> None:
        self.rules = rules
        self.dir = Path(quarantine_dir) if quarantine_dir else None
        self.store = store
        self.limits = limits or rules.limits
        self.clock = clock
        self.scans: list[FileScan] = []
        self.done: set = set()
        self._index: Optional[dict] = None
        self.stats: Counter = Counter()

    def _sidecars(self) -> dict:
        if self._index is None:
            self._index = read_sidecars(self.dir, self.limits.max_sidecars) \
                if self.dir is not None else {}
        return self._index

    def _already(self, shas: list[str]) -> set:
        todo = [s for s in shas if s not in self.done]
        if not todo:
            return set()
        try:
            return self.store.scanned(todo, self.rules.set_digest)
        except Exception:  # noqa: BLE001 - an unreadable store scans again
            return set()

    def _room(self) -> bool:
        return len(self.scans) < self.limits.max_files_per_run

    def scan(self, sha256: str, data: dict) -> Optional[FileScan]:
        """Scan the captured file ``sha256``; ``data`` gives the time, protocol, connection
        and source address its matches record. None when it is not in the quarantine."""
        info = self._sidecars().get(sha256)
        if info is None:
            self.stats["not_found"] += 1
            return None
        self.done.add(sha256)
        content, why = read_captured(self.dir, info["name"], sha256, self.limits.max_scan_bytes)
        if content is None:
            self.stats[why] += 1
            scan = FileScan(sha256, why)
        else:
            metas, complete = self.rules.scan(content)
            del content
            matches = [m for meta in metas if (m := sigmamatch.make_match(
                meta, data, kind="file", fmt=FORMAT, sha256=sha256)) is not None]
            if not complete:
                m = sigmamatch.incomplete_match(data, fmt=FORMAT, sha256=sha256)
                if m is not None:
                    matches.append(m)
            scan = FileScan(sha256, COMPLETE if complete else INCOMPLETE, matches)
            self.stats[scan.status] += 1
        self.scans.append(scan)
        return scan

    def for_event(self, event: dict) -> bool:
        """Scan the captured file a normalized event names, if not scanned with this set.
        False when it still needs a scan and this run has no room left: the line should wait
        for the next run."""
        sha = event.get("file_sha256") if isinstance(event, dict) else None
        if self.dir is None or not (isinstance(sha, str) and sigmamatch.SHA256_RE.fullmatch(sha)) \
                or sha in self.done:
            return True
        if self._already([sha]):
            self.done.add(sha)
            return True
        if not self._room():
            return False
        self.scan(sha, sigmamatch.event_data(event))
        return True

    def sweep(self, deadline: float) -> None:
        """Scan files of the quarantine not scanned with this set, newest first, until
        ``max_files_per_run`` or ``deadline`` (a ``clock`` time)."""
        index = self._sidecars()
        shas = [s for s in index if s not in self.done]
        seen = set()
        for i in range(0, len(shas), 500):
            seen |= self._already(shas[i:i + 500])
        for sha in shas:
            if sha in seen:
                continue
            if not self._room():
                self.stats["left_for_later"] += 1
                continue
            if self.clock() > deadline:
                self.stats["left_for_later"] += 1
                continue
            info = index[sha]
            src = info["src"]
            self.scan(sha, {"time": info["time"], "protocol": "",
                            "src_ip": src if sigmamatch._is_address(src) else ""})

    def for_text(self, event: dict) -> list[sigmamatch.RuleMatch]:
        """The YARA matches of a normalized event's text fields (``TEXT_FIELDS``), each
        scanned on its own up to ``max_event_chars``: one match per rule (kind ``event``),
        and one ``incomplete`` match when a scan was cut short. Nothing with
        ``scan_events`` off."""
        if not self.limits.scan_events or not isinstance(event, dict):
            return []
        data = sigmamatch.event_data(event)
        if not data:
            return []
        metas: list[sigmamatch.RuleMeta] = []
        complete = True
        for name in TEXT_FIELDS:
            value = data.get(name)
            if not isinstance(value, str) or not value:
                continue
            found, done = self.rules.scan(
                value[:self.limits.max_event_chars].encode("utf-8", "replace"), text=True)
            self.stats["texts"] += 1
            complete = complete and done
            metas += [m for m in found if m not in metas]
        out = [m for meta in metas if (m := sigmamatch.make_match(
            meta, data, kind="event", fmt=FORMAT)) is not None]
        if not complete:
            self.stats["texts_incomplete"] += 1
            m = sigmamatch.incomplete_match(data, fmt=FORMAT)
            if m is not None:
                out.append(m)
        self.stats["text_matches"] += len(out)
        return out

    def summary(self) -> dict:
        return {"rules": self.rules.rule_count, "files_scanned": len(self.scans),
                "matches": sum(len(s.matches) for s in self.scans),
                **{k: self.stats.get(k, 0) for k in (*SCAN_STATUSES, "not_found",
                                                      "left_for_later", "texts",
                                                      "text_matches", "texts_incomplete")}}
