"""Ask MalwareBazaar what it knows about the files captured uploads left in the quarantine.

Off by default (``[connector.malwarebazaar]``). It runs in the exchange stage of ``ship`` and
``run-all``, in the process that has egress, and writes what it learns to a local file
(``<state-dir>/bazaar.json``) that triage reads: a captured upload's file entry then shows
the malware family, the date MalwareBazaar first saw the file and its file type. Display
only: nothing acts on an answer. With ``lookup = false`` a process (one without egress)
only reads the answer file another process writes, and needs no key.

Which hashes: the SHA-256 of each upload the quarantine kept whole, read from its own
``.bin.json`` metadata (``agents.otx.read_uploads``), never a hash named in attacker text;
newest first, those never answered or whose answer is due for a re-check. An upload from a
``[respond] never_act_on`` network or the sensor's own address is not looked up.

The request: ``POST https://mb-api.abuse.ch/api/v1/`` (the host is fixed in code), form body
``query=get_info&hash=<sha256>``, the key in the ``Auth-Key`` header. HTTPS to a pinned,
public address of the host, no redirects followed, no proxy, one deadline, a 64 KB answer
cap. At most ``max_per_run`` lookups per run and ``max_per_day`` per UTC day, each counted
before it is sent.

The answer is untrusted. Only ``query_status`` and, on ``ok``, the first item of ``data`` are
read: ``sha256_hash`` must be the hash asked for, ``signature`` (the family), ``first_seen``,
``file_type`` and ``tags`` must each be null or of the expected type and plain shape
(family 64 characters, first seen a date, file type 32, at most 8 tags of 32). ``ok`` is
kept as ``found`` and ``hash_not_found`` as ``not_found``; both are re-checked after
``recheck_days``.

Failures: a refused answer for one hash (malformed JSON, a wrong type, an oversized or
hostile field, another ``query_status``) is not kept as an answer; that hash waits before
it is tried again (an hour, doubling up to ``recheck_days``) and the run goes on. A failure
of the request itself (a status other than 200, a redirect, a timeout, an answer over the
cap, a network error) stops the run and backs off (15 minutes, doubling up to a day).

The key comes from the environment variable ``secret_env`` names or the file
``secret_file`` names. It is read when a lookup is about to be sent and never reaches the
answer file, the logs, an error, an event or any output.

The answer file (0600, written atomically, at most ``MAX_ENTRIES`` hashes and
``MAX_FILE_BYTES``, the oldest checks dropped first)::

    {"version": 1, "day": "2026-12-05", "day_count": 3, "backoff_until": null,
     "backoff_minutes": 0,
     "entries": {"<sha256>": {"status": "found", "checked_at": "...Z", "due_at": "...Z",
                              "family": "ExampleBot", "first_seen": "2026-11-30",
                              "file_type": "elf", "tags": ["examplebot"]},
                 "<sha256>": {"status": "not_found", "checked_at": "...Z", "due_at": "...Z"},
                 "<sha256>": {"status": "failed", "checked_at": "...Z", "due_at": "...Z",
                              "failures": 2}}}
"""

from __future__ import annotations

import contextlib
import datetime
import fcntl
import json
import logging
import os
import re
import threading
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional
from urllib.parse import urlsplit

from agents.budget import ip_key
from agents.connectors.base import pin_address
from agents.connectors.http import (
    ConfigError as HttpConfigError,
)
from agents.connectors.http import (
    DeadlineExceeded,
    InvalidSecret,
    ResponseTooLarge,
    SecretMissing,
    UrlTransport,
    parse_env_name,
    read_secret,
)
from agents.internetdb_delivered import _atomic_write, _timestamp
from agents.localfile import read_regular
from agents.triage import (
    MALWARE_FAMILY_PATTERN,
    MALWARE_FILE_TYPE_PATTERN,
    MALWARE_FIRST_SEEN_PATTERN,
    MALWARE_TAG_PATTERN,
)

log = logging.getLogger("agents.bazaar")
UTC = datetime.timezone.utc

SECTION = "connector.malwarebazaar"
HOST = "mb-api.abuse.ch"
BASE_URL = f"https://{HOST}"
API_PATH = "/api/v1/"
KEY_HEADER = "Auth-Key"
USER_AGENT = "winnie-bazaar/1"
MAX_BODY = 64 * 1024
MAX_KEY_LEN = 256
CACHE_FILE = "bazaar.json"
VERSION = 1
MAX_ENTRIES = 5000
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TAGS = 8
MAX_TAGS_READ = 100
BACKOFF_FIRST_MINUTES = 15
BACKOFF_MAX_MINUTES = 24 * 60
RETRY_FIRST_MINUTES = 60

DEFAULTS = {"max_per_run": 20, "max_per_day": 200, "recheck_days": 7,
            "timeout_seconds": 15.0}
BOUNDS = {"max_per_run": (1, 200), "max_per_day": (1, 5000), "recheck_days": (1, 90),
          "timeout_seconds": (1.0, 60.0)}
KNOWN_KEYS = {"enabled", "lookup", "secret_env", "secret_file", *DEFAULTS}
STATUSES = ("found", "not_found", "failed")

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_FAMILY_RE = re.compile(MALWARE_FAMILY_PATTERN)
_FILE_TYPE_RE = re.compile(MALWARE_FILE_TYPE_PATTERN)
_TAG_RE = re.compile(MALWARE_TAG_PATTERN)
_DATE_RE = re.compile(MALWARE_FIRST_SEEN_PATTERN)
_FIRST_SEEN_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})(?:[ T]\d{2}:\d{2}:\d{2}(?:\s?UTC)?)?$")
_DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_STATUS_WORD = re.compile(r"^[a-z_]{1,40}$")
_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=UTC)


class ConfigError(ValueError):
    """Load-time problem. Messages never include configured values."""


class BadAnswer(ValueError):
    """One answer refused. The message is fixed text."""


# ---- settings ------------------------------------------------------------------------------

@dataclass(frozen=True)
class BazaarSettings:
    enabled: bool = False
    secret_env: Optional[str] = None
    secret_file: Optional[str] = None
    max_per_run: int = DEFAULTS["max_per_run"]
    max_per_day: int = DEFAULTS["max_per_day"]
    recheck_days: int = DEFAULTS["recheck_days"]
    timeout_seconds: float = DEFAULTS["timeout_seconds"]
    # Whether this process asks MalwareBazaar. Off in a process without egress that only
    # reads the answer file another process writes; it then needs no key.
    lookup: bool = True

    @classmethod
    def from_config(cls, config) -> "BazaarSettings":
        """Read ``[connector.malwarebazaar]``. Missing or disabled: off. Raises ConfigError.
        The destination is fixed in code; there is no setting for it."""
        if config is None or not config.has_section(SECTION):
            return cls()
        sec = config[SECTION]
        try:
            enabled = sec.getboolean("enabled", fallback=False)
        except ValueError:
            raise ConfigError("enabled must be true or false") from None
        unknown = sorted(k for k in sec.keys() if k not in KNOWN_KEYS
                         and k not in config.defaults())
        if unknown:
            raise ConfigError("unknown setting (the destination is fixed and cannot be set)")
        if not enabled:
            return cls()
        try:
            lookup = sec.getboolean("lookup", fallback=True)
        except ValueError:
            raise ConfigError("lookup must be true or false") from None

        def num(name: str):
            default = DEFAULTS[name]
            lo, hi = BOUNDS[name]
            try:
                value = type(default)(sec.get(name, str(default)).strip())
            except ValueError:
                raise ConfigError(f"{name} must be a number") from None
            if not lo <= value <= hi:
                raise ConfigError(f"{name} must be between {lo} and {hi}")
            return value

        try:
            secret_env = parse_env_name(sec, "secret_env")
        except HttpConfigError as exc:
            raise ConfigError(str(exc)) from None
        secret_file = (sec.get("secret_file", "") or "").strip() or None
        if secret_file is not None and (not os.path.isabs(secret_file)
                                        or len(secret_file) > 4096):
            raise ConfigError("secret_file must be an absolute path")
        if secret_env and secret_file:
            raise ConfigError("set secret_env or secret_file, not both")
        if lookup and not (secret_env or secret_file):
            raise ConfigError("lookups need secret_env or secret_file")
        return cls(enabled=True, lookup=lookup, secret_env=secret_env, secret_file=secret_file,
                   max_per_run=num("max_per_run"), max_per_day=num("max_per_day"),
                   recheck_days=num("recheck_days"), timeout_seconds=num("timeout_seconds"))


def cache_path(state_dir) -> Path:
    return Path(state_dir) / CACHE_FILE


# ---- the answer ----------------------------------------------------------------------------

def _optional_text(value: object, pattern: re.Pattern, what: str) -> str:
    if value is None or value == "":
        return ""
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise BadAnswer(f"{what} is not plain text of the expected length")
    return value


def _first_seen(value: object) -> str:
    if value is None or value == "":
        return ""
    if not isinstance(value, str) or len(value) > 40:
        raise BadAnswer("first_seen is not a date")
    m = _FIRST_SEEN_RE.fullmatch(value)
    if m is None:
        raise BadAnswer("first_seen is not a date")
    try:
        datetime.date.fromisoformat(m.group(1))
    except ValueError:
        raise BadAnswer("first_seen is not a date") from None
    return m.group(1)


def _tags(value: object) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > MAX_TAGS_READ:
        raise BadAnswer("tags is not a short list")
    out: list[str] = []
    for tag in value:
        if not isinstance(tag, str):
            raise BadAnswer("a tag is not text")
        # A tag of another shape or length is left out; the answer is still kept.
        if _TAG_RE.fullmatch(tag) and tag not in out and len(out) < MAX_TAGS:
            out.append(tag)
    return out


def parse_answer(body: bytes, sha256: str, secret: str = "") -> dict:
    """``{"status": "found", "family", "first_seen", "file_type", "tags"}`` or
    ``{"status": "not_found"}`` for the answer about ``sha256``. Raises BadAnswer for
    anything else, and for an answer that repeats ``secret`` (the API key) in any value it
    would keep or name, so an echoed key never reaches the answer file or a log."""
    try:
        got = _parse_answer(body, sha256)
    except BadAnswer as exc:
        if secret and secret in str(exc):
            raise BadAnswer("the answer repeats the API key") from None
        raise
    if secret:
        kept = [got.get("family", ""), got.get("first_seen", ""), got.get("file_type", ""),
                *got.get("tags", ())]
        if any(secret in v for v in kept):
            raise BadAnswer("the answer repeats the API key")
    return got


def _parse_answer(body: bytes, sha256: str) -> dict:
    try:
        doc = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise BadAnswer("the answer is not JSON") from None
    if not isinstance(doc, dict):
        raise BadAnswer("the answer is not an object")
    status = doc.get("query_status")
    if status == "hash_not_found":
        return {"status": "not_found"}
    if status != "ok":
        word = status if isinstance(status, str) and _STATUS_WORD.fullmatch(status) \
            else "unexpected"
        raise BadAnswer(f"query_status {word}")
    data = doc.get("data")
    if not isinstance(data, list) or not data or not isinstance(data[0], dict):
        raise BadAnswer("the answer has no data item")
    item = data[0]
    if item.get("sha256_hash") != sha256:
        raise BadAnswer("the answer is about another hash")
    return {"status": "found",
            "family": _optional_text(item.get("signature"), _FAMILY_RE, "signature"),
            "first_seen": _first_seen(item.get("first_seen")),
            "file_type": _optional_text(item.get("file_type"), _FILE_TYPE_RE, "file_type"),
            "tags": _tags(item.get("tags"))}


# ---- the answer file -----------------------------------------------------------------------

def _iso(dt: datetime.datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _time(value: object) -> Optional[datetime.datetime]:
    return _timestamp(value) if isinstance(value, str) and len(value) <= 40 else None


def _is_count(value: object, hi: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= hi


def _entry(raw: object) -> Optional[dict]:
    """One stored entry, checked field by field as an answer is; None when anything is off."""
    if not isinstance(raw, dict):
        return None
    status = raw.get("status")
    checked, due = _time(raw.get("checked_at")), _time(raw.get("due_at"))
    if status not in STATUSES or checked is None or due is None:
        return None
    out: dict = {"status": status, "checked_at": checked, "due_at": due}
    if status == "failed":
        failures = raw.get("failures", 1)
        if not _is_count(failures, 10 ** 6):
            return None
        out["failures"] = failures
    elif status == "found":
        try:
            out.update(family=_optional_text(raw.get("family"), _FAMILY_RE, "family"),
                       first_seen=_optional_text(raw.get("first_seen"), _DATE_RE, "date"),
                       file_type=_optional_text(raw.get("file_type"), _FILE_TYPE_RE, "type"),
                       tags=_tags(raw.get("tags")))
            if out["first_seen"]:
                datetime.date.fromisoformat(out["first_seen"])
        except (BadAnswer, ValueError):
            return None
    return out


def _empty() -> dict:
    return {"day": "", "day_count": 0, "backoff_until": None, "backoff_minutes": 0,
            "entries": {}}


def load_cache(path) -> dict:
    """The answer file checked field by field. A missing, oversized or unreadable file is
    empty; a malformed entry is dropped."""
    out = _empty()
    try:
        body = read_regular(Path(path), MAX_FILE_BYTES)
        if len(body) > MAX_FILE_BYTES:
            raise ValueError("too large")
        doc = json.loads(body.decode("utf-8"))
    except FileNotFoundError:
        return out
    except (OSError, ValueError, UnicodeDecodeError, RecursionError) as exc:
        log.warning("MalwareBazaar answer file unreadable (%s); starting empty",
                    type(exc).__name__)
        return out
    if not isinstance(doc, dict) or doc.get("version") != VERSION:
        return out
    if isinstance(doc.get("day"), str) and _DAY_RE.fullmatch(doc["day"]):
        out["day"] = doc["day"]
        if _is_count(doc.get("day_count"), 10 ** 6):
            out["day_count"] = doc["day_count"]
    out["backoff_until"] = _time(doc.get("backoff_until"))
    if _is_count(doc.get("backoff_minutes"), BACKOFF_MAX_MINUTES):
        out["backoff_minutes"] = doc["backoff_minutes"]
    entries = doc.get("entries")
    if isinstance(entries, dict):
        for sha, raw in list(entries.items())[:MAX_ENTRIES * 2]:
            if isinstance(sha, str) and _SHA256_RE.fullmatch(sha) \
                    and (e := _entry(raw)) is not None:
                out["entries"][sha] = e
    return out


def _entry_doc(e: dict) -> dict:
    doc = {"status": e["status"], "checked_at": _iso(e["checked_at"]),
           "due_at": _iso(e["due_at"])}
    if e["status"] == "failed":
        doc["failures"] = e["failures"]
    elif e["status"] == "found":
        doc.update(family=e["family"], first_seen=e["first_seen"], file_type=e["file_type"],
                   tags=e["tags"])
    return doc


def _cache_bytes(cache: dict, entries: dict) -> bytes:
    until = cache["backoff_until"]
    doc = {"version": VERSION, "day": cache["day"], "day_count": cache["day_count"],
           "backoff_until": _iso(until) if until else None,
           "backoff_minutes": cache["backoff_minutes"],
           "entries": {sha: _entry_doc(e) for sha, e in entries.items()}}
    return (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode()


def save_cache(path, cache: dict) -> int:
    """Written atomically, owner only, at most ``MAX_ENTRIES`` hashes and
    ``MAX_FILE_BYTES``: the oldest checks are dropped first. Returns how many were dropped."""
    entries = cache["entries"]
    newest = sorted(entries, key=lambda s: entries[s]["checked_at"], reverse=True)
    keep = {s: entries[s] for s in newest[:MAX_ENTRIES]}
    body = _cache_bytes(cache, keep)
    while len(body) > MAX_FILE_BYTES and keep:
        for s in sorted(keep, key=lambda s: keep[s]["checked_at"])[:max(1, len(keep) // 10)]:
            del keep[s]
        body = _cache_bytes(cache, keep)
    dropped = len(entries) - len(keep)
    cache["entries"] = keep
    if dropped:
        log.info("MalwareBazaar: %d oldest answers dropped from the answer file", dropped)
    _atomic_write(Path(path), body)
    return dropped


# ---- reading for triage --------------------------------------------------------------------

class BazaarReader:
    """Reads the answer file for triage. Pure read, never raises; parsed again only when
    the file's size, time or inode changes."""

    def __init__(self, path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._signature: Optional[tuple] = None
        self._entries: dict = {}

    def _load(self) -> dict:
        with self._lock:
            try:
                st = os.stat(self.path)
                signature = (st.st_ino, st.st_size, st.st_mtime_ns)
            except OSError:
                self._signature, self._entries = None, {}
                return self._entries
            if signature != self._signature:
                try:
                    entries = load_cache(self.path)["entries"]
                except Exception:  # noqa: BLE001 - display only; a bad file shows nothing
                    entries = {}
                self._signature, self._entries = signature, entries
            return self._entries

    def info(self, sha256: object) -> Optional[dict]:
        """``{"family", "first_seen", "file_type"}`` for a hash MalwareBazaar knows, with
        at least one of them set; None otherwise."""
        try:
            if not isinstance(sha256, str) or not _SHA256_RE.fullmatch(sha256):
                return None
            e = self._load().get(sha256)
            if e is None or e["status"] != "found":
                return None
            out = {k: e[k] for k in ("family", "first_seen", "file_type") if e[k]}
            return out or None
        except Exception:  # noqa: BLE001 - never raises into a caller
            return None

    __call__ = info


def reader_from_config(config, state_dir) -> Optional[BazaarReader]:
    """The reader for triage when ``[connector.malwarebazaar]`` is enabled, else None.
    Never raises."""
    try:
        settings = BazaarSettings.from_config(config)
    except ConfigError as exc:
        log.warning("[%s]: %s; MalwareBazaar details are off", SECTION, exc)
        return None
    except Exception:  # noqa: BLE001 - a bad config never stops triage
        return None
    return BazaarReader(cache_path(state_dir)) if settings.enabled else None


# ---- the lookup ----------------------------------------------------------------------------

def _key(settings: BazaarSettings) -> str:
    value = read_secret(settings.secret_env, settings.secret_file)
    if value is None:
        raise SecretMissing()
    if len(value) > MAX_KEY_LEN or not all(0x21 <= ord(c) <= 0x7E for c in value):
        raise InvalidSecret()
    return value


def _allowed(src: object, networks: list) -> bool:
    from agents.otx import _allowed_source

    try:
        return isinstance(src, str) and _allowed_source(ip_key(src), networks)
    except Exception:  # noqa: BLE001 - an unreadable source is not looked up
        return False


def wanted_hashes(uploads: Iterable[dict], networks: list) -> list[str]:
    """Distinct SHA-256 values of the uploads, newest first, from allowed sources only."""
    out: list[str] = []
    seen: set = set()
    for up in sorted(uploads, key=lambda u: u["stored_at"], reverse=True):
        sha = up.get("sha256")
        if isinstance(sha, str) and _SHA256_RE.fullmatch(sha) and sha not in seen \
                and _allowed(up.get("src"), networks):
            seen.add(sha)
            out.append(sha)
    return out


def _event(state_dir: Path, now: datetime.datetime, summary: dict) -> None:
    from agents.ship import _record_event

    keys = ("status", "due", "looked_up", "found", "not_found", "refused", "stopped",
            "backoff_minutes", "error")
    try:
        _record_event(state_dir, {"timestamp": _iso(now), "event": "bazaar_lookup",
                                  **{k: summary[k] for k in keys if k in summary}})
    except Exception as exc:  # noqa: BLE001 - the event is a record, never a reason to fail
        log.warning("MalwareBazaar lookup event not recorded (%s)", type(exc).__name__)


def run_lookup(settings: BazaarSettings, state_dir, hashes: Iterable[str], *,
               force: bool = False, dry_run: bool = False, transport=None, resolver=None,
               now: Optional[datetime.datetime] = None, base_url: str = BASE_URL) -> dict:
    """Look up the ``hashes`` (newest first) that have no answer or whose answer is due,
    within the caps and back-off, and update the answer file. ``force`` looks up even what
    is not due and ignores the back-off (the caps still hold). ``transport``, ``resolver``
    and ``base_url`` exist for tests only. Never raises for lookup failures. One lookup runs
    at a time per answer file, scheduled or by hand: a second one returns ``busy`` and
    sends nothing, so the caps and the answers of the first hold."""
    if not settings.enabled:
        return {"status": "disabled"}
    if dry_run:
        return _run_lookup(settings, state_dir, hashes, force=force, dry_run=True,
                           transport=transport, resolver=resolver, now=now, base_url=base_url)
    try:
        lock = _lookup_lock(cache_path(Path(state_dir)))
        held = lock.__enter__()
    except OSError as exc:
        return {"status": "error",
                "error": f"cannot open the lookup lock ({type(exc).__name__})"}
    try:
        if not held:
            return {"status": "busy", "looked_up": 0, "found": 0, "not_found": 0,
                    "refused": 0}
        return _run_lookup(settings, state_dir, hashes, force=force, dry_run=False,
                           transport=transport, resolver=resolver, now=now, base_url=base_url)
    finally:
        lock.__exit__(None, None, None)


@contextlib.contextmanager
def _lookup_lock(path: Path):
    """One lookup at a time per answer file; yields False when another holds it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path) + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            yield False
            return
        yield True


def _run_lookup(settings: BazaarSettings, state_dir, hashes: Iterable[str], *,
                force: bool, dry_run: bool, transport, resolver,
                now: Optional[datetime.datetime], base_url: str) -> dict:
    now = now or datetime.datetime.now(UTC)
    state_dir = Path(state_dir)
    path = cache_path(state_dir)
    cache = load_cache(path)
    summary: dict = {"looked_up": 0, "found": 0, "not_found": 0, "refused": 0}

    def finish(status: str, error: Optional[str] = None) -> dict:
        summary["status"] = status
        if error:
            summary["error"] = error
            log.error("MalwareBazaar: %s", error)
        if not dry_run:
            _event(state_dir, now, summary)
        return summary

    until = cache["backoff_until"]
    if not force and until is not None and \
            now < until <= now + datetime.timedelta(minutes=BACKOFF_MAX_MINUTES):
        summary["until"] = _iso(until)
        return finish("backing off")
    today = now.astimezone(UTC).date().isoformat()
    if cache["day"] != today:
        cache["day"], cache["day_count"] = today, 0
    chosen: list[str] = []
    for sha in hashes:
        if isinstance(sha, str) and _SHA256_RE.fullmatch(sha) and sha not in chosen:
            chosen.append(sha)
    longest = datetime.timedelta(days=settings.recheck_days)
    entries = cache["entries"]

    def due(sha: str) -> bool:
        e = entries.get(sha)
        # A due time further off than the longest wait (a clock that jumped back, a bad
        # file) counts as due.
        return force or e is None or now >= e["due_at"] or e["due_at"] - now > longest

    wanted = [sha for sha in chosen if due(sha)]
    summary["due"] = len(wanted)
    room = min(settings.max_per_run, settings.max_per_day - cache["day_count"])
    if wanted and room <= 0:
        return finish("daily cap reached")
    batch = wanted[:max(room, 0)]
    if dry_run:
        summary.update(would_look_up=len(batch), dry_run=True)
        return finish("would look up")
    if not batch:
        return finish("nothing due")
    try:
        key = _key(settings)
    except (SecretMissing, InvalidSecret) as exc:
        why = "missing" if isinstance(exc, SecretMissing) else "not a valid key"
        return finish("error", f"API key {why}; nothing looked up")
    except Exception as exc:  # noqa: BLE001 - the type only; nothing about the key leaves
        return finish("error", f"API key cannot be read ({type(exc).__name__})")

    url = base_url + API_PATH
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json",
               "Content-Type": "application/x-www-form-urlencoded", KEY_HEADER: key}
    transport = transport if transport is not None else UrlTransport()
    stopped: Optional[str] = None
    recheck = datetime.timedelta(days=settings.recheck_days)
    for sha in batch:
        cache["day_count"] += 1
        summary["looked_up"] += 1
        body = urllib.parse.urlencode({"query": "get_info", "hash": sha}).encode()
        try:
            host = urlsplit(base_url).hostname or ""
            address = pin_address(host, 443) if resolver is None else \
                pin_address(host, 443, resolver=resolver)
            status, answer = transport.request("POST", url, headers, body,
                                               settings.timeout_seconds, address,
                                               max_bytes=MAX_BODY)
            status = int(status)
        except ResponseTooLarge:
            stopped = f"the answer is larger than {MAX_BODY} bytes"
            break
        except DeadlineExceeded:
            stopped = f"the request took longer than {settings.timeout_seconds:g} seconds"
            break
        except Exception as exc:  # noqa: BLE001 - the type only: a message can carry a header
            stopped = f"request failed ({type(exc).__name__})"
            break
        if 300 <= status < 400:
            stopped = f"redirect refused (HTTP {status})"
            break
        if status != 200:
            stopped = f"HTTP {status}"
            break
        try:
            got = parse_answer(answer or b"", sha, key)
        except BadAnswer as exc:
            old = entries.get(sha)
            failures = (old.get("failures", 0) if old and old["status"] == "failed" else 0) + 1
            wait = min(recheck, datetime.timedelta(
                minutes=RETRY_FIRST_MINUTES * 2 ** min(failures - 1, 20)))
            entries[sha] = {"status": "failed", "checked_at": now, "due_at": now + wait,
                            "failures": failures}
            summary["refused"] += 1
            log.warning("MalwareBazaar answer refused: %s", str(exc)[:80])
            continue
        entries[sha] = {**got, "checked_at": now, "due_at": now + recheck}
        summary[got["status"]] += 1
    if stopped is not None:
        minutes = min(BACKOFF_MAX_MINUTES,
                      max(BACKOFF_FIRST_MINUTES, cache["backoff_minutes"] * 2))
        cache["backoff_minutes"] = minutes
        cache["backoff_until"] = now + datetime.timedelta(minutes=minutes)
        summary.update(stopped=stopped, backoff_minutes=minutes)
        log.warning("MalwareBazaar lookups stopped: %s; next try in %d minutes", stopped,
                    minutes)
    else:
        cache["backoff_minutes"], cache["backoff_until"] = 0, None
    try:
        save_cache(path, cache)
    except OSError as exc:
        return finish("error", f"cannot write the answer file ({type(exc).__name__})")
    return finish("stopped" if stopped else "done")


def run(settings: BazaarSettings, state_dir, uploads_dir, cap: int, networks: list, *,
        only: Optional[str] = None, force: bool = False, dry_run: bool = False,
        transport=None, resolver=None, now: Optional[datetime.datetime] = None) -> dict:
    """The scheduled run and ``bazaar lookup``: the captured uploads' hashes (or ``only``),
    looked up within the caps. Never raises for lookup failures."""
    if not settings.enabled:
        return {"status": "disabled"}
    if not settings.lookup:
        return {"status": "lookup off"}
    if only is not None:
        if not isinstance(only, str) or not _SHA256_RE.fullmatch(only.lower()):
            return {"status": "error", "error": "the hash must be 64 hexadecimal characters"}
        hashes = [only.lower()]
    else:
        from agents.otx import read_uploads

        uploads = read_uploads(uploads_dir, cap, _EPOCH) if uploads_dir and cap > 0 else []
        hashes = wanted_hashes(uploads, networks)
    return run_lookup(settings, state_dir, hashes, force=force, dry_run=dry_run,
                      transport=transport, resolver=resolver, now=now)


# ---- status and the command ----------------------------------------------------------------

def status(settings: BazaarSettings, state_dir,
           now: Optional[datetime.datetime] = None) -> dict:
    """Counts by answer, the day's lookups, the back-off and the families seen."""
    now = now or datetime.datetime.now(UTC)
    cache = load_cache(cache_path(state_dir))
    entries = cache["entries"].values()
    families: dict[str, int] = {}
    for e in entries:
        if e["status"] == "found" and e["family"]:
            families[e["family"]] = families.get(e["family"], 0) + 1
    today = now.astimezone(UTC).date().isoformat()
    until = cache["backoff_until"]
    return {"enabled": settings.enabled, "lookup": settings.lookup,
            "answers": {s: sum(1 for e in entries if e["status"] == s) for s in STATUSES},
            "due": sum(1 for e in entries if e["due_at"] <= now),
            "today": cache["day_count"] if cache["day"] == today else 0,
            "max_per_day": settings.max_per_day,
            "backoff_until": _iso(until) if until and until > now else None,
            "families": dict(sorted(families.items(), key=lambda kv: (-kv[1], kv[0]))[:20])}


def _status_text(report: dict) -> str:
    a = report["answers"]
    lines = [f"malwarebazaar: {'on' if report['enabled'] else 'off'} "
             f"([{SECTION}] enabled)"
             + ("; lookups are off in this process (lookup)"
                if report["enabled"] and report.get("lookup") is False else ""),
             f"answers: {a['found']} found, {a['not_found']} not found, {a['failed']} failed "
             f"({report['due']} due); today {report['today']} of {report['max_per_day']}"]
    if report["backoff_until"]:
        lines.append(f"backing off until {report['backoff_until']}")
    lines += [f"  {name}: {count}" for name, count in report["families"].items()]
    return "\n".join(lines)


def _lookup_text(report: dict) -> str:
    parts = [f"malwarebazaar lookup: {report.get('status')}"]
    if "looked_up" in report:
        parts.append(f"  {report['looked_up']} looked up: {report['found']} found, "
                     f"{report['not_found']} not found, {report['refused']} refused")
    if report.get("stopped"):
        parts.append(f"  stopped: {report['stopped']}")
    if report.get("error"):
        parts.append(f"error: {report['error']}")
    return "\n".join(parts)


def command(settings: BazaarSettings, action: Optional[str], item: Optional[str], state_dir,
            uploads_dir, cap: int, networks: list, *, force: bool = False,
            dry_run: bool = False, transport=None, resolver=None,
            now: Optional[datetime.datetime] = None) -> dict:
    """``bazaar lookup [--force] [<sha256>]`` and ``bazaar status``. The result carries
    ``text`` for the terminal and ``error`` on failure."""
    if action == "lookup":
        if not settings.enabled:
            out = {"status": "disabled",
                   "error": f"[{SECTION}] enabled is off; nothing looked up"}
        elif not settings.lookup:
            out = {"status": "lookup off",
                   "error": f"[{SECTION}] lookup is off in this process; nothing looked up"}
        else:
            out = run(settings, state_dir, uploads_dir, cap, networks, only=item, force=force,
                      dry_run=dry_run, transport=transport, resolver=resolver, now=now)
        return {"text": _lookup_text(out), **out}
    if action == "status":
        if item:
            return {"error": "bazaar status takes no hash"}
        out = status(settings, state_dir, now)
        return {"text": _status_text(out), **out}
    return {"error": "bazaar takes lookup or status"}
