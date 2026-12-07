"""Ask AlienVault OTX which pulses name a source address or the hash of one of its uploads.

Off by default. Part of ``[connector.otx]`` (``lookup``), shown in the actor assessment
(``agents.actor``) only: nothing that judges, queues, blocks, tunes or exports reads it.

Which items: the OTX candidates file (``agents.otx``), which run-all writes from the triage
records. That is the submission's own selection: the IPv4 address of a proven source that
did something past probing by facts the code counted (an accepted login, a planted
credential used, an active signal; never the model's stage), and with ``lookup_hashes`` the
SHA-256 of each upload of such a source that the quarantine kept whole. The submission's
exclusions apply through the same code (``respond.source_refusal``: ``[respond]
never_act_on``, non-global addresses, the sensor's own address), when the candidates are
written and again when they are read here; a known source (``[known_sources]``) is left out
when the candidates are written and checked again before each request. Each hash carries
the source keys that uploaded it (``sources``); a hash none of whose sources may be looked
up (excluded, or a known source or a /64 that overlaps one) is not asked about, also
checked before each request.

Process roles (``lookup``): ``false`` is off; ``read`` reads the stored answers only (a
process without egress, such as the agents container, which needs no key); ``true`` also
asks OTX, in the exchange stage of ``ship`` and ``run-all``, after the submission.

The request: ``GET https://otx.alienvault.com/api/v1/indicators/IPv4/<address>/general`` or
``.../indicators/file/<sha256>/general``, the host and path fixed in code and built from a
checked address or 64 hex digits, the key in the ``X-OTX-API-KEY`` header, HTTPS to a pinned
public address of the host (or one from ``addresses_file``), no redirects followed, no proxy,
a 15 s deadline and a 1 MiB answer cap. Nothing else is sent. At most
``lookup_max_per_run`` requests per run and ``lookup_max_per_day`` per UTC day: a run's
whole batch is counted in the answer file before its first request (nothing is sent when
that write fails) and the unused part is given back afterwards. An answer file that exists
and cannot be read sends nothing until it is fixed or removed. A 429, a 5xx, a redirect, a refused key (401 or 403), a timeout or a
network failure ends the run's lookups and backs off (15 minutes, doubling up to a day);
nothing is stored for that item.

The answer is untrusted and its shape is not documented: only ``pulse_info.count`` and
``pulse_info.pulses`` are read, and from each pulse (the first ``MAX_PULSES_READ``) only
``id`` (24 letters or digits, or the pulse is skipped), ``name``, ``author_name`` (or
``author.username``), ``adversary``, ``tags``, ``malware_families`` (names, or objects with
``display_name``), ``attack_ids`` (ids, or objects with ``id``; ATT&CK technique ids only),
``TLP`` and ``created``. A field that is absent or of another type is skipped. Every string
is cleaned of control characters and clipped, lists are capped, and the ``MAX_PULSES``
newest pulses are kept, plus the newest pulse with an adversary from each author in
``lookup_authors`` (at most ``MAX_PULSES_STORED``), newest first. ``author_exact`` records
whether OTX sent the author as a plain user name, whole and unchanged; only such an author
is compared with ``lookup_authors``. A non-JSON or oversized answer, or one that holds the
key in its bytes or in any decoded string, is not kept; that item waits before it is tried again (an hour, doubling up to the
TTL) and the run goes on.

The answer file (``<state-dir>/otx_lookup.json``, or ``lookup_file`` when two processes with
different state directories share it; 0600, written atomically, at most ``MAX_ENTRIES``
items and ``MAX_FILE_BYTES``, the oldest checks dropped first)::

    {"version": 1, "day": "2026-12-05", "day_count": 3, "last_run": "...Z",
     "backoff_until": null, "backoff_minutes": 0,
     "entries": {"IPv4|198.51.100.7": {"status": "found", "checked_at": "...Z",
                                       "due_at": "...Z", "count": 2, "pulses": [
                    {"id": "<24>", "name": "Example pulse", "author": "ExampleAuthor",
                     "author_exact": true, "adversary": "", "tags": ["ssh"], "malware_families": [],
                     "attack_ids": ["T1110"], "tlp": "white",
                     "created": "2026-11-30T08:15:00Z"}]},
                 "FileHash-SHA256|<64 hex>": {"status": "none", ...},
                 "IPv4|198.51.100.9": {"status": "failed", ..., "failures": 1}}}

A ``none`` answer (no pulse) is kept and reused until ``lookup_ttl_days`` pass, as a found
one is. The key is read only when a request is about to be sent and never reaches the
answer file, a log, an error, an event or any output.
"""

from __future__ import annotations

import datetime
import ipaddress
import json
import logging
import os
import re
import socket
import threading
from pathlib import Path
from typing import Iterable, Optional
from urllib.parse import urlsplit

from agents.bazaar import _lookup_lock
from agents.connectors.base import pin_address
from agents.connectors.http import (
    DeadlineExceeded,
    InvalidSecret,
    ResponseTooLarge,
    SecretMissing,
    UrlTransport,
)
from agents.internetdb import lookup_address
from agents.internetdb_delivered import InvalidDocument, _atomic_write, _read_capped, _timestamp
from agents.localfile import read_regular
from agents.otx import (
    BASE_URL,
    IPV4,
    KEY_HEADER,
    LOOKUP_AUTHORS_MAX,
    MAX_CANDIDATES_BYTES,
    SECTION,
    SHA256,
    TIMEOUT,
    _AUTHOR_RE,
    ConfigError,
    OtxSettings,
    _allowed_source,
    _key,
    parse_candidates,
)
from agents.triage import clean_list, clean_text

log = logging.getLogger("agents.otxlookup")
UTC = datetime.timezone.utc

USER_AGENT = "winnie-otx-lookup/1"
PATHS = {IPV4: "/api/v1/indicators/IPv4/{}/general",
         SHA256: "/api/v1/indicators/file/{}/general"}
MAX_BODY = 1024 * 1024
ANSWER_FILE = "otx_lookup.json"
VERSION = 1
MAX_ENTRIES = 2000
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_PULSES = 5                    # pulses kept per item
MAX_PULSES_READ = 500             # pulse objects looked at per answer
MAX_PULSES_STORED = MAX_PULSES + LOOKUP_AUTHORS_MAX   # with one per trusted author
MAX_NODES = MAX_BODY              # values walked for the key check (a capped answer has fewer)
MAX_COUNT = 10 ** 6
NAME_MAX = 120
AUTHOR_MAX = 64
ADVERSARY_MAX = 64
TAGS_MAX, TAG_MAX = 5, 32
FAMILIES_MAX, FAMILY_MAX = 5, 64
ATTACK_MAX = 10
TLPS = ("white", "clear", "green", "amber", "red")
STATUSES = ("found", "none", "failed")
BACKOFF_FIRST_MINUTES = 15
BACKOFF_MAX_MINUTES = 24 * 60
RETRY_FIRST_MINUTES = 60

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_PULSE_ID_RE = re.compile(r"^[0-9A-Za-z]{24}$")
_ATTACK_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
_DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
# The fields --test reports as present: the ones this module reads.
PULSE_FIELDS = ("id", "name", "author_name", "author.username", "adversary", "tags",
                "malware_families", "attack_ids", "TLP", "created")


class BadAnswer(ValueError):
    """One answer refused. The message is fixed text."""


def answer_path(state_dir, settings: Optional[OtxSettings] = None) -> Path:
    """``lookup_file`` when it is set (a file two processes with different state
    directories both reach), else ``otx_lookup.json`` in ``state_dir``."""
    if settings is not None and settings.lookup_file:
        return Path(settings.lookup_file)
    return Path(state_dir) / ANSWER_FILE


def item_key(kind: str, value: str) -> str:
    return f"{kind}|{value}"


def valid_item(kind: object, value: object) -> bool:
    """An IPv4 global address written as the address itself, or 64 lower-case hex digits."""
    if not isinstance(value, str):
        return False
    if kind == IPV4:
        return lookup_address(value) == value and ":" not in value
    return kind == SHA256 and bool(_SHA256_RE.fullmatch(value))


def _valid_key(key: object) -> bool:
    if not isinstance(key, str) or "|" not in key or len(key) > 100:
        return False
    kind, value = key.split("|", 1)
    return valid_item(kind, value)


# ---- the answer ----------------------------------------------------------------------------

def _iso(dt: datetime.datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _is_count(value: object, hi: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= hi


def _names(value: object, field: str, count: int, cap: int) -> list[str]:
    """Strings, or objects holding a string under ``field``; at most ``count``."""
    if not isinstance(value, list):
        return []
    raw = [v.get(field) if isinstance(v, dict) else v for v in value[:count * 4]]
    return clean_list(raw, count, cap)


def _attack_ids(value: object) -> list[str]:
    out: list[str] = []
    if not isinstance(value, list):
        return out
    for v in value[:ATTACK_MAX * 4]:
        tid = v.get("id") if isinstance(v, dict) else v
        if isinstance(tid, str) and _ATTACK_RE.fullmatch(tid) and tid not in out:
            out.append(tid)
        if len(out) >= ATTACK_MAX:
            break
    return out


def _author(p: dict) -> tuple[str, bool]:
    """``(shown, exact)``: the author as display text, and whether OTX sent it as a plain
    name (``_AUTHOR_RE``, whole and unchanged) that may be compared with
    ``lookup_authors``. Two different names in ``author_name`` and ``author.username``
    are never exact."""
    name = p.get("author_name")
    author = p.get("author")
    user = author.get("username") if isinstance(author, dict) else None
    shown = name if isinstance(name, str) else user
    exact = isinstance(shown, str) and bool(_AUTHOR_RE.fullmatch(shown)) \
        and not (isinstance(name, str) and isinstance(user, str) and name != user)
    return clean_text(shown, AUTHOR_MAX), exact


def _pulse(p: object) -> Optional[dict]:
    """One pulse as kept, or None when it has no usable id."""
    if not isinstance(p, dict):
        return None
    pid = p.get("id")
    if not isinstance(pid, str) or not _PULSE_ID_RE.fullmatch(pid):
        return None
    tlp = p.get("TLP", p.get("tlp"))
    tlp = tlp.strip().lower() if isinstance(tlp, str) and len(tlp) <= 16 else ""
    created = _timestamp(p.get("created"))
    author, exact = _author(p)
    return {"id": pid, "name": clean_text(p.get("name"), NAME_MAX), "author": author,
            "author_exact": exact,
            "adversary": clean_text(p.get("adversary"), ADVERSARY_MAX),
            "tags": clean_list(p.get("tags"), TAGS_MAX, TAG_MAX),
            "malware_families": _names(p.get("malware_families"), "display_name",
                                       FAMILIES_MAX, FAMILY_MAX),
            "attack_ids": _attack_ids(p.get("attack_ids")),
            "tlp": tlp if tlp in TLPS else "",
            "created": _iso(created) if created is not None else ""}


def _strings(pulse: dict) -> list[str]:
    return [pulse["id"], pulse["name"], pulse["author"], pulse["adversary"], pulse["tlp"],
            pulse["created"], *pulse["tags"], *pulse["malware_families"],
            *pulse["attack_ids"]]


def _repeats(doc: object, secret: str) -> bool:
    """Whether any decoded string (a key or a value) holds ``secret``. The walk is bounded:
    a document with more than ``MAX_NODES`` values counts as repeating it."""
    stack, seen = [doc], 0
    while stack:
        node = stack.pop()
        seen += 1
        if seen > MAX_NODES:
            return True
        if isinstance(node, str):
            if secret in node:
                return True
        elif isinstance(node, dict):
            stack.extend(node.keys())
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return False


def _kept(pulses: list[dict], authors: Iterable[str]) -> list[dict]:
    """The newest ``MAX_PULSES``, plus, ahead of that cut, the newest pulse with an
    adversary from each exact author in ``authors``: at most ``MAX_PULSES`` +
    ``LOOKUP_AUTHORS_MAX``, newest first."""
    trusted = frozenset(authors)
    picked: list[dict] = []
    named: set = set()
    for p in pulses:
        if p["author_exact"] and p["author"] in trusted and p["adversary"] \
                and p["author"] not in named:
            named.add(p["author"])
            picked.append(p)
    rest = [p for p in pulses if all(p is not q for q in picked)][:MAX_PULSES]
    return sorted(picked + rest, key=lambda p: p["created"], reverse=True)


def parse_answer(body: bytes, secret: str = "", authors: Iterable[str] = ()) -> dict:
    """``{"status": "found" | "none", "count", "pulses"}``. Raises BadAnswer for an answer
    that is not a JSON object, and for one that holds ``secret`` (the API key) in its bytes
    or in any decoded string. ``authors`` (``lookup_authors``) decides which pulses are
    kept ahead of the newest-``MAX_PULSES`` cut. Anything else of an unexpected shape is
    skipped, never an error."""
    try:
        doc = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise BadAnswer("the answer is not JSON") from None
    # Anywhere in the answer, raw or decoded (``\\u`` escapes), before anything is clipped,
    # so a clipped field never keeps a part of the key.
    if secret and (secret.encode() in body or _repeats(doc, secret)):
        raise BadAnswer("the answer repeats the API key")
    if not isinstance(doc, dict):
        raise BadAnswer("the answer is not an object")
    info = doc.get("pulse_info")
    info = info if isinstance(info, dict) else {}
    raw = info.get("pulses")
    raw = raw if isinstance(raw, list) else []
    pulses = [p for p in (_pulse(x) for x in raw[:MAX_PULSES_READ]) if p is not None]
    # Newest first; a pulse without a creation time last.
    pulses.sort(key=lambda p: p["created"], reverse=True)
    count = info.get("count")
    # Without a count, the pulses that were read and kept: entries of another shape are
    # not counted.
    count = max(count if _is_count(count, MAX_COUNT) else 0, len(pulses))
    pulses = _kept(pulses, authors)
    if secret and any(secret in s for p in pulses for s in _strings(p)):
        raise BadAnswer("the answer repeats the API key")
    return {"status": "found" if count else "none", "count": count, "pulses": pulses}


def fields_found(body: bytes) -> dict:
    """For ``--test``: which of the fields read were present with the expected type, and
    how many pulses the answer listed. Names and counts only, never a value."""
    try:
        doc = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return {"json": False}
    if not isinstance(doc, dict):
        return {"json": True, "object": False}
    info = doc.get("pulse_info")
    out: dict = {"json": True, "object": True, "pulse_info": isinstance(info, dict)}
    info = info if isinstance(info, dict) else {}
    out["pulse_info.count"] = _is_count(info.get("count"), MAX_COUNT)
    raw = info.get("pulses")
    out["pulse_info.pulses"] = isinstance(raw, list)
    raw = [p for p in raw[:MAX_PULSES_READ] if isinstance(p, dict)] \
        if isinstance(raw, list) else []
    out["pulses_listed"] = len(raw)
    checks = {"id": lambda p: isinstance(p.get("id"), str)
              and bool(_PULSE_ID_RE.fullmatch(p["id"])),
              "name": lambda p: isinstance(p.get("name"), str),
              "author_name": lambda p: isinstance(p.get("author_name"), str),
              "author.username": lambda p: isinstance(p.get("author"), dict)
              and isinstance(p["author"].get("username"), str),
              "adversary": lambda p: isinstance(p.get("adversary"), str),
              "tags": lambda p: isinstance(p.get("tags"), list),
              "malware_families": lambda p: isinstance(p.get("malware_families"), list),
              "attack_ids": lambda p: isinstance(p.get("attack_ids"), list),
              "TLP": lambda p: isinstance(p.get("TLP", p.get("tlp")), str),
              "created": lambda p: _timestamp(p.get("created")) is not None}
    out["fields"] = {name: sum(1 for p in raw if checks[name](p)) for name in PULSE_FIELDS}
    return out


# ---- the answer file -----------------------------------------------------------------------

def _time(value: object) -> Optional[datetime.datetime]:
    return _timestamp(value) if isinstance(value, str) and len(value) <= 40 else None


def _stored_pulse(raw: object) -> Optional[dict]:
    """A stored pulse checked again as an answer's pulse is; None when anything is off. Its
    author is exact only when it was stored as exact (a pulse stored without the marker
    never is) and still is."""
    if not isinstance(raw, dict):
        return None
    p = _pulse({"id": raw.get("id"), "name": raw.get("name"),
                "author_name": raw.get("author"), "adversary": raw.get("adversary"),
                "tags": raw.get("tags"), "malware_families": raw.get("malware_families"),
                "attack_ids": raw.get("attack_ids"), "TLP": raw.get("tlp"),
                "created": raw.get("created") or None})
    if p is not None:
        p["author_exact"] = p["author_exact"] and raw.get("author_exact") is True
    return p


def _entry(raw: object) -> Optional[dict]:
    if not isinstance(raw, dict):
        return None
    status = raw.get("status")
    checked, due = _time(raw.get("checked_at")), _time(raw.get("due_at"))
    if status not in STATUSES or checked is None or due is None:
        return None
    out: dict = {"status": status, "checked_at": checked, "due_at": due}
    if status == "failed":
        failures = raw.get("failures", 1)
        if not _is_count(failures, MAX_COUNT):
            return None
        out["failures"] = failures
        return out
    count, pulses = raw.get("count", 0), raw.get("pulses", [])
    if not _is_count(count, MAX_COUNT) or not isinstance(pulses, list) \
            or len(pulses) > MAX_PULSES_STORED:
        return None
    kept = [p for p in (_stored_pulse(x) for x in pulses) if p is not None]
    if len(kept) != len(pulses) or (status == "none" and (count or kept)):
        return None
    out.update(count=max(count, len(kept)), pulses=kept)
    return out


def _empty() -> dict:
    return {"day": "", "day_count": 0, "last_run": None, "backoff_until": None,
            "backoff_minutes": 0, "entries": {}}


class AnswerFileError(Exception):
    """The answer file exists and cannot be read or parsed. The message names the file and
    the error type, never a value."""


def load_answers(path, strict: bool = False) -> dict:
    """The answer file checked field by field; a malformed entry is dropped. A missing file
    is empty. A file that exists and cannot be read, is oversized or is not a version 1
    answer file raises AnswerFileError with ``strict`` (the lookup and ``otx status``, so
    a bad file never reads as a fresh day with no back-off) and is empty otherwise."""
    out = _empty()

    def bad(why: str) -> dict:
        if strict:
            raise AnswerFileError(f"the answer file {Path(path)} cannot be read ({why})")
        log.warning("OTX lookup answer file unreadable (%s); nothing shown from it", why)
        return out

    try:
        body = read_regular(Path(path), MAX_FILE_BYTES)
        if len(body) > MAX_FILE_BYTES:
            return bad("too large")
        doc = json.loads(body.decode("utf-8"))
    except FileNotFoundError:
        return out
    except (OSError, ValueError, UnicodeDecodeError, RecursionError) as exc:
        return bad(type(exc).__name__)
    if not isinstance(doc, dict) or doc.get("version") != VERSION \
            or isinstance(doc.get("version"), bool):
        return bad("not a version 1 answer file")
    # For a lookup, a damaged day's count or back-off must not read as a fresh day.
    day = doc.get("day", "")
    if strict and not (
            (day == "" or (isinstance(day, str) and _DAY_RE.fullmatch(day)
                           and _is_count(doc.get("day_count"), MAX_COUNT)))
            and _is_count(doc.get("backoff_minutes", 0), BACKOFF_MAX_MINUTES)
            and (doc.get("backoff_until") is None or _time(doc["backoff_until"]) is not None)):
        return bad("the day's count or the back-off is damaged")
    if isinstance(doc.get("day"), str) and _DAY_RE.fullmatch(doc["day"]):
        out["day"] = doc["day"]
        if _is_count(doc.get("day_count"), MAX_COUNT):
            out["day_count"] = doc["day_count"]
    out["last_run"] = _time(doc.get("last_run"))
    out["backoff_until"] = _time(doc.get("backoff_until"))
    if _is_count(doc.get("backoff_minutes"), BACKOFF_MAX_MINUTES):
        out["backoff_minutes"] = doc["backoff_minutes"]
    entries = doc.get("entries")
    if isinstance(entries, dict):
        for key, raw in list(entries.items())[:MAX_ENTRIES * 2]:
            if _valid_key(key) and (e := _entry(raw)) is not None:
                out["entries"][key] = e
    return out


def _entry_doc(e: dict) -> dict:
    doc = {"status": e["status"], "checked_at": _iso(e["checked_at"]),
           "due_at": _iso(e["due_at"])}
    if e["status"] == "failed":
        doc["failures"] = e["failures"]
    else:
        doc.update(count=e["count"], pulses=e["pulses"])
    return doc


def _answers_bytes(state: dict, entries: dict) -> bytes:
    until, last = state["backoff_until"], state["last_run"]
    doc = {"version": VERSION, "day": state["day"], "day_count": state["day_count"],
           "last_run": _iso(last) if last else None,
           "backoff_until": _iso(until) if until else None,
           "backoff_minutes": state["backoff_minutes"],
           "entries": {k: _entry_doc(e) for k, e in entries.items()}}
    return (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode()


def save_answers(path, state: dict) -> int:
    """Written atomically, owner only, at most ``MAX_ENTRIES`` items and ``MAX_FILE_BYTES``:
    the oldest checks are dropped first. Returns how many were dropped."""
    entries = state["entries"]
    newest = sorted(entries, key=lambda k: entries[k]["checked_at"], reverse=True)
    keep = {k: entries[k] for k in newest[:MAX_ENTRIES]}
    body = _answers_bytes(state, keep)
    while len(body) > MAX_FILE_BYTES and keep:
        for k in sorted(keep, key=lambda k: keep[k]["checked_at"])[:max(1, len(keep) // 10)]:
            del keep[k]
        body = _answers_bytes(state, keep)
    dropped = len(entries) - len(keep)
    state["entries"] = keep
    if dropped:
        log.info("OTX lookup: %d oldest answers dropped from the answer file", dropped)
    _atomic_write(Path(path), body)
    return dropped


# ---- reading for the actor stage -----------------------------------------------------------

class OtxReader:
    """Reads the answer file for the actor stage. Pure read, never raises, no network;
    parsed again only when the file's size, time or inode changes. ``authors`` are the
    pulse authors whose ``adversary`` may name a group (``lookup_authors``)."""

    def __init__(self, path, authors: Iterable[str] = ()) -> None:
        self.path = Path(path)
        self.authors = frozenset(authors)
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
                    entries = load_answers(self.path)["entries"]
                except Exception:  # noqa: BLE001 - display only; a bad file shows nothing
                    entries = {}
                self._signature, self._entries = signature, entries
            return self._entries

    def _get(self, kind: str, value: object) -> Optional[dict]:
        try:
            if not valid_item(kind, value):
                return None
            e = self._load().get(item_key(kind, value))
            if e is None or e["status"] != "found":
                return None
            return {"count": e["count"], "pulses": [dict(p) for p in e["pulses"]]}
        except Exception:  # noqa: BLE001 - never raises into a caller
            return None

    def address(self, address: object) -> Optional[dict]:
        """``{"count", "pulses"}`` for an IPv4 address OTX pulses name; None otherwise."""
        return self._get(IPV4, address)

    def file(self, sha256: object) -> Optional[dict]:
        """``{"count", "pulses"}`` for a SHA-256 OTX pulses name; None otherwise."""
        return self._get(SHA256, sha256)


def reader_from_config(config, state_dir) -> Optional[OtxReader]:
    """The reader for the actor stage when the lookup is ``read`` or on, else None. Never
    raises."""
    try:
        settings = OtxSettings.from_config(config)
    except ConfigError as exc:
        log.warning("[%s]: %s; OTX pulse rows are off", SECTION, exc)
        return None
    except Exception:  # noqa: BLE001 - a bad config never stops the actor stage
        return None
    if not settings.enabled or settings.lookup == "off":
        return None
    return OtxReader(answer_path(state_dir, settings), settings.lookup_authors)


# ---- the wanted items ----------------------------------------------------------------------

def hash_sources(candidates: Iterable[dict]) -> dict:
    """``{sha256: [source key, ...]}`` from the candidates file: the sources that uploaded
    each hash. A hash listed without sources maps to an empty list."""
    out: dict = {}
    for c in candidates:
        if c.get("type") == SHA256 and isinstance(c.get("indicator"), str):
            srcs = c.get("sources")
            out[c["indicator"]] = list(srcs) if isinstance(srcs, list) else []
    return out


def wanted_items(candidates: Iterable[dict], networks: list, known=None,
                 hashes: bool = True) -> list[tuple[str, str]]:
    """``(kind, value)`` for each candidate, in the candidates' order: addresses allowed by
    the submission's exclusions and not a known source, and with ``hashes`` the hashes
    with at least one such source."""
    candidates = list(candidates)
    sources = hash_sources(candidates)
    out: list[tuple[str, str]] = []
    for c in candidates:
        kind, value = c.get("type"), c.get("indicator")
        if not valid_item(kind, value) or (kind, value) in out:
            continue
        if kind == SHA256 and not hashes:
            continue
        if _refusal(kind, value, networks, known, sources) is None:
            out.append((kind, value))
    return out


def _source_refused(key: object, networks: list, known) -> bool:
    """A source key (an address or an IPv6 /64) the submission never sends, or one that
    is or overlaps a known source."""
    if not isinstance(key, str) or not _allowed_source(key, networks):
        return True
    if known is None:
        return False
    overlapping = getattr(known, "entry_overlapping", None)
    return overlapping(key) is not None if overlapping else bool(known.holds(key))


def _refusal(kind: str, value: str, networks: list, known,
             sources: Optional[dict] = None) -> Optional[str]:
    """Why ``value`` is not looked up, or None. ``sources`` (``hash_sources``) ties each
    hash to the sources that uploaded it: a hash none of whose sources may be named is
    refused. Without ``sources`` (``--test``, an operator's own choice) a hash is not tied
    to a source."""
    if not valid_item(kind, value):
        return "not an IPv4 global address or a SHA-256"
    if kind == IPV4 and not _allowed_source(value, networks):
        return "an address the submission never sends (never_act_on, non-global or own)"
    if kind == IPV4 and known is not None and known.holds(value):
        return "a known source"
    if kind == SHA256 and sources is not None and all(
            _source_refused(s, networks, known) for s in sources.get(value, [])):
        return "a hash with no uploading source that may be looked up (known or excluded)"
    return None


# ---- the lookup ----------------------------------------------------------------------------

def _event(state_dir: Path, now: datetime.datetime, summary: dict) -> None:
    from agents.ship import _record_event

    keys = ("status", "due", "looked_up", "found", "none", "refused", "stopped",
            "backoff_minutes", "error")
    try:
        _record_event(state_dir, {"timestamp": _iso(now), "event": "otx_lookup",
                                  **{k: summary[k] for k in keys if k in summary}})
    except Exception as exc:  # noqa: BLE001 - the event is a record, never a reason to fail
        log.warning("OTX lookup event not recorded (%s)", type(exc).__name__)


def _resolver(settings: OtxSettings, resolver):
    """The resolver for the request: the pinned addresses when ``addresses_file`` is set
    (an empty list when none is pinned yet), else ``resolver``."""
    if not settings.addresses_file:
        return resolver
    from agents.internetdb_lookup_exchange import pinned_resolver, read_pinned

    try:
        pinned = read_pinned(settings.addresses_file)
    except (OSError, InvalidDocument):
        pinned = []
    return pinned_resolver(pinned, resolver or socket.getaddrinfo) if pinned else []


def _ask(kind: str, value: str, key: str, transport, resolver, base_url: str) -> tuple:
    """One request: ``(status, body)``, or raises."""
    url = base_url + PATHS[kind].format(value)
    host = urlsplit(base_url).hostname or ""
    address = pin_address(host, 443) if resolver is None else \
        pin_address(host, 443, resolver=resolver)
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json", KEY_HEADER: key}
    status, body = transport.request("GET", url, headers, None, TIMEOUT, address,
                                     max_bytes=MAX_BODY)
    return int(status), body


def _stop_reason(status: int) -> Optional[str]:
    if 300 <= status < 400:
        return f"redirect refused (HTTP {status})"
    if status in (401, 403):
        return f"the key was refused (HTTP {status})"
    if status == 429 or status >= 500:
        return f"HTTP {status}"
    return None


def _back_off(state: dict, now: datetime.datetime) -> int:
    """Start or double the back-off in ``state``; returns its minutes."""
    minutes = min(BACKOFF_MAX_MINUTES, max(BACKOFF_FIRST_MINUTES, state["backoff_minutes"] * 2))
    state["backoff_minutes"] = minutes
    state["backoff_until"] = now + datetime.timedelta(minutes=minutes)
    return minutes


def _backing_off(state: dict, now: datetime.datetime) -> Optional[datetime.datetime]:
    """The end of the back-off when one holds now. One further off than the longest
    back-off (a clock that jumped back, a bad file) does not hold."""
    until = state["backoff_until"]
    if until is not None and now < until <= now + datetime.timedelta(
            minutes=BACKOFF_MAX_MINUTES):
        return until
    return None


def run_lookup(settings: OtxSettings, state_dir, items: Iterable[tuple[str, str]], *,
               networks: list = (), known=None, sources: Optional[dict] = None,
               force: bool = False, dry_run: bool = False, transport=None, resolver=None,
               now: Optional[datetime.datetime] = None, base_url: str = BASE_URL) -> dict:
    """Look up the ``items`` (``(kind, value)``, most important first) that have no answer
    or whose answer is due, within the caps and back-off, and update the answer file.
    ``sources`` (``hash_sources``) ties each hash to its uploading sources; each item is
    checked against the exclusions and the known sources again just before its request.
    ``force`` looks up even what is not due and ignores the back-off (the caps still hold).

    The batch is counted in the day's lookups and written to the answer file before the
    first request; when that write fails nothing is sent. After the batch the unused part
    of that count is given back and the answers and back-off are written. An answer file
    that exists and cannot be read sends nothing (status ``error``).

    ``transport``, ``resolver`` and ``base_url`` exist for tests only. Never raises for
    lookup failures. One lookup runs at a time per answer file: a second one returns
    ``busy`` and sends nothing."""
    if not settings.enabled or settings.lookup == "off":
        return {"status": "disabled"}
    if settings.lookup != "on":
        return {"status": "lookup reads only in this process (lookup = read)"}
    args = dict(networks=list(networks), known=known, sources=sources, force=force,
                transport=transport, resolver=resolver, now=now, base_url=base_url)
    if dry_run:
        return _run_lookup(settings, state_dir, items, dry_run=True, **args)
    try:
        lock = _lookup_lock(answer_path(state_dir, settings))
        held = lock.__enter__()
    except OSError as exc:
        return {"status": "error",
                "error": f"cannot open the lookup lock ({type(exc).__name__})"}
    try:
        if not held:
            return {"status": "busy", "looked_up": 0, "found": 0, "none": 0, "refused": 0}
        return _run_lookup(settings, state_dir, items, dry_run=False, **args)
    finally:
        lock.__exit__(None, None, None)


def _run_lookup(settings: OtxSettings, state_dir, items, *, networks: list, known,
                sources: Optional[dict], force: bool, dry_run: bool, transport, resolver,
                now: Optional[datetime.datetime], base_url: str) -> dict:
    now = now or datetime.datetime.now(UTC)
    state_dir = Path(state_dir)
    path = answer_path(state_dir, settings)
    summary: dict = {"looked_up": 0, "found": 0, "none": 0, "refused": 0}

    def finish(status: str, error: Optional[str] = None) -> dict:
        summary["status"] = status
        if error:
            summary["error"] = error
            log.error("OTX lookup: %s", error)
        if not dry_run:
            _event(state_dir, now, summary)
        return summary

    try:
        state = load_answers(path, strict=True)
    except AnswerFileError as exc:
        return finish("error", f"{exc}; nothing looked up")
    until = _backing_off(state, now)
    if not force and until is not None:
        summary["until"] = _iso(until)
        return finish("backing off")
    today = now.astimezone(UTC).date().isoformat()
    if state["day"] != today:
        state["day"], state["day_count"] = today, 0
    chosen: list[tuple[str, str]] = []
    for kind, value in items:
        if _refusal(kind, value, networks, known, sources) is None \
                and (kind, value) not in chosen:
            chosen.append((kind, value))
    ttl = datetime.timedelta(days=settings.lookup_ttl_days)
    entries = state["entries"]

    def due(kind: str, value: str) -> bool:
        e = entries.get(item_key(kind, value))
        # A due time further off than the TTL (a clock that jumped back, a bad file)
        # counts as due.
        return force or e is None or now >= e["due_at"] or e["due_at"] - now > ttl

    wanted = [kv for kv in chosen if due(*kv)]
    summary["due"] = len(wanted)
    room = min(settings.lookup_max_per_run,
               settings.lookup_max_per_day - state["day_count"])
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
    resolve = _resolver(settings, resolver)
    if resolve == []:
        return finish("error", "no pinned OTX address (the host firewall has none yet); "
                               "nothing looked up")
    transport = transport if transport is not None else UrlTransport()
    stopped: Optional[str] = None
    state["last_run"] = now
    # The whole batch is counted on disk before anything is sent, so a killed process
    # cannot send past the day's cap.
    state["day_count"] += len(batch)
    try:
        save_answers(path, state)
    except OSError as exc:
        return finish("error", f"cannot write the answer file ({type(exc).__name__}); "
                               "nothing looked up")
    entries = state["entries"]          # the write may have dropped the oldest answers

    def failed(k: str) -> None:
        old = entries.get(k)
        failures = (old.get("failures", 0) if old and old["status"] == "failed" else 0) + 1
        wait = min(ttl, datetime.timedelta(
            minutes=RETRY_FIRST_MINUTES * 2 ** min(failures - 1, 20)))
        entries[k] = {"status": "failed", "checked_at": now, "due_at": now + wait,
                      "failures": failures}
        summary["refused"] += 1

    for kind, value in batch:
        k = item_key(kind, value)
        if _refusal(kind, value, networks, known, sources) is not None:
            continue                    # checked again just before the request
        summary["looked_up"] += 1
        try:
            status, answer = _ask(kind, value, key, transport, resolve, base_url)
        except ResponseTooLarge:
            failed(k)
            log.warning("OTX lookup answer refused: larger than %d bytes", MAX_BODY)
            continue
        except DeadlineExceeded:
            stopped = f"the request took longer than {TIMEOUT:g} seconds"
            break
        except Exception as exc:  # noqa: BLE001 - the type only: a message can carry a header
            stopped = f"request failed ({type(exc).__name__})"
            break
        stopped = _stop_reason(status)
        if stopped is not None:
            break
        if status != 200:
            failed(k)
            log.warning("OTX lookup answer refused: HTTP %d", status)
            continue
        try:
            got = parse_answer(answer or b"", key, settings.lookup_authors)
        except BadAnswer as exc:
            failed(k)
            log.warning("OTX lookup answer refused: %s", str(exc)[:80])
            continue
        entries[k] = {**got, "checked_at": now, "due_at": now + ttl}
        summary[got["status"]] += 1
    # Give back the part of the count no request used.
    state["day_count"] = max(0, state["day_count"] - (len(batch) - summary["looked_up"]))
    if stopped is not None:
        minutes = _back_off(state, now)
        summary.update(stopped=stopped, backoff_minutes=minutes)
        log.warning("OTX lookups stopped: %s; next try in %d minutes", stopped, minutes)
    else:
        state["backoff_minutes"], state["backoff_until"] = 0, None
    try:
        save_answers(path, state)
    except OSError as exc:
        return finish("error", f"cannot write the answer file ({type(exc).__name__})")
    return finish("stopped" if stopped else "done")


def read_candidates(candidates_file, networks: list) -> list[dict]:
    """The candidates file read as the submission reads it; empty when it is missing,
    unreadable or refused."""
    try:
        items, _ = parse_candidates(_read_capped(Path(candidates_file), MAX_CANDIDATES_BYTES),
                                    networks)
    except FileNotFoundError:
        return []
    except (OSError, InvalidDocument) as exc:
        log.warning("OTX lookup: the candidates file is not used (%s)", type(exc).__name__)
        return []
    return items


def run(settings: OtxSettings, state_dir, candidates_file, networks: list, *, known=None,
        force: bool = False, dry_run: bool = False, transport=None, resolver=None,
        now: Optional[datetime.datetime] = None) -> dict:
    """The scheduled run and ``otx lookup``: the candidates, looked up within the caps.
    Never raises for lookup failures."""
    if not settings.enabled or settings.lookup == "off":
        return {"status": "disabled"}
    if settings.lookup != "on":
        return {"status": "lookup reads only in this process (lookup = read)"}
    candidates = read_candidates(candidates_file, networks)
    items = wanted_items(candidates, networks, known, settings.lookup_hashes)
    return run_lookup(settings, state_dir, items, networks=networks, known=known,
                      sources=hash_sources(candidates), force=force, dry_run=dry_run,
                      transport=transport, resolver=resolver, now=now)


def probe(settings: OtxSettings, state_dir, item: str, networks: list, *, known=None,
          dry_run: bool = False, transport=None, resolver=None,
          now: Optional[datetime.datetime] = None, base_url: str = BASE_URL) -> dict:
    """``otx lookup --test <address or sha256>``: one request, counted in the day's cap
    before it is sent, and the names of the fields found in the answer. The answer is not
    stored. A back-off refuses it with the time left; a stop a run backs off on (a 429, a
    5xx, a redirect, a refused key, a timeout, a network failure) backs off the same way.
    With ``dry_run`` nothing is sent or written: the result says what would be asked."""
    if not settings.enabled or settings.lookup != "on":
        return {"status": "lookup off",
                "error": f"[{SECTION}] lookup is not on in this process; nothing looked up"}
    text = (item or "").strip().lower()
    kind = SHA256 if _SHA256_RE.fullmatch(text) else IPV4
    if kind == IPV4:
        try:
            text = str(ipaddress.ip_address(text))
        except ValueError:
            return {"status": "error",
                    "error": "--test takes one IPv4 address or one SHA-256"}
    why = _refusal(kind, text, networks, known)
    if why is not None:
        return {"status": "refused", "error": f"not looked up: {why}"}
    now = now or datetime.datetime.now(UTC)
    path = answer_path(state_dir, settings)

    def checked() -> tuple[Optional[dict], Optional[dict]]:
        """``(state, None)`` when a request may go now, else ``(None, refusal)``."""
        try:
            state = load_answers(path, strict=True)
        except AnswerFileError as exc:
            return None, {"status": "error", "error": f"{exc}; nothing looked up"}
        until = _backing_off(state, now)
        if until is not None:
            left = max(1, -(-int((until - now).total_seconds()) // 60))
            return None, {"status": "backing off", "until": _iso(until),
                          "error": f"backing off for {left} more minutes "
                                   f"(until {_iso(until)}); nothing looked up"}
        today = now.astimezone(UTC).date().isoformat()
        if state["day"] != today:
            state["day"], state["day_count"] = today, 0
        if state["day_count"] >= settings.lookup_max_per_day:
            return None, {"status": "daily cap reached",
                          "error": "the day's lookups are used up"}
        return state, None

    if dry_run:                         # no lock, no write, no key
        _, refused = checked()
        return refused or {"status": "would ask", "dry_run": True, "item": kind,
                           "would_ask": f"GET {urlsplit(base_url).hostname}"
                                        f"{PATHS[kind].format(text)}"}
    try:
        lock = _lookup_lock(path)
        held = lock.__enter__()
    except OSError as exc:
        return {"status": "error",
                "error": f"cannot open the lookup lock ({type(exc).__name__})"}
    try:
        if not held:
            return {"status": "busy", "error": "another lookup is running"}
        state, refused = checked()
        if refused is not None:
            return refused
        try:
            key = _key(settings)
        except (SecretMissing, InvalidSecret) as exc:
            why = "missing" if isinstance(exc, SecretMissing) else "not a valid key"
            return {"status": "error", "error": f"API key {why}; nothing looked up"}
        except Exception as exc:  # noqa: BLE001 - the type only
            return {"status": "error", "error": f"API key cannot be read ({type(exc).__name__})"}
        resolve = _resolver(settings, resolver)
        if resolve == []:
            return {"status": "error", "error": "no pinned OTX address; nothing looked up"}
        state["day_count"] += 1
        try:
            save_answers(path, state)
        except OSError as exc:
            return {"status": "error",
                    "error": f"cannot write the answer file ({type(exc).__name__})"}
        stopped: Optional[str] = None
        out: dict = {"item": kind}
        try:
            status, answer = _ask(kind, text, key, transport or UrlTransport(), resolve,
                                  base_url)
        except ResponseTooLarge:
            return {"status": "error", "item": kind,
                    "error": f"the answer is larger than {MAX_BODY} bytes"}
        except DeadlineExceeded:
            stopped = f"the request took longer than {TIMEOUT:g} seconds"
            out.update(status="error", error=stopped)
        except Exception as exc:  # noqa: BLE001 - the type only: a message can carry a header
            stopped = f"request failed ({type(exc).__name__})"
            out.update(status="error", error=stopped)
        else:
            out.update(status=f"HTTP {status}", http_status=status)
            stopped = _stop_reason(status)
            if status != 200:
                out["error"] = f"OTX answered HTTP {status}"
            else:
                out["found"] = fields_found(answer or b"")
        if stopped is None:
            return out
        minutes = _back_off(state, now)
        out.update(stopped=stopped, backoff_minutes=minutes)
        log.warning("OTX lookups stopped: %s; next try in %d minutes", stopped, minutes)
        try:
            save_answers(path, state)
        except OSError as exc:
            out["error"] = f"{out.get('error', stopped)}; cannot write the back-off " \
                           f"({type(exc).__name__})"
        return out
    finally:
        lock.__exit__(None, None, None)


# ---- status and the command ----------------------------------------------------------------

def status(settings: OtxSettings, state_dir, now: Optional[datetime.datetime] = None) -> dict:
    """Counts by answer, the day's lookups, the last run and the back-off. Never the key."""
    now = now or datetime.datetime.now(UTC)
    error = None
    try:
        state = load_answers(answer_path(state_dir, settings), strict=True)
    except AnswerFileError as exc:
        state, error = _empty(), f"{exc}; lookups send nothing until it is fixed or removed"
    entries = list(state["entries"].items())
    today = now.astimezone(UTC).date().isoformat()
    until, last = state["backoff_until"], state["last_run"]
    return {**({"error": error} if error else {}),
            "enabled": settings.enabled, "lookup": settings.lookup,
            "answers": {s: sum(1 for _, e in entries if e["status"] == s) for s in STATUSES},
            "addresses": sum(1 for k, _ in entries if k.startswith(IPV4 + "|")),
            "hashes": sum(1 for k, _ in entries if k.startswith(SHA256 + "|")),
            "due": sum(1 for _, e in entries if e["due_at"] <= now),
            "today": state["day_count"] if state["day"] == today else 0,
            "max_per_day": settings.lookup_max_per_day,
            "max_per_run": settings.lookup_max_per_run,
            "last_run": _iso(last) if last else None,
            "backoff_until": _iso(until) if until and until > now else None}


def _status_text(report: dict) -> str:
    a = report["answers"]
    on = report["enabled"] and report["lookup"] != "off"
    lines = [f"otx lookup: {report['lookup'] if report['enabled'] else 'off'} "
             f"([{SECTION}] lookup)" + ("" if on else "; nothing is looked up or shown"),
             f"answers: {a['found']} with pulses, {a['none']} with none, {a['failed']} failed "
             f"({report['addresses']} addresses, {report['hashes']} hashes; "
             f"{report['due']} due)",
             f"today {report['today']} of {report['max_per_day']} "
             f"(at most {report['max_per_run']} per run); last run "
             f"{report['last_run'] or 'never'}"]
    if report["backoff_until"]:
        lines.append(f"backing off until {report['backoff_until']}")
    if report.get("error"):
        lines.append(f"error: {report['error']}")
    return "\n".join(lines)


def _lookup_text(report: dict) -> str:
    parts = [f"otx lookup: {report.get('status')}"]
    if "looked_up" in report:
        parts.append(f"  {report['looked_up']} looked up: {report['found']} with pulses, "
                     f"{report['none']} with none, {report['refused']} refused")
    if "would_look_up" in report:
        parts.append(f"  would look up {report['would_look_up']}")
    if report.get("stopped"):
        parts.append(f"  stopped: {report['stopped']}")
    if report.get("error"):
        parts.append(f"error: {report['error']}")
    return "\n".join(parts)


def _test_text(report: dict) -> str:
    lines = [f"otx lookup --test: {report.get('status')}"]
    if report.get("would_ask"):
        lines.append(f"  would ask: {report['would_ask']} (nothing sent)")
    if report.get("stopped"):
        lines.append(f"  stopped: {report['stopped']}; backing off "
                     f"{report.get('backoff_minutes')} minutes")
    found = report.get("found")
    if isinstance(found, dict):
        if not found.get("json"):
            lines.append("  the answer is not JSON")
        elif not found.get("object"):
            lines.append("  the answer is not a JSON object")
        else:
            for name in ("pulse_info", "pulse_info.count", "pulse_info.pulses"):
                lines.append(f"  {name}: {'found' if found.get(name) else 'absent'}")
            n = found.get("pulses_listed", 0)
            lines.append(f"  pulses listed: {n}")
            for name, count in found.get("fields", {}).items():
                lines.append(f"    {name}: in {count} of {n}")
    if report.get("error"):
        lines.append(f"error: {report['error']}")
    return "\n".join(lines)


def command(settings: OtxSettings, action: Optional[str], state_dir, candidates_file,
            networks: list, *, known=None, test: Optional[str] = None, force: bool = False,
            dry_run: bool = False, transport=None, resolver=None,
            now: Optional[datetime.datetime] = None) -> dict:
    """``otx lookup [--force] [--test <address>]`` and ``otx status``. The result carries
    ``text`` for the terminal and ``error`` on failure."""
    if action == "lookup":
        if test is not None:
            out = probe(settings, state_dir, test, networks, known=known, dry_run=dry_run,
                        transport=transport, resolver=resolver, now=now)
            return {"text": _test_text(out), **out}
        if not settings.enabled or settings.lookup == "off":
            out = {"status": "disabled",
                   "error": f"[{SECTION}] lookup is off; nothing looked up"}
        elif settings.lookup != "on":
            out = {"status": "lookup off",
                   "error": f"[{SECTION}] lookup is read in this process; nothing looked up"}
        else:
            out = run(settings, state_dir, candidates_file, networks, known=known,
                      force=force, dry_run=dry_run, transport=transport, resolver=resolver,
                      now=now)
        return {"text": _lookup_text(out), **out}
    if action == "status":
        if test is not None:
            return {"error": "--test belongs to otx lookup"}
        out = status(settings, state_dir, now)
        return {"text": _status_text(out), **out}
    return {"error": "otx takes lookup or status"}
