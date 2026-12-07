"""Threat feeds: the catalog, the operator's feed file, the scheduled fetch and the
``feeds`` command.

Three inputs say what is fetched:

- The catalog, ``detections/feeds/catalog.toml``, ships with the code. One ``[[feed]]``
  table per feed, every feed off until the operator turns it on.
- The operator file, ``<state-dir>/feeds.toml``, turns catalog feeds on, names the secret of
  a keyed feed, and adds custom feeds::

      [catalog.spamhaus-drop-v4]
      enabled = true

      [catalog.some-keyed-feed]
      enabled = true
      secret_env = "WINNIE_FEED_KEY"        # or secret_file = "/run/secrets/feed-key"

      [[custom]]
      id = "my-list"
      name = "My address list"
      url = "https://lists.example.com/addresses.txt"
      format = "lines"
      kind = "address"
      interval_minutes = 120
      needs_key = false
      expires_hours = 48

  It holds the name of an environment variable or the path of a file, never a key. A
  missing file means no feed is on.
- ``[feeds]`` in ``config.ini``: ``enabled`` (off by default), ``fetch`` (on by default; off
  in a process without egress that only matches against a store another process fills),
  the paths and global caps.

Feed fields (catalog and custom): ``id``, ``name``, ``url``, ``format`` (``lines``, ``csv``,
``json``, ``jsonl``), ``kind`` (``address``, ``hash``, ``domain``, ``url``), the format's keys
(``column`` and ``has_header`` for csv, ``list_path`` and ``value_path`` for json,
``value_path`` for jsonl), ``interval_minutes``, ``needs_key``, ``key_header`` and
``key_prefix`` (keyed feeds only), ``terms_url``, ``attribution``, ``expires_hours``,
``allow_empty``, ``allow_query`` (the URL may carry a query string), ``max_bytes`` and
``max_entries``. Unknown fields and wrong types refuse the whole file.

The fetch, for each enabled feed that is due: an HTTPS GET to port 443 of a host whose every
address is public, connected to the address that was checked, no redirects (one for a
catalog entry with ``redirect_hosts``, below), one deadline,
``Accept-Encoding: gzip`` and the saved ``ETag`` / ``Last-Modified`` validators. The body is
capped (compressed and decompressed), parsed with ``agents.feedparse`` and stored with
``agents.feedstore.replace_feed``. A failure records the error and keeps the last good copy;
the next try waits for the feed's interval or the back-off, whichever is longer. A key is
read when the request is built and is sent only in the feed's key header.

Triage looks up each record's source in the store with ``FeedMatcher`` and keeps the
matches on the record (``TriageRecord.feed_matches``), and each captured upload's SHA-256
against the hash feeds (``FileEntry.feed_matches``), shown only.

Rule sources are feeds of kind ``sigma``, ``yara`` or ``stix`` (``agents.rulestore``). Their
formats are ``file`` (one rule file), ``archive`` (a zip or tar.gz of rule files) and
``folder`` (no fetch: ``path`` names a local folder of rule files; ``url`` is left out). A
rule kind takes only a rule format and a list kind only a list format. A rule source is
fetched like a list feed, under ``[feeds] rule_max_bytes``, and stored under
``<state-dir>/rules/<id>/``. A catalog entry may list ``redirect_hosts``: one redirect to an
``https`` URL on port 443 of one of those hosts is followed, to a pinned public address,
without the key header. A custom feed cannot set it.
"""

from __future__ import annotations

import contextlib
import datetime
import email.utils
import fcntl
import hashlib
import ipaddress
import json
import logging
import os
import re
import tempfile
import time
import tomllib
import zlib
from dataclasses import dataclass, field, fields, replace
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit

from agents import feedparse, feedstore, rulestore
from agents.addresses import is_public
from agents.connectors.base import DestinationError, pin_address
from agents.connectors.http import (DeadlineExceeded, InvalidSecret, ResponseTooLarge,
                                    SecretMissing, UrlTransport, parse_env_name, read_secret)

log = logging.getLogger("agents.feeds")
UTC = datetime.timezone.utc

SECTION = "feeds"
CATALOG_IN_DETECTIONS = Path("feeds") / "catalog.toml"
# The catalog that ships with the code (``/app/detections/feeds/catalog.toml`` in the image).
SHIPPED_CATALOG = Path(__file__).resolve().parents[1] / "detections" / CATALOG_IN_DETECTIONS
DEFAULT_STORE = "feeds.sqlite"
DEFAULT_OPERATOR_FILE = "feeds.toml"
USER_AGENT = "winnie-feeds/1"

MAX_CATALOG_BYTES = 256 * 1024
MAX_CATALOG_FEEDS = 200
MAX_OPERATOR_BYTES = 256 * 1024
MAX_CUSTOM_FEEDS = 100
MAX_OPERATOR_TABLES = 500
# Rule source ids whose titles stay hidden after the source is gone ([titles] hidden).
MAX_HIDDEN_TITLES = 500
MAX_STATE_BYTES = 1024 * 1024
MAX_URL_LEN = 2048
MAX_ATTRIBUTION_LEN = 200
MAX_KEY_PREFIX_LEN = 16
MAX_SECRET_PATH_LEN = 1024
MAX_KEY_LEN = 4096
MAX_LINE_BYTES = 8192
MAX_SAMPLES = 5

MIN_INTERVAL_MINUTES = 60              # custom feeds; a catalog entry may set less
MIN_CATALOG_INTERVAL_MINUTES = 5
MAX_INTERVAL_MINUTES = 7 * 24 * 60
MAX_EXPIRES_HOURS = 90 * 24
BACKOFF_FIRST_MINUTES = 15
BACKOFF_MAX_MINUTES = 24 * 60

DEFAULT_MAX_BYTES = 64 * 1024 * 1024
MIN_MAX_BYTES = 1024
MAX_MAX_BYTES = 512 * 1024 * 1024
DEFAULT_MAX_ENTRIES = 500_000
MAX_MAX_ENTRIES = 5_000_000
DEFAULT_MAX_FEEDS = 50
DEFAULT_TIMEOUT = 60.0
MAX_TIMEOUT = 600.0
DEFAULT_RULE_MAX_BYTES = 32 * 1024 * 1024
MAX_REDIRECT_HOSTS = 4
MAX_REDIRECT_URL_LEN = 4096            # a signed release-download URL is long

FORMATS = feedparse.FORMATS + rulestore.RULE_FORMATS
KINDS = feedparse.KINDS + rulestore.RULE_KINDS
_HOST_NAME = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                        r"[a-z]{2,63}")


def is_rule(feed: "FeedDef") -> bool:
    """Whether the feed is a rule source (a ``sigma``, ``yara`` or ``stix`` kind)."""
    return rulestore.is_rule_kind(feed.kind)

_HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")
# Headers the fetch sets itself or that change how the request is framed.
_RESERVED_HEADERS = frozenset({
    "host", "content-length", "transfer-encoding", "connection", "keep-alive", "te",
    "trailer", "upgrade", "expect", "range", "if-range", "accept", "accept-encoding",
    "if-none-match", "if-modified-since", "user-agent", "cookie", "proxy-authorization",
    "proxy-connection"})
_ETAG = re.compile(r'(?:W/)?"[\x21\x23-\x7e]{0,250}"')
_HTTP_DATE = re.compile(r"[A-Za-z0-9 ,:-]{1,64}")


class ConfigError(ValueError):
    """``[feeds]`` in config.ini is refused. Messages never include configured values."""


class CatalogError(ValueError):
    """The catalog is refused as a whole. Messages name the entry and field, not values."""


class CatalogMissing(CatalogError):
    """The catalog file does not exist."""


class OperatorError(ValueError):
    """The operator file is refused as a whole. Messages never include field values."""


class FeedFetchError(Exception):
    """One feed's fetch failed. Messages are fixed text and status codes only."""


# ---- feed definitions ----------------------------------------------------------------------

@dataclass(frozen=True)
class FeedDef:
    id: str
    name: str
    url: str
    format: str
    kind: str
    interval_minutes: int
    needs_key: bool
    expires_hours: int
    terms_url: Optional[str] = None
    key_header: Optional[str] = None
    key_prefix: Optional[str] = None
    attribution: Optional[str] = None
    allow_empty: bool = False
    allow_query: bool = False
    max_bytes: Optional[int] = None
    max_entries: Optional[int] = None
    column: Optional[int | str] = None
    has_header: bool = False
    list_path: Optional[str] = None
    value_path: Optional[str] = None
    path: Optional[str] = None             # a folder source's folder
    redirect_hosts: tuple = ()             # catalog only: hosts one redirect may go to
    # A rule source: whether its rules' titles and authors are shown and sent. False: the
    # rule id stands in for the title and the author is empty (agents/ruletitles.py).
    show_titles: bool = True


_FEED_FIELDS = tuple(f.name for f in fields(FeedDef))
_FORMAT_KEYS = {"lines": (), "csv": ("column", "has_header"),
                "json": ("list_path", "value_path"), "jsonl": ("value_path",),
                "file": (), "archive": (), "folder": (), "taxii": ()}
_ALL_FORMAT_KEYS = ("column", "has_header", "list_path", "value_path")


def check_url(url: object, allow_query: bool = False, max_len: int = MAX_URL_LEN) -> str:
    """The URL when it may be fetched: ``https``, port 443, no user information, no
    fragment, a query string only with ``allow_query``, a public address when the host is a
    literal. Raises ``FeedFetchError`` with fixed text."""
    if not isinstance(url, str) or not 0 < len(url) <= max_len or not url.isascii():
        raise FeedFetchError("the URL must be an ASCII https URL")
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in url) or "\\" in url:
        raise FeedFetchError("the URL holds spaces, control characters or backslashes")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise FeedFetchError("the URL does not parse") from None
    if parts.scheme != "https":
        raise FeedFetchError("the URL must use https")
    if "@" in parts.netloc:
        raise FeedFetchError("credentials in the URL are not allowed")
    host = parts.hostname
    if not host:
        raise FeedFetchError("the URL has no host")
    if port not in (None, 443):
        raise FeedFetchError("the URL must use port 443")
    shown = f"[{host}]" if ":" in host else host
    if parts.netloc.lower() not in (shown, shown + ":443"):
        raise FeedFetchError("the URL's host part is not plain")
    if "#" in url:
        raise FeedFetchError("the URL must not have a fragment")
    if "?" in url and not allow_query:
        raise FeedFetchError("the URL must not have a query string")
    if parts.path and not parts.path.startswith("/"):
        raise FeedFetchError("the URL's path is not plain")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None and not is_public(str(literal)):
        raise FeedFetchError("the URL's address is not public")
    return url


def _text(value: object, limit: int) -> bool:
    return isinstance(value, str) and 0 < len(value) <= limit and value.strip() == value \
        and value.isprintable()


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _feed_def(raw: object, where: str, *, custom: bool, error=CatalogError,
              extra: tuple = ()) -> FeedDef:
    """A validated feed definition from one TOML table. ``extra`` names keys the caller
    handles itself (the operator file's ``enabled`` and secret names)."""
    if not isinstance(raw, dict):
        raise error(f"{where}: must be a table")
    fid = raw.get("id")
    if isinstance(fid, str) and feedstore.FEED_ID_RE.fullmatch(fid):
        where = f"{where} ({fid})"
    else:
        raise error(f"{where}: id must match [a-z0-9][a-z0-9_-]{{0,47}}")
    if fid == "suricata":
        # The source id of Suricata alerts (agents.suricata) in matches and playbooks.
        raise error(f"{where}: the id suricata is kept for Suricata alerts")
    unknown = set(raw) - set(_FEED_FIELDS) - set(extra)
    if unknown:
        raise error(f"{where}: unknown field(s) {', '.join(sorted(unknown))[:200]}")

    def need(field_name: str) -> Any:
        if field_name not in raw:
            raise error(f"{where}: {field_name} is required")
        return raw[field_name]

    name = need("name")
    if not _text(name, feedstore.MAX_NAME_LEN):
        raise error(f"{where}: name must be 1 to {feedstore.MAX_NAME_LEN} printable characters")
    allow_query = raw.get("allow_query", False)
    if not isinstance(allow_query, bool):
        raise error(f"{where}: allow_query must be true or false")
    fmt = need("format")
    if fmt not in FORMATS:
        raise error(f"{where}: format must be one of {', '.join(FORMATS)}")
    kind = need("kind")
    if kind not in KINDS:
        raise error(f"{where}: kind must be one of {', '.join(KINDS)}")
    rule = rulestore.is_rule_kind(kind)
    if rule != (fmt in rulestore.RULE_FORMATS):
        wanted = rulestore.RULE_FORMATS if rule else feedparse.FORMATS
        raise error(f"{where}: format must be one of {', '.join(wanted)} for kind {kind}")
    url, path = raw.get("url"), raw.get("path")
    if fmt == "folder":
        if url is not None:
            raise error(f"{where}: url is not used by format folder; set path")
        try:
            rulestore.check_folder_path(need("path"))
        except ValueError as exc:
            raise error(f"{where}: {exc}") from None
        url = ""
    else:
        if path is not None:
            raise error(f"{where}: path is used by format folder only")
        url = need("url")
        try:
            check_url(url, allow_query)
        except FeedFetchError as exc:
            raise error(f"{where}: url: {exc}") from None
    if fmt == "taxii":
        from agents import taxii

        if kind != "stix":
            raise error(f"{where}: format taxii is for kind stix")
        try:
            taxii.check_collection_url(url)
        except ValueError as exc:
            raise error(f"{where}: url: {exc}") from None
        if raw.get("redirect_hosts") is not None:
            raise error(f"{where}: redirect_hosts is not used by format taxii")
    redirect_hosts = raw.get("redirect_hosts")
    if redirect_hosts is not None:
        if custom:
            raise error(f"{where}: redirect_hosts is for catalog feeds only")
        if fmt == "folder" or not isinstance(redirect_hosts, list) \
                or not 0 < len(redirect_hosts) <= MAX_REDIRECT_HOSTS \
                or not all(isinstance(h, str) and _HOST_NAME.fullmatch(h)
                           for h in redirect_hosts):
            raise error(f"{where}: redirect_hosts must list 1 to {MAX_REDIRECT_HOSTS} "
                        "lower-case host names")
    redirect_hosts = tuple(redirect_hosts or ())
    interval = need("interval_minutes")
    low = MIN_INTERVAL_MINUTES if custom else MIN_CATALOG_INTERVAL_MINUTES
    if not _is_int(interval) or not low <= interval <= MAX_INTERVAL_MINUTES:
        raise error(f"{where}: interval_minutes must be a whole number from {low} to "
                    f"{MAX_INTERVAL_MINUTES}")
    expires = need("expires_hours")
    if not _is_int(expires) or not 1 <= expires <= MAX_EXPIRES_HOURS:
        raise error(f"{where}: expires_hours must be a whole number from 1 to "
                    f"{MAX_EXPIRES_HOURS}")
    if expires * 60 < 2 * interval:
        raise error(f"{where}: expires_hours must cover at least two intervals")
    needs_key = need("needs_key")
    if not isinstance(needs_key, bool):
        raise error(f"{where}: needs_key must be true or false")
    key_header, key_prefix = raw.get("key_header"), raw.get("key_prefix")
    if needs_key and fmt == "folder":
        raise error(f"{where}: needs_key is for fetched feeds; a folder needs no key")
    if needs_key:
        if not isinstance(key_header, str) or not _HEADER_NAME.fullmatch(key_header):
            raise error(f"{where}: a keyed feed needs key_header, a plain header name")
        if key_header.lower() in _RESERVED_HEADERS:
            raise error(f"{where}: key_header names a header the fetch sets itself")
        if key_prefix is not None and not (
                isinstance(key_prefix, str) and 0 < len(key_prefix) <= MAX_KEY_PREFIX_LEN
                and all(0x20 <= ord(c) <= 0x7E for c in key_prefix)
                and not key_prefix.startswith(" ")):
            raise error(f"{where}: key_prefix must be 1 to {MAX_KEY_PREFIX_LEN} printable "
                        "ASCII characters")
    elif key_header is not None or key_prefix is not None:
        raise error(f"{where}: key_header and key_prefix are for keyed feeds only")
    terms = raw.get("terms_url")
    if terms is None and not custom:
        raise error(f"{where}: terms_url is required")
    if terms is not None:
        try:
            check_url(terms, allow_query=True)
        except FeedFetchError:
            raise error(f"{where}: terms_url must be a plain https URL") from None
    attribution = raw.get("attribution")
    if attribution is not None and not _text(attribution, MAX_ATTRIBUTION_LEN):
        raise error(f"{where}: attribution must be 1 to {MAX_ATTRIBUTION_LEN} printable "
                    "characters")
    allow_empty = raw.get("allow_empty", False)
    if not isinstance(allow_empty, bool):
        raise error(f"{where}: allow_empty must be true or false")
    max_bytes, max_entries = raw.get("max_bytes"), raw.get("max_entries")
    if max_bytes is not None and (not _is_int(max_bytes)
                                  or not MIN_MAX_BYTES <= max_bytes <= MAX_MAX_BYTES):
        raise error(f"{where}: max_bytes must be a whole number from {MIN_MAX_BYTES} to "
                    f"{MAX_MAX_BYTES}")
    if max_entries is not None and (not _is_int(max_entries)
                                    or not 1 <= max_entries <= MAX_MAX_ENTRIES):
        raise error(f"{where}: max_entries must be a whole number from 1 to "
                    f"{MAX_MAX_ENTRIES}")
    if rule and max_entries is not None:
        raise error(f"{where}: max_entries is for list feeds; a rule source is capped by "
                    "max_bytes")
    if fmt == "folder" and max_bytes is not None:
        raise error(f"{where}: max_bytes is for fetched feeds")
    show_titles = raw.get("show_titles", True)
    if not isinstance(show_titles, bool):
        raise error(f"{where}: show_titles must be true or false")
    if not rule and "show_titles" in raw:
        raise error(f"{where}: show_titles is for rule sources")

    allowed = _FORMAT_KEYS[fmt]
    for key in _ALL_FORMAT_KEYS:
        if key in raw and key not in allowed:
            raise error(f"{where}: {key} is not used by format {fmt}")
    column, has_header = raw.get("column"), raw.get("has_header", False)
    list_path, value_path = raw.get("list_path"), raw.get("value_path")
    if not isinstance(has_header, bool):
        raise error(f"{where}: has_header must be true or false")
    if fmt == "csv":
        if _is_int(column):
            if not 0 <= column <= feedparse.MAX_COLUMN:
                raise error(f"{where}: column number must be 0 to {feedparse.MAX_COLUMN}")
        elif _text(column, 64):
            if not has_header:
                raise error(f"{where}: a named column needs has_header = true")
        else:
            raise error(f"{where}: csv needs column, a number or a name of 1 to 64 characters")
    for key, value in (("list_path", list_path), ("value_path", value_path)):
        if value is None:
            continue
        try:
            if not isinstance(value, str):
                raise feedparse.FeedParseError("not text")
            feedparse._path_parts(value, key)
        except feedparse.FeedParseError:
            raise error(f"{where}: {key} must be a dotted path") from None
    if fmt == "jsonl" and not value_path:
        raise error(f"{where}: jsonl needs value_path")
    return FeedDef(id=fid, name=name, url=url, format=fmt, kind=kind,
                   interval_minutes=interval, needs_key=needs_key, expires_hours=expires,
                   terms_url=terms, key_header=key_header if needs_key else None,
                   key_prefix=key_prefix if needs_key else None, attribution=attribution,
                   allow_empty=allow_empty, allow_query=allow_query, max_bytes=max_bytes,
                   max_entries=max_entries, column=column, has_header=has_header,
                   list_path=list_path, value_path=value_path,
                   path=path if fmt == "folder" else None, redirect_hosts=redirect_hosts,
                   show_titles=show_titles)


def _read_toml(path: Path, cap: int, error, what: str) -> dict:
    try:
        with open(path, "rb") as f:
            raw = f.read(cap + 1)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise error(f"{what} cannot be read ({type(exc).__name__})") from None
    if len(raw) > cap:
        raise error(f"{what} is larger than {cap} bytes")
    try:
        return tomllib.loads(raw.decode("utf-8"))
    # ValueError covers UnicodeDecodeError, TOMLDecodeError and the parser's own limits,
    # such as a number of thousands of digits.
    except (ValueError, RecursionError) as exc:
        raise error(f"{what} is not valid TOML ({type(exc).__name__})") from None


def load_catalog(path) -> tuple[FeedDef, ...]:
    """Every feed in the catalog, or ``CatalogError`` for the whole file on the first bad
    entry. A missing catalog is an error too."""
    try:
        doc = _read_toml(Path(path), MAX_CATALOG_BYTES, CatalogError, "the catalog")
    except FileNotFoundError:
        raise CatalogMissing("the catalog file is missing") from None
    if set(doc) - {"feed"}:
        raise CatalogError("the catalog holds only [[feed]] tables")
    items = doc.get("feed", [])
    if not isinstance(items, list):
        raise CatalogError("feed must be an array of tables ([[feed]])")
    if len(items) > MAX_CATALOG_FEEDS:
        raise CatalogError(f"the catalog has more than {MAX_CATALOG_FEEDS} feeds")
    out: list[FeedDef] = []
    seen: set[str] = set()
    for i, item in enumerate(items):
        feed = _feed_def(item, f"feed {i}", custom=False)
        if feed.id in seen:
            raise CatalogError(f"feed {i} ({feed.id}): the id is used twice")
        seen.add(feed.id)
        out.append(feed)
    return tuple(out)


# ---- the operator file ---------------------------------------------------------------------

@dataclass(frozen=True)
class FeedChoice:
    """The operator's setting for one catalog feed. ``show_titles`` None keeps the catalog
    entry's own."""
    enabled: bool = False
    secret_env: Optional[str] = None
    secret_file: Optional[str] = None
    show_titles: Optional[bool] = None


@dataclass(frozen=True)
class CustomFeed:
    feed: FeedDef
    enabled: bool = True
    secret_env: Optional[str] = None
    secret_file: Optional[str] = None


@dataclass(frozen=True)
class OperatorFeeds:
    catalog: dict = field(default_factory=dict)        # id -> FeedChoice
    custom: tuple = ()                                 # CustomFeed, in file order
    # ``[titles] hidden``: the ids of rule sources that hid their titles, sorted, so their
    # stored titles stay hidden once the source is removed or leaves the catalog.
    hidden_titles: tuple = ()


_SECRET_KEYS = ("secret_env", "secret_file")


def _secrets(raw: dict, where: str) -> tuple[Optional[str], Optional[str]]:
    """The secret's environment variable name or file path. Anything else is refused
    without echoing it: a key pasted here by mistake must not reach a log."""
    env, path = raw.get("secret_env"), raw.get("secret_file")
    if env is not None:
        if not isinstance(env, str):
            raise OperatorError(f"{where}: secret_env must be an environment variable name")
        try:
            env = parse_env_name({"secret_env": env}, "secret_env")
        except ValueError:
            raise OperatorError(f"{where}: secret_env must be an environment variable "
                                "name") from None
        if env is None:
            raise OperatorError(f"{where}: secret_env must be an environment variable name")
    if path is not None:
        if not (isinstance(path, str) and 0 < len(path) <= MAX_SECRET_PATH_LEN
                and path.isprintable() and os.path.isabs(path) and path.strip() == path):
            raise OperatorError(f"{where}: secret_file must be an absolute file path")
    if env and path:
        raise OperatorError(f"{where}: set secret_env or secret_file, not both")
    return env, path


def _enabled(raw: dict, where: str, default: bool) -> bool:
    value = raw.get("enabled", default)
    if not isinstance(value, bool):
        raise OperatorError(f"{where}: enabled must be true or false")
    return value


def parse_operator(text: str) -> OperatorFeeds:
    """The operator file's content, checked strictly. Raises ``OperatorError``."""
    if len(text.encode("utf-8")) > MAX_OPERATOR_BYTES:
        raise OperatorError(f"the feed file is larger than {MAX_OPERATOR_BYTES} bytes")
    try:
        doc = tomllib.loads(text)
    # ValueError covers TOMLDecodeError and the parser's own limits.
    except (ValueError, RecursionError) as exc:
        raise OperatorError(f"the feed file is not valid TOML ({type(exc).__name__})") from None
    return _operator_from_doc(doc)


def _hidden_titles(raw: object) -> tuple:
    """``[titles]``: ``hidden`` a list of distinct rule source ids, at most
    ``MAX_HIDDEN_TITLES``. Raises ``OperatorError``."""
    if not isinstance(raw, dict) or set(raw) - {"hidden"}:
        raise OperatorError("[titles] holds only hidden = [\"<source id>\", ...]")
    ids = raw.get("hidden", [])
    if not isinstance(ids, list):
        raise OperatorError("[titles] hidden must be a list of rule source ids")
    if len(ids) > MAX_HIDDEN_TITLES:
        raise OperatorError(f"[titles] hidden lists more than {MAX_HIDDEN_TITLES} ids")
    for fid in ids:
        if not isinstance(fid, str) or not feedstore.FEED_ID_RE.fullmatch(fid):
            raise OperatorError("[titles] hidden: an id must match [a-z0-9][a-z0-9_-]{0,47}")
    if len(set(ids)) != len(ids):
        raise OperatorError("[titles] hidden: an id is listed twice")
    return tuple(sorted(ids))


def _operator_from_doc(doc: dict) -> OperatorFeeds:
    if set(doc) - {"catalog", "custom", "titles"}:
        raise OperatorError("the feed file holds only [catalog.<id>], [[custom]] and [titles] "
                            "tables")
    hidden = _hidden_titles(doc["titles"]) if "titles" in doc else ()
    tables = doc.get("catalog", {})
    if not isinstance(tables, dict):
        raise OperatorError("catalog must be a table of [catalog.<id>] tables")
    if len(tables) > MAX_OPERATOR_TABLES:
        raise OperatorError(f"more than {MAX_OPERATOR_TABLES} [catalog.<id>] tables")
    choices: dict[str, FeedChoice] = {}
    for fid, raw in tables.items():
        if not feedstore.FEED_ID_RE.fullmatch(fid):
            raise OperatorError("a [catalog.<id>] id must match [a-z0-9][a-z0-9_-]{0,47}")
        choices[fid] = feed_choice(raw, f"[catalog.{fid}]")
    items = doc.get("custom", [])
    if not isinstance(items, list):
        raise OperatorError("custom must be an array of tables ([[custom]])")
    if len(items) > MAX_CUSTOM_FEEDS:
        raise OperatorError(f"more than {MAX_CUSTOM_FEEDS} custom feeds")
    custom: list[CustomFeed] = []
    seen: set[str] = set()
    for i, raw in enumerate(items):
        item = custom_feed(raw, f"custom feed {i}")
        if item.feed.id in seen:
            raise OperatorError(f"custom feed {i} ({item.feed.id}): the id is used twice")
        seen.add(item.feed.id)
        custom.append(item)
    return OperatorFeeds(catalog=choices, custom=tuple(custom), hidden_titles=hidden)


def feed_choice(raw: object, where: str) -> FeedChoice:
    """One ``[catalog.<id>]`` table, checked as ``parse_operator`` checks it. Raises
    ``OperatorError`` whose message starts with ``where``."""
    if not isinstance(raw, dict):
        raise OperatorError(f"{where}: must be a table")
    unknown = set(raw) - {"enabled", "show_titles", *_SECRET_KEYS}
    if unknown:
        raise OperatorError(f"{where}: unknown field(s) {', '.join(sorted(unknown))[:200]}")
    env, path = _secrets(raw, where)
    show = raw.get("show_titles")
    if show is not None and not isinstance(show, bool):
        raise OperatorError(f"{where}: show_titles must be true or false")
    return FeedChoice(_enabled(raw, where, False), env, path, show)


def custom_feed(raw: object, where: str = "custom feed") -> CustomFeed:
    """One ``[[custom]]`` table, checked as ``parse_operator`` checks it (the feed fields,
    the URL rules, ``enabled`` and the secret name). Raises ``OperatorError`` whose message
    starts with ``where``."""
    feed = _feed_def(raw, where, custom=True, error=OperatorError,
                     extra=("enabled", *_SECRET_KEYS))
    where = f"{where} ({feed.id})"
    if not isinstance(raw, dict):    # _feed_def refuses anything else; this narrows the type
        raise OperatorError(f"{where}: must be a table")
    env, path = _secrets(raw, where)
    if feed.needs_key and not (env or path):
        raise OperatorError(f"{where}: a keyed feed needs secret_env or secret_file")
    if not feed.needs_key and (env or path):
        raise OperatorError(f"{where}: a secret is set for a feed that needs no key")
    return CustomFeed(feed, _enabled(raw, where, True), env, path)


def load_operator(path) -> OperatorFeeds:
    """The operator file at ``path``; a missing file is an empty one (nothing on)."""
    try:
        doc = _read_toml(Path(path), MAX_OPERATOR_BYTES, OperatorError, "the feed file")
    except FileNotFoundError:
        return OperatorFeeds()
    return _operator_from_doc(doc)


def _toml_value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    out = ['"']
    for ch in str(value):
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def operator_text(op: OperatorFeeds) -> str:
    """The operator file for ``op``, in the shape ``parse_operator`` reads."""
    lines = ["# Threat feeds this sensor fetches. Hand editable; the console writes the same",
             "# shape. Keys are never written here: name an environment variable or a file."]
    for fid in sorted(op.catalog):
        choice = op.catalog[fid]
        lines += ["", f"[catalog.{fid}]", f"enabled = {_toml_value(choice.enabled)}"]
        for key in (*_SECRET_KEYS, "show_titles"):
            if getattr(choice, key) is not None:
                lines.append(f"{key} = {_toml_value(getattr(choice, key))}")
    defaults = FeedDef("x", "x", "https://x", "lines", "address", 60, False, 1)
    for item in op.custom:
        lines += ["", "[[custom]]"]
        for name in _FEED_FIELDS:
            value = getattr(item.feed, name)
            if name == "url" and item.feed.format == "folder":
                continue
            if name in ("id", "name", "url", "format", "kind", "interval_minutes",
                        "needs_key", "expires_hours") or value != getattr(defaults, name):
                lines.append(f"{name} = {_toml_value(value)}")
        lines.append(f"enabled = {_toml_value(item.enabled)}")
        for key in _SECRET_KEYS:
            if getattr(item, key) is not None:
                lines.append(f"{key} = {_toml_value(getattr(item, key))}")
    if op.hidden_titles:
        lines += ["", "# Rule sources whose titles stay hidden, also after the source is gone.",
                  "[titles]",
                  "hidden = [" + ", ".join(_toml_value(i) for i in op.hidden_titles) + "]"]
    return "\n".join(lines) + "\n"


def write_operator(path, op: OperatorFeeds) -> None:
    """Replace the operator file atomically (owner-only, 0600) with ``op``. The text is
    read back before the swap, so a file that would be refused is never written."""
    text = operator_text(op)
    if parse_operator(text) != op:
        raise OperatorError("the feed settings do not survive being written")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


# ---- what is on ----------------------------------------------------------------------------

@dataclass(frozen=True)
class ActiveFeed:
    feed: FeedDef
    enabled: bool
    custom: bool
    secret_env: Optional[str] = None
    secret_file: Optional[str] = None
    # The operator's choice when given, else the entry's own (``FeedDef.show_titles``).
    show_titles: bool = True

    @property
    def interval_minutes(self) -> int:
        """The feed's interval, never under the floor for a custom feed."""
        if self.custom:
            return max(MIN_INTERVAL_MINUTES, self.feed.interval_minutes)
        return self.feed.interval_minutes


def resolve(catalog: tuple, op: OperatorFeeds) -> tuple[list[ActiveFeed], list[str]]:
    """Every catalog and custom feed with the operator's settings applied, and the ids of
    ``[catalog.<id>]`` tables that name no catalog feed (skipped). Raises
    ``OperatorError`` for a custom id that is a catalog id or an enabled keyed catalog feed
    without a secret name."""
    by_id = {f.id: f for f in catalog}
    out: list[ActiveFeed] = []
    for feed in catalog:
        choice = op.catalog.get(feed.id, FeedChoice())
        where = f"[catalog.{feed.id}]"
        if feed.needs_key and choice.enabled and not (choice.secret_env or choice.secret_file):
            raise OperatorError(f"{where}: a keyed feed needs secret_env or secret_file")
        if not feed.needs_key and (choice.secret_env or choice.secret_file):
            raise OperatorError(f"{where}: a secret is set for a feed that needs no key")
        if choice.show_titles is not None and not is_rule(feed):
            raise OperatorError(f"{where}: show_titles is for rule sources")
        out.append(ActiveFeed(feed, choice.enabled, False, choice.secret_env,
                              choice.secret_file,
                              feed.show_titles if choice.show_titles is None
                              else choice.show_titles))
    for item in op.custom:
        if item.feed.id in by_id:
            raise OperatorError(f"custom feed {item.feed.id}: the id is a catalog feed's id")
        out.append(ActiveFeed(item.feed, item.enabled, True, item.secret_env,
                              item.secret_file, item.feed.show_titles))
    unknown = sorted(set(op.catalog) - set(by_id))
    return out, unknown


# ---- settings ------------------------------------------------------------------------------

@dataclass(frozen=True)
class FeedsSettings:
    catalog: Path
    store: Path
    operator_file: Path
    enabled: bool = False
    max_bytes: int = DEFAULT_MAX_BYTES
    max_entries: int = DEFAULT_MAX_ENTRIES
    max_feeds: int = DEFAULT_MAX_FEEDS
    timeout_seconds: float = DEFAULT_TIMEOUT
    # The only directory whose files the console may name as a key file; None: none.
    secret_dir: Optional[Path] = None
    # Whether this process fetches. Off in a process without egress that only matches
    # against a store another process fills.
    fetch: bool = True
    # The byte cap of one rule source's download.
    rule_max_bytes: int = DEFAULT_RULE_MAX_BYTES
    # The only directory the console may name a rule folder in; None: none.
    rules_dir: Optional[Path] = None
    # The rule store; None: ``rules`` beside the feed store.
    rules: Optional[Path] = None
    # The pages and objects one TAXII fetch reads at most (agents/taxii.py).
    taxii_max_pages: int = 100
    taxii_max_objects: int = 50_000

    @property
    def state_file(self) -> Path:
        """Fetch state (validators, next run, failures), beside the store."""
        return self.store.with_name(self.store.stem + "_fetch_state.json")

    @property
    def rules_root(self) -> Path:
        """``<state dir>/rules``, where rule sources are stored."""
        return self.rules if self.rules is not None else self.store.parent / rulestore.RULES_DIR

    @classmethod
    def from_config(cls, config, state_dir, detections_dir) -> "FeedsSettings":
        """Read ``[feeds]``; missing keys keep their defaults. Raises ConfigError.

        The default catalog is ``feeds/catalog.toml`` under ``detections_dir`` when that
        file exists, and otherwise the catalog that ships with the code: under compose
        ``detections_dir`` is the agents' writable drafts folder, which holds no catalog."""
        state_dir = Path(state_dir)
        local_catalog = Path(detections_dir) / CATALOG_IN_DETECTIONS
        default_catalog = local_catalog if local_catalog.is_file() else SHIPPED_CATALOG
        local: Any = {}
        if config is not None and config.has_section(SECTION):
            local = config[SECTION]

        def path(name: str, default: Path) -> Path:
            value = (local.get(name, "") or "").strip()
            if not value:
                return default
            if not os.path.isabs(value):
                raise ConfigError(f"[feeds] {name} must be an absolute path")
            return Path(value)

        def num(name: str, default, lo, hi, kind=int):
            raw = (local.get(name, "") or "").strip()
            if not raw:
                return default
            try:
                value = kind(raw)
            except ValueError:
                raise ConfigError(f"[feeds] {name} must be a number") from None
            if not lo <= value <= hi:
                raise ConfigError(f"[feeds] {name} must be between {lo} and {hi}")
            return value

        def flag(name: str, default: bool) -> bool:
            raw = (local.get(name, "") or "").strip().lower()
            if not raw:
                return default
            if raw in ("false", "no", "off", "0"):
                return False
            if raw in ("true", "yes", "on", "1"):
                return True
            raise ConfigError(f"[feeds] {name} must be true or false")

        def folder(name: str) -> Optional[Path]:
            raw = (local.get(name, "") or "").strip()
            if raw and (not os.path.isabs(raw) or len(raw) > MAX_SECRET_PATH_LEN
                        or not raw.isprintable()):
                raise ConfigError(f"[feeds] {name} must be an absolute path")
            return Path(raw) if raw else None

        return cls(enabled=flag("enabled", False), fetch=flag("fetch", True),
                   secret_dir=folder("secret_dir"), rules_dir=folder("rules_dir"),
                   rules=state_dir / rulestore.RULES_DIR,
                   rule_max_bytes=num("rule_max_bytes", DEFAULT_RULE_MAX_BYTES, MIN_MAX_BYTES,
                                      MAX_MAX_BYTES),
                   catalog=path("catalog", default_catalog),
                   store=path("store", state_dir / DEFAULT_STORE),
                   operator_file=path("operator_file", state_dir / DEFAULT_OPERATOR_FILE),
                   max_bytes=num("max_bytes", DEFAULT_MAX_BYTES, MIN_MAX_BYTES, MAX_MAX_BYTES),
                   max_entries=num("max_entries", DEFAULT_MAX_ENTRIES, 1, MAX_MAX_ENTRIES),
                   max_feeds=num("max_feeds", DEFAULT_MAX_FEEDS, 1, feedstore.MAX_FEEDS),
                   timeout_seconds=num("timeout_seconds", DEFAULT_TIMEOUT, 1.0, MAX_TIMEOUT,
                                       float),
                   taxii_max_pages=num("taxii_max_pages", 100, 1, 10_000),
                   taxii_max_objects=num("taxii_max_objects", 50_000, 1, 1_000_000))


# ---- matching for triage -------------------------------------------------------------------

class FeedMatcher:
    """The feeds that hold a record's source or a captured upload's hash, for triage: one
    ``FeedReader`` on the store, opened once and reused for both lookups, and the networks
    no address match may name (``[respond] never_act_on`` and the sensor's own address).
    With ``only``, the ids of the feeds that may match (the feeds that are on); a feed
    still in the store after it was turned off does not match.
    Reads the store file only. Never raises."""

    def __init__(self, store, exclude=(), only=None) -> None:
        self.reader = feedstore.FeedReader(store)
        # The ids of the feeds that are on; None matches every feed in the store.
        self.only = frozenset(only) if only is not None else None
        nets = []
        for item in exclude or ():
            try:
                nets.append(ipaddress.ip_network(str(item), strict=False))
            except ValueError:
                continue
        self.exclude = tuple(nets)

    def __call__(self, source: str, now: Optional[datetime.datetime] = None) -> list:
        """``feedstore.FeedMatch`` items for an address or a campaign's IPv6 /64 (the store
        keys IPv6 by /64, so any address of it answers for all of it). Empty for anything
        else, and for a source that overlaps an excluded network."""
        try:
            net = ipaddress.ip_network(str(source).strip(), strict=True)
            if net.prefixlen != net.max_prefixlen and \
                    not (net.version == 6 and net.prefixlen == feedparse.IPV6_KEY_PREFIX):
                return []
            if any(net.version == n.version and net.overlaps(n) for n in self.exclude):
                return []
            return self.reader.lookup_address(str(net.network_address), now=now,
                                              exclude=self.exclude, only=self.only)
        except Exception:  # noqa: BLE001 - never raises into triage
            return []

    def lookup_hash(self, sha256: str, now: Optional[datetime.datetime] = None) -> list:
        """``feedstore.FeedMatch`` items of the enabled hash feeds holding a captured
        upload's SHA-256, from the same reader. Empty for anything else."""
        try:
            return self.reader.lookup_hash(sha256, now=now, only=getattr(self, "only", None))
        except Exception:  # noqa: BLE001 - never raises into triage
            return []


def matcher(settings: FeedsSettings, exclude=()) -> Optional[FeedMatcher]:
    """The matcher for a triage run, or None when ``[feeds] enabled`` is off or the store
    file does not exist yet (nothing is looked up for any record). Only the feeds that are
    on in the catalog and the operator file match. Raises ``CatalogError`` or
    ``OperatorError`` when those cannot be read."""
    if not settings.enabled or not settings.store.is_file():
        return None
    active, _unknown = load_feeds(settings)
    return FeedMatcher(settings.store, exclude,
                       only=[f.feed.id for f in active if f.enabled])


def rule_sources_on(settings: FeedsSettings) -> frozenset:
    """The ids of the rule sources that are on; none when ``[feeds] enabled`` is off.
    Raises ``CatalogError`` or ``OperatorError`` when the files cannot be read."""
    if not settings.enabled:
        return frozenset()
    active, _unknown = load_feeds(settings)
    return frozenset(f.feed.id for f in active if f.enabled and is_rule(f.feed))


def titles_hidden(settings: Optional[FeedsSettings]) -> Optional[frozenset]:
    """The ids of the rule sources set to ``show_titles = false``, on or off; empty without
    feed settings. None when the catalog or the operator file is refused: which sources hide
    their titles is then unknown, so every title is hidden. Never raises."""
    if settings is None:
        return frozenset()
    try:
        op = load_operator(settings.operator_file)
        hidden, shown = _titles_now(load_catalog(settings.catalog), op)
    except (CatalogError, OperatorError):
        return None
    except Exception:  # noqa: BLE001 - an unreadable file hides every title, never raises
        return None
    # A source that is gone keeps its titles hidden: by ``[titles] hidden``, or by its own
    # ``[catalog.<id>] show_titles = false`` left after the catalog entry went away. A source
    # that exists now and shows its titles is not hidden by a stale entry.
    return frozenset(hidden | (set(op.hidden_titles) - shown))


def _titles_now(catalog: tuple, op: OperatorFeeds) -> tuple[set, set]:
    """(ids hiding their titles, ids showing them) among the rule sources configured now,
    with ``[catalog.<id>]`` tables naming no catalog feed counted as hiding when they say
    ``show_titles = false``. Raises ``OperatorError``."""
    active, unknown = resolve(catalog, op)
    rules = [f for f in active if is_rule(f.feed)]
    hidden = {f.feed.id for f in rules if not f.show_titles}
    hidden |= {fid for fid in unknown if op.catalog[fid].show_titles is False}
    return hidden, {f.feed.id for f in rules if f.show_titles}


def remember_hidden(catalog: tuple, before: OperatorFeeds,
                    after: OperatorFeeds) -> OperatorFeeds:
    """``after`` with ``[titles] hidden`` holding every rule source id that hid its titles
    before or after the change (or was listed already), less those that exist after it and
    show their titles. Called on each change the console writes, so a removed custom source
    and a catalog entry that later leaves the catalog stay hidden. Raises ``OperatorError``
    past ``MAX_HIDDEN_TITLES``."""
    hidden_before, _ = _titles_now(catalog, before)
    hidden_after, shown_after = _titles_now(catalog, after)
    keep = (set(before.hidden_titles) | set(after.hidden_titles) | hidden_before
            | hidden_after) - shown_after
    if len(keep) > MAX_HIDDEN_TITLES:
        raise OperatorError(f"[titles] hidden would list more than {MAX_HIDDEN_TITLES} ids")
    return OperatorFeeds(catalog=after.catalog, custom=after.custom,
                         hidden_titles=tuple(sorted(keep)))


def rule_sources(settings: FeedsSettings, kind: Optional[str] = None, *,
                 now: Optional[datetime.datetime] = None) -> list:
    """``rulestore.SourceInfo`` for each stored rule source of ``kind`` that is on."""
    return rulestore.sources(settings.rules_root.parent, kind,
                             only=rule_sources_on(settings), now=now)


def rule_files(settings: FeedsSettings, source_id: str, *,
               now: Optional[datetime.datetime] = None):
    """``(name, bytes)`` for each file of a rule source that is on, fetched and not stale."""
    return rulestore.rule_files(settings.rules_root.parent, source_id,
                                only=rule_sources_on(settings), now=now)


def _caps(feed: FeedDef, settings: FeedsSettings) -> tuple[int, int]:
    """The feed's byte and entry caps: its own when set, never above the global ones. A rule
    source's byte cap is ``rule_max_bytes``."""
    if is_rule(feed):
        cap = settings.rule_max_bytes
        return min(feed.max_bytes or cap, cap), 0
    return (min(feed.max_bytes or settings.max_bytes, settings.max_bytes),
            min(feed.max_entries or settings.max_entries, settings.max_entries))


def load_feeds(settings: FeedsSettings) -> tuple[list[ActiveFeed], list[str]]:
    """Catalog plus operator file, resolved. Raises ``CatalogError`` or ``OperatorError``,
    and ``OperatorError`` when more feeds are on than ``max_feeds``."""
    feeds, unknown = resolve(load_catalog(settings.catalog),
                             load_operator(settings.operator_file))
    on = sum(1 for f in feeds if f.enabled)
    if on > settings.max_feeds:
        raise OperatorError(f"{on} feeds are on; [feeds] max_feeds is {settings.max_feeds}")
    return feeds, unknown


# ---- fetch state ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FetchState:
    fingerprint: str = ""
    etag: Optional[str] = None
    last_modified: Optional[str] = None
    next_run: Optional[datetime.datetime] = None
    attempted_at: Optional[datetime.datetime] = None
    failures: int = 0
    backoff_minutes: int = 0


def _valid_etag(value: object) -> Optional[str]:
    return value if isinstance(value, str) and _ETAG.fullmatch(value) else None


def _valid_last_modified(value: object) -> Optional[str]:
    if not isinstance(value, str) or not _HTTP_DATE.fullmatch(value):
        return None
    try:
        email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    return value


def _time(value: object) -> Optional[datetime.datetime]:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        dt = datetime.datetime.fromisoformat(value)
    except ValueError:
        return None
    return dt.astimezone(UTC) if dt.tzinfo else None


def _iso(dt: Optional[datetime.datetime]) -> Optional[str]:
    return dt.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z") \
        if dt else None


def load_state(path) -> dict[str, FetchState]:
    """The fetch state per feed id. A missing, oversized or malformed file is empty, and a
    malformed entry is dropped, so the worst outcome is one unconditional fetch."""
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_STATE_BYTES + 1)
        doc = json.loads(raw.decode("utf-8")) if len(raw) <= MAX_STATE_BYTES else {}
    except (OSError, UnicodeDecodeError, ValueError, RecursionError):
        return {}
    items = doc.get("feeds") if isinstance(doc, dict) and doc.get("version") == 1 else None
    if not isinstance(items, dict):
        return {}
    out: dict[str, FetchState] = {}
    for fid, item in list(items.items())[:feedstore.MAX_FEEDS]:
        if not isinstance(fid, str) or not feedstore.FEED_ID_RE.fullmatch(fid) \
                or not isinstance(item, dict):
            continue
        fp = item.get("fingerprint")
        failures, backoff = item.get("failures", 0), item.get("backoff_minutes", 0)
        if not (isinstance(fp, str) and re.fullmatch(r"[0-9a-f]{64}", fp)
                and _is_int(failures) and 0 <= failures <= 10 ** 6
                and _is_int(backoff) and 0 <= backoff <= BACKOFF_MAX_MINUTES):
            continue
        out[fid] = FetchState(fingerprint=fp, etag=_valid_etag(item.get("etag")),
                              last_modified=_valid_last_modified(item.get("last_modified")),
                              next_run=_time(item.get("next_run")),
                              attempted_at=_time(item.get("attempted_at")),
                              failures=failures, backoff_minutes=backoff)
    return out


def save_state(path, states: dict[str, FetchState]) -> None:
    doc = {"version": 1, "feeds": {
        fid: {"fingerprint": s.fingerprint, "etag": s.etag, "last_modified": s.last_modified,
              "next_run": _iso(s.next_run), "attempted_at": _iso(s.attempted_at),
              "failures": s.failures, "backoff_minutes": s.backoff_minutes}
        for fid, s in sorted(states.items())}}
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(doc, indent=1) + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def fingerprint(feed: FeedDef) -> str:
    """What the saved validators depend on: a changed URL or parse setting refetches."""
    parts = [feed.url, feed.format, feed.kind, feed.column, feed.has_header, feed.list_path,
             feed.value_path]
    if is_rule(feed):
        parts += [feed.path, list(feed.redirect_hosts)]
    return hashlib.sha256(json.dumps(parts).encode("utf-8")).hexdigest()


def is_due(state: Optional[FetchState], interval_minutes: int,
           now: datetime.datetime) -> bool:
    if state is None or state.next_run is None:
        return True
    # A next run further off than the longest wait (a clock that jumped back, a bad file)
    # is ignored rather than stopping the feed for good.
    longest = datetime.timedelta(minutes=max(interval_minutes, BACKOFF_MAX_MINUTES))
    return now >= state.next_run or state.next_run - now > longest


# ---- one download --------------------------------------------------------------------------

def gunzip(data: bytes, limit: int) -> bytes:
    """Decompress a gzip body, never holding more than ``limit + 1`` bytes of output."""
    out = bytearray()
    failure: Optional[str] = None
    try:
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        buf = data
        while True:
            chunk = d.decompress(buf, limit + 1 - len(out))
            out += chunk
            if len(out) > limit:
                failure = f"the download is larger than {limit} bytes once decompressed"
                break
            if d.eof:
                if not d.unused_data:
                    break
                d, buf = zlib.decompressobj(16 + zlib.MAX_WBITS), d.unused_data
                continue
            buf = d.unconsumed_tail
            if not buf and not chunk:
                failure = "the gzip body is cut short"
                break
    except zlib.error:
        failure = "the gzip body does not decompress"
    if failure:
        raise FeedFetchError(failure)
    return bytes(out)


def _key_header(feed: ActiveFeed) -> dict[str, str]:
    """The key header for a keyed feed, read now. Errors are fixed text."""
    if not feed.feed.needs_key:
        return {}
    failure: Optional[str] = None
    value: Optional[str] = None
    try:
        value = read_secret(feed.secret_env, feed.secret_file)
    except SecretMissing:
        failure = "the feed's key is missing"
    except InvalidSecret:
        failure = "the feed's key is not valid"
    except Exception:  # noqa: BLE001 - nothing about the key leaves this function
        failure = "the feed's key cannot be read"
    if failure is None and value is None:
        failure = "no key is named for the feed"
    if failure is None and (len(value) > MAX_KEY_LEN
                            or not all(0x21 <= ord(c) <= 0x7E for c in value)):
        failure = "the feed's key is not valid"
    if failure is not None:
        raise FeedFetchError(failure)
    return {feed.feed.key_header: (feed.feed.key_prefix or "") + value}


def _get(url: str, headers: dict, settings: FeedsSettings, max_bytes: int, transport,
         resolver, timeout: Optional[float] = None) -> tuple[int, dict, bytes]:
    """One GET to the host's checked, pinned address. Raises ``FeedFetchError`` with fixed
    text; nothing from the headers or the URL reaches a message."""
    host = urlsplit(url).hostname or ""
    failure: Optional[str] = None
    address = ""
    try:
        address = pin_address(host, 443) if resolver is None else \
            pin_address(host, 443, resolver=resolver)
    except DestinationError as exc:
        failure = str(exc)[:120]
    if failure:
        raise FeedFetchError(failure)
    status, got, body = 0, {}, b""
    try:
        status, got, body = transport.fetch("GET", url, headers, None,
                                            settings.timeout_seconds if timeout is None
                                            else timeout, address, max_bytes=max_bytes)
        status = int(status)
    except ResponseTooLarge:
        failure = f"the download is larger than {max_bytes} bytes"
    except DeadlineExceeded:
        failure = f"the download took longer than {settings.timeout_seconds:g} seconds"
    except Exception as exc:  # noqa: BLE001 - the type only: a message can carry a header
        failure = f"the request failed ({type(exc).__name__})"
    if failure:
        raise FeedFetchError(failure)
    return status, {str(k).lower(): str(v) for k, v in (got or {}).items()}, body


def _redirect_target(location: Optional[str], hosts: tuple) -> str:
    """The redirect's URL when it may be followed: absolute, ``https``, port 443, not cut
    short by the header cap, and on one of ``hosts`` exactly. The URL itself (which may
    carry a signed query string) never reaches a message."""
    if not location:
        raise FeedFetchError("a redirect without a location is refused")
    if len(location) >= UrlTransport.MAX_LOCATION_VALUE:
        raise FeedFetchError("a redirect location that is too long is refused")
    try:
        target = check_url(location, allow_query=True, max_len=MAX_REDIRECT_URL_LEN)
    except FeedFetchError as exc:
        raise FeedFetchError(f"the redirect is refused: {exc}") from None
    host = (urlsplit(target).hostname or "").lower()
    if host not in hosts:
        raise FeedFetchError("a redirect to a host the feed does not list is refused")
    return target


@dataclass(frozen=True)
class Download:
    status: str                         # "ok" or "not modified"
    body: bytes = b""
    etag: Optional[str] = None
    last_modified: Optional[str] = None


def download(feed: ActiveFeed, settings: FeedsSettings, *, transport=None, resolver=None,
             conditional: Optional[FetchState] = None) -> Download:
    """One GET of the feed under every URL rule. Raises ``FeedFetchError`` with fixed text;
    nothing from the request headers or the URL's query string reaches a message."""
    url = check_url(feed.feed.url, feed.feed.allow_query)
    max_bytes, _ = _caps(feed.feed, settings)
    headers = {"User-Agent": USER_AGENT, "Accept": "*/*", "Accept-Encoding": "gzip"}
    if conditional is not None:
        if conditional.etag:
            headers["If-None-Match"] = conditional.etag
        if conditional.last_modified:
            headers["If-Modified-Since"] = conditional.last_modified
    plain_headers = dict(headers)
    headers.update(_key_header(feed))
    transport = transport if transport is not None else UrlTransport()
    started = time.monotonic()
    status, got, body = _get(url, headers, settings, max_bytes, transport, resolver)
    if status == 304:
        if conditional is None:
            raise FeedFetchError("a not-modified answer to a request that asked for the body")
        return Download("not modified")
    if 300 <= status < 400 and feed.feed.redirect_hosts and \
            status in (301, 302, 303, 307, 308):
        target = _redirect_target(got.get("location"), feed.feed.redirect_hosts)
        # A fresh set of headers: the key header is never sent to the redirect's host.
        # One deadline covers both requests: the target gets what the first one left.
        left = settings.timeout_seconds - (time.monotonic() - started)
        if left <= 0:
            raise FeedFetchError(
                f"the download took longer than {settings.timeout_seconds:g} seconds")
        status, got, body = _get(target, dict(plain_headers), settings, max_bytes,
                                 transport, resolver, timeout=left)
        if status == 304:
            if conditional is None:
                raise FeedFetchError("a not-modified answer to a request that asked for "
                                     "the body")
            return Download("not modified")
        if 300 <= status < 400:
            raise FeedFetchError(f"a second redirect is refused (HTTP {status})")
    if 300 <= status < 400:
        raise FeedFetchError(f"redirect refused (HTTP {status})")
    if status != 200:
        raise FeedFetchError(f"HTTP {status}")
    body = body or b""
    if len(body) > max_bytes:
        raise FeedFetchError(f"the download is larger than {max_bytes} bytes")
    encoding = got.get("content-encoding", "").strip().lower()
    if encoding in ("gzip", "x-gzip"):
        body = gunzip(body, max_bytes)
    elif encoding not in ("", "identity"):
        raise FeedFetchError("the answer uses an encoding other than gzip")
    return Download("ok", body, _valid_etag(got.get("etag")),
                    _valid_last_modified(got.get("last-modified")))


def parse(feed: FeedDef, body: bytes, settings: FeedsSettings, *,
          compact: bool = False) -> feedparse.ParseResult:
    """The feed body parsed under the feed's caps. ``compact`` (the fetch, which only
    stores the entries) keeps a hash feed's entries as raw bytes; see ``parse_feed``."""
    _, max_entries = _caps(feed, settings)
    return feedparse.parse_feed(body, fmt=feed.format, kind=feed.kind, column=feed.column,
                                has_header=feed.has_header, list_path=feed.list_path,
                                value_path=feed.value_path, max_entries=max_entries,
                                max_line_bytes=MAX_LINE_BYTES, allow_empty=feed.allow_empty,
                                compact=compact)


# ---- the scheduled fetch -------------------------------------------------------------------

def _stored(settings: FeedsSettings) -> dict[str, feedstore.FeedStatus]:
    reader = feedstore.FeedReader(settings.store)
    try:
        return {s.feed_id: s for s in reader.feeds_status()}
    finally:
        reader.close()


def _fetch_one(feed: ActiveFeed, state: Optional[FetchState], settings: FeedsSettings,
               stored: Optional[feedstore.FeedStatus], now: datetime.datetime, *,
               transport, resolver) -> tuple[dict, FetchState]:
    fp = fingerprint(feed.feed)
    conditional = None
    if state is not None and state.fingerprint == fp and (state.etag or state.last_modified) \
            and stored is not None and stored.fetched_at is not None:
        conditional = state
    expires = now + datetime.timedelta(hours=feed.feed.expires_hours)
    result: dict = {}
    error: Optional[str] = None
    stale_validators = False
    new = FetchState(fingerprint=fp, attempted_at=now)
    try:
        if is_rule(feed.feed):
            result, new = _fetch_rules(feed, settings, conditional, new, now, expires,
                                       transport=transport, resolver=resolver)
            got = None
        else:
            got = download(feed, settings, transport=transport, resolver=resolver,
                           conditional=conditional)
        if got is None:
            pass
        elif got.status == "not modified":
            try:
                feedstore.touch_feed(settings.store, feed.feed.id, fetched_at=now,
                                     expires_at=expires)
            except feedstore.FeedStoreError:
                stale_validators = True
                raise FeedFetchError("not modified, but the stored copy is missing") from None
            result = {"status": "not modified"}
            new = replace(new, etag=conditional.etag, last_modified=conditional.last_modified)
        else:
            try:
                parsed = parse(feed.feed, got.body, settings, compact=True)
            except feedparse.FeedParseError as exc:
                raise FeedFetchError(f"the feed is refused: {str(exc)[:200]}") from None
            # The body is not needed once parsed; let it go before the store is built.
            got = replace(got, body=b"")
            try:
                count = feedstore.replace_feed(
                    settings.store,
                    feedstore.FeedMeta(feed.feed.id, feed.feed.name, feed.feed.kind,
                                       fetched_at=now, expires_at=expires),
                    parsed.entries, allow_empty=feed.feed.allow_empty)
            except feedstore.FeedStoreError as exc:
                raise FeedFetchError(f"the store refused the feed: {str(exc)[:120]}") from None
            result = {"status": "fetched", "entries": count, "dropped": parsed.dropped}
            new = replace(new, etag=got.etag, last_modified=got.last_modified)
    except FeedFetchError as exc:
        error = str(exc)[:feedstore.MAX_ERROR_LEN]
    except Exception as exc:  # noqa: BLE001 - one feed never stops the others
        error = f"the fetch failed ({type(exc).__name__})"
    interval = datetime.timedelta(minutes=feed.interval_minutes)
    if error is None:
        return result, replace(new, next_run=now + interval)
    backoff = min(BACKOFF_MAX_MINUTES,
                  max(BACKOFF_FIRST_MINUTES, (state.backoff_minutes if state else 0) * 2))
    wait = max(interval, datetime.timedelta(minutes=backoff))
    new = replace(new, next_run=now + wait, backoff_minutes=backoff,
                  failures=(state.failures if state else 0) + 1)
    # Validators are kept only when they still describe the stored copy.
    if state is not None and state.fingerprint == fp and stored is not None \
            and stored.fetched_at is not None and not stale_validators:
        new = replace(new, etag=state.etag, last_modified=state.last_modified)
    return {"status": "error", "error": error, "next_try": _iso(now + wait)}, new


def _fetch_rules(feed: ActiveFeed, settings: FeedsSettings,
                 conditional: Optional[FetchState], new: FetchState, now: datetime.datetime,
                 expires: datetime.datetime, *, transport, resolver) -> tuple[dict, FetchState]:
    """One rule source: download (or read its folder) and swap a new copy into the rule
    store. Raises ``FeedFetchError`` with fixed text."""
    d = feed.feed
    root = settings.rules_root
    try:
        if d.format == "folder":
            tally = rulestore.build(root, d.id, d.kind, d.format, folder=d.path,
                                    fetched_at=now, expires_at=expires,
                                    allow_empty=d.allow_empty)
            return {"status": "read", "files": len(tally.kept),
                    "left_out": sum(tally.left_out.values())}, new
        if d.format == "taxii":
            from agents import taxii

            got_taxii = taxii.fetch(feed, settings, transport=transport, resolver=resolver,
                                    previous=rulestore.rule_files(root.parent, d.id, now=now),
                                    now=now)
            tally = rulestore.build(root, d.id, d.kind, d.format, parts=got_taxii.parts,
                                    fetched_at=now, expires_at=expires,
                                    allow_empty=d.allow_empty)
            return {"status": "fetched", "files": len(tally.kept),
                    "left_out": sum(tally.left_out.values()), "pages": got_taxii.pages,
                    "objects": got_taxii.objects, "full": got_taxii.full}, new
        got = download(feed, settings, transport=transport, resolver=resolver,
                       conditional=conditional)
        if got.status == "not modified":
            rulestore.touch(root, d.id, fetched_at=now, expires_at=expires)
            return {"status": "not modified"}, replace(
                new, etag=conditional.etag if conditional else None,
                last_modified=conditional.last_modified if conditional else None)
        tally = rulestore.build(root, d.id, d.kind, d.format, body=got.body, fetched_at=now,
                                expires_at=expires, allow_empty=d.allow_empty)
    except rulestore.RuleSourceError as exc:
        raise FeedFetchError(f"the rule source is refused: {str(exc)[:200]}") from None
    except OSError as exc:
        raise FeedFetchError(f"the rule store cannot be written ({type(exc).__name__})") \
            from None
    return {"status": "fetched", "files": len(tally.kept),
            "left_out": sum(tally.left_out.values())}, \
        replace(new, etag=got.etag, last_modified=got.last_modified)


def _stored_rules(settings: FeedsSettings) -> dict:
    root = settings.rules_root
    out = {}
    for sid in rulestore.stored_ids(root):
        info = rulestore.source_info(root, sid)
        if info is not None:
            out[sid] = info
    return out


@contextlib.contextmanager
def _fetch_lock(settings: FeedsSettings):
    """One fetch at a time per store; yields False when another holds it."""
    settings.state_file.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(settings.state_file) + ".lock",
                 os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            yield False
            return
        yield True


def _event(state_dir: Path, now: datetime.datetime, feed_id: str, error: str) -> None:
    from agents.ship import _record_event

    with contextlib.suppress(Exception):
        _record_event(state_dir, {"timestamp": now.isoformat(timespec="seconds"),
                                  "event": "feed_fetch_failed", "feed": feed_id,
                                  "error": error})


def run_fetch(settings: FeedsSettings, state_dir, *, only: Optional[str] = None,
              force: bool = False, dry_run: bool = False, transport=None, resolver=None,
              now: Optional[datetime.datetime] = None) -> dict:
    """Fetch every enabled feed that is due (``force``: every enabled feed; ``only``: that
    one) and store each good copy. Feeds turned off are removed from the store after a
    clean read of the catalog and the operator file. Never raises for fetch failures."""
    if not settings.enabled:
        return {"status": "disabled"}
    if not settings.fetch:
        return {"status": "fetch off"}
    now = now or datetime.datetime.now(UTC)
    state_dir = Path(state_dir)
    try:
        feeds, unknown = load_feeds(settings)
    except (CatalogError, OperatorError) as exc:
        error = str(exc)[:300]
        log.error("feeds: %s; nothing fetched", error)
        return {"status": "error", "error": error}
    enabled = [f for f in feeds if f.enabled]
    if only is not None:
        enabled = [f for f in enabled if f.feed.id == only]
        if not enabled:
            return {"status": "error", "error": "no enabled feed has that id"}
    summary: dict = {"status": "done", "feeds": {}}
    if unknown:
        summary["unknown_catalog_ids"] = unknown[:20]
    if dry_run:
        state = load_state(settings.state_file)
        summary.update(status="would fetch", dry_run=True, feeds={
            f.feed.id: {"status": "due" if force or is_due(state.get(f.feed.id),
                                                           f.interval_minutes, now)
                        else "not due"} for f in enabled})
        return summary
    with _fetch_lock(settings) as held:
        if not held:
            return {"status": "busy", "error": "another feed fetch is running"}
        stored = _stored(settings)
        on_ids = {f.feed.id for f in feeds if f.enabled}
        # Each store keeps only the ids of its own kind that are on, so an id that moved
        # between a list kind and a rule kind leaves nothing behind. A STIX source that is on
        # also keeps its row of simple indicators (agents.stixmatch.sync_feed_store).
        on_rules = {f.feed.id for f in feeds if f.enabled and is_rule(f.feed)}
        on_stix = {f.feed.id for f in feeds if f.enabled and f.feed.kind == "stix"}
        removed = []
        for fid in sorted(set(stored) - (on_ids - on_rules) - on_stix):
            try:
                feedstore.remove_feed(settings.store, fid)
                removed.append(fid)
            except feedstore.FeedStoreError:
                log.warning("feeds: a turned-off feed could not be removed from the store")
        for fid in rulestore.stored_ids(settings.rules_root):
            if fid not in on_rules:
                try:
                    rulestore.remove_source(settings.rules_root, fid)
                    removed.append(fid)
                except OSError:
                    log.warning("feeds: a turned-off rule source could not be removed")
        if removed:
            summary["removed"] = sorted(set(removed))
            stored = _stored(settings)
        stored.update(_stored_rules(settings))
        states = load_state(settings.state_file)
        failed = 0
        for f in enabled:
            fid = f.feed.id
            if not force and not is_due(states.get(fid), f.interval_minutes, now):
                summary["feeds"][fid] = {"status": "not due",
                                         "next_run": _iso(states[fid].next_run)}
                continue
            result, states[fid] = _fetch_one(f, states.get(fid), settings, stored.get(fid),
                                             now, transport=transport, resolver=resolver)
            summary["feeds"][fid] = result
            if result["status"] == "error":
                failed += 1
                log.warning("feed %s: %s", fid, result["error"])
                try:
                    if is_rule(f.feed):
                        rulestore.record_error(settings.rules_root, fid, f.feed.kind,
                                               f.feed.format, result["error"], now)
                    else:
                        feedstore.record_error(settings.store, fid, result["error"],
                                               name=f.feed.name, kind=f.feed.kind)
                except (feedstore.FeedStoreError, rulestore.RuleSourceError):
                    log.warning("feed %s: the error could not be recorded in the store", fid)
                _event(state_dir, now, fid, result["error"])
        try:
            save_state(settings.state_file,
                       {fid: s for fid, s in states.items() if fid in on_ids})
        except OSError as exc:
            summary["error"] = f"cannot write the fetch state ({type(exc).__name__})"
    if failed:
        summary["error"] = f"{failed} feed(s) failed" + (
            "; " + summary["error"] if "error" in summary else "")
    return summary


# ---- the command ---------------------------------------------------------------------------

def try_feed(settings: FeedsSettings, feed_id: str, *, transport=None, resolver=None) -> dict:
    """Fetch and parse one feed (on or off) without saving anything: the entry count, the
    dropped count, the first reasons and a few samples."""
    try:
        feeds, _ = resolve(load_catalog(settings.catalog), load_operator(settings.operator_file))
    except (CatalogError, OperatorError) as exc:
        return {"error": str(exc)[:300]}
    match = [f for f in feeds if f.feed.id == feed_id]
    if not match:
        return {"error": "no catalog or custom feed has that id"}
    return try_active(settings, match[0], transport=transport, resolver=resolver)


def try_active(settings: FeedsSettings, feed: ActiveFeed, *, transport=None,
               resolver=None) -> dict:
    """``try_feed`` for a feed definition already in hand (a saved one or one not saved
    yet): download and parse under every URL rule and cap, store nothing."""
    feed_id = feed.feed.id
    if feed.feed.needs_key and not (feed.secret_env or feed.secret_file):
        return {"feed": feed_id, "error": "no key is named for the feed in the feed file"}
    if is_rule(feed.feed):
        return _try_rules(settings, feed, transport=transport, resolver=resolver)
    try:
        got = download(feed, settings, transport=transport, resolver=resolver)
        parsed = parse(feed.feed, got.body, settings)
    except FeedFetchError as exc:
        return {"feed": feed_id, "error": str(exc)[:300]}
    except feedparse.FeedParseError as exc:
        return {"feed": feed_id, "error": f"the feed is refused: {str(exc)[:200]}"}
    except Exception as exc:  # noqa: BLE001 - the type only
        return {"feed": feed_id, "error": f"the test failed ({type(exc).__name__})"}
    samples = [str(e) for e in parsed.entries[:MAX_SAMPLES]]
    return {"feed": feed_id, "status": "ok", "bytes": len(got.body),
            "entries": len(parsed.entries), "dropped": parsed.dropped,
            "reasons": list(parsed.reasons), "samples": samples}


def _try_rules(settings: FeedsSettings, feed: ActiveFeed, *, transport=None,
               resolver=None) -> dict:
    """``try_active`` for a rule source: the files kept, the files left out by reason and
    up to five kept files by Winnie's name and size. No rule text."""
    d = feed.feed
    size = 0
    try:
        if d.format == "folder":
            tally = rulestore.collect(d.kind, d.format, folder=d.path)
        elif d.format == "taxii":
            from agents import taxii

            got_taxii = taxii.fetch(feed, settings, transport=transport, resolver=resolver,
                                    now=datetime.datetime.now(UTC))
            size = sum(len(p) for p in got_taxii.parts)
            tally = rulestore.collect(d.kind, d.format, parts=got_taxii.parts)
        else:
            got = download(feed, settings, transport=transport, resolver=resolver)
            size = len(got.body)
            tally = rulestore.collect(d.kind, d.format, body=got.body)
    except FeedFetchError as exc:
        return {"feed": d.id, "error": str(exc)[:300]}
    except rulestore.RuleSourceError as exc:
        return {"feed": d.id, "error": f"the rule source is refused: {str(exc)[:200]}"}
    except Exception as exc:  # noqa: BLE001 - the type only
        return {"feed": d.id, "error": f"the test failed ({type(exc).__name__})"}
    kept = [{"name": n, "bytes": s} for n, s in list(tally.kept.items())[:MAX_SAMPLES]]
    return {"feed": d.id, "status": "ok", "rule": True, "kind": d.kind, "bytes": size,
            "files": len(tally.kept), "total_bytes": tally.total_bytes,
            "left_out": dict(sorted(tally.left_out.items())), "kept": kept}


def status(settings: FeedsSettings, now: Optional[datetime.datetime] = None) -> dict:
    """Per feed: on or off, interval, next run, failures, and the store's entry count,
    fetch time, expiry, last error and stale flag."""
    now = now or datetime.datetime.now(UTC)
    out: dict = {"enabled": settings.enabled, "fetch": settings.fetch, "feeds": []}
    try:
        feeds, unknown = resolve(load_catalog(settings.catalog),
                                 load_operator(settings.operator_file))
    except (CatalogError, OperatorError) as exc:
        out["error"] = str(exc)[:300]
        feeds, unknown = [], []
    if unknown:
        out["unknown_catalog_ids"] = unknown[:20]
    states = load_state(settings.state_file)
    stored = _stored(settings)
    rules = {sid: rulestore.source_info(settings.rules_root, sid, now)
             for sid in rulestore.stored_ids(settings.rules_root)}
    for f in feeds:
        st, sv = states.get(f.feed.id), stored.get(f.feed.id)
        if is_rule(f.feed):
            info = rules.get(f.feed.id)
            out["feeds"].append({
                "id": f.feed.id, "name": f.feed.name, "kind": f.feed.kind, "rule": True,
                "format": f.feed.format, "source": "custom" if f.custom else "catalog",
                "on": f.enabled, "interval_minutes": f.interval_minutes,
                "terms_url": f.feed.terms_url,
                "next_run": _iso(st.next_run) if st else None,
                "failures": st.failures if st else 0,
                "files": info.file_count if info else 0,
                "left_out": info.left_out if info else {},
                "fetched_at": info.fetched_at if info else None,
                "expires_at": info.expires_at if info else None,
                "stale": info.stale if info else False,
                "last_error": info.last_error if info else None})
            continue
        out["feeds"].append({
            "id": f.feed.id, "name": f.feed.name, "kind": f.feed.kind,
            "source": "custom" if f.custom else "catalog", "on": f.enabled,
            "interval_minutes": f.interval_minutes, "terms_url": f.feed.terms_url,
            "next_run": _iso(st.next_run) if st else None,
            "failures": st.failures if st else 0,
            "entries": sv.entry_count if sv else 0,
            "fetched_at": sv.fetched_at if sv else None,
            "expires_at": sv.expires_at if sv else None,
            "stale": sv.stale if sv else False,
            "last_error": sv.last_error if sv else None})
    return out


def _status_text(report: dict) -> str:
    lines = [f"feeds: {'on' if report.get('enabled') else 'off'} ([feeds] enabled)"
             + ("; fetching is off in this process ([feeds] fetch)"
                if report.get("enabled") and report.get("fetch") is False else "")]
    if report.get("error"):
        lines.append(f"error: {report['error']}")
    for f in report["feeds"]:
        state = "on " if f["on"] else "off"
        extra = []
        if f["fetched_at"]:
            extra.append(f"fetched {f['fetched_at']}")
        if f["stale"]:
            extra.append("stale")
        if f["next_run"] and f["on"]:
            extra.append(f"next {f['next_run']}")
        if f["last_error"]:
            extra.append(f"last error: {f['last_error']}")
        if f.get("rule"):
            lines.append(f"{state} {f['id']:<24} {f['files']:>9} files    "
                         + "; ".join([f"{f['kind']} rules", *extra]))
            continue
        lines.append(f"{state} {f['id']:<24} {f['entries']:>9} entries  "
                     + "; ".join(extra))
    return "\n".join(lines)


def _test_text(report: dict) -> str:
    if "error" in report:
        return f"{report.get('feed', '')}: {report['error']}".strip(": ")
    if report.get("rule"):
        left = report["left_out"]
        lines = [f"{report['feed']}: {report['files']} {report['kind']} rule files kept "
                 f"({report['total_bytes']} bytes), {sum(left.values())} left out"]
        lines += [f"  left out: {reason}: {n}" for reason, n in left.items()]
        lines += [f"  kept: {k['name']} ({k['bytes']} bytes)" for k in report["kept"]]
        return "\n".join(lines)
    lines = [f"{report['feed']}: {report['entries']} entries, {report['dropped']} dropped, "
             f"{report['bytes']} bytes"]
    lines += [f"  dropped: {r}" for r in report["reasons"]]
    lines += [f"  sample: {s}" for s in report["samples"]]
    return "\n".join(lines)


def _fetch_text(report: dict) -> str:
    lines = [f"feeds fetch: {report.get('status')}"]
    for fid, r in report.get("feeds", {}).items():
        detail = r.get("error") or (f"{r['entries']} entries, {r['dropped']} dropped"
                                    if "entries" in r else
                                    f"{r['files']} files, {r['left_out']} left out"
                                    if "files" in r else r.get("next_run") or "")
        if "pages" in r and not r.get("error"):
            detail += (f", {r['pages']} pages, {r['objects']} objects, "
                       + ("full read" if r.get("full") else "added since the last read"))
        lines.append(f"  {fid}: {r['status']}" + (f" ({detail})" if detail else ""))
    if report.get("error"):
        lines.append(f"error: {report['error']}")
    return "\n".join(lines)


def command(settings: FeedsSettings, action: Optional[str], feed_id: Optional[str],
            state_dir, *, force: bool = False, dry_run: bool = False, transport=None,
            resolver=None, now: Optional[datetime.datetime] = None) -> dict:
    """``feeds fetch [--force] [<id>]``, ``feeds status`` and ``feeds test <id>``. The
    result carries ``text`` for the terminal and ``error`` on failure."""
    if action == "fetch":
        if not settings.enabled:
            out = {"status": "disabled", "error": "[feeds] enabled is off; nothing fetched"}
        elif not settings.fetch:
            out = {"status": "fetch off",
                   "error": "[feeds] fetch is off in this process; nothing fetched"}
        else:
            out = run_fetch(settings, state_dir, only=feed_id, force=force, dry_run=dry_run,
                            transport=transport, resolver=resolver, now=now)
        return {"text": _fetch_text(out), **out}
    if action == "status":
        out = status(settings, now)
        return {"text": _status_text(out), **out}
    if action == "test":
        if not feed_id:
            return {"error": "feeds test needs a feed id"}
        out = try_feed(settings, feed_id, transport=transport, resolver=resolver)
        return {"text": _test_text(out), **out}
    return {"error": "feeds takes fetch, status or test"}

