"""TAXII 2.1 collections as STIX rule sources (feed format ``taxii``, kind ``stix``).

A source's URL is a collection's objects endpoint, ``{api-root}/collections/{id}/objects/``.
A fetch asks for ``application/taxii+json;version=2.1`` one page at a time (``limit``), sends
the envelope's ``next`` back while ``more`` is true, and stops at ``[feeds] taxii_max_pages``
pages or ``taxii_max_objects`` objects: a collection with more left than that is an error, and
the last good copy is kept. Every request goes through the feed fetcher's own GET (the host's
checked, pinned address, no redirect, the same byte cap over all pages and one deadline for
them), and the key header the source names is sent on each request and never logged.

After a full fetch, the next ones ask only for what was added since (``added_after``, from
the ``X-TAXII-Date-Added-Last`` header) and merge it into the stored copy, the newest
``modified`` of each object winning. A full fetch is made again when there is no fresh
stored copy, the watermark is missing, or the last full fetch is older than the source's
``expires_hours``, so objects the server dropped leave the copy. The merged objects are
written as bundle files of at most ``PART_BYTES`` each; the first one carries the
watermark in its ``x_winnie_taxii`` property.

Messages are fixed text: nothing from the URL's query, the ``next`` value, the headers or
the content reaches one."""

from __future__ import annotations

import datetime
import hashlib
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import quote, urlsplit

UTC = datetime.timezone.utc
MEDIA_TYPE = "application/taxii+json;version=2.1"
FORMAT = "taxii"
DEFAULT_MAX_PAGES = 100
MAX_MAX_PAGES = 10_000
DEFAULT_MAX_OBJECTS = 50_000
MAX_MAX_OBJECTS = 1_000_000
PAGE_LIMIT = 1000                       # objects asked for per page
MAX_NEXT_LEN = 1024
MAX_DEPTH = 64                          # JSON nesting in one page
MAX_OBJECT_BYTES = 1024 * 1024          # one object, as compact JSON
PART_BYTES = 4 * 1024 * 1024            # one stored bundle file (below the STIX file cap)
STATE_KEY = "x_winnie_taxii"

COLLECTION_PATH_RE = re.compile(r"(?:/[A-Za-z0-9._~%-]{1,128})*/collections/"
                                r"[A-Za-z0-9._~%-]{1,128}/objects/")
_TIME_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z")
_OBJECT_ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}--[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-"
                           r"[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def check_collection_url(url: str) -> None:
    """Raises ValueError unless the URL's path is a collection's objects endpoint with no
    query string (the fetch adds its own)."""
    parts = urlsplit(url)
    if parts.query or "?" in url:
        raise ValueError("a TAXII URL must not have a query string")
    if not COLLECTION_PATH_RE.fullmatch(parts.path or ""):
        raise ValueError("a TAXII URL must end in /collections/<id>/objects/")


@dataclass
class Result:
    parts: list = field(default_factory=list)      # bundle files to store
    pages: int = 0
    objects: int = 0                                # objects in the stored copy
    added: int = 0                                  # objects read in this fetch
    dropped: int = 0                                # objects without a valid type and id
    full: bool = True


def _when(value: object) -> Optional[datetime.datetime]:
    if not isinstance(value, str) or len(value) > 40 or not _TIME_RE.fullmatch(value):
        return None
    head, _, frac = value[:-1].partition(".")
    try:
        dt = datetime.datetime.strptime(head, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=UTC)
    except ValueError:
        return None
    return dt + datetime.timedelta(microseconds=int((frac + "000000")[:6])) if frac else dt


def _depth_ok(doc: object, cap: int) -> bool:
    stack = [(doc, 1)]
    while stack:
        value, depth = stack.pop()
        if depth > cap:
            return False
        if isinstance(value, dict):
            stack.extend((v, depth + 1) for v in value.values())
        elif isinstance(value, list):
            stack.extend((v, depth + 1) for v in value)
    return True


def previous_copy(files) -> tuple[dict, dict]:
    """The stored copy's objects by id and its ``x_winnie_taxii`` state, from the source's
    stored files (``rulestore.rule_files``). Anything unreadable gives nothing."""
    objects: dict = {}
    state: dict = {}
    for _name, data in files:
        try:
            doc = json.loads(data)
        except (ValueError, RecursionError):
            continue
        if not isinstance(doc, dict) or not isinstance(doc.get("objects"), list):
            continue
        if isinstance(doc.get(STATE_KEY), dict):
            state = doc[STATE_KEY]
        for obj in doc["objects"]:
            if isinstance(obj, dict) and isinstance(obj.get("id"), str):
                objects[obj["id"]] = obj
    return objects, state


def _newer(a: dict, b: dict) -> bool:
    """Whether ``a`` is at least as new as ``b`` by ``modified`` (or ``created``)."""
    def stamp(o: dict) -> datetime.datetime:
        return _when(o.get("modified")) or _when(o.get("created")) or \
            datetime.datetime.min.replace(tzinfo=UTC)
    return stamp(a) >= stamp(b)


def bundle_parts(objects: list, state: dict, part_bytes: int = PART_BYTES) -> list[bytes]:
    """The objects as bundle files of at most ``part_bytes`` each (an object larger than
    that has a file of its own); the first file carries ``state``."""
    chunks: list[list] = [[]]
    size = 0
    for obj in objects:
        n = len(json.dumps(obj, separators=(",", ":")).encode()) + 1
        if chunks[-1] and size + n > part_bytes:
            chunks.append([])
            size = 0
        chunks[-1].append(obj)
        size += n
    out = []
    for i, chunk in enumerate(chunks):
        body = json.dumps(chunk, separators=(",", ":"), sort_keys=True)
        bid = uuid.UUID(hashlib.sha256(body.encode()).hexdigest()[:32])
        doc: dict = {"type": "bundle", "id": f"bundle--{bid}", "objects": chunk}
        if i == 0:
            doc[STATE_KEY] = state
        out.append(json.dumps(doc, separators=(",", ":"), sort_keys=True).encode())
    return out


def fetch(feed, settings, *, transport, resolver, previous=(), now: datetime.datetime,
          clock=time.monotonic) -> Result:
    """Read the collection (in full, or what was added since the stored copy) and return
    the bundle files to store. Raises ``feeds.FeedFetchError`` with fixed text; the caller
    then keeps the last good copy."""
    from agents import feeds

    d = feed.feed
    base = feeds.check_url(d.url)
    transport = transport if transport is not None else feeds.UrlTransport()
    try:
        check_collection_url(base)
    except ValueError as exc:
        raise feeds.FeedFetchError(str(exc)) from None
    max_bytes, _ = feeds._caps(d, settings)
    max_pages = getattr(settings, "taxii_max_pages", DEFAULT_MAX_PAGES)
    max_objects = getattr(settings, "taxii_max_objects", DEFAULT_MAX_OBJECTS)
    old, state = previous_copy(previous)
    full_at = _when(state.get("full_at")) if isinstance(state, dict) else None
    added_last = state.get("added_last") if isinstance(state, dict) else None
    full = not old or _when(added_last) is None or full_at is None or \
        now - full_at >= datetime.timedelta(hours=d.expires_hours)
    headers = {"User-Agent": feeds.USER_AGENT, "Accept": MEDIA_TYPE,
               "Accept-Encoding": "gzip"}
    headers.update(feeds._key_header(feed))
    out = Result(full=full)
    got_objects: dict = {}
    watermark = None if full else added_last
    started = clock()
    spent = 0
    inflated = 0
    token: Optional[str] = None
    while True:
        if out.pages >= max_pages:
            raise feeds.FeedFetchError(f"the collection holds more than {max_pages} pages; "
                                       "the last good copy is kept")
        query = [f"limit={PAGE_LIMIT}"]
        if not full:
            query.append("added_after=" + quote(added_last, safe=""))
        if token is not None:
            query.append("next=" + quote(token, safe=""))
        left = settings.timeout_seconds - (clock() - started)
        if left <= 0:
            raise feeds.FeedFetchError(
                f"the download took longer than {settings.timeout_seconds:g} seconds")
        status, got, body = feeds._get(base + "?" + "&".join(query), dict(headers), settings,
                                       max_bytes - spent, transport, resolver, timeout=left)
        out.pages += 1
        if 300 <= status < 400:
            raise feeds.FeedFetchError(f"redirect refused (HTTP {status})")
        if status != 200:
            raise feeds.FeedFetchError(f"HTTP {status}")
        body = body or b""
        spent += len(body)
        if spent > max_bytes:
            raise feeds.FeedFetchError(f"the download is larger than {max_bytes} bytes")
        encoding = got.get("content-encoding", "").strip().lower()
        if encoding in ("gzip", "x-gzip"):
            # The decompressed bound covers every page of the fetch together.
            body = feeds.gunzip(body, max_bytes - inflated)
        elif encoding not in ("", "identity"):
            raise feeds.FeedFetchError("the answer uses an encoding other than gzip")
        inflated += len(body)
        if inflated > max_bytes:
            raise feeds.FeedFetchError(
                f"the download is larger than {max_bytes} bytes once decompressed")
        media = got.get("content-type", "").split(";", 1)[0].strip().lower()
        if media != "application/taxii+json":
            raise feeds.FeedFetchError("the answer is not application/taxii+json")
        try:
            page = json.loads(body.decode("utf-8"))
        except (ValueError, RecursionError):
            raise feeds.FeedFetchError("a page of the collection is not valid JSON") from None
        if not isinstance(page, dict) or not _depth_ok(page, MAX_DEPTH):
            raise feeds.FeedFetchError("a page of the collection is not a TAXII envelope")
        objects = page.get("objects", [])
        more = page.get("more", False)
        if not isinstance(objects, list) or not isinstance(more, bool):
            raise feeds.FeedFetchError("a page of the collection is not a TAXII envelope")
        for obj in objects:
            if not (isinstance(obj, dict) and isinstance(obj.get("type"), str)
                    and isinstance(obj.get("id"), str)
                    and _OBJECT_ID_RE.fullmatch(obj["id"])):
                out.dropped += 1
                continue
            if len(json.dumps(obj, separators=(",", ":"))) > MAX_OBJECT_BYTES:
                raise feeds.FeedFetchError(f"an object of the collection is larger than "
                                           f"{MAX_OBJECT_BYTES} bytes; the last good copy "
                                           "is kept")
            out.added += 1
            had = got_objects.get(obj["id"])
            if had is None or _newer(obj, had):
                got_objects[obj["id"]] = obj
        if len(got_objects) > max_objects:
            raise feeds.FeedFetchError(f"the collection holds more than {max_objects} "
                                       "objects; the last good copy is kept")
        last = got.get("x-taxii-date-added-last", "").strip()
        if _when(last) is not None and (watermark is None or _when(last) > _when(watermark)):
            watermark = last
        if not more:
            break
        nxt = page.get("next")
        if not (isinstance(nxt, str) and 0 < len(nxt) <= MAX_NEXT_LEN
                and all(0x20 <= ord(c) <= 0x7E for c in nxt)):
            raise feeds.FeedFetchError("a page says more follows but gives no usable next")
        token = nxt
    merged = {} if full else dict(old)
    for oid, obj in got_objects.items():
        had = merged.get(oid)
        if had is None or _newer(obj, had):
            merged[oid] = obj
    if len(merged) > max_objects:
        raise feeds.FeedFetchError(f"the collection holds more than {max_objects} objects; "
                                   "the last good copy is kept")
    out.objects = len(merged)
    new_state = {"added_last": watermark,
                 "full_at": (now if full else full_at).strftime("%Y-%m-%dT%H:%M:%SZ")}
    out.parts = bundle_parts([merged[k] for k in sorted(merged)], new_state)
    return out
