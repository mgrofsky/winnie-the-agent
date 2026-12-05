"""Turn a downloaded threat feed body into normalized entries.

Formats:

- ``lines``: one value per line. ``#`` and ``;`` start a comment at the start of a line or
  after whitespace; blank lines are skipped; the first whitespace-separated word is the value
  (or ``start - end`` when the second word is a dash).
- ``csv``: one row per line, the value in a named column (``has_header``) or a numbered one
  (counted from 0). Lines starting with ``#`` are comments.
- ``json``: ``list_path`` (dotted keys, empty for the top level) names the list, and
  ``value_path`` (dotted keys, empty for the item itself) the value in each item.
- ``jsonl``: one JSON object per line, ``value_path`` names the value in each object. An
  object without that field (a metadata line) is skipped; a line that is not an object, or
  whose value is not a string or does not normalize, is dropped.

Kinds and their normalized form:

- ``address``: an IPv4 or IPv6 address, CIDR or ``start-end`` range, as a list of networks.
  IPv4-mapped IPv6 becomes IPv4; an IPv6 network longer than /64 widens to its /64. A
  network that is not wholly public, an IPv4 network wider than /8 or an IPv6 network wider
  than /19 is dropped (a range drops whole when any of its networks would).
- ``hash``: a SHA-256, 64 hex characters, lowercased (or its 32 raw bytes, ``compact``).
- ``domain``: lowercased, trailing dot removed, labels checked, length bounded.
- ``url``: ``http`` or ``https`` with a host, length bounded, no spaces or control characters.

The body is read as UTF-8 line by line (a line that does not decode is dropped) after a BOM
is stripped. A line over ``max_line_bytes`` is dropped. More than ``max_entries`` accepted
entries, more than ``MAX_RANGE_VALUES`` address ranges or ranges that split into more than
``MAX_RANGE_NETWORKS`` networks, or no entries at all, fail the whole parse with
``FeedParseError``.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterator, Optional
from urllib.parse import urlsplit

from agents.addresses import is_public

FORMATS = ("lines", "csv", "json", "jsonl")
KINDS = ("address", "hash", "domain", "url")

MIN_IPV4_PREFIX = 8         # an IPv4 network wider than /8 is refused
MIN_IPV6_PREFIX = 19        # an IPv6 network wider than /19 is refused
IPV6_KEY_PREFIX = 64        # IPv6 is kept at /64 or wider
MAX_REASONS = 5
MAX_PREVIEW = 40
MAX_DOMAIN_LEN = 253
MAX_URL_LEN = 2048
MAX_JSON_DEPTH = 32
MAX_PATH_PARTS = 8
MAX_COLUMN = 1024
# A ``start-end`` range costs far more to normalize than a single address or CIDR, so a feed
# with more range values than this fails the parse rather than holding the fetch for minutes.
MAX_RANGE_VALUES = 50_000
# What a range costs is the number of networks it splits into (up to about 200 for a wide
# IPv6 range), so the networks from all of a feed's ranges are capped too.
MAX_RANGE_NETWORKS = 500_000
_PATH_PART = re.compile(r"[A-Za-z0-9_$@-][A-Za-z0-9_$@.-]{0,63}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
_INLINE_COMMENT = re.compile(r"\s[#;]")
# One pass over strings and brackets. Possessive quantifiers and an unterminated string that
# runs to the end keep this linear on hostile input.
_JSON_TOKEN = re.compile(rb'"(?:[^"\\]++|\\.)*+(?:"|\\?\Z)|[\[\]{}]', re.DOTALL)
_BOM = b"\xef\xbb\xbf"

# Special-purpose blocks a wide network must not contain part of. A network wholly inside
# one is refused by ``is_public`` on its two ends; these catch one that straddles a block.
_NON_PUBLIC_V4 = tuple(ipaddress.IPv4Network(c) for c in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"))
_NON_PUBLIC_V6 = tuple(ipaddress.IPv6Network(c) for c in (
    "::/96", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23",
    "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10",
    "ff00::/8"))

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class FeedParseError(ValueError):
    """The body as a whole cannot be used. The message quotes at most a short slice."""


@dataclass(frozen=True)
class ParseResult:
    kind: str
    entries: tuple            # networks for ``address``, strings otherwise (32 raw bytes per
                              # hash with ``compact``); deduplicated
    dropped: int              # values and lines that were refused
    reasons: tuple = field(default_factory=tuple)   # the first few, each bounded


class _Drops:
    def __init__(self) -> None:
        self.count = 0
        self.reasons: list[str] = []

    def add(self, reason: str, sample: object = None) -> None:
        self.count += 1
        if len(self.reasons) < MAX_REASONS:
            self.reasons.append(reason if sample is None else "%s: %s" % (reason,
                                                                         preview(sample)))


def preview(value: object) -> str:
    """A bounded, printable slice of untrusted input for a message."""
    if isinstance(value, bytes):
        value = value[: MAX_PREVIEW * 4].decode("utf-8", "replace")
    text = str(value)
    short = text[:MAX_PREVIEW]
    return repr(short) + ("..." if len(text) > MAX_PREVIEW else "")


# ---- normalizers ---------------------------------------------------------------------------

def _unmap(net: Network) -> Network:
    if isinstance(net, ipaddress.IPv6Network) and net.prefixlen >= 96:
        mapped = net.network_address.ipv4_mapped
        if mapped is not None:
            return ipaddress.IPv4Network((mapped, net.prefixlen - 96))
    return net


def _wholly_public(net: Network) -> bool:
    """Every address of ``net`` is public by ``agents.addresses.is_public``."""
    if not (is_public(str(net.network_address)) and is_public(str(net.broadcast_address))):
        return False
    for block in (_NON_PUBLIC_V4 if net.version == 4 else _NON_PUBLIC_V6):
        if net.overlaps(block) and not net.subnet_of(block):  # type: ignore[arg-type]
            # ``net`` holds part of a special block: allowed only when the block itself is
            # treated as public (``public_for_tests``).
            if not (is_public(str(block.network_address))
                    and is_public(str(block.broadcast_address))):
                return False
    return True


def _check_network(net: Network) -> tuple[Optional[Network], str]:
    """The network as stored, or None with the reason it is refused."""
    net = _unmap(net)
    if net.version == 4:
        if net.prefixlen < MIN_IPV4_PREFIX:
            return None, "IPv4 network wider than /%d" % MIN_IPV4_PREFIX
    else:
        if net.prefixlen < MIN_IPV6_PREFIX:
            return None, "IPv6 network wider than /%d" % MIN_IPV6_PREFIX
        if net.prefixlen > IPV6_KEY_PREFIX:
            net = net.supernet(new_prefix=IPV6_KEY_PREFIX)
    if not _wholly_public(net):
        return None, "not a public address"
    return net, ""


def _parse_ip(text: str):
    ip = ipaddress.ip_address(text.split("%", 1)[0])
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip


def normalize_address(text: str) -> tuple[list[Network], str]:
    """The networks for one address, CIDR or range, or ([], reason)."""
    nets, reason, _pieces = _normalize_address(text)
    return nets, reason


def _normalize_address(text: str) -> tuple[list[Network], str, int]:
    """``normalize_address`` plus the number of networks checked, which is what a range
    costs."""
    text = text.strip()
    if not text or len(text) > 100:
        return [], "not an address", 0
    try:
        if "-" in text and "/" not in text:
            a, b = (part.strip() for part in text.split("-", 1))
            start, end = _parse_ip(a), _parse_ip(b)
            if start.version != end.version or int(start) > int(end):
                return [], "not an address range", 0
            if start.version == 4:
                if int(end) - int(start) >= 1 << (32 - MIN_IPV4_PREFIX):
                    return [], "IPv4 network wider than /%d" % MIN_IPV4_PREFIX, 0
            elif (int(end) >> 64) - (int(start) >> 64) >= 1 << (64 - MIN_IPV6_PREFIX):
                return [], "IPv6 network wider than /%d" % MIN_IPV6_PREFIX, 0
            nets: list[Network] = list(ipaddress.summarize_address_range(start, end))
        elif "/" in text:
            nets = [ipaddress.ip_network(text, strict=False)]
        else:
            ip = _parse_ip(text)
            nets = [ipaddress.ip_network(ip)]
    except ValueError:
        return [], "not an address", 0
    out: list[Network] = []
    for i, net in enumerate(nets):
        checked, reason = _check_network(net)
        if checked is None:
            return [], reason, i + 1
        if checked not in out:      # IPv6 pieces can widen to the same /64
            out.append(checked)
    return out, "", len(nets)


def normalize_hash(text: str) -> Optional[str]:
    s = text.strip().lower()
    return s if _SHA256.fullmatch(s) else None


def normalize_domain(text: str) -> Optional[str]:
    s = text.strip().lower()
    if s.endswith("."):
        s = s[:-1]
    if not s or len(s) > MAX_DOMAIN_LEN or not s.isascii():
        return None
    labels = s.split(".")
    if len(labels) < 2 or not all(_LABEL.fullmatch(label) for label in labels):
        return None
    if labels[-1].isdigit():
        return None
    return s


def normalize_url(text: str) -> Optional[str]:
    s = text.strip()
    if not s or len(s) > MAX_URL_LEN or not s.isascii():
        return None
    if any(ord(ch) < 0x21 or ord(ch) == 0x7F for ch in s):
        return None
    try:
        parts = urlsplit(s)
        host = parts.hostname
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not host:
        return None
    return scheme + s[len(parts.scheme):]


def normalize_value(kind: str, text: str) -> Optional[str]:
    """The normalized hash, domain or URL, or None."""
    if not isinstance(text, str):
        return None
    if kind == "hash":
        return normalize_hash(text)
    if kind == "domain":
        return normalize_domain(text)
    if kind == "url":
        return normalize_url(text)
    return None


# ---- reading the body ----------------------------------------------------------------------

def _raw_lines(body: bytes) -> Iterator[bytes]:
    """The body's lines split on ``\\n`` only, as ``body.split(b"\\n")`` gives them, one at a
    time, so a large body is never held a second time as a list of lines."""
    start = len(_BOM) if body.startswith(_BOM) else 0
    while True:
        end = body.find(b"\n", start)
        if end < 0:
            yield body[start:]
            return
        yield body[start:end]
        start = end + 1


def _lines(body: bytes, max_line_bytes: int, drops: _Drops) -> Iterator[str]:
    """Decoded lines, split on ``\\n`` only; over-long and undecodable lines are dropped."""
    for raw in _raw_lines(body):
        if raw.endswith(b"\r"):
            raw = raw[:-1]
        if len(raw) > max_line_bytes:
            drops.add("line over %d bytes" % max_line_bytes)
            continue
        try:
            yield raw.decode("utf-8")
        except UnicodeDecodeError:
            drops.add("line is not UTF-8", raw)


def _strip_comment(line: str) -> str:
    s = line.strip()
    if not s or s[0] in "#;":
        return ""
    m = _INLINE_COMMENT.search(s)
    if m:
        s = s[: m.start()]
    return s.strip()


def _values_lines(body, max_line_bytes, drops) -> Iterator[str]:
    for line in _lines(body, max_line_bytes, drops):
        s = _strip_comment(line)
        if s:
            words = s.split()
            if len(words) >= 3 and words[1] == "-":     # a range written "start - end"
                yield words[0] + "-" + words[2]
            else:
                yield words[0]


def _values_csv(body, max_line_bytes, drops, column, has_header) -> Iterator[str]:
    if isinstance(column, bool) or column is None:
        raise FeedParseError("csv needs a column name or number")
    if isinstance(column, int):
        if not 0 <= column <= MAX_COLUMN:
            raise FeedParseError("csv column number out of range")
    elif not isinstance(column, str) or not column or len(column) > 64:
        raise FeedParseError("csv column name must be 1 to 64 characters")
    elif not has_header:
        raise FeedParseError("a named csv column needs has_header")
    index: Optional[int] = column if isinstance(column, int) else None
    header_seen = not has_header
    for line in _lines(body, max_line_bytes, drops):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        # Each line is its own CSV document, so one unbalanced quote affects one line.
        try:
            row = next(csv.reader([line], strict=True))
        except (csv.Error, StopIteration):
            drops.add("csv line does not parse", line)
            continue
        if not header_seen:
            header_seen = True
            if index is None:
                names = [c.strip() for c in row]
                if column not in names:
                    raise FeedParseError("csv header has no column %s" % preview(column))
                index = names.index(column)  # type: ignore[arg-type]
            continue
        if index is None or index >= len(row):
            drops.add("csv line has no column %s" % preview(column), line)
            continue
        yield row[index]


def _check_json_depth(data: bytes) -> None:
    depth = 0
    for m in _JSON_TOKEN.finditer(data):
        token = m.group()
        if token[:1] == b'"':
            continue
        if token in (b"[", b"{"):
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise FeedParseError("json nested deeper than %d" % MAX_JSON_DEPTH)
        else:
            depth -= 1


def _path_parts(path: Optional[str], what: str) -> list[str]:
    if path is None or path == "":
        return []
    if not isinstance(path, str):
        raise FeedParseError("%s must be a dotted path" % what)
    parts = path.split(".")
    if len(parts) > MAX_PATH_PARTS or not all(_PATH_PART.fullmatch(p) for p in parts):
        raise FeedParseError("%s is not a valid dotted path" % what)
    return parts


_MISSING = object()


def _walk(obj: Any, parts: list[str]) -> Any:
    """The value at ``parts``, or ``_MISSING`` when the path is absent."""
    for p in parts:
        if not isinstance(obj, dict) or p not in obj:
            return _MISSING
        obj = obj[p]
    return obj


def _json_value(item: Any, parts: list[str], drops: _Drops) -> Optional[str]:
    value = _walk(item, parts)
    if isinstance(value, str):
        return value
    drops.add("json value is not a string",
              "missing" if value is _MISSING else type(value).__name__)
    return None


def _values_json(body, max_entries, list_path, value_path, drops) -> Iterator[str]:
    list_parts = _path_parts(list_path, "list_path")
    value_parts = _path_parts(value_path, "value_path")
    if body.startswith(_BOM):
        body = body[len(_BOM):]
    _check_json_depth(body)
    try:
        doc = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise FeedParseError("json does not parse (%s)" % type(exc).__name__) from None
    items = _walk(doc, list_parts)
    if not isinstance(items, list):
        raise FeedParseError("json list_path does not name a list")
    if len(items) > max_entries:
        raise FeedParseError("json list over %d items" % max_entries)
    for item in items:
        value = _json_value(item, value_parts, drops)
        if value is not None:
            yield value


def _values_jsonl(body, max_line_bytes, value_path, drops) -> Iterator[str]:
    value_parts = _path_parts(value_path, "value_path")
    if not value_parts:
        raise FeedParseError("jsonl needs value_path")
    for line in _lines(body, max_line_bytes, drops):
        s = line.strip()
        if not s:
            continue
        try:
            _check_json_depth(s.encode("utf-8"))
            obj = json.loads(s)
        except (FeedParseError, ValueError, RecursionError):
            drops.add("jsonl line does not parse", s)
            continue
        if not isinstance(obj, dict):
            drops.add("jsonl line is not an object", s)
            continue
        if _walk(obj, value_parts) is _MISSING:
            continue        # an object without the field (metadata) is skipped, not dropped
        value = _json_value(obj, value_parts, drops)
        if value is not None:
            yield value


# ---- the parse -----------------------------------------------------------------------------

def parse_feed(body: bytes, *, fmt: str, kind: str, column: Optional[int | str] = None,
               has_header: bool = False, list_path: Optional[str] = None,
               value_path: Optional[str] = None, max_entries: int, max_line_bytes: int,
               allow_empty: bool = False, compact: bool = False) -> ParseResult:
    """Parse a feed body. Raises ``FeedParseError`` when the body cannot be used: a bad
    format or option, more than ``max_entries`` entries, or no accepted entries (unless
    ``allow_empty`` and nothing was dropped either).

    ``compact`` changes a ``hash`` feed's entries to the 32 raw bytes of each SHA-256, in no
    set order, which is what the store keeps (``feedstore.replace_feed`` takes them as they
    are) at less than half the memory of the hex strings. Other kinds are unchanged."""
    try:
        return _parse(body, fmt=fmt, kind=kind, column=column, has_header=has_header,
                      list_path=list_path, value_path=value_path, max_entries=max_entries,
                      max_line_bytes=max_line_bytes, allow_empty=allow_empty,
                      compact=bool(compact) and kind == "hash")
    except FeedParseError:
        raise
    except Exception as exc:  # noqa: BLE001 - hostile input never escapes as anything else
        raise FeedParseError("feed does not parse (%s)" % type(exc).__name__) from None


def _parse(body, *, fmt, kind, column, has_header, list_path, value_path, max_entries,
           max_line_bytes, allow_empty, compact=False) -> ParseResult:
    if fmt not in FORMATS:
        raise FeedParseError("unknown format %s" % preview(fmt))
    if kind not in KINDS:
        raise FeedParseError("unknown kind %s" % preview(kind))
    if not isinstance(body, (bytes, bytearray)):
        raise FeedParseError("body must be bytes")
    if not isinstance(max_entries, int) or max_entries < 1:
        raise FeedParseError("max_entries must be a positive integer")
    if not isinstance(max_line_bytes, int) or max_line_bytes < 1:
        raise FeedParseError("max_line_bytes must be a positive integer")
    body = bytes(body)
    drops = _Drops()
    if fmt == "lines":
        values = _values_lines(body, max_line_bytes, drops)
    elif fmt == "csv":
        values = _values_csv(body, max_line_bytes, drops, column, has_header)
    elif fmt == "json":
        values = _values_json(body, max_entries, list_path, value_path, drops)
    else:
        values = _values_jsonl(body, max_line_bytes, value_path, drops)

    if compact:
        return _parse_compact_hashes(values, max_entries, allow_empty, drops)
    seen: set = set()
    entries: list = []
    ranges = range_networks = 0
    for value in values:
        if kind == "address":
            is_range = "-" in value and "/" not in value
            if is_range:
                ranges += 1
                if ranges > MAX_RANGE_VALUES:
                    raise FeedParseError("feed over %d address ranges" % MAX_RANGE_VALUES)
            nets, reason, pieces = _normalize_address(value)
            if is_range:
                range_networks += pieces
                if range_networks > MAX_RANGE_NETWORKS:
                    raise FeedParseError("feed ranges split into over %d networks"
                                         % MAX_RANGE_NETWORKS)
            if not nets:
                drops.add(reason, value)
                continue
            new = []
            for n in nets:
                if n not in seen and n not in new:
                    new.append(n)
        else:
            norm = normalize_value(kind, value)
            if norm is None:
                drops.add("not a valid %s" % kind, value)
                continue
            new = [norm] if norm not in seen else []
        seen.update(new)
        entries.extend(new)
        if len(entries) > max_entries:
            raise FeedParseError("feed over %d entries" % max_entries)
    if not entries and not (allow_empty and drops.count == 0):
        raise FeedParseError("feed has no usable entries (%d dropped)" % drops.count)
    return ParseResult(kind, tuple(entries), drops.count, tuple(drops.reasons))


def _parse_compact_hashes(values: Iterator[str], max_entries: int, allow_empty: bool,
                          drops: _Drops) -> ParseResult:
    """A hash feed's distinct SHA-256 values as 32 raw bytes each. The set is the only
    copy held: no list of entries and no hex string outlives its line."""
    seen: set = set()
    for value in values:
        norm = normalize_hash(value) if isinstance(value, str) else None
        if norm is None:
            drops.add("not a valid hash", value)
            continue
        seen.add(bytes.fromhex(norm))
        if len(seen) > max_entries:
            raise FeedParseError("feed over %d entries" % max_entries)
    if not seen and not (allow_empty and drops.count == 0):
        raise FeedParseError("feed has no usable entries (%d dropped)" % drops.count)
    return ParseResult("hash", tuple(seen), drops.count, tuple(drops.reasons))
