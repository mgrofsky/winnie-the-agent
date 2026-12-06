"""STIX indicators from the operator's rule sources, matched against this sensor's events.

A ``stix`` rule source holds STIX 2.1 bundles (JSON): a file, an archive of files, a folder,
or a TAXII 2.1 collection the fetcher writes as bundles (``agents.feeds``). Bundles are data
from a provider and are treated as hostile input:

- Loading: each file of every ``stix`` source that is on and not stale is read under
  ``Limits``: its size, its JSON nesting depth and its object count. ``indicator`` objects
  with ``pattern_type`` ``stix`` are taken (a STIX 2.0 indicator, which has no
  ``pattern_type``, too); the newest version of each id wins. A revoked indicator, or one
  whose ``valid_until`` has passed, is counted and not used. ``created_by_ref`` names the
  author when the source holds that identity; ATT&CK technique ids come from the
  indicator's ``external_references`` and from ``indicates`` relationships to
  ``attack-pattern`` objects anywhere in the source; kill chain phases come from the
  indicator. Level is a label naming one (``high``), else ``confidence`` on the STIX
  none-low-medium-high scale, else empty. Anything that fails is left out and counted by
  reason; the rest load. A compiled source is cached by its content digest.
- Patterns: ``stix2-patterns`` parses each pattern after its length, bracket depth and
  operator count are checked. Winnie evaluates the parse tree itself:
  comparison operators ``=``, ``!=``, ``<``, ``<=``, ``>``, ``>=``, ``IN``, ``LIKE``,
  ``MATCHES``, ``ISSUBSET``, ``ISSUPERSET`` and ``EXISTS``, each with ``NOT``; ``AND`` and
  ``OR`` inside an observation expression; the observation operators ``AND``, ``OR`` and
  ``FOLLOWEDBY``; the qualifiers ``WITHIN``, ``REPEATS`` and ``START``/``STOP``. ``LIKE`` and
  ``MATCHES`` run on RE2 (linear time, ``MATCHES`` searches anywhere in the value); a
  pattern RE2 refuses leaves its indicator out.
- Simple indicators (one ``=`` on a single address, a SHA-256, a domain name or a URL, with no
  qualifier) are written to the feed store under the source's id (``sync_feed_store``), so
  triage's ``feed_matches`` finds the addresses and hashes, the kinds it looks up. Domain
  names and URLs written there are evaluated here too; so is every other indicator.
- The observation: one per event, built from the normalized event (``agents.normevent``):
  ``ipv4-addr``/``ipv6-addr`` (the source address), ``network-traffic`` (``src_ref``,
  ``src_port``, ``dst_port``, ``protocols`` and the ``http-request-ext`` extension's
  ``request_method``, ``request_value`` and the request headers the event has),
  ``user-account`` (``account_login``, ``credential``), ``file`` (``name``, ``size``,
  ``hashes.'SHA-256'``), ``process:command_line``, ``url:value`` and ``domain-name:value``.
  An indicator naming any other object path is not applicable: counted, never evaluated.
  A string longer than ``max_field_chars`` is seen as its first and last halves.
- Patterns over more than one event (``AND``/``FOLLOWEDBY`` between observations,
  ``REPEATS``) are evaluated per source address over that address's matching events,
  carried between runs in ``StixState`` (bounded addresses, events and time window). Each
  observation is used once: a match takes the events it was made of.
- What is kept: a ``RuleMatch`` of format ``stix`` with the source id, the indicator's id,
  name, author, level, techniques and phases, and the event's time, protocol, connection
  and address. No pattern, compared value or matched value is kept, logged or returned.

``stix2patterns`` and RE2 are imported when indicators are first loaded.
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import logging
import math
import re
import sqlite3
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from agents import sigmamatch

log = logging.getLogger(__name__)

UTC = datetime.timezone.utc
FORMAT = sigmamatch.STIX_FORMAT

# ---- why a file or indicator was left out ----------------------------------------------------

FILE_TOO_LARGE = "file too large"
NOT_UTF8 = "not UTF-8"
NOT_JSON = "not JSON"
JSON_TOO_DEEP = "JSON too deep"
NOT_A_BUNDLE = "not a bundle"
TOO_MANY_OBJECTS = "too many objects"
INVALID_INDICATOR = "invalid indicator"
NOT_STIX_PATTERN = "pattern type not stix"
PATTERN_TOO_LONG = "pattern too long"
PATTERN_TOO_DEEP = "pattern too deep"
PATTERN_TOO_BIG = "pattern over the node cap"
PATTERN_INVALID = "pattern does not parse"
SET_TOO_LONG = "IN set too long"
REPEATS_TOO_MANY = "REPEATS over the cap"
WINDOW_TOO_LONG = "time window over the cap"
LITERAL_UNSUPPORTED = "literal type not supported"
REGEX_TOO_LONG = "regular expression too long"
REGEX_REFUSED = "regular expression refused"
OVER_REGEX_BUDGET = "over the regular expression budget"
BAD_ADDRESS = "address literal not valid"
OVER_SOURCE_CAP = "over the source's indicator cap"
OVER_TOTAL_CAP = "over the indicator cap"
OVER_COMPILE_TIME = "over the source's compile time"
REASONS = (FILE_TOO_LARGE, NOT_UTF8, NOT_JSON, JSON_TOO_DEEP, NOT_A_BUNDLE, TOO_MANY_OBJECTS,
           INVALID_INDICATOR, NOT_STIX_PATTERN, PATTERN_TOO_LONG, PATTERN_TOO_DEEP,
           PATTERN_TOO_BIG, PATTERN_INVALID, SET_TOO_LONG, REPEATS_TOO_MANY, WINDOW_TOO_LONG,
           LITERAL_UNSUPPORTED, REGEX_TOO_LONG, REGEX_REFUSED, OVER_REGEX_BUDGET, BAD_ADDRESS,
           OVER_SOURCE_CAP, OVER_TOTAL_CAP, OVER_COMPILE_TIME)

INDICATOR_ID_RE = sigmamatch.STIX_RULE_ID_RE
_OBJECT_ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
                           r"[0-9a-f]{4}-[0-9a-f]{12}")
_TIME_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z")
_KC_PART_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_STRING_RE = re.compile(r"'(?:[^'\\]|\\.)*'", re.DOTALL)
_KEYWORD_RE = re.compile(r"\b(?:AND|OR|FOLLOWEDBY)\b")
RE2_MAX_MEM = sigmamatch.RE2_MAX_MEM
MAX_MATCHES_PER_EVENT = sigmamatch.MAX_MATCHES_PER_EVENT
# Bindings kept per node of a pattern over several events (see ``_bindings``).
MAX_BINDINGS = 32


@dataclass(frozen=True)
class Limits:
    """The loader's and matcher's bounds (``[rules] stix_*``, see ``agents.rulematch``)."""
    max_file_bytes: int = 8 * 1024 * 1024
    max_json_depth: int = 32
    max_objects: int = 50_000                  # objects in one file
    # Indicators compiled per source (kept or refused) and indicators loaded in all.
    max_indicators_per_source: int = 20_000
    max_indicators: int = 50_000
    # Seconds to compile one source; past it the indicators compiled so far are used and the
    # source is reported as loaded only in part.
    compile_time_s: float = 30.0
    max_pattern_length: int = 4_096
    max_pattern_depth: int = 16               # nested brackets and parentheses
    max_pattern_nodes: int = 200              # observations and comparisons
    max_set_size: int = 256                   # values in one IN set
    # A REPEATS count; never above MAX_BINDINGS or max_events, which no larger count could meet.
    max_repeats: int = 32
    max_regex_length: int = 1_024             # one LIKE or MATCHES pattern
    # RE2 program instructions of the LIKE and MATCHES patterns, per source and in all.
    max_regex_size_per_source: int = 2_000_000
    max_regex_size: int = 4_000_000
    # Patterns over several events, per source address: addresses tracked, observations
    # kept for one address (across its indicators), and the longest window kept or allowed
    # in a WITHIN qualifier.
    max_sources: int = 1_000
    max_events: int = 100
    max_window_s: int = 86_400
    # Wall-clock time one stage call may spend evaluating patterns; past it the rest of the
    # call's events are not evaluated, and are counted.
    budget_s: float = 5.0
    # A string field longer than this is seen as its first and last halves.
    max_field_chars: int = 2_048
    # Simple indicators go to the feed store while at least this much of their validity is
    # left; nearer their end they are evaluated here, so none matches after valid_until.
    feed_store: bool = True
    feed_horizon_s: int = 7_200
    # A source's feed store row is rewritten for the passing of time (a valid_from arriving,
    # a valid_until near) at most this often; meanwhile the indicators not in it are
    # evaluated here. A change of the source's content rewrites it at once.
    feed_min_rewrite_s: int = 600


class _Refused(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# ---- the observation ---------------------------------------------------------------------------

# The object paths the sensor fills: object type -> property tree. A leaf is the value kind;
# ``_LIST`` a list of strings. Request header names and hash names are matched without
# regard to case.
_SCALAR, _LIST = "scalar", "list"
_HEADERS = {"user-agent": "http_user_agent", "host": "http_host", "referer": "http_referer",
            "content-type": "http_content_type", "origin": "http_origin",
            "x-forwarded-for": "http_x_forwarded_for"}
SCHEMA: dict = {
    "ipv4-addr": {"value": _SCALAR},
    "ipv6-addr": {"value": _SCALAR},
    "network-traffic": {
        "src_ref": {"value": _SCALAR}, "src_port": _SCALAR, "dst_port": _SCALAR,
        "protocols": _LIST,
        "extensions": {"http-request-ext": {
            "request_method": _SCALAR, "request_value": _SCALAR,
            "request_header": {name: _SCALAR for name in _HEADERS}}}},
    "user-account": {"account_login": _SCALAR, "credential": _SCALAR},
    "file": {"name": _SCALAR, "size": _SCALAR, "hashes": {"sha-256": _SCALAR}},
    "process": {"command_line": _SCALAR},
    "url": {"value": _SCALAR},
    "domain-name": {"value": _SCALAR},
}
_FOLDED = ("request_header", "hashes")      # dictionaries whose keys are matched case-blind
_HASH_ALIASES = {"sha256": "sha-256"}


def _key(parent: str, key: str) -> str:
    if parent in _FOLDED:
        key = key.lower()
        return _HASH_ALIASES.get(key, key) if parent == "hashes" else key
    return key


def observation(data: dict) -> dict:
    """The STIX objects one event fills (``data`` as ``sigmamatch.event_data`` keeps it, with
    long strings already bounded): object type -> properties, keys as ``SCHEMA`` names
    them."""
    obs: dict = {}
    src = data.get("src_ip")
    nt: dict = {}
    if isinstance(src, str):
        try:
            ip = ipaddress.ip_address(src)
        except ValueError:
            ip = None
        if ip is not None:
            obs["ipv6-addr" if ip.version == 6 else "ipv4-addr"] = {"value": str(ip)}
            nt["src_ref"] = {"value": str(ip)}
    for name in ("src_port", "dst_port"):
        if isinstance(data.get(name), int):
            nt[name] = data[name]
    protocols = [p for p in (data.get("transport"), data.get("protocol"))
                 if isinstance(p, str) and p]
    if protocols:
        nt["protocols"] = [p.lower() for p in dict.fromkeys(protocols)]
    request: dict = {}
    if data.get("http_method"):
        request["request_method"] = data["http_method"]
    path = data.get("http_path")
    if path:
        query = data.get("http_query")
        request["request_value"] = path + ("?" + query if query else "")
    headers = {name: data[f] for name, f in _HEADERS.items() if data.get(f)}
    if headers:
        request["request_header"] = headers
    if request:
        nt["extensions"] = {"http-request-ext": request}
    if nt:
        obs["network-traffic"] = nt
    account = {k: data[f] for k, f in (("account_login", "username"),
                                       ("credential", "password")) if data.get(f)}
    if account:
        obs["user-account"] = account
    file: dict = {}
    if data.get("file_name"):
        file["name"] = data["file_name"]
    if isinstance(data.get("file_size"), int):
        file["size"] = data["file_size"]
    if data.get("file_sha256"):
        file["hashes"] = {"sha-256": str(data["file_sha256"]).lower()}
    if file:
        obs["file"] = file
    if data.get("command"):
        obs["process"] = {"command_line": data["command"]}
    host = _host_name(data.get("http_host"))
    if path:
        scheme = "https" if str(data.get("transport", "")).lower() in ("tls", "https") \
            else "http"
        obs["url"] = {"value": (f"{scheme}://{data['http_host']}" if data.get("http_host")
                                else "") + request["request_value"]}
    if host:
        obs["domain-name"] = {"value": host}
    return obs


def _host_name(value: object) -> str:
    """A Host header's name without its port, or "" when it is an address or empty."""
    if not isinstance(value, str) or not value:
        return ""
    host = value.strip().lower()
    if host.startswith("["):
        return ""
    host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    try:
        ipaddress.ip_address(host)
        return ""
    except ValueError:
        return host.rstrip(".")


def _supported(otype: str, steps: tuple) -> bool:
    """Whether the sensor fills the object path: it names a ``SCHEMA`` value, with an index
    step only on a list."""
    node = SCHEMA.get(otype)
    parent = ""
    for i, step in enumerate(steps):
        if node == _LIST:
            return isinstance(step, (int, str)) and (step == "*" or isinstance(step, int)) \
                and i == len(steps) - 1
        if not isinstance(node, dict) or not isinstance(step, str) or step == "*":
            return False
        node = node.get(_key(parent, step))
        parent = step
    return node in (_SCALAR, _LIST)


def _resolve(obs: dict, otype: str, steps: tuple) -> list:
    """The values the object path names in the observation (none when it is absent)."""
    node = obs.get(otype)
    parent = ""
    for step in steps:
        if node is None:
            return []
        if isinstance(node, list):
            if step == "*":
                return list(node)
            try:
                return [node[step]]
            except (IndexError, TypeError):
                return []
        if not isinstance(node, dict) or not isinstance(step, str):
            return []
        node = node.get(_key(parent, step))
        parent = step
    if node is None:
        return []
    return list(node) if isinstance(node, list) else [node]


# ---- compiled patterns ------------------------------------------------------------------------

class _Test:
    """One comparison: ``otype:steps op value``, negated with ``neg``."""
    __slots__ = ("otype", "steps", "op", "value", "neg")

    def __init__(self, otype, steps, op, value, neg):
        self.otype, self.steps, self.op, self.value, self.neg = otype, steps, op, value, neg


class _Bool:
    __slots__ = ("op", "items")

    def __init__(self, op, items):
        self.op, self.items = op, items      # "and" or "or"


class _Leaf:
    """One observation expression in brackets."""
    __slots__ = ("index", "comp", "paths", "always")

    def __init__(self, index, comp, paths, always):
        self.index, self.comp, self.paths = index, comp, paths
        self.always = always                # a NOT EXISTS: true on an event without the path


class _ObsOp:
    __slots__ = ("op", "left", "right")

    def __init__(self, op, left, right):
        self.op, self.left, self.right = op, left, right    # "and", "or", "followedby"


class _Qual:
    __slots__ = ("op", "inner", "arg")

    def __init__(self, op, inner, arg):
        self.op, self.inner, self.arg = op, inner, arg      # "within", "repeats", "startstop"


def _number_value(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _same_kind(a, b) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool)
    if isinstance(a, str) or isinstance(b, str):
        return isinstance(a, str) and isinstance(b, str)
    return _number_value(a) and _number_value(b)


def _compare(op: str, v, lit) -> Optional[bool]:
    """``v op lit``, or None when the two cannot be compared (a type mismatch)."""
    if op == "in":
        found = None
        for item in lit:
            if _same_kind(v, item):
                found = bool(found) or v == item
        return found
    if op in ("like", "matches"):
        if not isinstance(v, str):
            return None
        return (lit.fullmatch(v) if op == "like" else lit.search(v)) is not None
    if op in ("issubset", "issuperset"):
        if not isinstance(v, str):
            return None
        try:
            net = ipaddress.ip_network(v, strict=False)
        except ValueError:
            return None
        if net.version != lit.version:
            return None
        return net.subnet_of(lit) if op == "issubset" else lit.subnet_of(net)
    if not _same_kind(v, lit):
        return None
    if op == "=":
        return v == lit
    if op == "<":
        return v < lit
    if op == "<=":
        return v <= lit
    if op == ">":
        return v > lit
    if op == ">=":
        return v >= lit
    return None


def _eval_test(t: _Test, obs: dict, counter: list) -> bool:
    """A comparison on an observation. A path the observation lacks makes every operator
    false but ``NOT EXISTS``; a value of another type than the literal compares false
    either way. With a list (``[*]``) one element that holds is enough."""
    counter[0] += 1
    values = _resolve(obs, t.otype, t.steps)
    if t.op == "exists":
        return bool(values) != t.neg
    for v in values:
        r = _compare(t.op, v, t.value)
        if r is not None and r != t.neg:
            return True
    return False


def _eval_comp(node, obs: dict, counter: list) -> bool:
    if isinstance(node, _Test):
        return _eval_test(node, obs, counter)
    if node.op == "and":
        return all(_eval_comp(i, obs, counter) for i in node.items)
    return any(_eval_comp(i, obs, counter) for i in node.items)


@dataclass
class _Indicator:
    meta: sigmamatch.RuleMeta
    phases: tuple
    key: str                         # names its state: source, id, version and pattern
    valid_from: Optional[float]
    valid_until: Optional[float]
    root: object = None              # the observation expression tree (None: simple only)
    leaves: list = field(default_factory=list)
    single: bool = True              # decided by one event
    feed_entry: Optional[tuple] = None   # (kind, value) for the feed store
    applicable: bool = True
    regex_size: int = 0

    def valid_at(self, ts: float) -> bool:
        return (self.valid_from is None or self.valid_from <= ts) and \
            (self.valid_until is None or ts < self.valid_until)


# ---- parsing a pattern ------------------------------------------------------------------------

class _Builder:
    """The parse tree of one pattern as Winnie's nodes, under the limits."""

    def __init__(self, limits: Limits, re2_module, re2_options) -> None:
        self.limits = limits
        self.re2 = re2_module
        self.options = re2_options
        self.leaves: list[_Leaf] = []
        self.nodes = 0
        self.regex_size = 0
        self.has_unsupported_path = False
        self.windows: list[float] = []

    def _count(self) -> None:
        self.nodes += 1
        if self.nodes > self.limits.max_pattern_nodes:
            raise _Refused(PATTERN_TOO_BIG)

    # observation expressions
    def observations(self, ctx):
        from stix2patterns.v21.grammars.STIXPatternParser import STIXPatternParser as P

        if isinstance(ctx, P.PatternContext):
            return self.observations(ctx.observationExpressions())
        if isinstance(ctx, P.ObservationExpressionsContext):
            if ctx.FOLLOWEDBY() is not None:
                left, right = ctx.observationExpressions()
                return self._op("followedby", left, right)
            return self.observations(ctx.observationExpressionOr())
        if isinstance(ctx, P.ObservationExpressionOrContext):
            if ctx.OR() is not None:
                left, right = ctx.observationExpressionOr()
                return self._op("or", left, right)
            return self.observations(ctx.observationExpressionAnd())
        if isinstance(ctx, P.ObservationExpressionAndContext):
            if ctx.AND() is not None:
                left, right = ctx.observationExpressionAnd()
                return self._op("and", left, right)
            return self.observations(ctx.observationExpression())
        if isinstance(ctx, P.ObservationExpressionSimpleContext):
            self._count()
            paths: set = set()
            always = [False]
            comp = self.comparison(ctx.comparisonExpression(), paths, always)
            leaf = _Leaf(len(self.leaves), comp, frozenset(paths), always[0])
            self.leaves.append(leaf)
            return leaf
        if isinstance(ctx, P.ObservationExpressionCompoundContext):
            return self.observations(ctx.observationExpressions())
        if isinstance(ctx, P.ObservationExpressionWithinContext):
            self._count()
            q = ctx.withinQualifier()
            token = q.IntPosLiteral() or q.FloatPosLiteral()
            seconds = float(token.getText())
            if not math.isfinite(seconds) or seconds > self.limits.max_window_s:
                raise _Refused(WINDOW_TOO_LONG)
            self.windows.append(seconds)
            return _Qual("within", self.observations(ctx.observationExpression()), seconds)
        if isinstance(ctx, P.ObservationExpressionRepeatedContext):
            self._count()
            n = int(ctx.repeatedQualifier().IntPosLiteral().getText())
            # More repeats than the ways kept per node, or the events kept per address,
            # could never be met.
            if not 1 <= n <= min(self.limits.max_repeats, MAX_BINDINGS,
                                 self.limits.max_events):
                raise _Refused(REPEATS_TOO_MANY)
            return _Qual("repeats", self.observations(ctx.observationExpression()), n)
        if isinstance(ctx, P.ObservationExpressionStartStopContext):
            self._count()
            q = ctx.startStopQualifier()
            start, stop = (_timestamp(t.getText()) for t in q.TimestampLiteral())
            if start is None or stop is None:
                raise _Refused(PATTERN_INVALID)
            return _Qual("startstop", self.observations(ctx.observationExpression()),
                         (start, stop))
        raise _Refused(PATTERN_INVALID)

    def _op(self, op, left, right):
        self._count()
        return _ObsOp(op, self.observations(left), self.observations(right))

    # comparison expressions
    def comparison(self, ctx, paths: set, always: list):
        from stix2patterns.v21.grammars.STIXPatternParser import STIXPatternParser as P

        if isinstance(ctx, P.ComparisonExpressionContext):
            if ctx.OR() is not None:
                self._count()
                return _Bool("or", [self.comparison(c, paths, always)
                                    for c in ctx.comparisonExpression()])
            return self.comparison(ctx.comparisonExpressionAnd(), paths, always)
        if isinstance(ctx, P.ComparisonExpressionAndContext):
            if ctx.AND() is not None:
                self._count()
                return _Bool("and", [self.comparison(c, paths, always)
                                     for c in ctx.comparisonExpressionAnd()])
            return self.comparison(ctx.propTest(), paths, always)
        if isinstance(ctx, P.PropTestParenContext):
            return self.comparison(ctx.comparisonExpression(), paths, always)
        self._count()
        neg = ctx.NOT() is not None
        otype, steps = self.path(ctx.objectPath())
        paths.add((otype, steps))
        if isinstance(ctx, P.PropTestExistsContext):
            if neg:
                always[0] = True
            return _Test(otype, steps, "exists", None, neg)
        if isinstance(ctx, P.PropTestEqualContext):
            value = _equality_literal(otype, steps, _literal(ctx.primitiveLiteral()))
            # "a != b" is "a NOT = b".
            return _Test(otype, steps, "=", value, neg != (ctx.NEQ() is not None))
        if isinstance(ctx, P.PropTestOrderContext):
            value = _literal(ctx.orderableLiteral())
            op = "<" if ctx.LT() else "<=" if ctx.LE() else ">" if ctx.GT() else ">="
            return _Test(otype, steps, op, value, neg)
        if isinstance(ctx, P.PropTestSetContext):
            items = ctx.setLiteral().primitiveLiteral()
            if len(items) > self.limits.max_set_size:
                raise _Refused(SET_TOO_LONG)
            return _Test(otype, steps, "in",
                         tuple(_equality_literal(otype, steps, _literal(i)) for i in items),
                         neg)
        if isinstance(ctx, P.PropTestLikeContext):
            text = _string(ctx.StringLiteral().getText())
            return _Test(otype, steps, "like", self.regex(_like_regex(text), len(text)), neg)
        if isinstance(ctx, P.PropTestRegexContext):
            text = _string(ctx.StringLiteral().getText())
            return _Test(otype, steps, "matches", self.regex(text, len(text)), neg)
        if isinstance(ctx, (P.PropTestIsSubsetContext, P.PropTestIsSupersetContext)):
            text = _string(ctx.StringLiteral().getText())
            try:
                net = ipaddress.ip_network(text, strict=False)
            except ValueError:
                raise _Refused(BAD_ADDRESS) from None
            op = "issubset" if isinstance(ctx, P.PropTestIsSubsetContext) else "issuperset"
            return _Test(otype, steps, op, net, neg)
        raise _Refused(PATTERN_INVALID)

    def regex(self, pattern: str, written: int):
        if written > self.limits.max_regex_length:
            raise _Refused(REGEX_TOO_LONG)
        try:
            compiled = self.re2.compile(pattern, self.options)
        except Exception:  # noqa: BLE001 - RE2 refuses back-references, look-around and more
            raise _Refused(REGEX_REFUSED) from None
        self.regex_size += max(0, int(getattr(compiled, "programsize", 0)))
        return compiled

    def path(self, ctx) -> tuple[str, tuple]:
        otype = ctx.objectType().getText()
        first = ctx.firstPathComponent()
        steps: list = [_string(first.getText()) if first.StringLiteral() else first.getText()]
        comp = ctx.objectPathComponent()
        if comp is not None:
            self._steps(comp, steps)
        steps_t = tuple(steps)
        if not _supported(otype, steps_t):
            self.has_unsupported_path = True
        return otype, steps_t

    def _steps(self, ctx, out: list) -> None:
        from stix2patterns.v21.grammars.STIXPatternParser import STIXPatternParser as P

        if isinstance(ctx, P.PathStepContext):
            for c in ctx.objectPathComponent():
                self._steps(c, out)
        elif isinstance(ctx, P.KeyPathStepContext):
            out.append(_string(ctx.StringLiteral().getText()) if ctx.StringLiteral()
                       else ctx.IdentifierWithoutHyphen().getText())
        elif isinstance(ctx, P.IndexPathStepContext):
            if ctx.ASTERISK() is not None:
                out.append("*")
            else:
                token = ctx.IntPosLiteral() or ctx.IntNegLiteral()
                out.append(int(token.getText()))
        if len(out) > 16:
            raise _Refused(PATTERN_TOO_BIG)


def _string(token: str) -> str:
    """A STIX string literal's value: the quotes taken off, ``\\'`` and ``\\\\`` undone."""
    body = token[1:-1] if len(token) >= 2 and token[0] == token[-1] == "'" else token
    return re.sub(r"\\(['\\])", r"\1", body)


def _literal(ctx):
    """A primitive or orderable literal as a Python value. Timestamp, binary and hex
    literals compare with no value the sensor fills and are refused."""
    from stix2patterns.v21.grammars.STIXPatternParser import STIXPatternParser as P

    if isinstance(ctx, P.PrimitiveLiteralContext):
        if ctx.BoolLiteral() is not None:
            return ctx.BoolLiteral().getText().lower() == "true"
        return _literal(ctx.orderableLiteral())
    if ctx.StringLiteral() is not None:
        return _string(ctx.StringLiteral().getText())
    if ctx.IntPosLiteral() is not None or ctx.IntNegLiteral() is not None:
        value = int((ctx.IntPosLiteral() or ctx.IntNegLiteral()).getText())
        if abs(value) > 2 ** 63:
            raise _Refused(LITERAL_UNSUPPORTED)
        return value
    if ctx.FloatPosLiteral() is not None or ctx.FloatNegLiteral() is not None:
        value = float((ctx.FloatPosLiteral() or ctx.FloatNegLiteral()).getText())
        if not math.isfinite(value):
            raise _Refused(LITERAL_UNSUPPORTED)
        return value
    raise _Refused(LITERAL_UNSUPPORTED)


_ADDRESS_PATHS = {("ipv4-addr", ("value",)), ("ipv6-addr", ("value",)),
                  ("network-traffic", ("src_ref", "value"))}


def canonical_address(value: object) -> object:
    """A single address (also written as a /32 or /128) in its canonical text; anything
    else, a wider network included, unchanged."""
    if not isinstance(value, str):
        return value
    try:
        net = ipaddress.ip_network(value.strip(), strict=True)
    except ValueError:
        return value
    return str(net.network_address) if net.prefixlen == net.max_prefixlen else value


def _equality_literal(otype: str, steps: tuple, value: object) -> object:
    """An ``=`` or ``IN`` literal as the observation holds its kind: a hash in lower case
    (hashes compare without regard to case), an address in canonical text. A network
    literal stays as written: ``=`` compares the value, so it never equals one address
    (``ISSUBSET`` asks for containment)."""
    if not isinstance(value, str):
        return value
    if otype == "file" and len(steps) == 2 and steps[0] == "hashes":
        return value.lower()
    if (otype, steps) in _ADDRESS_PATHS:
        return canonical_address(value)
    return value


def _like_regex(text: str) -> str:
    """A ``LIKE`` pattern as a regular expression: ``%`` any run, ``_`` one character."""
    out = []
    for ch in text:
        out.append("(?s:.*)" if ch == "%" else "(?s:.)" if ch == "_" else re.escape(ch))
    return "".join(out)


def _timestamp(token: str) -> Optional[float]:
    text = token[2:-1] if token.startswith("t'") and token.endswith("'") else token
    return _parse_time(text)


def _parse_time(value: object) -> Optional[float]:
    """A STIX timestamp (UTC, ``Z``) in seconds, or None."""
    if not isinstance(value, str) or len(value) > 40 or not _TIME_RE.fullmatch(value):
        return None
    text = value[:-1]
    if "." in text:
        head, frac = text.split(".", 1)
        text = head + "." + frac[:6]
    try:
        return datetime.datetime.fromisoformat(text).replace(tzinfo=UTC).timestamp()
    except (ValueError, OverflowError):
        return None


def precheck(pattern: str, limits: Limits) -> None:
    """The bounds checked before the parser sees a pattern: its length, its nesting depth
    and its operator count (string literals left aside). Raises ``_Refused``."""
    if len(pattern) > limits.max_pattern_length:
        raise _Refused(PATTERN_TOO_LONG)
    bare = _STRING_RE.sub("''", pattern)
    depth = top = 0
    for ch in re.findall(r"[()\[\]]", bare):
        depth += 1 if ch in "([" else -1
        top = max(top, depth)
    if top > limits.max_pattern_depth:
        raise _Refused(PATTERN_TOO_DEEP)
    if bare.count("[") + len(_KEYWORD_RE.findall(bare)) > limits.max_pattern_nodes:
        raise _Refused(PATTERN_TOO_BIG)


LOOKED_UP = ("address", "hash")   # the feed store kinds triage's feed_matches looks up
_SIMPLE_PATHS = {("ipv4-addr", ("value",)): "address", ("ipv6-addr", ("value",)): "address",
                 ("domain-name", ("value",)): "domain", ("url", ("value",)): "url"}


def _simple_entry(root) -> Optional[tuple[str, str]]:
    """(feed kind, value) when the pattern is one ``=`` on an address, a SHA-256, a domain
    name or a URL with no qualifier, and the value is one the feed store keeps."""
    from agents import feedparse

    if not isinstance(root, _Leaf) or not isinstance(root.comp, _Test):
        return None
    t = root.comp
    if t.op != "=" or t.neg or not isinstance(t.value, str):
        return None
    kind = _SIMPLE_PATHS.get((t.otype, t.steps))
    if kind is None and t.otype == "file" and len(t.steps) == 2 and t.steps[0] == "hashes" \
            and _key("hashes", t.steps[1]) == "sha-256":
        kind = "hash"
    if kind is None:
        return None
    if kind == "address":
        # Only an equality on one address: "=" on a network compares the value, which
        # never equals a single address, and the feed store would match the whole range.
        try:
            ipaddress.ip_address(t.value)
        except ValueError:
            return None
        nets, _reason = feedparse.normalize_address(t.value)
        if len(nets) != 1:
            return None
        if (t.otype == "ipv4-addr") != (nets[0].version == 4):
            return None
        return kind, str(nets[0])
    value = feedparse.normalize_value(kind, t.value)
    return (kind, value) if value else None


def _single(node) -> bool:
    """Whether one event decides the pattern."""
    if isinstance(node, _Leaf):
        return True
    if isinstance(node, _ObsOp):
        return node.op == "or" and _single(node.left) and _single(node.right)
    if isinstance(node, _Qual):
        return node.op != "repeats" and _single(node.inner)
    return False


class _Compiler:
    """Patterns parsed with one RE2 option set, charged to one source's regex budget."""

    def __init__(self, limits: Limits) -> None:
        import re2
        from stix2patterns.v21.pattern import Pattern

        self.limits = limits
        self.re2 = re2
        self.Pattern = Pattern
        self.options = re2.Options()
        self.options.log_errors = False
        self.options.max_mem = RE2_MAX_MEM

    def compile(self, pattern: str) -> _Builder:
        from stix2patterns.exceptions import ParseException

        precheck(pattern, self.limits)
        try:
            tree = self.Pattern(pattern)._Pattern__parse_tree
        except ParseException:
            raise _Refused(PATTERN_INVALID) from None
        except RecursionError:
            raise _Refused(PATTERN_TOO_DEEP) from None
        except Exception:  # noqa: BLE001 - the parser on hostile text; its message may quote it
            raise _Refused(PATTERN_INVALID) from None
        b = _Builder(self.limits, self.re2, self.options)
        try:
            b.root = b.observations(tree)
        except RecursionError:
            raise _Refused(PATTERN_TOO_DEEP) from None
        except _Refused:
            raise
        except (ValueError, TypeError, AttributeError, OverflowError):
            raise _Refused(PATTERN_INVALID) from None
        return b


# ---- loading bundles --------------------------------------------------------------------------

def _depth_ok(doc: object, cap: int) -> bool:
    """Whether the JSON value nests no deeper than ``cap`` (walked without recursion)."""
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


def read_bundle(data: bytes, limits: Limits) -> list:
    """The objects of one bundle file, or raises ``_Refused``."""
    if len(data) > limits.max_file_bytes:
        raise _Refused(FILE_TOO_LARGE)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise _Refused(NOT_UTF8) from None
    try:
        doc = json.loads(text)
    except RecursionError:
        raise _Refused(JSON_TOO_DEEP) from None
    except ValueError:
        raise _Refused(NOT_JSON) from None
    if not _depth_ok(doc, limits.max_json_depth):
        raise _Refused(JSON_TOO_DEEP)
    if isinstance(doc, dict) and doc.get("type") == "bundle":
        objects = doc.get("objects", [])
    elif isinstance(doc, dict) and isinstance(doc.get("objects"), list):
        objects = doc["objects"]            # a TAXII envelope written as it came
    else:
        raise _Refused(NOT_A_BUNDLE)
    if not isinstance(objects, list):
        raise _Refused(NOT_A_BUNDLE)
    if len(objects) > limits.max_objects:
        raise _Refused(TOO_MANY_OBJECTS)
    return [o for o in objects if isinstance(o, dict)]


def _attack_ids(refs: object) -> list[str]:
    out: list[str] = []
    for ref in refs if isinstance(refs, list) else ():
        if not isinstance(ref, dict) or str(ref.get("source_name", "")).lower() not in (
                "mitre-attack", "mitre-mobile-attack", "mitre-ics-attack"):
            continue
        ext = ref.get("external_id")
        if isinstance(ext, str) and sigmamatch.TECHNIQUE_RE.fullmatch(ext.upper()) and \
                ext.upper() not in out:
            out.append(ext.upper())
    return out


def _phases(raw: object) -> tuple:
    out: list[str] = []
    for p in raw if isinstance(raw, list) else ():
        if not isinstance(p, dict):
            continue
        chain, phase = p.get("kill_chain_name"), p.get("phase_name")
        if isinstance(chain, str) and isinstance(phase, str):
            chain, phase = chain.strip().lower(), phase.strip().lower()
            if _KC_PART_RE.fullmatch(chain) and _KC_PART_RE.fullmatch(phase):
                value = f"{chain}:{phase}"
                if value not in out:
                    out.append(value)
    return tuple(out[:sigmamatch.PHASES_MAX])


def _level(ind: dict) -> str:
    labels = ind.get("labels")
    for label in labels if isinstance(labels, list) else ():
        if isinstance(label, str) and label.strip().lower() in sigmamatch.LEVELS:
            return label.strip().lower()
    confidence = ind.get("confidence")
    if isinstance(confidence, int) and not isinstance(confidence, bool) and \
            0 <= confidence <= 100:
        # STIX's none-low-medium-high scale: 0, 1-29, 30-69, 70-100.
        return "informational" if confidence == 0 else "low" if confidence < 30 else \
            "medium" if confidence < 70 else "high"
    return ""


def _modified(obj: dict) -> float:
    return _parse_time(obj.get("modified")) or _parse_time(obj.get("created")) or 0.0


@dataclass
class CompiledSource:
    """One source's indicators as compiled, with its counts."""
    source_id: str
    digest: str = ""
    indicators: list = field(default_factory=list)   # _Indicator, applicable or simple
    left_out: Counter = field(default_factory=Counter)
    not_applicable: int = 0
    revoked: int = 0
    expired: int = 0
    files: int = 0
    regex_size: int = 0
    key: tuple = ()
    compiled: int = 0             # patterns compiled, kept or refused
    partial: bool = False         # compile time ran out: loaded only in part

    @property
    def loaded(self) -> int:
        return len(self.indicators)


def compile_source(source_id: str, files: Iterable[tuple[str, bytes]], limits: Limits,
                   now: Optional[datetime.datetime] = None, *,
                   clock=time.monotonic) -> CompiledSource:
    """One source's bundle files as indicators. Never raises for content. At most
    ``max_indicators_per_source`` patterns are compiled, kept or refused; past
    ``compile_time_s`` (checked between indicators) the rest are left out and the source is
    marked ``partial``."""
    now_ts = (now or datetime.datetime.now(UTC)).timestamp()
    deadline = clock() + limits.compile_time_s
    out = CompiledSource(source_id)
    objects: list = []
    for _name, data in files:
        out.files += 1
        try:
            objects.extend(read_bundle(data, limits))
        except _Refused as exc:
            out.left_out[exc.reason] += 1
    identities: dict[str, str] = {}
    techniques_of: dict[str, list] = {}
    latest: dict[str, dict] = {}
    indicates: dict[str, list] = {}
    for obj in objects:
        otype, oid = obj.get("type"), obj.get("id")
        if not isinstance(oid, str) or not _OBJECT_ID_RE.fullmatch(oid.lower()):
            if otype == "indicator":
                out.left_out[INVALID_INDICATOR] += 1
            continue
        oid = oid.lower()
        if otype == "identity":
            name = sigmamatch.clean_label(obj.get("name"), sigmamatch.AUTHOR_MAX)
            if name:
                identities[oid] = name
        elif otype == "attack-pattern":
            ids = _attack_ids(obj.get("external_references"))
            if ids:
                techniques_of[oid] = ids
        elif otype == "relationship" and obj.get("relationship_type") == "indicates":
            src, dst = obj.get("source_ref"), obj.get("target_ref")
            if isinstance(src, str) and isinstance(dst, str) and len(indicates) < 100_000:
                indicates.setdefault(src.lower(), []).append(dst.lower())
        elif otype == "indicator":
            had = latest.get(oid)
            if had is None or _modified(obj) >= _modified(had):
                latest[oid] = obj
    compiler: Optional[_Compiler] = None
    for oid, ind in latest.items():
        if out.partial:
            out.left_out[OVER_COMPILE_TIME] += 1
            continue
        if out.compiled >= limits.max_indicators_per_source:
            out.left_out[OVER_SOURCE_CAP] += 1
            continue
        if clock() > deadline:
            out.partial = True
            out.left_out[OVER_COMPILE_TIME] += 1
            continue
        if ind.get("revoked") is True:
            out.revoked += 1
            continue
        pattern_type = ind.get("pattern_type")
        if pattern_type is None and ind.get("spec_version") == "2.1" or \
                pattern_type not in (None, "stix"):
            out.left_out[NOT_STIX_PATTERN] += 1
            continue
        pattern = ind.get("pattern")
        valid_from = _parse_time(ind.get("valid_from")) if "valid_from" in ind else None
        valid_until = _parse_time(ind.get("valid_until")) if "valid_until" in ind else None
        if not isinstance(pattern, str) or not INDICATOR_ID_RE.fullmatch(oid) or \
                ("valid_from" in ind and valid_from is None) or \
                ("valid_until" in ind and valid_until is None):
            out.left_out[INVALID_INDICATOR] += 1
            continue
        if valid_until is not None and valid_until <= now_ts:
            out.expired += 1
            continue
        techniques = _attack_ids(ind.get("external_references"))
        for target in indicates.get(oid, [])[:64]:
            for t in techniques_of.get(target, []):
                if t not in techniques:
                    techniques.append(t)
        title = sigmamatch.clean_label(ind.get("name"), sigmamatch.TITLE_MAX) or oid
        author = identities.get(str(ind.get("created_by_ref", "")).lower(), "")
        meta = sigmamatch.RuleMeta(source_id=source_id, rule_id=oid, title=title,
                                   author=author, level=_level(ind),
                                   techniques=tuple(techniques[:sigmamatch.TECHNIQUES_MAX]))
        if sigmamatch.make_match(meta, {"protocol": "ssh"}, kind="event", fmt=FORMAT,
                                 phases=_phases(ind.get("kill_chain_phases"))) is None:
            out.left_out[INVALID_INDICATOR] += 1
            continue
        out.compiled += 1
        try:
            if compiler is None:
                compiler = _Compiler(limits)
            built = compiler.compile(pattern)
            if out.regex_size + built.regex_size > limits.max_regex_size_per_source:
                raise _Refused(OVER_REGEX_BUDGET)
        except _Refused as exc:
            out.left_out[exc.reason] += 1
            continue
        key = hashlib.sha256("\x1f".join((source_id, oid, str(ind.get("modified", "")),
                                          pattern)).encode()).hexdigest()[:16]
        item = _Indicator(meta=meta, phases=_phases(ind.get("kill_chain_phases")), key=key,
                          valid_from=valid_from, valid_until=valid_until, root=built.root,
                          leaves=built.leaves, single=_single(built.root),
                          feed_entry=_simple_entry(built.root),
                          applicable=not built.has_unsupported_path,
                          regex_size=built.regex_size)
        if not item.applicable and item.feed_entry is None:
            out.not_applicable += 1
            continue
        out.regex_size += built.regex_size
        out.indicators.append(item)
    return out


# ---- patterns over several events -------------------------------------------------------------

def _bindings(node, hits: dict, cap: int = MAX_BINDINGS) -> list:
    """The ways the pattern is met by the observations in ``hits`` (leaf index -> [(id,
    time)]): each a (frozenset of observation ids, earliest time, latest time). ``AND`` and
    ``FOLLOWEDBY`` take distinct observations, ``FOLLOWEDBY`` the left side's latest no later
    than the right side's earliest; ``REPEATS n`` takes n distinct ways; ``WITHIN`` keeps
    ways spanning at most its seconds; ``START``/``STOP`` ways inside it. At most ``cap``
    ways are kept at each node, the latest first."""
    def keep(found: Iterable) -> list:
        return sorted(set(found), key=lambda b: (-b[2], -b[1], sorted(b[0])))[:cap]

    if isinstance(node, _Leaf):
        return keep((frozenset([oid]), t, t) for oid, t in hits.get(node.index, ()))
    if isinstance(node, _ObsOp):
        left, right = _bindings(node.left, hits, cap), _bindings(node.right, hits, cap)
        if node.op == "or":
            return keep(left + right)
        return keep((a[0] | b[0], min(a[1], b[1]), max(a[2], b[2]))
                    for a in left for b in right if not (a[0] & b[0])
                    and (node.op == "and" or a[2] <= b[1]))
    if isinstance(node, _Qual):
        inner = _bindings(node.inner, hits, cap)
        if node.op == "within":
            return [b for b in inner if b[2] - b[1] <= node.arg]
        if node.op == "startstop":
            start, stop = node.arg
            return [b for b in inner if start <= b[1] and b[2] < stop]
        out = []
        for anchor in inner:
            ids, lo, hi, n = set(anchor[0]), anchor[1], anchor[2], 1
            for b in sorted(inner, key=lambda b: abs(b[2] - anchor[2])):
                if n >= node.arg:
                    break
                if b is anchor or ids & b[0]:
                    continue
                ids |= b[0]
                lo, hi, n = min(lo, b[1]), max(hi, b[2]), n + 1
            if n >= node.arg:
                out.append((frozenset(ids), lo, hi))
        return keep(out)
    return []


def _single_hit(node, leaves_hit: set, ts: float) -> bool:
    if isinstance(node, _Leaf):
        return node.index in leaves_hit
    if isinstance(node, _ObsOp):
        return _single_hit(node.left, leaves_hit, ts) or _single_hit(node.right, leaves_hit, ts)
    if isinstance(node, _Qual):
        if node.op == "startstop" and not (node.arg[0] <= ts < node.arg[1]):
            return False
        return _single_hit(node.inner, leaves_hit, ts)
    return False


STATE_VERSION = 1
_KEY_RE = re.compile(r"[0-9a-f]{16}")
_DIGEST_RE = re.compile(r"[0-9a-f]{16}")


class StixState:
    """What the patterns over several events have seen, per source address
    (``sigmamatch.correlation_source``: an IPv6 address counts as its /64), within
    ``Limits``: at most ``max_sources`` addresses (the one seen longest ago goes first) and
    ``max_events`` observations kept per address (the oldest go first, across its
    indicators); an observation older than ``max_window_s`` goes as soon as a newer event
    of that address arrives. Observations are kept as numbers, times, leaf indices and line
    digests; never values. Saved and read back with ``to_dict`` and ``from_dict``."""

    def __init__(self, limits: Limits, active: Iterable[str] = ()) -> None:
        self.limits = limits
        self.active = frozenset(active)
        # address -> {"n": next observation number, "h": {indicator key: [[observation,
        # time, leaf, line digest], ...]}}, the address seen longest ago first.
        self.sources: dict[str, dict] = {}
        self.stats: Counter = Counter()
        self.note = ""

    def entry(self, src: str) -> dict:
        found = self.sources.pop(src, None)
        if found is None:
            found = {"n": 0, "h": {}}
            while len(self.sources) >= self.limits.max_sources:
                self.sources.pop(next(iter(self.sources)))
                self.stats["sources_evicted"] += 1
        self.sources[src] = found          # now the address seen last
        return found

    def add(self, src: str, ts: float, digest: str,
            hits: dict[str, list[int]]) -> Optional[int]:
        """Record one event's leaf hits (indicator key -> leaf indices) for the address;
        returns the event's observation number. A line read again adds nothing, and a line
        whose observations a match already took returns None (a replay after a stop makes
        no new match). One event records at most ``max_events`` rows (the rest are counted
        ``rows_cut``); past ``max_events`` rows per address the oldest go."""
        entry = self.entry(src)
        if digest in entry.get("c", ()):
            self.stats["replayed"] += 1
            return None
        cutoff = ts - self.limits.max_window_s
        for key in list(entry["h"]):
            kept = [h for h in entry["h"][key] if h[1] >= cutoff]
            if kept:
                entry["h"][key] = kept
            else:
                del entry["h"][key]
        pairs = [(key, leaf) for key, leaves in hits.items() for leaf in leaves]
        if len(pairs) > self.limits.max_events:
            self.stats["rows_cut"] += len(pairs) - self.limits.max_events
            pairs = pairs[:self.limits.max_events]
        oid = None
        seen: dict[str, set] = {}
        for key, leaf in pairs:
            rows = entry["h"].setdefault(key, [])
            if key not in seen:
                seen[key] = {(h[3], h[2]): h[0] for h in rows}
            again = seen[key].get((digest, leaf))
            if again is not None:
                oid = again
                self.stats["repeated"] += 1
                continue
            if oid is None:
                oid = entry["n"]
                entry["n"] += 1
            rows.append([oid, ts, leaf, digest])
            seen[key][(digest, leaf)] = oid
        total = sum(len(v) for v in entry["h"].values())
        if total > self.limits.max_events:
            # One sort, oldest first; the excess goes.
            every = sorted((row for rows in entry["h"].values() for row in rows),
                           key=lambda r: (r[1], r[0]))
            gone = {id(r) for r in every[:total - self.limits.max_events]}
            for key in list(entry["h"]):
                kept = [r for r in entry["h"][key] if id(r) not in gone]
                if kept:
                    entry["h"][key] = kept
                else:
                    del entry["h"][key]
            self.stats["events_evicted"] += len(gone)
        return entry["n"] - 1 if oid is None else oid

    def hits(self, src: str, key: str) -> dict:
        rows = self.sources.get(src, {}).get("h", {}).get(key, [])
        out: dict = {}
        for oid, ts, leaf, _d in rows:
            out.setdefault(leaf, []).append((oid, ts))
        return out

    def consume(self, src: str, key: str, used: Iterable[int]) -> None:
        """A match takes the observations it was made of (``used``), and only those; their
        line digests are remembered (at most ``max_events``) so a replay does not add them again."""
        entry = self.sources.get(src)
        if entry is None or key not in entry["h"]:
            return
        used = set(used)
        kept, taken = [], []
        for row in entry["h"][key]:
            (taken if row[0] in used else kept).append(row)
        if kept:
            entry["h"][key] = kept
        else:
            del entry["h"][key]
        done = entry.setdefault("c", [])
        for row in taken:
            if row[3] not in done:
                done.append(row[3])
        del done[:-self.limits.max_events]

    def to_dict(self) -> dict:
        return {"version": STATE_VERSION, "sources": self.sources}

    @classmethod
    def from_dict(cls, raw: object, limits: Limits, active: Iterable[str]) -> "StixState":
        """A saved state, for the indicators loaded now (others' observations go). A
        malformed state starts empty and says so in ``note``. Never raises."""
        state = cls(limits, active)
        if raw is None:
            return state
        try:
            if not isinstance(raw, dict) or raw.get("version") != STATE_VERSION or \
                    not isinstance(raw.get("sources"), dict):
                raise ValueError
            for src, entry in list(raw["sources"].items())[-limits.max_sources:]:
                if not (isinstance(src, str) and sigmamatch._is_correlation_source(src)
                        and isinstance(entry, dict) and isinstance(entry.get("n"), int)
                        and not isinstance(entry.get("n"), bool) and entry["n"] >= 0
                        and isinstance(entry.get("h"), dict)):
                    raise ValueError
                kept: dict = {}
                count = 0
                for key, rows in entry["h"].items():
                    if not (isinstance(key, str) and _KEY_RE.fullmatch(key)
                            and isinstance(rows, list)):
                        raise ValueError
                    for row in rows:
                        if not (isinstance(row, list) and len(row) == 4
                                and isinstance(row[0], int) and not isinstance(row[0], bool)
                                and 0 <= row[0] < entry["n"]
                                and isinstance(row[1], (int, float))
                                and not isinstance(row[1], bool) and math.isfinite(row[1])
                                and isinstance(row[2], int) and not isinstance(row[2], bool)
                                and 0 <= row[2] < limits.max_pattern_nodes
                                and isinstance(row[3], str) and _DIGEST_RE.fullmatch(row[3])):
                            raise ValueError
                    if key in state.active and rows:
                        kept[key] = rows[-limits.max_events:]
                        count += len(kept[key])
                if count > limits.max_events:
                    raise ValueError
                done = entry.get("c", [])
                if not (isinstance(done, list) and all(
                        isinstance(d, str) and _DIGEST_RE.fullmatch(d) for d in done)):
                    raise ValueError
                state.sources[src] = {"n": entry["n"], "h": kept}
                if done:
                    state.sources[src]["c"] = done[-limits.max_events:]
        except (ValueError, TypeError, KeyError, AttributeError):
            state.sources = {}
            state.note = "the STIX pattern state is malformed; starting empty"
        return state


# ---- the loaded indicators --------------------------------------------------------------------

class StixRules:
    """Every loaded source's indicators, matched against one event at a time.

    ``route(now, in_feed)`` decides which simple indicators the feed store answers for
    (``in_feed``: the source ids written to it, see ``sync_feed_store``); every other
    indicator valid at the event's time is evaluated."""

    def __init__(self, sources: Iterable[CompiledSource], limits: Optional[Limits] = None,
                 status: Optional[list] = None) -> None:
        self.limits = limits or Limits()
        self.sources = list(sources)
        self.status = status or []
        self.stats: Counter = Counter()
        self.feed_counts: dict[str, int] = {}
        total = 0
        regex_size = 0
        for src in self.sources:
            keep = []
            for item in src.indicators:
                if total >= self.limits.max_indicators:
                    src.left_out[OVER_TOTAL_CAP] += 1
                    continue
                if regex_size + item.regex_size > self.limits.max_regex_size:
                    src.left_out[OVER_REGEX_BUDGET] += 1
                    continue
                keep.append(item)
                total += 1
                regex_size += item.regex_size
            src.indicators = keep
        self.route(None, frozenset())

    @property
    def indicator_count(self) -> int:
        return sum(s.loaded for s in self.sources)

    @property
    def rule_count(self) -> int:
        """Indicators evaluated here (the feed store answers for the rest)."""
        return len(self.evaluated)

    @property
    def has_temporal(self) -> bool:
        return any(not i.single for i in self.evaluated)

    def active_keys(self) -> set:
        return {i.key for i in self.evaluated if not i.single}

    def in_feed(self, item: _Indicator, src_id: str, written: dict) -> bool:
        """Whether the feed store answers for a simple indicator: its source's row was
        written at ``written[src_id]`` and the indicator was valid then with more than
        ``feed_horizon_s`` left (the test ``_included`` applies when the row is written)."""
        at = written.get(src_id)
        if at is None or item.feed_entry is None or not self.limits.feed_store:
            return False
        return (item.valid_from is None or item.valid_from <= at) and \
            (item.valid_until is None or item.valid_until > at + self.limits.feed_horizon_s)

    def drop_expired(self, now_ts: float) -> None:
        """Indicators whose ``valid_until`` passed since they were compiled are counted as
        expired and no longer matched."""
        for src in self.sources:
            keep = [i for i in src.indicators
                    if i.valid_until is None or i.valid_until > now_ts]
            src.expired += len(src.indicators) - len(keep)
            src.indicators = keep
        self.route(None, {})

    def route(self, now_ts: Optional[float], written) -> None:
        """Split the indicators: those the feed store answers for, and the rest, evaluated
        here. ``written`` is source id -> the time its feed row was written."""
        written = dict(written) if isinstance(written, dict) else {}
        self.evaluated: list[_Indicator] = []
        self.feed_counts = {}
        for src in self.sources:
            n = 0
            for item in src.indicators:
                stored = self.in_feed(item, src.source_id, written)
                n += stored
                # Triage looks up addresses and hashes in the feed store; a domain or URL
                # written there is still evaluated here.
                if item.applicable and not (stored and item.feed_entry[0] in LOOKED_UP):
                    self.evaluated.append(item)
            self.feed_counts[src.source_id] = n
        # Candidates by the object paths a leaf reads: a leaf none of whose paths the event
        # fills is false, unless it holds a NOT EXISTS.
        self._by_path: dict[tuple, list] = {}
        self._always: list = []
        for item in self.evaluated:
            for leaf in item.leaves:
                if leaf.always:
                    self._always.append((item, leaf))
                    continue
                for otype, steps in leaf.paths:
                    self._by_path.setdefault((otype, steps), []).append((item, leaf))

    def _candidates(self, obs: dict) -> list:
        seen: set = set()
        out = []
        for path, pairs in self._by_path.items():
            if not _resolve(obs, path[0], path[1]):
                continue
            for pair in pairs:
                k = (id(pair[0]), pair[1].index)
                if k not in seen:
                    seen.add(k)
                    out.append(pair)
        for pair in self._always:
            k = (id(pair[0]), pair[1].index)
            if k not in seen:
                seen.add(k)
                out.append(pair)
        return out

    def match(self, normalized_event: object, state: Optional[StixState] = None,
              line: str = "", *, deadline: Optional[float] = None,
              clock=time.monotonic) -> tuple[list, bool]:
        """The matches of one event, and whether its evaluation finished (False when
        ``deadline`` passed between indicators). ``line`` is the line's digest, so a line
        read again counts once in the state."""
        data = sigmamatch.event_data(normalized_event)
        if not data or not self.evaluated:
            return [], True
        bounded = sigmamatch.bounded_fields(data, self.limits.max_field_chars)
        obs = observation(bounded)
        ts = sigmamatch.event_time(data).timestamp() if "time" in data else time.time()
        counter = [0]
        hit_leaves: dict[int, tuple] = {}         # id(indicator) -> (indicator, {leaf})
        complete = True
        for item, leaf in self._candidates(obs):
            if deadline is not None and clock() > deadline:
                complete = False
                self.stats["indicators_skipped"] += 1
                continue
            if not item.valid_at(ts):
                continue
            if _eval_comp(leaf.comp, obs, counter):
                hit_leaves.setdefault(id(item), (item, set()))[1].add(leaf.index)
        self.stats["comparisons"] += counter[0]
        out: list = []
        point = sigmamatch.correlation_point(data)
        temporal: dict[str, list] = {}
        for item, leaves in hit_leaves.values():
            if item.single:
                if _single_hit(item.root, leaves, ts):
                    m = sigmamatch.make_match(item.meta, data, kind="event", fmt=FORMAT,
                                              phases=item.phases)
                    if m is not None:
                        out.append(m)
            elif state is not None and point is not None and _DIGEST_RE.fullmatch(line[:16]):
                temporal[item.key] = sorted(leaves)
        if temporal and point is not None:
            src, pts = point
            oid = state.add(src, pts, line[:16], temporal)
            for item, _leaves in hit_leaves.values():
                if oid is None or item.single or item.key not in temporal:
                    continue
                if deadline is not None and clock() > deadline:
                    complete = False
                    self.stats["indicators_skipped"] += 1
                    continue
                found = _bindings(item.root, state.hits(src, item.key))
                used = next((b[0] for b in found if oid in b[0]), None)
                if used is not None:
                    state.consume(src, item.key, used)
                    m = sigmamatch.make_match(item.meta, data, kind="correlation",
                                              fmt=FORMAT, phases=item.phases)
                    if m is not None:
                        out.append(m)
        if len(out) > MAX_MATCHES_PER_EVENT:
            self.stats["matches_dropped"] += len(out) - MAX_MATCHES_PER_EVENT
            out = out[:MAX_MATCHES_PER_EVENT]
        return out, complete

    def source_status(self) -> list[dict]:
        """Per source: indicators loaded, written to the feed store, evaluated, not
        applicable, left out by reason, revoked and expired. No pattern text."""
        evaluated = Counter(i.meta.source_id for i in self.evaluated)
        return [{"source_id": s.source_id, "format": FORMAT, "indicators": s.loaded,
                 "feed_store": self.feed_counts.get(s.source_id, 0),
                 "evaluated": evaluated.get(s.source_id, 0),
                 "not_applicable": s.not_applicable, "revoked": s.revoked,
                 "expired": s.expired, "files": s.files, "partial": s.partial,
                 "left_out": dict(sorted(s.left_out.items()))} for s in self.sources]

    def feed_entries(self, source_id: str) -> list:
        """The simple indicators of a source: (feed kind, value, valid from, valid until)."""
        out = []
        for src in self.sources:
            if src.source_id == source_id:
                out += [(i.feed_entry[0], i.feed_entry[1], i.valid_from, i.valid_until)
                        for i in src.indicators if i.feed_entry is not None]
        return out


# ---- the per-call budget ----------------------------------------------------------------------

class StixRun:
    """One stage call's pattern evaluation under ``Limits.budget_s``: past it, the call's
    remaining events are not evaluated (counted ``events_skipped``)."""

    def __init__(self, rules: StixRules, state: Optional[StixState], *, clock=time.monotonic):
        self.rules = rules
        self.state = state
        self.clock = clock
        self.deadline = clock() + rules.limits.budget_s
        self.counts: Counter = Counter()

    def match(self, normalized_event: object, line: str) -> list:
        if not self.rules.evaluated:
            return []
        if self.clock() > self.deadline:
            self.counts["events_skipped"] += 1
            self.counts["budget_spent"] = 1
            return []
        found, complete = self.rules.match(normalized_event, self.state, line,
                                           deadline=self.deadline, clock=self.clock)
        self.counts["events"] += 1
        if not complete:
            self.counts["events_cut_short"] += 1
            self.counts["budget_spent"] = 1
        return found

    def summary(self) -> dict:
        return {"events": self.counts["events"],
                "events_skipped": self.counts["events_skipped"],
                "events_cut_short": self.counts["events_cut_short"],
                "budget_spent": bool(self.counts["budget_spent"])}


# ---- loading ----------------------------------------------------------------------------------

_CACHE: dict[str, CompiledSource] = {}
_CACHE_MAX = 64


def load(feeds_settings, limits: Optional[Limits] = None, *,
         now: Optional[datetime.datetime] = None) -> StixRules:
    """The indicators of every ``stix`` rule source that is on and not stale. A source is
    compiled again only when its content or the limits change. Indicators whose
    ``valid_until`` has passed are counted as expired at each load."""
    from agents import feeds

    limits = limits or Limits()
    now = now or datetime.datetime.now(UTC)
    status: list = []
    compiled: list = []
    if feeds_settings is None or not getattr(feeds_settings, "enabled", False):
        return StixRules([], limits, status)
    try:
        infos = feeds.rule_sources(feeds_settings, "stix", now=now)
    except Exception:  # noqa: BLE001 - an unreadable catalog loads nothing
        log.warning("rules: the STIX rule sources cannot be listed")
        return StixRules([], limits, status)
    for info in infos:
        status.append({"source_id": info.source_id, "stale": info.stale,
                       "fetched_at": info.fetched_at, "expires_at": info.expires_at})
        if info.stale or info.fetched_at is None:
            continue
        key = json.dumps([info.source_id, info.digest, limits.__dict__], sort_keys=True,
                         default=str)
        src = _CACHE.get(key)
        if src is None:
            src = compile_source(info.source_id, feeds.rule_files(feeds_settings,
                                                                  info.source_id, now=now),
                                 limits, now)
            src.digest = info.digest or ""
            if len(_CACHE) >= _CACHE_MAX:
                _CACHE.pop(next(iter(_CACHE)))
            _CACHE[key] = src
        compiled.append(_copy(src))
    rules = StixRules(compiled, limits, status)
    rules.drop_expired(now.timestamp())
    return rules


def copy_rules(rules: StixRules, now: Optional[datetime.datetime] = None) -> StixRules:
    """A fresh ``StixRules`` over the same compiled indicators (counts and routing reset),
    with those expired by ``now`` dropped: what a caller holding loaded rules across stage
    calls (the match loop) passes to each call."""
    out = StixRules([_copy(s) for s in rules.sources], rules.limits, list(rules.status))
    out.drop_expired((now or datetime.datetime.now(UTC)).timestamp())
    return out


def _copy(src: CompiledSource) -> CompiledSource:
    return CompiledSource(source_id=src.source_id, digest=src.digest,
                          indicators=list(src.indicators), left_out=Counter(src.left_out),
                          not_applicable=src.not_applicable, revoked=src.revoked,
                          expired=src.expired, files=src.files, regex_size=src.regex_size,
                          key=src.key, compiled=src.compiled, partial=src.partial)


# ---- simple indicators in the feed store ------------------------------------------------------

FEED_STATE_FILE = "stix_feed_state.json"
FEED_KIND = "stix"           # the feed store row kind of a STIX source's simple indicators
MAX_FEED_STATE = 1024 * 1024


def _iso_ts(value: object) -> Optional[float]:
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).timestamp()


def _included(pool: list, at: float, horizon: float) -> list:
    """The pool's entries the feed store holds when written at ``at``: valid then, with
    more than ``horizon`` seconds of validity left. ``StixRules.in_feed`` applies the same
    test to each indicator."""
    return [(k, v) for k, v, f, u in pool
            if (f is None or f <= at) and (u is None or u > at + horizon)]


def sync_feed_store(rules: StixRules, feeds_settings, state_dir,
                    now: datetime.datetime) -> dict:
    """Write each loaded source's simple indicators to the feed store (``feeds.sqlite``)
    under the source's id, and route the rest to evaluation (``StixRules.route``).

    A source's row is written again when its simple indicators change, when the earliest
    ``valid_until`` among those written is within half of ``feed_horizon_s``, or when an
    indicator's ``valid_from`` arrives; the row expires at that ``valid_until`` or at the
    source's own expiry, whichever is sooner, so no feed store entry outlives its
    indicator. ``<state dir>/stix_feed_state.json`` (mode 0600) keeps when each row was
    written. A rewrite that only an indicator's ``valid_from`` calls for waits at least
    ``feed_min_rewrite_s`` after the last one; until then that indicator is evaluated.
    With ``feed_store`` off, or for a source no longer loaded, the rows this function wrote
    (kind ``stix``) are removed. A failed write leaves that source's simple indicators to
    evaluation. Returns counts: ``written`` (rows written now), ``removed`` and
    ``failed``."""
    from agents import feeds, feedstore, rulematch

    path = Path(state_dir) / FEED_STATE_FILE
    raw, _note = rulematch._read_private_json(path, MAX_FEED_STATE)
    old = raw.get("sources", {}) if isinstance(raw, dict) else {}
    old = old if isinstance(old, dict) else {}
    horizon = float(rules.limits.feed_horizon_s)
    floor = float(rules.limits.feed_min_rewrite_s)
    now_ts = now.timestamp()
    out = {"written": 0, "failed": 0, "removed": 0}
    if feeds_settings is None or (not old and not rules.sources):
        rules.route(now_ts, {})
        return out
    store = feeds_settings.store
    try:
        reader = feedstore.FeedReader(store)
        try:
            rows = {s.feed_id: s for s in reader.feeds_status(now)}
        finally:
            reader.close()
    except (feedstore.FeedStoreError, OSError, ValueError, sqlite3.Error):
        log.warning("rules: the feed store cannot be read; STIX indicators are evaluated")
        rules.route(now_ts, {})
        return out
    loaded = {s.source_id for s in rules.sources} if rules.limits.feed_store else set()
    kept_old: dict = {}
    for sid in old:
        if sid in loaded:
            continue
        row = rows.get(sid)
        if row is not None and row.kind == FEED_KIND:
            try:
                feedstore.remove_feed(store, sid)
                out["removed"] += 1
            except (feedstore.FeedStoreError, OSError, ValueError, sqlite3.Error):
                out["failed"] += 1
                kept_old[sid] = old[sid]     # tried again next call
                log.warning("rules: a STIX source's feed store row could not be removed")
    if not rules.limits.feed_store:
        if old:
            try:
                rulematch._write_private(path, json.dumps(
                    {"version": 1, "sources": kept_old}, separators=(",", ":")).encode())
            except OSError:
                log.warning("rules: %s not written", FEED_STATE_FILE)
        rules.route(now_ts, {})
        return out
    names: dict = {}
    try:
        active, _unknown = feeds.load_feeds(feeds_settings)
        names = {f.feed.id: f.feed.name for f in active}
    except Exception:  # noqa: BLE001 - the source id stands in for its name
        names = {}
    expiry = {s.get("source_id"): _iso_ts(s.get("expires_at")) for s in rules.status}
    state: dict = dict(kept_old)
    written: dict = {}
    for src in rules.sources:
        sid = src.source_id
        pool = sorted(rules.feed_entries(sid), key=lambda e: (e[0], e[1], e[2] or 0,
                                                              e[3] or 0))
        digest = hashlib.sha256(json.dumps([pool, horizon, expiry.get(sid)],
                                           default=str).encode()).hexdigest()
        had = old.get(sid) if isinstance(old.get(sid), dict) else None
        row = rows.get(sid)
        if had is not None and had.get("pool") == digest and \
                isinstance(had.get("at"), (int, float)) and \
                isinstance(had.get("next"), (int, float)) and now_ts < had["next"] and \
                (row is not None or had.get("count") == 0) and \
                (row is None or row.entry_count == had.get("count")):
            state[sid] = had
            written[sid] = float(had["at"])
            continue
        if not pool:
            if row is not None:
                try:
                    feedstore.remove_feed(store, sid)
                    out["removed"] += 1
                except (feedstore.FeedStoreError, OSError, ValueError, sqlite3.Error):
                    out["failed"] += 1
                    state[sid] = {"pool": "", "at": now_ts, "next": now_ts, "count": -1}
                    log.warning("rules: a STIX source's feed store row could not be removed")
            continue
        included = sorted(set(_included(pool, now_ts, horizon)))
        untils = [u for _k, _v, f, u in pool if u is not None and (f is None or f <= now_ts)
                  and u > now_ts + horizon]
        ends = [t for t in (expiry.get(sid), min(untils) if untils else None)
                if t is not None]
        row_expires = min(ends) if ends else now_ts + 86_400
        # An indicator's valid_from calls for a rewrite no sooner than the floor after this
        # one (staggered starts would otherwise rewrite the row every call).
        starts = [max(f, now_ts + floor) for _k, _v, f, _u in pool
                  if f is not None and f > now_ts]
        due = [row_expires - horizon / 2, *starts]
        next_due = max(now_ts + 1, min(due))
        name = names.get(sid) or sid
        try:
            count = feedstore.replace_feed(
                store, feedstore.FeedMeta(
                    sid, name[:feedstore.MAX_NAME_LEN], FEED_KIND, fetched_at=now,
                    expires_at=datetime.datetime.fromtimestamp(row_expires, UTC)),
                included, allow_empty=True)
        except (feedstore.FeedStoreError, OSError, ValueError, TypeError, sqlite3.Error):
            out["failed"] += 1
            log.warning("rules: a STIX source's simple indicators could not be written to "
                        "the feed store; they are evaluated instead")
            continue
        out["written"] += 1
        state[sid] = {"pool": digest, "at": now_ts, "next": next_due, "count": count}
        written[sid] = now_ts
    try:
        rulematch._write_private(path, json.dumps({"version": 1, "sources": state},
                                                  separators=(",", ":")).encode())
    except OSError:
        log.warning("rules: %s not written", FEED_STATE_FILE)
    rules.route(now_ts, written)
    return out
