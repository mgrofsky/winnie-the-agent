"""Sigma rules from the operator's rule sources, matched against this sensor's events.

Rules are data from a provider and are treated as hostile input:

- Loading: the files of every ``sigma`` rule source that is on and not stale
  (``feeds.rule_sources`` and ``feeds.rule_files``). Each file is parsed on its own under
  ``Limits``: its size, then YAML through a safe loader that refuses anchors and aliases and
  stops at a nesting depth and a node count, then at most ``max_rules_per_source`` rules per
  source and ``max_rules`` in all. pySigma parses each document. A file or document that
  fails is left out and counted by reason; the rest load. A compiled source is cached by its
  content digest, so an unchanged source is not parsed again.
- Field map: the ``winnie_match_*`` items of ``detections/pipelines/winnie-events.yml`` map
  Sigma's taxonomy onto the normalized event (``agents.normevent``) and limit each log source
  to the events that fill it. A rule whose log source no item serves, or that names a field
  outside ``FIELDS`` (negated selections included), is not applicable: it is counted and
  never evaluated.
- Matching: pySigma's compiled matchers (``sigma.matching``), driven one rule at a time by
  ``SigmaRules.match_event`` with a time bound per event; a rule that raises is skipped.
  Regular expressions, ``|re`` values and wildcards alike, run on RE2 (linear time, no
  back-references); a pattern RE2 refuses leaves its rule out. RE2 is told not to log, so a
  refused pattern never reaches a log.
- What is kept: a ``RuleMatch`` holds the source id, rule id, title, author, level and
  ATT&CK technique ids of the rule, and the event's time, protocol, connection id and source
  address. No rule text, pattern or matched value is kept, logged or returned. A rule's
  error is counted by reason only: pySigma's messages quote rule values.

pySigma is imported when rules are first loaded, so importing this module is cheap.
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import logging
import re
import time
import uuid
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

import yaml

log = logging.getLogger(__name__)

UTC = datetime.timezone.utc

PIPELINE_FILE = Path(__file__).resolve().parents[1] / "detections" / "pipelines" / \
    "winnie-events.yml"
MATCH_PREFIX = "winnie_match_"         # the pipeline items that are the matcher's field map
STATE_KEY = "winnie_target"           # the pipeline state those items require ...
STATE_VALUE = "match"                 # ... and its value, set only here
WINNIE_PRODUCT = "winnie"             # log source product for rules over the normalized fields
FORMAT = "sigma"

# ---- the normalized event ------------------------------------------------------------------

# Every field agents.normevent writes (its module docstring lists them).
EVENT_FIELDS = frozenset({
    "protocol", "event", "time", "session", "message", "sensor", "transport", "src_ip",
    "src_port", "dst_ip", "dst_port", "site", "signal",
    "username", "password", "client", "success",
    "command", "redis_cmd", "ftp_cmd", "smtp_cmd",
    "statement", "sql_database",
    "http_method", "http_path", "http_query", "http_host", "http_user_agent", "http_referer",
    "http_body", "http_status", "http_content_type", "http_origin", "http_x_forwarded_for",
    "s3_operation", "s3_bucket", "s3_key",
    "file_name", "file_sha256", "file_size",
    "mail_from", "mail_rcpt", "mail_subject", "mail_sha256",
    "sip_method", "sip_uri", "sip_from", "sip_to", "sip_contact", "sip_dialed",
    "hl7_message", "hl7_message_type", "hl7_sending_app", "hl7_sending_facility",
    "hl7_receiving_app", "hl7_receiving_facility", "hl7_version",
})
# Fields derived here: the command's first word as typed, the request's path and query as
# one URI, and a login's outcome as a word.
DERIVED_FIELDS = frozenset({"command_image", "http_uri", "auth_outcome"})
FIELDS = EVENT_FIELDS | DERIVED_FIELDS
INT_FIELDS = frozenset({"src_port", "dst_port", "http_status", "file_size"})
BOOL_FIELDS = frozenset({"success"})
# A keyword (a value with no field) is searched in the event's other text fields.
NOT_KEYWORD_TEXT = frozenset({"protocol", "event", "time", "session", "sensor", "transport",
                              "site", "signal"})
MAX_VALUE = 4096                      # normevent's longest field
MAX_INT = 2 ** 53

# ---- what a match keeps ----------------------------------------------------------------------

SOURCE_ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,47}")
RULE_ID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
TECHNIQUE_RE = re.compile(r"T\d{4}(\.\d{3})?")
PROTOCOL_RE = re.compile(r"[a-z0-9]{1,16}")
TIME_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}:\d{2})?")
LEVELS = ("informational", "low", "medium", "high", "critical")
KINDS = ("event", "correlation")
TITLE_MAX = 200
AUTHOR_MAX = 200
SESSION_MAX = 128
TECHNIQUES_MAX = 12
MAX_MATCHES_PER_EVENT = 32

# ---- why a file or rule was left out -------------------------------------------------------

FILE_TOO_LARGE = "file too large"
NOT_UTF8 = "not UTF-8"
NOT_YAML = "not YAML"
YAML_ALIAS = "YAML anchor or alias"
YAML_DEPTH = "YAML too deep"
YAML_NODES = "YAML too many nodes"
NOT_A_RULE = "not a rule"
COLLECTION_ACTION = "collection action"
INVALID_RULE = "invalid rule"
NO_ID = "no rule id"
DUPLICATE_ID = "duplicate rule id"
PIPELINE_ERROR = "field map error"
UNSUPPORTED = "not supported by the matcher"
CORRELATION = "correlation rule"
OVER_SOURCE_CAP = "over the source's rule cap"
OVER_TOTAL_CAP = "over the rule cap"
REASONS = (FILE_TOO_LARGE, NOT_UTF8, NOT_YAML, YAML_ALIAS, YAML_DEPTH, YAML_NODES, NOT_A_RULE,
           COLLECTION_ACTION, INVALID_RULE, NO_ID, DUPLICATE_ID, PIPELINE_ERROR, UNSUPPORTED,
           CORRELATION, OVER_SOURCE_CAP, OVER_TOTAL_CAP)

# pySigma's own growth limits, tighter than its defaults.
RE2_MAX_MEM = 2 * 1024 * 1024         # memory RE2 may use for one compiled pattern
POLICY_LIMITS = {"max_rule_elements": 20_000, "max_rule_string_length": 1_000_000,
                 "max_collection_expansion": 20_000, "max_condition_nodes": 20_000,
                 "max_modifier_growth": 100_000}


@dataclass(frozen=True)
class Limits:
    """The loader's and matcher's bounds (``[rules]``, see ``agents.rulematch``)."""
    max_file_bytes: int = 1024 * 1024
    max_yaml_depth: int = 32
    max_yaml_nodes: int = 100_000
    max_rules_per_source: int = 5_000
    max_rules: int = 20_000
    event_time_ms: int = 50


# ---- bounded YAML ----------------------------------------------------------------------------

class _Refused(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _BoundedLoader(yaml.SafeLoader):
    """``yaml.SafeLoader`` that refuses anchors and aliases (no expansion at all) and stops
    at a nesting depth and a node count over the whole file."""

    def __init__(self, stream: str, max_depth: int, max_nodes: int) -> None:
        super().__init__(stream)
        self._max_depth, self._max_nodes = max_depth, max_nodes
        self._depth = self._nodes = 0

    def compose_node(self, parent, index):  # noqa: ANN001 - PyYAML's signature
        if self.check_event(yaml.AliasEvent):
            raise _Refused(YAML_ALIAS)
        if getattr(self.peek_event(), "anchor", None) is not None:
            raise _Refused(YAML_ALIAS)
        self._nodes += 1
        if self._nodes > self._max_nodes:
            raise _Refused(YAML_NODES)
        self._depth += 1
        try:
            if self._depth > self._max_depth:
                raise _Refused(YAML_DEPTH)
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1


def yaml_documents(data: bytes, limits: Limits) -> list:
    """The documents of one rule file. Raises ``_Refused`` with the reason it is left out."""
    if len(data) > limits.max_file_bytes:
        raise _Refused(FILE_TOO_LARGE)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise _Refused(NOT_UTF8) from None
    if "\x00" in text:
        raise _Refused(NOT_YAML)
    loader = _BoundedLoader(text, limits.max_yaml_depth, limits.max_yaml_nodes)
    try:
        docs = []
        while loader.check_data():
            docs.append(loader.get_data())
        return docs
    except _Refused:
        raise
    except (yaml.YAMLError, RecursionError, ValueError, TypeError, AttributeError,
            OverflowError):
        raise _Refused(NOT_YAML) from None
    finally:
        loader.dispose()


# ---- pySigma, loaded on first use -------------------------------------------------------------

class _Sigma:
    """pySigma's classes, the RE2 policy and the matcher pipeline, built once."""

    _instance: Optional["_Sigma"] = None

    def __init__(self) -> None:
        import re2
        from sigma.correlations import SigmaCorrelationRule
        from sigma.matching.compiler import MatchCompiler
        from sigma.matching.event import Event, EventLogSource
        from sigma.matching.rule_matcher import SigmaRuleMatcher
        from sigma.policy import SigmaPolicy
        from sigma.policy.regex_engine import RegexEngine
        from sigma.processing.pipeline import ProcessingPipeline
        from sigma.rule import SigmaDetection, SigmaRule
        from sigma.types import SigmaFieldReference

        class QuietRE2(RegexEngine):
            """pySigma's RE2 engine with error logging off and a memory bound per pattern:
            RE2 otherwise writes a pattern it refuses to the process's standard error."""

            def __init__(self) -> None:
                self._options = re2.Options()
                self._options.log_errors = False
                self._options.max_mem = RE2_MAX_MEM

            def compile(self, pattern: str, flags: int = 0):
                inline = "".join(v for k, v in ((re.IGNORECASE, "i"), (re.MULTILINE, "m"),
                                                (re.DOTALL, "s")) if int(flags) & int(k))
                if inline:
                    pattern = f"(?{inline})" + pattern
                return re2.compile(pattern, self._options)

            @property
            def error(self) -> type[Exception]:
                return re2.error

        self.Event, self.EventLogSource = Event, EventLogSource
        self.SigmaRule, self.SigmaCorrelationRule = SigmaRule, SigmaCorrelationRule
        self.SigmaDetection, self.SigmaFieldReference = SigmaDetection, SigmaFieldReference
        self.SigmaRuleMatcher = SigmaRuleMatcher
        self.policy = SigmaPolicy(regex_engine=QuietRE2(), **POLICY_LIMITS)
        self.compiler = MatchCompiler(policy=self.policy)
        text = PIPELINE_FILE.read_text(encoding="utf-8")
        self.pipeline_digest = hashlib.sha256(text.encode()).hexdigest()
        doc = yaml.safe_load(text)
        items = [t for t in doc.get("transformations", [])
                 if str(t.get("id", "")).startswith(MATCH_PREFIX)]
        # The routing items: the add_condition item of each log source the sensor fills,
        # and the protocols it limits that log source to (None: any protocol).
        self.routes: dict[str, Optional[frozenset]] = {}
        for t in items:
            if t.get("type") == "add_condition":
                proto = (t.get("conditions") or {}).get("protocol")
                self.routes[t["id"]] = None if proto is None else frozenset(
                    [proto] if isinstance(proto, str) else proto)
        state = {"id": MATCH_PREFIX + "target", "type": "set_state", "key": STATE_KEY,
                 "val": STATE_VALUE}
        self.pipeline = ProcessingPipeline.from_dict(
            {"name": "winnie-match", "transformations": [state, *items]}, policy=self.policy)

    @classmethod
    def get(cls) -> "_Sigma":
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance


def field_map() -> dict[str, dict]:
    """The matcher's field map from the pipeline file, for status and docs: per log source
    item id, the Sigma field names it maps and the protocols it limits the log source to."""
    doc = yaml.safe_load(PIPELINE_FILE.read_text(encoding="utf-8"))
    out: dict[str, dict] = {}
    for t in doc.get("transformations", []):
        tid = str(t.get("id", ""))
        if tid.startswith(MATCH_PREFIX):
            out[tid[len(MATCH_PREFIX):]] = {"type": t.get("type"),
                                            "mapping": t.get("mapping") or {},
                                            "conditions": t.get("conditions") or {}}
    return out


# ---- text helpers ----------------------------------------------------------------------------

def clean_label(value: object, cap: int) -> str:
    """A title or author as kept: printable characters only, spaces collapsed, clipped."""
    if not isinstance(value, str):
        return ""
    text = "".join(c if c.isprintable() else " " for c in value[: cap * 4])
    return " ".join(text.split())[:cap]


def _techniques(tags) -> tuple[str, ...]:
    out: list[str] = []
    for tag in tags or ():
        namespace = str(getattr(tag, "namespace", "")).lower()
        name = str(getattr(tag, "name", "")).upper()
        if namespace == "attack" and TECHNIQUE_RE.fullmatch(name) and name not in out:
            out.append(name)
    return tuple(out[:TECHNIQUES_MAX])


def _level(rule) -> str:
    level = getattr(rule, "level", None)
    name = str(getattr(level, "name", "") or "").lower()
    return name if name in LEVELS else ""


# ---- matches ---------------------------------------------------------------------------------

@dataclass(frozen=True)
class RuleMeta:
    """What a match keeps of its rule."""
    source_id: str
    rule_id: str
    title: str
    author: str
    level: str
    techniques: tuple[str, ...]


@dataclass(frozen=True)
class RuleMatch:
    source_id: str
    rule_id: str
    title: str
    author: str
    level: str
    techniques: tuple[str, ...]
    format: str
    kind: str
    time: str
    protocol: str
    session: str
    src_ip: str

    def __post_init__(self) -> None:
        if not (SOURCE_ID_RE.fullmatch(self.source_id) and RULE_ID_RE.fullmatch(self.rule_id)
                and self.format == FORMAT and self.kind in KINDS
                and (self.level == "" or self.level in LEVELS)
                and len(self.techniques) <= TECHNIQUES_MAX
                and all(TECHNIQUE_RE.fullmatch(t) for t in self.techniques)
                and 0 < len(self.title) <= TITLE_MAX and self.title.isprintable()
                and len(self.author) <= AUTHOR_MAX and self.author.isprintable()
                and (self.time == "" or (len(self.time) <= 40 and TIME_RE.fullmatch(self.time)))
                and (self.protocol == "" or PROTOCOL_RE.fullmatch(self.protocol))
                and len(self.session) <= SESSION_MAX and self.session.isprintable()
                and (self.src_ip == "" or _is_address(self.src_ip))):
            raise ValueError("rule match does not validate")

    def as_dict(self) -> dict:
        return {"source_id": self.source_id, "rule_id": self.rule_id, "title": self.title,
                "author": self.author, "level": self.level,
                "techniques": list(self.techniques), "format": self.format,
                "kind": self.kind, "time": self.time, "protocol": self.protocol,
                "session": self.session, "src_ip": self.src_ip}


def _is_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _match(meta: RuleMeta, data: dict, kind: str = "event") -> Optional[RuleMatch]:
    try:
        src = data.get("src_ip", "")
        return RuleMatch(source_id=meta.source_id, rule_id=meta.rule_id, title=meta.title,
                         author=meta.author, level=meta.level, techniques=meta.techniques,
                         format=FORMAT, kind=kind, time=data.get("time", ""),
                         protocol=data.get("protocol", ""),
                         session=clean_label(data.get("session", ""), SESSION_MAX),
                         src_ip=src if isinstance(src, str) and _is_address(src) else "")
    except (ValueError, TypeError):
        return None


# ---- events ----------------------------------------------------------------------------------

def event_data(event: object) -> dict:
    """The fields of a normalized event a rule may see, plus the derived ones. Anything that
    is not a field of the vocabulary, or not of its type, is left out; strings are clipped
    to ``MAX_VALUE``. Never raises."""
    if not isinstance(event, dict):
        return {}
    out: dict[str, Any] = {}
    for key, value in event.items():
        if not isinstance(key, str) or key not in EVENT_FIELDS:
            continue
        if key in BOOL_FIELDS:
            if isinstance(value, bool):
                out[key] = value
        elif key in INT_FIELDS:
            if isinstance(value, int) and not isinstance(value, bool) and \
                    -MAX_INT <= value <= MAX_INT:
                out[key] = value
        elif isinstance(value, str) and value:
            out[key] = value[:MAX_VALUE]
    protocol = out.get("protocol")
    if not (isinstance(protocol, str) and PROTOCOL_RE.fullmatch(protocol)):
        return {}
    if "time" in out and not (len(out["time"]) <= 40 and TIME_RE.fullmatch(out["time"])):
        del out["time"]
    command = out.get("command")
    if command and command.split(None, 1):
        out["command_image"] = command.split(None, 1)[0][:512]
    path = out.get("http_path")
    if path:
        query = out.get("http_query")
        out["http_uri"] = (path + ("?" + query if query else ""))[:MAX_VALUE * 2]
    if out.get("event") == "auth_attempt" and isinstance(out.get("success"), bool):
        out["auth_outcome"] = "success" if out["success"] else "failure"
    return out


def keyword_text(data: dict) -> str:
    """The text a keyword is searched in: the event's text fields, one per line."""
    return "\n".join(v for k, v in data.items()
                     if isinstance(v, str) and k not in NOT_KEYWORD_TEXT)


def event_time(data: dict) -> datetime.datetime:
    value = data.get("time")
    if isinstance(value, str):
        try:
            dt = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
        except ValueError:
            pass
    return datetime.datetime.fromtimestamp(0, UTC)


# ---- compiled sources ------------------------------------------------------------------------

@dataclass
class _Compiled:
    meta: RuleMeta
    matcher: Any                      # sigma.matching.rule_matcher.SigmaRuleMatcher
    protocols: Optional[frozenset]    # None: events of every protocol


@dataclass
class CompiledSource:
    """One source's rules as compiled, with its counts."""
    source_id: str
    digest: str = ""
    rules: list = field(default_factory=list)              # _Compiled, in file order
    left_out: Counter = field(default_factory=Counter)
    not_applicable: int = 0
    documents: int = 0
    key: tuple = ()

    @property
    def loaded(self) -> int:
        return len(self.rules)


def _fields_of(sig: _Sigma, rule) -> set:
    """Every field a rule's detection names, negated items and field references included;
    None stands for a keyword."""
    out: set = set()

    def walk(det) -> None:
        for item in det.detection_items:
            if isinstance(item, sig.SigmaDetection):
                walk(item)
                continue
            out.add(item.field)
            for value in item.value:
                if isinstance(value, sig.SigmaFieldReference):
                    out.add(value.field)

    for det in rule.detection.detections.values():
        walk(det)
    return out


def _route(sig: _Sigma, rule, applied: set) -> tuple[bool, Optional[frozenset]]:
    """Whether a log source item serves the rule, and the protocols its events may have."""
    routes = [sig.routes[i] for i in applied if i in sig.routes]
    if not routes:
        product = getattr(rule.logsource, "product", None)
        return (str(product).lower() == WINNIE_PRODUCT if product else False), None
    protocols: Optional[frozenset] = None
    for r in routes:
        if r is not None:
            protocols = r if protocols is None else protocols & r
    return True, protocols


def compile_document(sig: _Sigma, source_id: str, doc: object,
                     out: CompiledSource, seen: set) -> None:
    """Parse, map and compile one YAML document into ``out``; a document that is left out
    or not applicable is counted there. Never raises."""
    if not isinstance(doc, dict) or not doc:
        out.left_out[NOT_A_RULE] += 1
        return
    if "action" in doc:
        out.left_out[COLLECTION_ACTION] += 1
        return
    if "correlation" in doc:
        out.left_out[CORRELATION] += 1
        return
    if "detection" not in doc or "logsource" not in doc:
        out.left_out[NOT_A_RULE] += 1
        return
    try:
        rule = sig.SigmaRule.from_dict(doc, collect_errors=True, policy=sig.policy)
    except Exception:  # noqa: BLE001 - a hostile document never stops the load
        out.left_out[INVALID_RULE] += 1
        return
    if rule.errors:
        out.left_out[INVALID_RULE] += 1
        return
    rule_id = str(rule.id) if isinstance(rule.id, uuid.UUID) else ""
    title = clean_label(rule.title, TITLE_MAX)
    if not RULE_ID_RE.fullmatch(rule_id) or not title:
        out.left_out[NO_ID] += 1
        return
    if rule_id in seen:
        out.left_out[DUPLICATE_ID] += 1
        return
    try:
        sig.pipeline.apply(rule)
        applied = set(sig.pipeline.applied_ids)
    except Exception:  # noqa: BLE001 - the type only; the message quotes the rule
        out.left_out[PIPELINE_ERROR] += 1
        return
    routed, protocols = _route(sig, rule, applied)
    try:
        names = _fields_of(sig, rule)
    except Exception:  # noqa: BLE001
        out.left_out[INVALID_RULE] += 1
        return
    if not routed or any(n is not None and n not in FIELDS for n in names):
        out.not_applicable += 1
        return
    try:
        matcher = sig.SigmaRuleMatcher(rule, sig.compiler)
    except Exception:  # noqa: BLE001 - RE2 refused a pattern, or an unsupported item
        out.left_out[UNSUPPORTED] += 1
        return
    meta = RuleMeta(source_id=source_id, rule_id=rule_id, title=title,
                    author=clean_label(rule.author, AUTHOR_MAX), level=_level(rule),
                    techniques=_techniques(rule.tags))
    seen.add(rule_id)
    out.rules.append(_Compiled(meta, matcher, protocols))


def compile_source(source_id: str, files: Iterable[tuple[str, bytes]], limits: Limits,
                   digest: str = "") -> CompiledSource:
    """One source's files, each parsed on its own. Never raises."""
    sig = _Sigma.get()
    out = CompiledSource(source_id=source_id, digest=digest)
    seen: set = set()
    for _name, data in files:
        try:
            docs = yaml_documents(data, limits)
        except _Refused as exc:
            out.left_out[exc.reason] += 1
            continue
        for doc in docs:
            out.documents += 1
            if out.documents > limits.max_rules_per_source:
                out.left_out[OVER_SOURCE_CAP] += 1
                continue
            compile_document(sig, source_id, doc, out, seen)
    return out


def compile_rules(source_id: str, docs: Iterable[object],
                  limits: Optional[Limits] = None) -> CompiledSource:
    """Already parsed documents (a drafted rule, a test's rules) as one source."""
    limits = limits or Limits()
    sig = _Sigma.get()
    out = CompiledSource(source_id=source_id)
    seen: set = set()
    for doc in docs:
        out.documents += 1
        if out.documents > limits.max_rules_per_source:
            out.left_out[OVER_SOURCE_CAP] += 1
            continue
        compile_document(sig, source_id, doc, out, seen)
    return out


# ---- the loaded set --------------------------------------------------------------------------

class SigmaRules:
    """The compiled rules of every source, with the overall cap applied, and the matcher.
    ``stats`` counts events matched, events cut short by the time bound and rule errors."""

    def __init__(self, sources: Iterable[CompiledSource], limits: Optional[Limits] = None,
                 status: Optional[list] = None) -> None:
        self.limits = limits or Limits()
        self.sources: list[CompiledSource] = []
        self.cut: dict[str, int] = {}       # rules over the overall cap, per source
        self.status = status if status is not None else []
        self.stats: Counter = Counter()
        self._by_protocol: dict[str, list[_Compiled]] = {}
        self._any: list[_Compiled] = []
        total = 0
        for src in sorted(sources, key=lambda s: s.source_id):
            room = max(0, self.limits.max_rules - total)
            kept = src.rules[:room]
            if len(src.rules) > room:
                self.cut[src.source_id] = len(src.rules) - room
            total += len(kept)
            self.sources.append(src)
            for r in kept:
                if r.protocols is None:
                    self._any.append(r)
                else:
                    for p in r.protocols:
                        self._by_protocol.setdefault(p, []).append(r)

    @property
    def rule_count(self) -> int:
        return sum(s.loaded for s in self.sources) - sum(self.cut.values())

    def candidates(self, protocol: str) -> Iterator[_Compiled]:
        yield from self._by_protocol.get(protocol, ())
        yield from self._any

    def match_event(self, normalized_event: object) -> list[RuleMatch]:
        """The rules this one normalized event (``agents.normevent.normalize``) matches,
        at most ``MAX_MATCHES_PER_EVENT``. Stops at the time bound. Never raises."""
        data = event_data(normalized_event)
        if not data or (not self._any and not self._by_protocol):
            return []
        sig = _Sigma.get()
        ev = sig.Event(timestamp=event_time(data),
                       logsource=sig.EventLogSource(product=WINNIE_PRODUCT),
                       data=data, raw=keyword_text(data))
        self.stats["events"] += 1
        budget = self.limits.event_time_ms / 1000.0
        start = time.monotonic()
        out: list[RuleMatch] = []
        for r in self.candidates(data["protocol"]):
            if time.monotonic() - start > budget:
                self.stats["events_cut_short"] += 1
                break
            try:
                hit = r.matcher.matches(ev)
            except Exception:  # noqa: BLE001 - one rule's error never stops the others
                self.stats["rule_errors"] += 1
                continue
            if hit is None:
                continue
            m = _match(r.meta, data)
            if m is not None:
                out.append(m)
                if len(out) >= MAX_MATCHES_PER_EVENT:
                    break
        return out

    def source_status(self) -> list[dict]:
        """Per source: rules loaded, left out by reason, not applicable."""
        out = []
        for src in self.sources:
            left = dict(src.left_out)
            if self.cut.get(src.source_id):
                left[OVER_TOTAL_CAP] = self.cut[src.source_id]
            out.append({"source_id": src.source_id, "rules": src.loaded - self.cut.get(
                src.source_id, 0), "left_out": {k: left[k] for k in REASONS if left.get(k)},
                "not_applicable": src.not_applicable})
        return out


# Compiled sources of this process, by source id, reused while the source's content digest,
# the limits and the pipeline file are unchanged.
_CACHE: dict[str, CompiledSource] = {}


def load(feeds_settings, limits: Optional[Limits] = None, *,
         now: Optional[datetime.datetime] = None) -> SigmaRules:
    """The ``sigma`` rule sources that are on and not stale, compiled. Nothing is on while
    ``[feeds] enabled`` is off. Raises what ``feeds.rule_sources`` raises (the catalog or
    operator file cannot be read)."""
    from agents import feeds

    limits = limits or Limits()
    sig = _Sigma.get()
    compiled = []
    status = []
    infos = feeds.rule_sources(feeds_settings, "sigma", now=now)
    for info in sorted(infos, key=lambda i: i.source_id):
        status.append({"source_id": info.source_id, "stale": info.stale,
                       "fetched_at": info.fetched_at, "last_error": bool(info.last_error)})
        if info.stale or not info.digest or info.fetched_at is None:
            continue
        key = (info.digest, limits, sig.pipeline_digest)
        cached = _CACHE.get(info.source_id)
        if cached is None or cached.key != key:
            cached = compile_source(info.source_id,
                                    feeds.rule_files(feeds_settings, info.source_id, now=now),
                                    limits, digest=info.digest)
            cached.key = key
            _CACHE[info.source_id] = cached
        compiled.append(cached)
    for sid in set(_CACHE) - {i.source_id for i in infos}:
        del _CACHE[sid]
    return SigmaRules(compiled, limits, status)
