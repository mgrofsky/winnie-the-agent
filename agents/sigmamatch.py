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
import json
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
    "llm_operation", "llm_route", "llm_model",
    "mcp_method", "mcp_tool", "mcp_prompt", "mcp_resource", "signals",
    "file_name", "file_sha256", "file_size",
    "mail_from", "mail_rcpt", "mail_subject", "mail_sha256",
    "sip_method", "sip_uri", "sip_from", "sip_to", "sip_contact", "sip_dialed",
    "hl7_message", "hl7_message_type", "hl7_sending_app", "hl7_sending_facility",
    "hl7_receiving_app", "hl7_receiving_facility", "hl7_version",
    "ack_step", "ack_arm", "ack_judgment", "ack_reaction", "ack_meaning", "ack_terminal",
    "ack_note",
    "ack_chunks", "ack_keys", "ack_backspaces", "ack_gap_min_ms", "ack_gap_median_ms",
    "ack_connection", "ack_reply", "ack_command", "ack_commands", "ack_notes",
    "ack_source_notes",
})
# Fields derived here: the command's first word as typed, the request's path and query as
# one URI, and a login's outcome as a word.
DERIVED_FIELDS = frozenset({"command_image", "http_uri", "auth_outcome"})
FIELDS = EVENT_FIELDS | DERIVED_FIELDS
INT_FIELDS = frozenset({"src_port", "dst_port", "http_status", "file_size",
                        "ack_chunks", "ack_keys", "ack_backspaces", "ack_gap_min_ms",
                        "ack_gap_median_ms", "ack_connection", "ack_reply", "ack_command",
                        "ack_commands", "ack_notes", "ack_source_notes"})
BOOL_FIELDS = frozenset({"success", "ack_terminal", "ack_note"})
# A keyword (a value with no field) is searched in the event's other text fields.
NOT_KEYWORD_TEXT = frozenset({"protocol", "event", "time", "session", "sensor", "transport",
                              "site", "signal", "signals", "llm_operation", "llm_route",
                              "ack_step", "ack_arm", "ack_judgment", "ack_reaction",
                              "ack_meaning"})
MAX_VALUE = 4096                      # normevent's longest field
MAX_INT = 2 ** 53

# ---- what a match keeps ----------------------------------------------------------------------

SOURCE_ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,47}")
RULE_ID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# A YARA rule's id is its name (``agents.yaramatch``).
YARA_FORMAT = "yara"
YARA_RULE_ID_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
# A STIX indicator's id (``agents.stixmatch``).
STIX_FORMAT = "stix"
STIX_RULE_ID_RE = re.compile(r"indicator--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-"
                             r"[0-9a-f]{12}")
# A STIX kill chain phase as a match keeps it: ``<kill chain name>:<phase name>``.
PHASE_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}:[a-z0-9][a-z0-9._-]{0,63}")
PHASES_MAX = 8
# A Suricata alert's rule id is ``<gid>:<sid>`` (``agents.suricata``); its source id is
# always ``suricata`` and its kind ``event``.
SURICATA_FORMAT = "suricata"
SURICATA_RULE_ID_RE = re.compile(r"[1-9][0-9]{0,9}:[1-9][0-9]{0,9}")
FORMATS = (FORMAT, YARA_FORMAT, STIX_FORMAT, SURICATA_FORMAT)
# Repeats of one Suricata signature from one source in one window are one match with a count.
COUNT_MAX = 1_000_000_000
SHA256_RE = re.compile(r"[0-9a-f]{64}")
TECHNIQUE_RE = re.compile(r"T\d{4}(\.\d{3})?")
PROTOCOL_RE = re.compile(r"[a-z0-9]{1,16}")
TIME_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}:\d{2})?")
LEVELS = ("informational", "low", "medium", "high", "critical")
# "file": a YARA rule that matched a captured file (``sha256`` names it).
KINDS = ("event", "correlation", "incomplete", "file")
# An event whose matching did not finish, even when tried again: stored so it is never
# silent, with no source or rule.
INCOMPLETE_TITLE = "rule matching did not finish"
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
CORRELATION = "correlation form not supported"
OVER_BOUND = "correlation over a bound"
TOO_MANY_VALUES = "rule over the value cap"
TOO_MANY_PATTERNS = "rule over the pattern cap"
PATTERN_TOO_LONG = "pattern too long"
OVER_PATTERN_BUDGET = "over the pattern budget"
OVER_MATCHER_BUDGET = "over the matcher budget"
OVER_SOURCE_CAP = "over the source's rule cap"
OVER_TOTAL_CAP = "over the rule cap"
REASONS = (FILE_TOO_LARGE, NOT_UTF8, NOT_YAML, YAML_ALIAS, YAML_DEPTH, YAML_NODES, NOT_A_RULE,
           COLLECTION_ACTION, INVALID_RULE, NO_ID, DUPLICATE_ID, PIPELINE_ERROR, UNSUPPORTED,
           CORRELATION, OVER_BOUND, TOO_MANY_VALUES, TOO_MANY_PATTERNS, PATTERN_TOO_LONG,
           OVER_PATTERN_BUDGET, OVER_MATCHER_BUDGET, OVER_SOURCE_CAP, OVER_TOTAL_CAP)

# Correlation rules evaluated here, and the conditions that can be decided as events arrive.
# "lt", "lte" and "neq" are true before enough events have arrived, so they could only be
# decided when a window closes; they, the value_sum/avg/median/percentile types, extended
# (boolean) conditions, aliases and correlations of correlations are left out.
CORRELATION_TYPES = ("event_count", "value_count", "temporal", "temporal_ordered")
CORRELATION_OPS = ("gte", "gt", "eq")
CORRELATION_REFS_MAX = 32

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
    # One rule: value comparisons (detection items and values as written, and again as its
    # conditions use them, modifiers expanded), regular expressions (|re), and the length of
    # one compiled pattern. Building a matcher costs about the square of its comparisons.
    max_rule_values: int = 256
    max_rule_patterns: int = 32
    max_pattern_length: int = 1_024
    # The matcher memory budget, in comparisons squared (a loaded rule keeps about 25 bytes
    # per unit), per source and over every source.
    max_matcher_cost_per_source: int = 2_000_000
    max_matcher_cost: int = 4_000_000
    # Compiled pattern size (RE2 program instructions) per source and over every source.
    max_pattern_size_per_source: int = 2_000_000
    max_pattern_size: int = 4_000_000
    # Wall-clock time to load one source; past it the rules compiled so far are kept.
    load_time_s: float = 30.0
    event_time_ms: int = 50
    # A string field longer than this is matched as its first and last halves.
    max_field_chars: int = 2_048
    # An event cut short by event_time_ms is tried again at the next run with this budget.
    retry_time_ms: int = 1_000
    # Correlation state, per source address: addresses tracked, rule matches kept for one
    # address (across its groups and rules), and the longest time span a rule may have.
    correlation_max_sources: int = 1_000
    correlation_max_events: int = 100
    correlation_max_timespan: int = 86_400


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

class _PatternOver(Exception):
    """A pattern bound was reached; ``_PatternMeter.refusal`` says which."""


class _PatternMeter:
    """The pattern bounds of one source as it is compiled: the length of each pattern (a
    regular expression or a wildcard value); per source, the compiled size (RE2 program
    instructions)."""

    def __init__(self, limits: Limits, re2_error: type[Exception]) -> None:
        self.limits = limits
        self.error = re2_error
        self.source_size = 0
        self.start_rule()

    def start_rule(self) -> None:
        self.size = 0
        self.refusal = ""

    def _refuse(self, reason: str) -> None:
        self.refusal = self.refusal or reason
        # The engine's own error type, so pySigma's parser reports it as an invalid pattern;
        # the matcher compiler lets it through. Either way ``refusal`` names the bound.
        raise self.error(reason)

    def before(self, pattern: str) -> None:
        if len(pattern) > self.limits.max_pattern_length:
            self._refuse(PATTERN_TOO_LONG)

    def after(self, size: int) -> None:
        self.size += max(0, int(size))
        if self.source_size + self.size > self.limits.max_pattern_size_per_source:
            self._refuse(OVER_PATTERN_BUDGET)

    def commit(self) -> int:
        """Charge the rule just compiled to the source; returns its size."""
        self.source_size += self.size
        return self.size

class _Sigma:
    """pySigma's classes, the RE2 policy and the matcher pipeline, built once."""

    _instance: Optional["_Sigma"] = None

    def __init__(self) -> None:
        import re2
        from sigma.correlations import (
            SigmaCorrelationRule,
            SigmaExtendedCorrelationCondition,
        )
        from sigma.matching.compiler import MatchCompiler
        from sigma.matching.correlation_matcher import reference_key, required_state_entries
        from sigma.matching.event import Event, EventLogSource
        from sigma.matching.rule_matcher import SigmaRuleMatcher
        from sigma.policy import SigmaPolicy
        from sigma.policy.regex_engine import RegexEngine
        from sigma.processing.pipeline import ProcessingPipeline
        from sigma.rule import SigmaDetection, SigmaRule
        from sigma.conditions import (
            ConditionFieldEqualsValueExpression,
            ConditionValueExpression,
        )
        from sigma.types import SigmaExpansion, SigmaFieldReference, SigmaRegularExpression

        class QuietRE2(RegexEngine):
            """pySigma's RE2 engine with error logging off and a memory bound per pattern:
            RE2 otherwise writes a pattern it refuses to the process's standard error. While
            ``meter`` is set, each pattern is checked against its bounds and charged."""

            def __init__(self) -> None:
                self._options = re2.Options()
                self._options.log_errors = False
                self._options.max_mem = RE2_MAX_MEM
                self.meter: Optional[_PatternMeter] = None

            def compile(self, pattern: str, flags: int = 0):
                meter = self.meter
                if meter is not None:
                    meter.before(str(pattern))
                inline = "".join(v for k, v in ((re.IGNORECASE, "i"), (re.MULTILINE, "m"),
                                                (re.DOTALL, "s")) if int(flags) & int(k))
                if inline:
                    pattern = f"(?{inline})" + pattern
                compiled = re2.compile(pattern, self._options)
                if meter is not None:
                    meter.after(compiled.programsize)
                return compiled

            @property
            def error(self) -> type[Exception]:
                return re2.error

        self.re2_error = re2.error
        self.Event, self.EventLogSource = Event, EventLogSource
        self.SigmaRule, self.SigmaCorrelationRule = SigmaRule, SigmaCorrelationRule
        self.SigmaExtendedCorrelationCondition = SigmaExtendedCorrelationCondition
        self.reference_key, self.required_state_entries = reference_key, required_state_entries
        self.SigmaDetection, self.SigmaFieldReference = SigmaDetection, SigmaFieldReference
        self.SigmaExpansion = SigmaExpansion
        self.SigmaRegularExpression = SigmaRegularExpression
        self.condition_leaves = (ConditionFieldEqualsValueExpression, ConditionValueExpression)
        self.SigmaRuleMatcher = SigmaRuleMatcher
        self.engine = QuietRE2()
        self.policy = SigmaPolicy(regex_engine=self.engine, **POLICY_LIMITS)
        self.compiler = MatchCompiler(policy=self.policy)
        text = PIPELINE_FILE.read_text(encoding="utf-8")
        self.pipeline_digest = hashlib.sha256(text.encode()).hexdigest()
        doc = yaml.safe_load(text)
        items = [t for t in doc.get("transformations", [])
                 if str(t.get("id", "")).startswith(MATCH_PREFIX)]
        # The routing items: the add_condition item of each log source the sensor fills,
        # and the protocols and events it limits that log source to (None: any).
        self.routes: dict[str, Optional[frozenset]] = {}
        self.route_events: dict[str, Optional[frozenset]] = {}
        # The field name items: Sigma name -> event field, for a correlation's group-by and
        # field reference, which name the fields of the rules it refers to.
        self.mappings: dict[str, dict[str, str]] = {}
        for t in items:
            if t.get("type") == "field_name_mapping":
                self.mappings[t["id"]] = {str(k): v for k, v in (t.get("mapping") or {}).items()
                                          if isinstance(v, str)}
            if t.get("type") == "add_condition":
                proto = (t.get("conditions") or {}).get("protocol")
                self.routes[t["id"]] = None if proto is None else frozenset(
                    [proto] if isinstance(proto, str) else proto)
                event = (t.get("conditions") or {}).get("event")
                self.route_events[t["id"]] = None if event is None else frozenset(
                    [event] if isinstance(event, str) else event)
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
    # The captured file a YARA rule matched (kind "file", or "incomplete" for a file whose
    # scan did not finish); empty otherwise.
    sha256: str = ""
    # A STIX indicator's kill chain phases; empty for every other format.
    phases: tuple[str, ...] = ()
    # How many alerts this one match stands for (a Suricata signature repeated by one source
    # within one window); 1 for every other match.
    count: int = 1

    def __post_init__(self) -> None:
        incomplete = self.kind == "incomplete"
        if incomplete and (self.source_id or self.rule_id or self.title != INCOMPLETE_TITLE
                           or self.author or self.level or self.techniques or self.phases):
            raise ValueError("rule match does not validate")
        yara = self.format == YARA_FORMAT
        suricata = self.format == SURICATA_FORMAT
        rule_re = rule_id_re(self.format)
        if self.phases and (self.format != STIX_FORMAT or len(self.phases) > PHASES_MAX
                            or not all(isinstance(p, str) and PHASE_RE.fullmatch(p)
                                       for p in self.phases)):
            raise ValueError("rule match does not validate")
        if (self.kind == "file") != (yara and bool(self.sha256) and not incomplete) or \
                (self.sha256 and not (yara and SHA256_RE.fullmatch(self.sha256))) or \
                (yara and self.kind == "correlation") or \
                (suricata and (self.kind != "event" or self.source_id != SURICATA_FORMAT)) or \
                not (isinstance(self.count, int) and not isinstance(self.count, bool)
                     and 1 <= self.count <= COUNT_MAX) or (self.count > 1 and not suricata):
            raise ValueError("rule match does not validate")
        if not ((incomplete or (SOURCE_ID_RE.fullmatch(self.source_id)
                                and rule_re.fullmatch(self.rule_id)))
                and self.format in FORMATS and self.kind in KINDS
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
        out = {"source_id": self.source_id, "rule_id": self.rule_id, "title": self.title,
               "author": self.author, "level": self.level,
               "techniques": list(self.techniques), "format": self.format,
               "kind": self.kind, "time": self.time, "protocol": self.protocol,
               "session": self.session, "src_ip": self.src_ip}
        if self.sha256:
            out["sha256"] = self.sha256
        if self.phases:
            out["phases"] = list(self.phases)
        if self.count > 1:
            out["count"] = self.count
        return out


def rule_id_re(fmt: str) -> re.Pattern:
    """The pattern a rule id of format ``fmt`` must match: a Sigma rule's UUID, a YARA rule's
    name, a STIX indicator's id, a Suricata alert's ``<gid>:<sid>``."""
    return {YARA_FORMAT: YARA_RULE_ID_RE, STIX_FORMAT: STIX_RULE_ID_RE,
            SURICATA_FORMAT: SURICATA_RULE_ID_RE}.get(fmt, RULE_ID_RE)


def _is_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


INCOMPLETE_META = RuleMeta(source_id="", rule_id="", title=INCOMPLETE_TITLE, author="",
                           level="", techniques=())


def incomplete_match(data: dict, fmt: str = FORMAT, sha256: str = "") -> Optional[RuleMatch]:
    """The match that stands for an event (or, with ``sha256``, a captured file) whose
    matching did not finish."""
    return _match(INCOMPLETE_META, data, kind="incomplete", fmt=fmt, sha256=sha256)


def _match(meta: RuleMeta, data: dict, kind: str = "event", fmt: str = FORMAT,
           sha256: str = "", phases: tuple = ()) -> Optional[RuleMatch]:
    try:
        src = data.get("src_ip", "")
        return RuleMatch(source_id=meta.source_id, rule_id=meta.rule_id, title=meta.title,
                         author=meta.author, level=meta.level, techniques=meta.techniques,
                         format=fmt, kind=kind, time=data.get("time", ""),
                         protocol=data.get("protocol", ""),
                         session=clean_label(data.get("session", ""), SESSION_MAX),
                         src_ip=src if isinstance(src, str) and _is_address(src) else "",
                         sha256=sha256, phases=tuple(phases))
    except (ValueError, TypeError):
        return None


def make_match(meta: RuleMeta, data: dict, *, kind: str, fmt: str,
               sha256: str = "", phases: tuple = ()) -> Optional[RuleMatch]:
    """A match of ``meta``'s rule on ``data`` (the fields ``event_data`` keeps), or None when
    it does not validate."""
    return _match(meta, data, kind=kind, fmt=fmt, sha256=sha256, phases=phases)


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


FIELD_SEAM = " … "


def bounded_fields(data: dict, cap: int) -> dict:
    """The event as the matcher sees it: a string field over ``cap`` characters keeps its
    first and last halves joined by `` … ``, so the time a rule takes does not grow with
    what a visitor sends."""
    if cap <= 0:
        return data
    out = dict(data)
    for key, value in data.items():
        if isinstance(value, str) and len(value) > cap:
            head = (cap + 1) // 2
            out[key] = value[:head] + FIELD_SEAM + value[len(value) - (cap - head):]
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
    fieldmap: dict = field(default_factory=dict)   # Sigma name -> event field, as applied
    # The correlation rules of the source that refer to this rule. Set when the source is
    # compiled; which of them are in force is decided by ``SigmaRules``.
    correlations: list = field(default_factory=list)
    pattern_size: int = 0             # RE2 program instructions of its patterns
    events: Optional[frozenset] = None   # None: events of every kind
    cost: int = 0                     # its value comparisons, squared (matcher memory)


@dataclass(frozen=True)
class _Correlation:
    """A correlation rule as evaluated here. ``refs`` are the ids of the rules it refers to,
    in its order; ``group_by`` and ``fieldref`` are event fields. ``key`` names its state:
    a digest of the source, the rule id and every part of the definition, so a changed rule
    starts with no state."""
    meta: RuleMeta
    ctype: str
    refs: tuple
    group_by: tuple
    fieldref: Optional[str]
    op: str
    count: int
    span: float
    key: str
    generate: bool = False      # Sigma's default: the referenced rules are not reported

    def ref_index(self, rule_id: str) -> int:
        return self.refs.index(rule_id)


@dataclass
class CompiledSource:
    """One source's rules as compiled, with its counts."""
    source_id: str
    digest: str = ""
    rules: list = field(default_factory=list)              # _Compiled, in file order
    correlations: list = field(default_factory=list)       # _Correlation, in file order
    left_out: Counter = field(default_factory=Counter)
    not_applicable: int = 0
    documents: int = 0
    key: tuple = ()
    # While compiling: loaded rules by id and name, and the ids and names of rules that are
    # not applicable or are correlations.
    load_cut_short: bool = False   # the load time bound stopped reading the source
    matcher_cost: int = 0          # the loaded rules' costs (``_Compiled.cost``)
    by_key: dict = field(default_factory=dict, repr=False)
    na_keys: set = field(default_factory=set, repr=False)
    corr_keys: set = field(default_factory=set, repr=False)
    limits: Limits = field(default_factory=Limits, repr=False)
    meter: Optional[_PatternMeter] = field(default=None, repr=False)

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


def _values(sig: _Sigma, value) -> int:
    if isinstance(value, sig.SigmaExpansion):
        return sum(_values(sig, v) for v in value.values)
    return 1


def _value_count(sig: _Sigma, rule) -> tuple[int, int]:
    """A rule's detection items plus their values as written (modifier expansions counted
    out), and its regular expressions."""
    total = regexes = 0

    def walk(det) -> None:
        nonlocal total, regexes
        for item in det.detection_items:
            if isinstance(item, sig.SigmaDetection):
                walk(item)
                continue
            total += 1 + sum(_values(sig, v) for v in item.value)
            regexes += sum(isinstance(v, sig.SigmaRegularExpression) for v in item.value)

    for det in rule.detection.detections.values():
        walk(det)
    return total, regexes


def _leaf_count(sig: _Sigma, rule, cap: int) -> int:
    """The value comparisons the matcher builds: the leaves of the rule's condition trees,
    with a detection counted again each time a condition names it. Stops past ``cap``."""
    total = 0
    for condition in rule.detection.parsed_condition:
        stack = [condition.parsed]
        while stack:
            node = stack.pop()
            if node is None:
                continue
            if isinstance(node, sig.condition_leaves):
                total += _values(sig, node.value)
                if total > cap:
                    return total
            else:
                stack.extend(getattr(node, "args", None) or ())
    return total


def _route(sig: _Sigma, rule, applied: set
           ) -> tuple[bool, Optional[frozenset], Optional[frozenset]]:
    """Whether a log source item serves the rule, and the protocols and events its events
    may have (None: any)."""
    ids = [i for i in applied if i in sig.routes]
    if not ids:
        product = getattr(rule.logsource, "product", None)
        return (str(product).lower() == WINNIE_PRODUCT if product else False), None, None
    protocols: Optional[frozenset] = None
    events: Optional[frozenset] = None
    for i in ids:
        p, e = sig.routes[i], sig.route_events.get(i)
        if p is not None:
            protocols = p if protocols is None else protocols & p
        if e is not None:
            events = e if events is None else events & e
    return True, protocols, events


def _rule_keys(rule, rule_id: str) -> set:
    """The keys a correlation may refer to a rule by: its id and its name."""
    name = getattr(rule, "name", None)
    return {rule_id} | ({name} if isinstance(name, str) and name else set())


def compile_document(sig: _Sigma, source_id: str, doc: object,
                     out: CompiledSource, seen: set) -> None:
    """Parse, map and compile one YAML document (not a correlation rule) into ``out``; a
    document that is left out or not applicable is counted there. Never raises."""
    if not isinstance(doc, dict) or not doc:
        out.left_out[NOT_A_RULE] += 1
        return
    if "action" in doc:
        out.left_out[COLLECTION_ACTION] += 1
        return
    if "detection" not in doc or "logsource" not in doc:
        out.left_out[NOT_A_RULE] += 1
        return
    meter = out.meter
    if meter is not None:
        meter.start_rule()
    try:
        rule = sig.SigmaRule.from_dict(doc, collect_errors=True, policy=sig.policy)
    except Exception:  # noqa: BLE001 - a hostile document never stops the load
        out.left_out[(meter and meter.refusal) or INVALID_RULE] += 1
        return
    if rule.errors:
        out.left_out[(meter and meter.refusal) or INVALID_RULE] += 1
        return
    try:
        values, regexes = _value_count(sig, rule)
    except Exception:  # noqa: BLE001
        out.left_out[INVALID_RULE] += 1
        return
    if values > out.limits.max_rule_values:
        out.left_out[TOO_MANY_VALUES] += 1
        return
    if regexes > out.limits.max_rule_patterns:
        out.left_out[TOO_MANY_PATTERNS] += 1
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
    routed, protocols, events = _route(sig, rule, applied)
    try:
        names = _fields_of(sig, rule)
    except Exception:  # noqa: BLE001
        out.left_out[INVALID_RULE] += 1
        return
    if not routed or any(n is not None and n not in FIELDS for n in names):
        out.not_applicable += 1
        out.na_keys.update(_rule_keys(rule, rule_id))
        return
    # What building the matcher will cost: about the square of its comparisons, kept in
    # memory for as long as the rule is loaded.
    try:
        leaves = _leaf_count(sig, rule, out.limits.max_rule_values)
    except Exception:  # noqa: BLE001 - a condition that cannot be parsed
        out.left_out[INVALID_RULE] += 1
        return
    if leaves > out.limits.max_rule_values:
        out.left_out[TOO_MANY_VALUES] += 1
        return
    cost = leaves * leaves
    if out.matcher_cost + cost > out.limits.max_matcher_cost_per_source:
        out.left_out[OVER_MATCHER_BUDGET] += 1
        return
    if meter is not None:
        meter.start_rule()           # the parser's checks of its patterns are not charged
    try:
        matcher = sig.SigmaRuleMatcher(rule, sig.compiler)
    except Exception:  # noqa: BLE001 - RE2 refused a pattern, or an unsupported item
        out.left_out[(meter and meter.refusal) or UNSUPPORTED] += 1
        return
    pattern_size = meter.commit() if meter is not None else 0
    out.matcher_cost += cost
    meta = RuleMeta(source_id=source_id, rule_id=rule_id, title=title,
                    author=clean_label(rule.author, AUTHOR_MAX), level=_level(rule),
                    techniques=_techniques(rule.tags))
    fieldmap: dict = {}
    for item_id in sorted(applied):
        fieldmap.update(sig.mappings.get(item_id, {}))
    seen.add(rule_id)
    compiled = _Compiled(meta, matcher, protocols, fieldmap, pattern_size=pattern_size,
                         events=events, cost=cost)
    out.rules.append(compiled)
    for key in _rule_keys(rule, rule_id):
        out.by_key.setdefault(key, compiled)


def _correlation_field(name: str, bases: list) -> Optional[str]:
    """The event field a correlation's group-by or field reference names: through the field
    map that applied to each rule it refers to, or an event field by its own name. None when
    it is unknown or the rules disagree."""
    targets = {b.fieldmap.get(name, name) for b in bases}
    if len(targets) != 1:
        return None
    (target,) = targets
    return target if target in FIELDS else None


def compile_correlation(sig: _Sigma, source_id: str, doc: dict, out: CompiledSource,
                        seen: set, limits: Limits) -> None:
    """Parse one correlation rule and resolve it against the source's loaded rules. A rule
    that refers to a rule that is not applicable, or groups or counts by a field the sensor
    does not write, is not applicable; a form not evaluated here (``CORRELATION_TYPES``,
    ``CORRELATION_OPS``) or one needing more state than the bounds is left out. Never
    raises."""
    try:
        rule = sig.SigmaCorrelationRule.from_dict(doc, collect_errors=True, policy=sig.policy)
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
        ctype = str(rule.type.name).lower()
        condition = rule.condition
        extended = isinstance(condition, sig.SigmaExtendedCorrelationCondition)
        op = str(getattr(getattr(condition, "op", None), "name", "")).lower()
        count = getattr(condition, "count", 0)
        fieldref = getattr(condition, "fieldref", None)
        refs = [sig.reference_key(str(r.reference)) for r in (rule.rules or [])]
        span = float(rule.timespan.seconds)
        aliases = bool(getattr(rule.aliases, "aliases", None))
        group_by = list(rule.group_by or [])
        required = sig.required_state_entries(rule)
    except Exception:  # noqa: BLE001
        out.left_out[INVALID_RULE] += 1
        return
    # temporal counts the distinct rules seen; temporal_ordered is evaluated only with its
    # default condition, every rule in turn.
    ordered_default = ctype != "temporal_ordered" or (op == "gte" and count == len(refs))
    if ctype not in CORRELATION_TYPES or extended or aliases or not refs \
            or len(refs) > CORRELATION_REFS_MAX or isinstance(fieldref, list) \
            or op not in CORRELATION_OPS or not isinstance(count, int) \
            or isinstance(count, bool) or count < 1 or not ordered_default \
            or any(r in out.corr_keys for r in refs):
        out.left_out[CORRELATION] += 1
        return
    if any(r in out.na_keys for r in refs):
        out.not_applicable += 1
        return
    if any(r not in out.by_key for r in refs):
        out.left_out[INVALID_RULE] += 1           # refers to a rule the source does not hold
        return
    bases = list({id(out.by_key[r]): out.by_key[r] for r in refs}.values())
    group = [_correlation_field(str(g), bases) for g in group_by]
    ref_field = _correlation_field(str(fieldref), bases) if fieldref is not None else None
    if any(g is None for g in group) or (fieldref is not None and ref_field is None) \
            or (ctype == "value_count" and ref_field is None):
        out.not_applicable += 1
        return
    if not 0 < span <= limits.correlation_max_timespan \
            or required > limits.correlation_max_events:
        out.left_out[OVER_BOUND] += 1
        return
    meta = RuleMeta(source_id=source_id, rule_id=rule_id, title=title,
                    author=clean_label(rule.author, AUTHOR_MAX), level=_level(rule),
                    techniques=_techniques(rule.tags))
    ref_ids = tuple(b.meta.rule_id for b in bases)
    definition = (source_id, rule_id, ctype, ref_ids, tuple(group), ref_field, op, count, span)
    key = hashlib.sha256(repr(definition).encode()).hexdigest()[:24]
    corr = _Correlation(meta=meta, ctype=ctype, refs=ref_ids, group_by=tuple(group),
                        fieldref=ref_field, op=op, count=int(count), span=span, key=key,
                        generate=bool(rule.generate))
    for b in bases:
        b.correlations.append(corr)
    seen.add(rule_id)
    out.correlations.append(corr)


def _correlation_doc_keys(doc: object) -> set:
    """The id and name of a correlation document, before it is parsed."""
    if not isinstance(doc, dict) or "correlation" not in doc:
        return set()
    keys = set()
    for name in ("id", "name"):
        if isinstance(doc.get(name), (str, uuid.UUID)):
            value = str(doc[name])
            try:
                value = str(uuid.UUID(value))
            except ValueError:
                pass
            keys.add(value)
    return keys


def _compile_documents(sig: _Sigma, out: CompiledSource, docs: Iterable[object],
                       limits: Limits) -> CompiledSource:
    """Every document of one source: rules first, then the correlation rules, which refer
    to them by id or name anywhere in the source."""
    seen: set = set()
    deferred: list = []
    out.limits = limits
    out.meter = _PatternMeter(limits, sig.re2_error)
    sig.engine.meter = out.meter
    began = time.monotonic()
    try:
        for doc in docs:
            if time.monotonic() - began > limits.load_time_s:
                # The rules compiled so far are kept; the source is reported cut short.
                out.load_cut_short = True
                log.warning("rules: source %s loaded only in part: load time bound",
                            out.source_id)
                break
            out.documents += 1
            if out.documents > limits.max_rules_per_source:
                out.left_out[OVER_SOURCE_CAP] += 1
                continue
            if isinstance(doc, dict) and "correlation" in doc:
                deferred.append(doc)
                out.corr_keys.update(_correlation_doc_keys(doc))
                continue
            compile_document(sig, out.source_id, doc, out, seen)
        for doc in deferred:
            compile_correlation(sig, out.source_id, doc, out, seen, limits)
    finally:
        sig.engine.meter = None
        out.meter = None
        out.by_key, out.na_keys, out.corr_keys = {}, set(), set()
    return out


def compile_source(source_id: str, files: Iterable[tuple[str, bytes]], limits: Limits,
                   digest: str = "") -> CompiledSource:
    """One source's files, each parsed on its own. Never raises."""
    sig = _Sigma.get()
    out = CompiledSource(source_id=source_id, digest=digest)

    def documents() -> Iterator[object]:
        for _name, data in files:
            try:
                docs = yaml_documents(data, limits)
            except _Refused as exc:
                out.left_out[exc.reason] += 1
                continue
            yield from docs

    return _compile_documents(sig, out, documents(), limits)


def compile_rules(source_id: str, docs: Iterable[object],
                  limits: Optional[Limits] = None) -> CompiledSource:
    """Already parsed documents (a drafted rule, a test's rules) as one source."""
    limits = limits or Limits()
    return _compile_documents(_Sigma.get(), CompiledSource(source_id=source_id), docs, limits)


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
        # Rules by the protocol and event kind they can apply to (None: any), so an event is
        # tried only against rules that could match it.
        self._index: dict[tuple, list[_Compiled]] = {}
        # Correlation rules whose referenced rules were all kept, by source; and how many
        # were dropped because a rule they refer to is over the overall cap.
        self.correlations: dict[str, list[_Correlation]] = {}
        self.correlations_cut: dict[str, int] = {}
        # Rules over the overall pattern and matcher budgets, per source and reason.
        self.cut_budget: dict[str, Counter] = {}
        total = 0
        size = cost = 0
        for src in sorted(sources, key=lambda s: s.source_id):
            room = max(0, self.limits.max_rules - total)
            kept = src.rules[:room]
            if len(src.rules) > room:
                self.cut[src.source_id] = len(src.rules) - room
            within = []
            for r in kept:
                reason = OVER_PATTERN_BUDGET if size + r.pattern_size > \
                    self.limits.max_pattern_size else OVER_MATCHER_BUDGET if \
                    cost + r.cost > self.limits.max_matcher_cost else ""
                if reason:
                    self.cut_budget.setdefault(src.source_id, Counter())[reason] += 1
                    continue
                size += r.pattern_size
                cost += r.cost
                within.append(r)
            kept = within
            total += len(kept)
            self.sources.append(src)
            kept_ids = {r.meta.rule_id for r in kept}
            corrs = [c for c in src.correlations if all(i in kept_ids for i in c.refs)]
            self.correlations[src.source_id] = corrs
            if len(corrs) < len(src.correlations):
                self.correlations_cut[src.source_id] = len(src.correlations) - len(corrs)
            for r in kept:
                for p in (r.protocols if r.protocols is not None else (None,)):
                    for e in (r.events if r.events is not None else (None,)):
                        self._index.setdefault((p, e), []).append(r)
        self._active = {c.key: c for cs in self.correlations.values() for c in cs}
        # Rules not reported on their own: those a correlation in force refers to with
        # ``generate: false`` (pySigma disables a referenced rule's output the same way).
        # A correlation that is left out or dropped silences nothing.
        self._silenced = {(c.meta.source_id, ref) for c in self._active.values()
                          if not c.generate for ref in c.refs}

    @property
    def rule_count(self) -> int:
        return sum(s.loaded for s in self.sources) - sum(self.cut.values()) \
            - sum(sum(c.values()) for c in self.cut_budget.values())

    @property
    def correlation_count(self) -> int:
        return len(self._active)

    @property
    def has_correlations(self) -> bool:
        return bool(self._active)

    def active_correlations(self) -> dict[str, "_Correlation"]:
        """The loaded correlation rules, by state key."""
        return dict(self._active)

    def candidates(self, protocol: str, event: Optional[str] = None) -> Iterator[_Compiled]:
        """The rules an event of this protocol and kind is tried against."""
        keys = dict.fromkeys(((protocol, event), (protocol, None), (None, event), (None, None)))
        for key in keys:
            yield from self._index.get(key, ())

    def match_event(self, normalized_event: object) -> list[RuleMatch]:
        """The rules this one normalized event (``agents.normevent.normalize``) matches,
        at most ``MAX_MATCHES_PER_EVENT``. Stops at the time bound. Never raises. No
        correlation state: see ``match``."""
        return self.match(normalized_event)

    def match(self, normalized_event: object, state: Optional["CorrelationState"] = None,
              line: str = "") -> list[RuleMatch]:
        """As ``match_event``; with ``state``, each rule match is also observed for the
        correlation rules that refer to the rule, and a correlation that is met is a match of
        kind ``correlation``. ``line`` names the log line the event came from (a digest), so
        a line read again is not counted twice. A rule whose correlation says ``generate:
        false`` is not reported on its own. Never raises."""
        return self.match_detail(normalized_event, state, line)[0]

    def match_detail(self, normalized_event: object,
                     state: Optional["CorrelationState"] = None, line: str = "",
                     time_ms: Optional[int] = None) -> tuple[list[RuleMatch], bool]:
        """As ``match``, and whether every candidate rule was tried: False when the time
        budget (``time_ms``, else ``event_time_ms``) ran out first."""
        data = event_data(normalized_event)
        if not data or not self._index:
            return [], True
        sig = _Sigma.get()
        seen = bounded_fields(data, self.limits.max_field_chars)
        ev = sig.Event(timestamp=event_time(data),
                       logsource=sig.EventLogSource(product=WINNIE_PRODUCT),
                       data=seen, raw=keyword_text(seen))
        self.stats["events"] += 1
        budget = (self.limits.event_time_ms if time_ms is None else time_ms) / 1000.0
        start = time.monotonic()
        out: list[RuleMatch] = []
        complete = True
        correlate = state is not None and bool(self._active) and \
            correlation_point(data) is not None
        for r in self.candidates(data["protocol"], data.get("event")):
            if time.monotonic() - start > budget:
                self.stats["events_cut_short"] += 1
                complete = False
                break
            try:
                hit = r.matcher.matches(ev)
            except Exception:  # noqa: BLE001 - one rule's error never stops the others
                self.stats["rule_errors"] += 1
                continue
            if hit is None:
                continue
            found: list[RuleMatch] = []
            if (r.meta.source_id, r.meta.rule_id) not in self._silenced:
                m = _match(r.meta, data)
                if m is not None:
                    found.append(m)
            if correlate:
                for corr in r.correlations:
                    if corr.key not in self._active:
                        continue
                    try:
                        met = state.observe(corr, r.meta.rule_id, data, line)
                    except Exception:  # noqa: BLE001 - never stops the other rules
                        self.stats["rule_errors"] += 1
                        continue
                    if met:
                        m = _match(corr.meta, data, kind="correlation")
                        if m is not None:
                            found.append(m)
                            self.stats["correlations_met"] += 1
            for m in found:
                if len(out) < MAX_MATCHES_PER_EVENT:
                    out.append(m)
        return out, complete

    def source_status(self) -> list[dict]:
        """Per source: rules and correlation rules loaded, left out by reason, not
        applicable."""
        out = []
        for src in self.sources:
            left = dict(src.left_out)
            cut = self.cut.get(src.source_id, 0) + self.correlations_cut.get(src.source_id, 0)
            if cut:
                left[OVER_TOTAL_CAP] = cut
            budget = self.cut_budget.get(src.source_id, Counter())
            for reason, n in budget.items():
                left[reason] = left.get(reason, 0) + n
            entry = {"source_id": src.source_id, "rules": src.loaded - self.cut.get(
                src.source_id, 0) - sum(budget.values()),
                "correlations": len(self.correlations.get(src.source_id, ())),
                "left_out": {k: left[k] for k in REASONS if left.get(k)},
                "not_applicable": src.not_applicable}
            if src.load_cut_short:
                entry["load_cut_short"] = True
            out.append(entry)
        return out


# ---- correlation state -----------------------------------------------------------------------

STATE_VERSION = 1
STATE_DIGEST_LEN = 16
_HEX_RE = re.compile(r"[0-9a-f]{1,64}")


def _digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()
                          ).hexdigest()[:STATE_DIGEST_LEN]


def correlation_source(src: str) -> str:
    """The source a correlation counts an address under: an IPv4 address itself, an IPv6
    address its /64 (one network cannot pose as many sources and evict the others)."""
    ip = ipaddress.ip_address(src)
    if ip.version == 6 and ip.ipv4_mapped is not None:
        return str(ip.ipv4_mapped)            # a dual-stack socket's form of an IPv4 client
    if ip.version == 6:
        return str(ipaddress.ip_network(f"{ip}/64", strict=False))
    return str(ip)


def _is_correlation_source(value: str) -> bool:
    try:
        if "/" in value:
            net = ipaddress.ip_network(value)
            return net.version == 6 and net.prefixlen == 64 and str(net) == value
        ip = ipaddress.ip_address(value)
        return ip.version == 4 and str(ip) == value
    except ValueError:
        return False


def correlation_point(data: dict) -> Optional[tuple[str, float]]:
    """The source (``correlation_source``) and time (seconds) a correlation counts an event
    at; None when the event has no valid address or time."""
    src = data.get("src_ip")
    if not isinstance(src, str) or not _is_address(src) or "time" not in data:
        return None
    try:
        return correlation_source(src), event_time(data).timestamp()
    except (ValueError, OverflowError, OSError):
        return None


class CorrelationState:
    """What the correlation rules have seen, per source address, held in memory within
    ``Limits``: at most ``correlation_max_sources`` addresses (the one seen longest ago goes
    first) and ``correlation_max_events`` rule matches per address (the oldest go first,
    across its groups and rules); an entry older than its rule's time span goes as soon as a
    newer one arrives. A rule's ``group-by`` splits an address's matches further. Group
    values and counted values are kept as digests. Saved and read back with ``to_dict`` and
    ``from_dict``."""

    def __init__(self, limits: Limits, active: dict[str, _Correlation]) -> None:
        self.limits = limits
        self.active = active
        # address -> {"e": [[corr key, group, ts, ref index, value, line]], "f": {corr
        # key + "|" + group: time met}}, the address seen longest ago first.
        self.sources: dict[str, dict] = {}
        self.stats: Counter = Counter()
        self.note = ""       # why the saved state was not used, when it was not

    # ---- observing ----

    def observe(self, corr: _Correlation, rule_id: str, data: dict, line: str = "") -> bool:
        """Count one match of ``rule_id`` for ``corr``; True when the correlation is met by
        it. Matches of the same line, correlation and rule are counted once."""
        point = correlation_point(data)
        if point is None:
            return False
        src, ts = point
        group = _digest([data.get(g) for g in corr.group_by])
        value = ""
        if corr.ctype == "value_count":
            raw = data.get(corr.fieldref) if corr.fieldref else None
            if raw is None:
                return False
            value = _digest(raw)
        ref = corr.ref_index(rule_id)
        if not (isinstance(line, str) and _HEX_RE.fullmatch(line)):
            line = ""
        entry = self.sources.pop(src, None) or {"e": [], "f": {}}
        self.sources[src] = entry                      # newest last
        while len(self.sources) > self.limits.correlation_max_sources:
            del self.sources[next(iter(self.sources))]
            self.stats["sources_evicted"] += 1
        entries = entry["e"]
        if line and any(e[5] == line and e[0] == corr.key and e[3] == ref for e in entries):
            self.stats["repeated"] += 1
            return False
        entries.append([corr.key, group, ts, ref, value, line])
        newest = max(e[2] for e in entries if e[0] == corr.key and e[1] == group)
        keep = [e for e in entries
                if not (e[0] == corr.key and e[1] == group and e[2] < newest - corr.span)]
        self.stats["expired"] += len(entries) - len(keep)
        cap = self.limits.correlation_max_events
        if len(keep) > cap:
            keep.sort(key=lambda e: e[2])
            self.stats["events_evicted"] += len(keep) - cap
            keep = keep[len(keep) - cap:]
        entry["e"] = keep
        fkey = corr.key + "|" + group
        fired = entry["f"].get(fkey)
        if fired is not None and newest - fired < corr.span:
            return False
        if not _met(corr, [e for e in keep if e[0] == corr.key and e[1] == group]):
            return False
        entry["f"].pop(fkey, None)
        entry["f"][fkey] = newest
        while len(entry["f"]) > cap:                  # markers: no more than the entries
            del entry["f"][next(iter(entry["f"]))]
        return True

    # ---- saving ----

    def to_dict(self) -> dict:
        """The state to save: entries and markers of loaded rules only, within the bounds."""
        out: dict[str, dict] = {}
        for src, entry in list(self.sources.items())[-self.limits.correlation_max_sources:]:
            entries = [e for e in entry["e"] if e[0] in self.active]
            entries = sorted(entries, key=lambda e: e[2])[-self.limits.correlation_max_events:]
            fired = {k: v for k, v in entry["f"].items() if k.split("|", 1)[0] in self.active
                     and self._fresh(k, v, entries)}
            if entries or fired:
                out[src] = {"e": entries, "f": fired}
        return {"version": STATE_VERSION, "sources": out}

    def _fresh(self, fkey: str, fired: float, entries: list) -> bool:
        """A marker matters while the address's newest match is within its rule's span."""
        corr = self.active.get(fkey.split("|", 1)[0])
        if corr is None:
            return False
        newest = max((e[2] for e in entries), default=fired)
        return newest - fired < corr.span

    @classmethod
    def from_dict(cls, raw: object, limits: Limits,
                  active: dict[str, _Correlation]) -> "CorrelationState":
        """State read back. Anything malformed starts empty with ``note`` saying so; entries
        of rules no longer loaded, or changed, are dropped. Never raises."""
        state = cls(limits, active)
        if raw is None:
            return state
        try:
            if not isinstance(raw, dict) or raw.get("version") != STATE_VERSION or \
                    not isinstance(raw.get("sources"), dict):
                raise ValueError
            for src, entry in list(raw["sources"].items())[-limits.correlation_max_sources:]:
                if not isinstance(src, str) or not _is_correlation_source(src) or \
                        not isinstance(entry, dict):
                    raise ValueError
                entries = [_valid_entry(e) for e in entry.get("e", [])]
                fired = entry.get("f", {})
                if not isinstance(entries, list) or not isinstance(fired, dict):
                    raise ValueError
                for k, v in fired.items():
                    if not (isinstance(k, str) and len(k) <= 128 and isinstance(v, (int, float))
                            and not isinstance(v, bool)):
                        raise ValueError
                entries = [e for e in entries if e[0] in active
                           and e[3] < len(active[e[0]].refs)]
                entries = sorted(entries, key=lambda e: e[2])[-limits.correlation_max_events:]
                fired = {k: float(v) for k, v in fired.items() if k.split("|", 1)[0] in active}
                if entries or fired:
                    state.sources[src] = {"e": entries, "f": fired}
        except (ValueError, TypeError, AttributeError, KeyError, IndexError, OverflowError):
            state.sources = {}
            state.note = "saved correlation state is malformed; starting empty"
        return state


def _valid_entry(e: object) -> list:
    if not (isinstance(e, list) and len(e) == 6):
        raise ValueError
    ckey, group, ts, ref, value, line = e
    if not (isinstance(ckey, str) and _HEX_RE.fullmatch(ckey)
            and isinstance(group, str) and _HEX_RE.fullmatch(group)
            and isinstance(ts, (int, float)) and not isinstance(ts, bool)
            and abs(ts) < 1e11
            and isinstance(ref, int) and not isinstance(ref, bool)
            and 0 <= ref < CORRELATION_REFS_MAX
            and isinstance(value, str) and (value == "" or _HEX_RE.fullmatch(value))
            and isinstance(line, str) and (line == "" or _HEX_RE.fullmatch(line))):
        raise ValueError
    return [ckey, group, float(ts), ref, value, line]


def _compare(op: str, n: int, count: int) -> bool:
    return n >= count if op == "gte" else n > count if op == "gt" else n == count


def _met(corr: _Correlation, entries: list) -> bool:
    """Whether a group's entries, all within the rule's span of the newest, meet it."""
    if corr.ctype == "event_count":
        return _compare(corr.op, len(entries), corr.count)
    if corr.ctype == "value_count":
        return _compare(corr.op, len({e[4] for e in entries}), corr.count)
    if corr.ctype == "temporal":
        return _compare(corr.op, len({e[3] for e in entries}), corr.count)
    # temporal_ordered: a match of each rule in turn, each no earlier than the one before.
    want = 0
    for e in sorted(entries, key=lambda e: (e[2], e[3])):
        if e[3] == want:
            want += 1
            if want == len(corr.refs):
                return True
    return False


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
