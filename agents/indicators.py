"""Indicator lists: data with provenance, matched against a campaign's clients and requests.

An indicator file (``detections/indicators/*.toml``) holds ``[[indicators]]`` entries. Each
names what it matches (``type``), how (``match``: ``exact``, ``prefix``, ``contains``, and
``suffix`` for host names), the value, the framework, tool and label it stands for, its
class, a confidence, and where the fact comes from (``sources``, ``reported``, ``notes``).

Each type is compared with one kind of value, so an entry for one service never matches
another service's client:

- ``user_agent``: the HTTP ``User-Agent`` of an HTTP or S3 campaign.
- ``sip_user_agent``: the SIP ``User-Agent`` of a SIP campaign.
- ``ssh_client``: the SSH identification string (``SSH-2.0-...``) of an SSH campaign or
  session.
- ``client``: the client value another trap logs, for the service named by ``protocol``
  (MySQL connection attributes, the PostgreSQL ``application_name``, the MSSQL application
  name, the SMTP ``EHLO`` name).
- ``path`` and ``query``: an HTTP request's path, or its path and query joined by ``?``.
- ``body``: an HTTP request's logged body (its first 2,048 characters, as sent), by
  ``contains`` only.
- ``file_name``: the last segment of an S3 request's object key, or the file name of an FTP
  download or upload.
- ``ipv4`` and ``ipv6``: a source address, exactly.
- ``rdns``: the source's forward-confirmed reverse-DNS name (``agents.rdns``), exactly or by
  ``suffix`` on a label boundary.

The class (``class``) is ``framework`` (the entry names an agent framework), ``tool``
(scanner or attack tooling) or ``research`` (an internet-measurement scanner whose operator
publishes it). Without the key, an entry with a ``framework`` is ``framework`` and any
other is ``tool``.

Matching is plain string comparison in linear time over values that are already capped:
no regular expression is built from a data file. Client values and host names compare
without regard to case; paths, queries, bodies and file names compare exactly.

A match is reported on the record (``indicator_matches``) and nowhere else: it never
changes the record's judgement, high-signal counts, blocklist reasons or exports.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import threading
import tomllib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, ValidationError, \
    field_validator, model_validator

from agents import REPO_ROOT, statefile

log = logging.getLogger("agents.indicators")

DEFAULT_DIR = REPO_ROOT / "detections" / "indicators"
ID_PATTERN = r"^[a-z0-9][a-z0-9_.-]{1,63}$"
DAY_PATTERN = r"^\d{4}-\d{2}-\d{2}$"
FRAMEWORK_PATTERN = r"^([A-Za-z0-9][A-Za-z0-9 ._-]{0,39})?$"   # empty: no framework
VALUE_MAX = 200
MAX_ENTRIES = 1_000            # across all files
MAX_FILE_BYTES = 1 << 20
MAX_MATCHES = 20               # shipped matches kept per record
MAX_OPERATOR_MATCHES = 10      # operator matches kept per record, after the shipped ones
MAX_RECORD_MATCHES = MAX_MATCHES + MAX_OPERATOR_MATCHES

TOOL_PATTERN = r"^([A-Za-z0-9][A-Za-z0-9 ._/+-]{0,39})?$"  # empty: derive from the label
TECHNIQUE_RE = re.compile(r"T\d{4}(\.\d{3})?")
MAX_TECHNIQUES = 10


def check_techniques(v: list[str]) -> list[str]:
    """ATT&CK technique ids, each once (``T1046``, ``T1110.001``)."""
    for t in v:
        if not isinstance(t, str) or not TECHNIQUE_RE.fullmatch(t):
            raise ValueError(f"not an ATT&CK technique id: {str(t)[:20]!r}")
    if len(set(v)) != len(v):
        raise ValueError("a technique is listed twice")
    return v
HOST_MAX = 253

Confidence = Literal["low", "medium", "high"]
CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}
IndicatorType = Literal["user_agent", "sip_user_agent", "ssh_client", "client", "path",
                        "query", "body", "file_name", "ipv4", "ipv6", "rdns"]
# Types compared exactly (with case): request text and file names.
EXACT_CASE_TYPES = ("path", "query", "body", "file_name")
IndicatorClass = Literal["framework", "tool", "research"]
# Services whose trap logs a client value that only the ``client`` type matches.
ClientProtocol = Literal["ftp", "telnet", "postgres", "mysql", "redis", "smtp", "mssql", "mllp",
                         "mcp"]
# The campaign protocols each client type is compared with.
CLIENT_TYPES = {"user_agent": ("http", "s3", "llm"), "sip_user_agent": ("sip",),
                "ssh_client": ("ssh",)}
_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")


def host_name(value) -> Optional[str]:
    """``value`` as a lower-case host name (no trailing dot), or None when it is not one:
    ASCII letters, digits, hyphens and underscores in labels of 1 to 63 characters, at
    most 253 characters in all, at least two labels."""
    if not isinstance(value, str) or not value or len(value) > HOST_MAX + 1:
        return None
    name = value[:-1] if value.endswith(".") else value
    if not name.isascii() or len(name) > HOST_MAX:
        return None
    name = name.lower()
    labels = name.split(".")
    if len(labels) < 2 or not all(_LABEL.fullmatch(x) for x in labels):
        return None
    return name


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Classed(BaseModel):
    """A model with a ``class`` key (a Python keyword, so the field is ``klass``)."""
    model_config = ConfigDict(extra="forbid", validate_by_name=True, validate_by_alias=True,
                              serialize_by_alias=True)


class Indicator(Classed):
    id: str = Field(pattern=ID_PATTERN)
    type: IndicatorType
    match: Literal["exact", "prefix", "contains", "suffix"] = "exact"
    value: str = Field(min_length=1, max_length=VALUE_MAX)
    # For ``type = "client"``: the service whose client value the entry is for.
    protocol: Optional[ClientProtocol] = None
    framework: str = Field(default="", pattern=FRAMEWORK_PATTERN)
    # A short name for what the entry stands for ("sqlmap", "Censys"), shown as the
    # record's identity.
    tool: str = Field(default="", pattern=TOOL_PATTERN)
    klass: Optional[IndicatorClass] = Field(default=None, alias="class")
    label: str = Field(min_length=1, max_length=120)
    confidence: Confidence
    sources: list[str] = Field(min_length=1, max_length=5)
    reported: str = Field(pattern=DAY_PATTERN)
    notes: str = Field(default="", max_length=600)
    # ATT&CK technique ids the entry stands for (``T1046``, ``T1110.001``), when known.
    techniques: list[str] = Field(default_factory=list, max_length=MAX_TECHNIQUES)
    # Where the entry was loaded from: "shipped" (the indicator files) or "operator" (the
    # operator's file in the state folder). Never read from a file.
    _origin: str = PrivateAttr(default="shipped")

    @property
    def origin(self) -> str:
        return self._origin

    @field_validator("techniques")
    @classmethod
    def _techniques(cls, v: list[str]) -> list[str]:
        return check_techniques(v)

    @field_validator("sources")
    @classmethod
    def _sources(cls, v: list[str]) -> list[str]:
        for url in v:
            if not url.startswith("https://") or len(url) > 300 or any(
                    c.isspace() or ord(c) < 32 for c in url):
                raise ValueError(f"source must be an https URL: {url[:60]!r}")
        return v

    @field_validator("value")
    @classmethod
    def _value(cls, v: str) -> str:
        if any(ord(c) < 32 or ord(c) == 127 for c in v):
            raise ValueError("value has a control character")
        return v

    @property
    def cls(self) -> str:
        """The class: as given, else ``framework`` with a framework and ``tool`` without."""
        return self.klass or ("framework" if self.framework else "tool")

    @model_validator(mode="after")
    def _shape(self) -> "Indicator":
        if (self.type == "client") != (self.protocol is not None):
            raise ValueError("protocol is given exactly when type is client")
        if self.match == "suffix" and self.type != "rdns":
            raise ValueError("suffix matching is only for rdns")
        if self.type == "body" and self.match != "contains":
            raise ValueError("a body indicator matches only by contains")
        if self.type == "rdns":
            if self.match not in ("exact", "suffix"):
                raise ValueError("an rdns indicator matches exactly or by suffix")
            name = host_name(self.value.lstrip(".") if self.match == "suffix" else self.value)
            if name is None:
                raise ValueError(f"not a host name: {self.value[:60]!r}")
            self.value = name
        if self.type in ("ipv4", "ipv6"):
            if self.match != "exact":
                raise ValueError("an address indicator matches only exactly")
            try:
                addr = ipaddress.ip_address(self.value)
            except ValueError as exc:
                raise ValueError(f"not an address: {self.value[:60]!r}") from exc
            if addr.version != (4 if self.type == "ipv4" else 6):
                raise ValueError(f"{self.type} value is an IPv{addr.version} address")
        return self


class IndicatorFile(Strict):
    indicators: list[Indicator] = Field(default_factory=list, max_length=MAX_ENTRIES)


class IndicatorMatch(Classed):
    """One indicator a record matched: its id, what it stands for and how many times.
    ``class`` and ``tool`` are absent on records written before they existed."""
    id: str = Field(pattern=ID_PATTERN)
    framework: str = Field(default="", max_length=40)
    tool: str = Field(default="", max_length=40)
    klass: Optional[IndicatorClass] = Field(default=None, alias="class")
    label: str = Field(max_length=120)
    confidence: Confidence
    count: int = Field(ge=1)

    @property
    def cls(self) -> str:
        return self.klass or ("framework" if self.framework else "tool")


def _hit(ind: Indicator, value: str) -> bool:
    if ind.type in EXACT_CASE_TYPES:
        want = ind.value
    else:
        value, want = value.casefold(), ind.value.casefold()
    if ind.match == "exact":
        return value == want
    if ind.match == "prefix":
        return value.startswith(want)
    if ind.match == "suffix":
        return value == want or value.endswith("." + want)
    return want in value


def _for_protocol(ind: Indicator, protocol: Optional[str]) -> bool:
    """Whether a client-type entry applies to a campaign of ``protocol``. With no protocol
    (a caller from before client types), a ``user_agent`` entry applies to any client."""
    if ind.type == "client":
        return protocol == ind.protocol
    if protocol is None:
        return ind.type == "user_agent"
    return protocol in CLIENT_TYPES[ind.type]


def _canonical_ip(value: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(value.split("%", 1)[0]))
    except ValueError:
        return None


class IndicatorSet:
    """The loaded entries (in file order) and the errors of files or entries left out."""

    def __init__(self, entries: Iterable[Indicator] = (), errors: Iterable[str] = ()):
        self.entries = list(entries)
        self.errors = list(errors)
        self.by_id = {e.id: e for e in self.entries}

    def match(self, clients: Counter, requests: Iterable, addresses: Iterable[str] = (),
              protocol: Optional[str] = None, names: Iterable[str] = (),
              files: Optional[Counter] = None) -> list[IndicatorMatch]:
        """Matches over a campaign's full client counter (compared only with the entries
        for its ``protocol``), its requests (``HttpRequest``), its source addresses, its
        source's confirmed host names and its file name counter (S3 object key segments and
        FTP file names): the shipped entries' matches strongest first (at most
        ``MAX_MATCHES``), then the operator entries' strongest first (at most
        ``MAX_OPERATOR_MATCHES``)."""
        requests = list(requests)
        files = files if files is not None else Counter()
        canon = {c for c in (_canonical_ip(a) for a in addresses) if c}
        hosts = {h for h in (host_name(n) for n in names) if h}
        counts: Counter = Counter()
        for ind in self.entries:
            n = 0
            if ind.type in CLIENT_TYPES or ind.type == "client":
                if _for_protocol(ind, protocol):
                    n = sum(k for v, k in clients.items()
                            if isinstance(v, str) and _hit(ind, v))
            elif ind.type == "rdns":
                n = sum(1 for h in hosts if _hit(ind, h))
            elif ind.type == "path":
                n = sum(1 for r in requests if _hit(ind, r.path))
            elif ind.type == "query":
                n = sum(1 for r in requests if r.query and _hit(ind, r.target))
            elif ind.type == "body":
                n = sum(1 for r in requests if getattr(r, "body", "") and _hit(ind, r.body))
            elif ind.type == "file_name":
                n = sum(k for v, k in files.items() if isinstance(v, str) and _hit(ind, v))
            elif _canonical_ip(ind.value) in canon:
                n = 1
            if n:
                counts[ind.id] = n
        # Shipped matches are kept and cut as they are with no operator file; operator
        # matches follow in their own allowance, so they never push a shipped match off.
        kept = []
        for origin, cap in (("shipped", MAX_MATCHES), ("operator", MAX_OPERATOR_MATCHES)):
            out = [IndicatorMatch(id=i.id, framework=i.framework, tool=i.tool, klass=i.cls,
                                  label=i.label, confidence=i.confidence, count=counts[i.id])
                   for i in self.entries if counts[i.id] and i.origin == origin]
            out.sort(key=lambda m: (-CONFIDENCE_RANK[m.confidence], -m.count, m.id))
            kept += out[:cap]
        return kept

    def provenance(self, ind_id: str) -> Optional[dict]:
        """Where an entry's fact comes from, for display; None when the id is not loaded."""
        ind = self.by_id.get(ind_id)
        if ind is None:
            return None
        return {"type": ind.type, "match": ind.match, "value": ind.value,
                "protocol": ind.protocol, "class": ind.cls,
                "sources": list(ind.sources), "reported": ind.reported, "notes": ind.notes,
                **({"origin": ind.origin} if ind.origin != "shipped" else {})}


def load_file(path: Path) -> list[Indicator]:
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError("file too large")
    with open(path, "rb") as f:
        raw = tomllib.load(f)
    return IndicatorFile.model_validate(raw).indicators


def load_indicators(directory: Optional[Path] = None) -> IndicatorSet:
    """Every valid ``*.toml`` file under ``directory`` (sorted by name). A file that does
    not load is left out whole and named in ``errors``; a repeated id keeps the first."""
    entries: list[Indicator] = []
    errors: list[str] = []
    seen: set[str] = set()
    root = Path(directory or DEFAULT_DIR)
    paths = sorted(root.glob("*.toml")) if root.is_dir() else [root] if root.is_file() else []
    for path in paths:
        try:
            loaded = load_file(path)
        except (OSError, ValueError, tomllib.TOMLDecodeError, ValidationError,
                RecursionError) as exc:
            errors.append(f"{path.name}: {str(exc)[:300]}")
            continue
        for ind in loaded:
            if ind.id in seen:
                errors.append(f"{path.name}: repeated id {ind.id}")
                continue
            if len(entries) >= MAX_ENTRIES:
                errors.append(f"{path.name}: more than {MAX_ENTRIES} entries")
                break
            seen.add(ind.id)
            entries.append(ind)
    return IndicatorSet(entries, errors)


def _on(value) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def configured_path(cp, repo_root: Path = REPO_ROOT) -> Path:
    """``[indicators] path``: a directory of TOML files or one file, relative to the
    repository; empty means the shipped files."""
    section = cp["indicators"] if cp is not None and "indicators" in cp else {}
    raw = str(section.get("path", "")).strip()
    return (Path(raw) if Path(raw).is_absolute() else repo_root / raw) if raw else DEFAULT_DIR


def enabled(cp) -> bool:
    section = cp["indicators"] if cp is not None and "indicators" in cp else {}
    return _on(section.get("enabled", "true"))


def from_config(cp, repo_root: Path = REPO_ROOT) -> Optional[IndicatorSet]:
    """The shipped ``[indicators]`` set alone: None when ``enabled`` is off. Readers with a
    state folder use ``load_all``, which adds the operator's."""
    if not enabled(cp):
        return None
    found = load_indicators(configured_path(cp, repo_root))
    for err in found.errors:
        log.error("indicator file refused: %s", err)
    return found


# ---- the operator's indicators -------------------------------------------------------------
#
# The operator adds indicators of their own in ``<state dir>/indicators.toml``
# (``OPERATOR_FILE``), in the format of the shipped files, from the console's Settings
# screen or by hand. The shipped entries load first; an operator entry whose id a shipped
# entry uses, or that repeats an id earlier in the file, is left out and reported. A file
# that cannot be read, or whose content is refused, is left out whole and reported; the
# shipped entries still apply. ``[indicators] enabled = false`` turns both off.

OPERATOR_FILE = "indicators.toml"
OPERATOR_MAX_BYTES = 256 * 1024
OPERATOR_MAX_ENTRIES = 200
MAX_PROBLEMS = 50
_KEY_SHOWN = re.compile(r"[A-Za-z0-9_.-]{1,40}")
_ID_RE = re.compile(ID_PATTERN)
_PROBLEM_CHARS = 200

# A file an operator can start from (synthetic values).
OPERATOR_EXAMPLE = """\
# Indicators of this sensor's operator, in the format of detections/indicators/*.toml.

[[indicators]]
id = "example-lab-scanner-ua"
type = "user_agent"
match = "prefix"
value = "ExampleScan/"
tool = "ExampleScan"
class = "tool"
label = "ExampleScan, an in-house test scanner"
confidence = "high"
sources = ["https://example.com/examplescan"]
reported = "2026-01-15"
notes = "Our own scanner's client string."

[[indicators]]
id = "example-lab-probe-path"
type = "path"
match = "exact"
value = "/example-probe/health"
label = "Probe path of ExampleScan"
confidence = "medium"
sources = ["https://example.com/examplescan"]
reported = "2026-01-15"
"""


def operator_path(state_dir) -> Path:
    return Path(state_dir) / OPERATOR_FILE


@dataclass(frozen=True)
class OperatorCheck:
    """What a text holds: the entries that pass, the problems that refuse the whole text,
    and the entries left out (an id used by a shipped entry or earlier in the text)."""
    entries: tuple = ()
    problems: tuple = ()
    left_out: tuple = ()


def _where(index: int, raw: object) -> str:
    rid = raw.get("id") if isinstance(raw, dict) else None
    if isinstance(rid, str) and _ID_RE.fullmatch(rid):
        return f"entry {index} (id {rid})"
    return f"entry {index}"


def _field_name(loc: tuple) -> str:
    head = loc[0] if loc else None
    if isinstance(head, str) and _KEY_SHOWN.fullmatch(head):
        return f"field {head}"
    return "the entry" if not loc else "a field"


def _hidden_in(value: object, depth: int = 0) -> bool:
    """Whether a parsed value, or any string inside it (list items, table keys and values),
    holds a character a stored file never holds. TOML escapes (``"\\u202e"``) reach the
    parsed strings without appearing in the raw text."""
    if isinstance(value, str):
        return statefile.hidden_character(value) is not None
    if depth > 32:
        return True
    if isinstance(value, dict):
        return any(_hidden_in(k, depth + 1) or _hidden_in(v, depth + 1)
                   for k, v in value.items())
    if isinstance(value, list):
        return any(_hidden_in(v, depth + 1) for v in value)
    return False


def _hidden_field(raw: dict) -> Optional[str]:
    """The name of the first field of a parsed entry with a hidden character, or None."""
    for key, value in raw.items():
        if _hidden_in(key):
            return "a field name"
        if _hidden_in(value):
            return _field_name((key,))
    return None


def _cap_problems(problems: list) -> tuple:
    if len(problems) <= MAX_PROBLEMS:
        return tuple(problems)
    return tuple(problems[:MAX_PROBLEMS]) + (f"and {len(problems) - MAX_PROBLEMS} more "
                                             "problems",)


def check_operator_text(text: str, shipped_ids=()) -> OperatorCheck:
    """Check an operator file's text. Never raises; each problem names the entry (by
    position, and id when it has a valid one) and the field."""
    if not isinstance(text, str):
        return OperatorCheck(problems=("the text is not a string",))
    if len(text) > OPERATOR_MAX_BYTES or len(text.encode("utf-8")) > OPERATOR_MAX_BYTES:
        return OperatorCheck(problems=(f"the text is larger than {OPERATOR_MAX_BYTES} bytes",))
    hidden = statefile.hidden_character(text)
    if hidden is not None:
        return OperatorCheck(problems=(
            f"line {hidden[0]}, column {hidden[1]}: a control or invisible character (only "
            "newline and tab are allowed)",))
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        return OperatorCheck(problems=(f"not valid TOML: {str(exc)[:_PROBLEM_CHARS]}",))
    except ValueError:
        # The parser's own limits, such as a number of thousands of digits.
        return OperatorCheck(problems=("not valid TOML: a value the parser refuses",))
    except RecursionError:
        return OperatorCheck(problems=("not valid TOML: nested too deeply",))
    problems: list[str] = []
    for key in doc:
        if key != "indicators":
            shown = f" ({key})" if _KEY_SHOWN.fullmatch(key) else ""
            problems.append(f"a key or table other than [[indicators]]{shown}; the file holds "
                            "only [[indicators]] entries")
    items = doc.get("indicators", [])
    if not isinstance(items, list):
        problems.append("indicators is not a list of [[indicators]] tables")
        return OperatorCheck(problems=_cap_problems(problems))
    if len(items) > OPERATOR_MAX_ENTRIES:
        problems.append(f"more than {OPERATOR_MAX_ENTRIES} entries ({len(items)})")
        return OperatorCheck(problems=_cap_problems(problems))
    entries: list[Indicator] = []
    left_out: list[str] = []
    first: dict[str, int] = {}
    for index, raw in enumerate(items, 1):
        where = _where(index, raw)
        if not isinstance(raw, dict):
            problems.append(f"{where}: not a table")
            continue
        hidden_field = _hidden_field(raw)
        if hidden_field is not None:
            left_out.append(f"{where}: {hidden_field}: a control or invisible character "
                            "(only newline and tab are allowed)")
            continue
        try:
            ind = Indicator.model_validate(raw)
        except ValidationError as exc:
            for err in exc.errors(include_url=False, include_input=False,
                                  include_context=False)[:10]:
                msg = statefile.shown(str(err.get("msg", "not valid")))[:_PROBLEM_CHARS]
                problems.append(f"{where}: {_field_name(tuple(err.get('loc', ())))}: {msg}")
            continue
        except (ValueError, TypeError, RecursionError) as exc:
            problems.append(f"{where}: not valid ({type(exc).__name__})")
            continue
        if ind.id in shipped_ids:
            left_out.append(f"{where}: field id: the id is used by a shipped indicator")
            continue
        if ind.id in first:
            left_out.append(f"{where}: field id: the id is used by entry {first[ind.id]}")
            continue
        first[ind.id] = index
        ind._origin = "operator"
        entries.append(ind)
    if problems:
        return OperatorCheck(problems=_cap_problems(problems), left_out=tuple(left_out))
    return OperatorCheck(entries=tuple(entries), left_out=_cap_problems(left_out))


def save_problems(text: str, shipped_ids=()) -> list[str]:
    """Why a save of ``text`` is refused: every problem of ``check_operator_text``, and
    every entry it would leave out. Empty when the text is accepted as it is."""
    found = check_operator_text(text, shipped_ids)
    return list(found.problems) + list(found.left_out)


@dataclass(frozen=True)
class OperatorState:
    """The operator file as read. ``status``: ``none`` (no file), ``loaded``, ``unreadable``
    (there, but cannot be read: ``reason`` names the error) or ``refused`` (read, content
    refused: ``problems`` says why). A loaded file's ``problems`` name the entries left out.
    ``text`` is the file's text for display (characters a stored file never holds replaced,
    cut at the cap: ``cut``), None for ``none`` and ``unreadable``; ``sha256`` is of the
    bytes read."""
    status: str = "none"
    entries: tuple = ()
    problems: tuple = ()
    text: Optional[str] = None
    sha256: Optional[str] = None
    cut: bool = False
    reason: str = ""


def read_operator(state_dir, shipped_ids=()) -> OperatorState:
    """The operator file in ``state_dir``, checked against ``shipped_ids``. Never raises."""
    try:
        found = statefile.read(operator_path(state_dir), OPERATOR_MAX_BYTES)
    except statefile.Unreadable as exc:
        return OperatorState("unreadable", reason=str(exc)[:60])
    if found is None:
        return OperatorState()
    shown = statefile.shown(found.raw[:OPERATOR_MAX_BYTES].decode("utf-8", "replace"))
    base = {"text": shown, "sha256": found.sha256, "cut": found.over}
    if found.over:
        return OperatorState("refused", problems=(
            f"the file is larger than {OPERATOR_MAX_BYTES} bytes",), **base)
    if found.text is None:
        return OperatorState("refused", problems=("the file is not UTF-8 text",), **base)
    checked = check_operator_text(found.text, shipped_ids)
    if checked.problems:
        return OperatorState("refused", problems=checked.problems, **base)
    return OperatorState("loaded", entries=checked.entries, problems=checked.left_out, **base)


def log_operator(state: OperatorState) -> None:
    """One log line for a file left out or entries left out; no value from the file."""
    if state.status == "unreadable":
        log.error("operator indicators: %s in the state folder cannot be read (%s); the "
                  "shipped indicators apply", OPERATOR_FILE, state.reason)
    elif state.status == "refused":
        log.error("operator indicators: %s in the state folder is refused (%d problems); "
                  "the shipped indicators apply", OPERATOR_FILE, len(state.problems))
    elif state.problems:
        log.warning("operator indicators: %d entries of %s are left out (an id used "
                    "already, or a control or invisible character)", len(state.problems),
                    OPERATOR_FILE)


def merge(shipped: Optional[IndicatorSet], operator: OperatorState) -> IndicatorSet:
    """The shipped entries, then the operator's. An operator entry never replaces or hides
    a shipped one: one whose id the shipped set holds is left out."""
    base = shipped if shipped is not None else IndicatorSet()
    extra = [e for e in operator.entries if e.id not in base.by_id]
    errors = list(base.errors)
    if operator.status == "unreadable":
        errors.append(f"{OPERATOR_FILE}: cannot be read ({operator.reason})")
    else:
        errors += [f"{OPERATOR_FILE}: {p}" for p in operator.problems]
    if not extra and len(errors) == len(base.errors):
        return base
    out = IndicatorSet(list(base.entries) + extra, errors)
    return out


def load_all(cp, state_dir, repo_root: Path = REPO_ROOT) -> Optional[IndicatorSet]:
    """The indicators every run uses: the shipped ``[indicators]`` set and the operator's
    file in ``state_dir``, read fresh. None when ``[indicators] enabled`` is off. The one
    way a reader with a state folder loads indicators."""
    shipped = from_config(cp, repo_root)
    if shipped is None or state_dir is None:
        return shipped
    operator = read_operator(state_dir, shipped.by_id)
    log_operator(operator)
    return merge(shipped, operator)


_UNSET = object()


class LiveIndicators:
    """The console's indicators: the configured shipped set (None when ``[indicators]`` is
    off), the shipped set the Rules screen lists (also when off), and the operator file,
    read again when its signature changes. A file that cannot be read is read again at the
    next ``refresh``. Thread-safe. Test it with ``is not None``, never by its truth."""

    live = True

    def __init__(self, configured: Optional[IndicatorSet], listing, state_dir) -> None:
        self.configured = configured
        self._listing = listing             # an IndicatorSet, or a callable returning one
        self.state_dir = Path(state_dir) if state_dir is not None else None
        self.generation = 0
        self._operator = OperatorState()
        self._current = configured
        self._sig: object = _UNSET
        self._lock = threading.Lock()
        self.refresh()

    def listing(self) -> IndicatorSet:
        """The shipped set the Rules screen lists, loaded once."""
        with self._lock:
            return self._listing_locked()

    def _listing_locked(self) -> IndicatorSet:
        if callable(self._listing):
            try:
                found = self._listing()
            except Exception:  # noqa: BLE001 - the configured set stands in
                log.exception("indicators: the shipped list could not be read")
                found = None
            self._listing = found if found is not None else (self.configured or IndicatorSet())
        if self._listing is None:
            self._listing = self.configured or IndicatorSet()
        return self._listing

    def refresh(self, force: bool = False) -> bool:
        """Read the operator file again when it changed (or ``force``). True when the
        entries in force changed."""
        if self.state_dir is None:
            return False
        with self._lock:
            sig = statefile.signature(operator_path(self.state_dir))
            if not force and self._sig is not _UNSET and sig == self._sig:
                return False
            if sig is None:
                state = OperatorState()
            else:
                ids = set(self._listing_locked().by_id)
                if self.configured is not None:
                    ids |= set(self.configured.by_id)
                state = read_operator(self.state_dir, ids)
            # A file that cannot be read is tried again at the next refresh.
            self._sig = _UNSET if state.status == "unreadable" else sig
            old = self._operator
            if (state.status, state.problems, state.reason) != \
                    (old.status, old.problems, old.reason):
                log_operator(state)
            changed = [e.model_dump() for e in state.entries] != \
                [e.model_dump() for e in old.entries]
            self._operator = state
            self._current = merge(self.configured, state) \
                if self.configured is not None else None
            if changed:
                self.generation += 1
            return changed

    @property
    def operator(self) -> OperatorState:
        return self._operator

    @property
    def current(self) -> Optional[IndicatorSet]:
        """The set in force (shipped and operator), None when ``[indicators]`` is off."""
        return self._current

    def listed(self, shipped: Optional[IndicatorSet]) -> IndicatorSet:
        """``shipped`` (the Rules screen's list) with the operator's entries after it."""
        return merge(shipped, self._operator)

    def provenance(self, ind_id: str) -> Optional[dict]:
        current = self._current
        return current.provenance(ind_id) if current is not None else None


def console_view(configured: Optional[IndicatorSet], state_dir, listing=None) -> LiveIndicators:
    """A live view over a given shipped set (tests, the lab): ``listing`` is the set or a
    callable the Rules screen lists, the configured set when None."""
    return LiveIndicators(configured, listing if listing is not None else configured,
                          state_dir)


def for_console(cp, state_dir, repo_root: Path = REPO_ROOT) -> LiveIndicators:
    """The console's live view of ``[indicators]`` and the operator file in ``state_dir``."""
    configured = from_config(cp, repo_root)
    return LiveIndicators(configured, configured if configured is not None
                          else (lambda: load_indicators(configured_path(cp, repo_root))),
                          state_dir)
