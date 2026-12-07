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
import tomllib
from collections import Counter
from pathlib import Path
from typing import Iterable, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, \
    model_validator

from agents import REPO_ROOT

log = logging.getLogger("agents.indicators")

DEFAULT_DIR = REPO_ROOT / "detections" / "indicators"
ID_PATTERN = r"^[a-z0-9][a-z0-9_.-]{1,63}$"
DAY_PATTERN = r"^\d{4}-\d{2}-\d{2}$"
FRAMEWORK_PATTERN = r"^([A-Za-z0-9][A-Za-z0-9 ._-]{0,39})?$"   # empty: no framework
VALUE_MAX = 200
MAX_ENTRIES = 1_000            # across all files
MAX_FILE_BYTES = 1 << 20
MAX_MATCHES = 20               # matches kept per record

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
        FTP file names), strongest first."""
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
        out = [IndicatorMatch(id=i.id, framework=i.framework, tool=i.tool, klass=i.cls,
                              label=i.label, confidence=i.confidence, count=counts[i.id])
               for i in self.entries if counts[i.id]]
        out.sort(key=lambda m: (-CONFIDENCE_RANK[m.confidence], -m.count, m.id))
        return out[:MAX_MATCHES]

    def provenance(self, ind_id: str) -> Optional[dict]:
        """Where an entry's fact comes from, for display; None when the id is not loaded."""
        ind = self.by_id.get(ind_id)
        if ind is None:
            return None
        return {"type": ind.type, "match": ind.match, "value": ind.value,
                "protocol": ind.protocol, "class": ind.cls,
                "sources": list(ind.sources), "reported": ind.reported, "notes": ind.notes}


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


def from_config(cp, repo_root: Path = REPO_ROOT) -> Optional[IndicatorSet]:
    """The ``[indicators]`` set: None when ``enabled`` is off. ``path`` is a directory of
    TOML files or one file, relative to the repository; empty means the shipped files."""
    section = cp["indicators"] if "indicators" in cp else {}
    if not _on(section.get("enabled", "true")):
        return None
    raw = str(section.get("path", "")).strip()
    path = (Path(raw) if Path(raw).is_absolute() else repo_root / raw) if raw else DEFAULT_DIR
    found = load_indicators(path)
    for err in found.errors:
        log.error("indicator file refused: %s", err)
    return found
