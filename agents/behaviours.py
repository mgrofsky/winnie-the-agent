"""Behaviour rules: generic patterns over a campaign's HTTP request sequence, and two kinds
over a source's evidence across services.

A rule file (``detections/behaviours/*.toml``) holds ``[[rules]]`` entries. Each has an
``id``, a ``kind`` from the fixed list below, the kind's thresholds, a ``label``, a
``confidence`` and a ``description``. The kinds and what they count:

- ``discovery_then_use``: at least ``min_routes`` distinct paths requested with
  ``discovered_via`` set, each within ``within_seconds`` of the discovery.
- ``adaptive_retries``: within some ``window_seconds``, at least ``min_requests`` requests,
  ``min_client_errors`` of them answered 4xx, and ``min_changes`` errors followed by a
  request on the same host that changes the path, the query or the method.
- ``object_enumeration``: at least ``min_ids`` distinct object ids asked of one item route.
- ``recovery_probing``: at least ``min_steps`` flow requests across ``min_flows`` flow kinds.
- ``marker_reuse``: at least ``min_hits`` requests that presented a per-source marker back
  (with ``other_source_only``, only markers issued to another source count).
- ``single_probe``: at least ``min_targets`` targets (destination port, host name, site)
  that each received an unfollowed probe-shaped request, none more than
  ``max_per_target`` of them. A probe-shaped request is a GET that asked to close the
  connection, was the first request on it and the only one. A probe answered 3xx is
  followed when the next request to the same host and port, within ``follow_seconds``,
  asks for another path; neither of the two counts.
- ``service_chain``: one source shows at least ``min_stages`` of four stages inside some
  window of ``window_seconds`` that overlaps the record: ``sweep`` (``sweep_min_ports``
  destination ports), ``enumeration`` (``enum_min_paths`` distinct HTTP paths),
  ``probing`` (``probe_min_requests`` requests with an injection or traversal marker) and
  ``authentication`` (``auth_min_attempts`` attempts on any service). It reads the
  per-source evidence ledger (``agents.chain``), not the campaign's requests, and is
  evaluated with ``RuleSet.evaluate_chain``.
- ``client_mix``: one source presents at least ``min_families`` distinct known client
  families inside some window of ``window_seconds`` that overlaps the record. A family is
  the tool or framework name of an indicator entry (of one of the rule's ``classes``) that
  matched a client string the source sent: an HTTP or SIP user agent, an SSH identification
  string, another trap's client value. It reads the ledger's ``client`` evidence and is
  evaluated with ``RuleSet.evaluate_mix``.
- ``regular_interval``: one source's authentication attempts on one service inside one
  campaign window run at a steady gap: at least ``min_attempts`` attempts across at least
  ``min_users`` user names over at least ``min_minutes``, a median gap between consecutive
  attempts of at most ``max_median_gap_seconds``, and at least ``min_regular_share`` of the
  gaps, and of the time between the first and last attempt, in gaps within the tolerance of
  the median (the larger of ``tolerance_seconds`` and ``tolerance_ratio`` times the median).
  It reads the campaign's attempt times (``agents.interval``) and is evaluated with
  ``RuleSet.evaluate_interval``.
- ``path_set``: inside some ``window_seconds``, at least ``min_paths`` distinct paths of
  the rule's ``paths``, at least ``min_distinctive`` of them from its ``distinctive``
  subset. Paths match exactly and case-sensitively; one trailing slash is ignored on both
  sides (``/api/v1/items/`` is ``/api/v1/items``), and the query is never part of a path.
  The paths can instead come from a file in the data folder (``paths_file``, pinned by
  ``paths_url`` and ``paths_sha256``), with the distinctive subset named by the SHA-256 of
  each path (``distinctive_sha256``); see ``read_paths_file``. Such a rule is inactive
  until its file is present and matches its digest.
- ``ordered_sequence``: the rule's ``steps`` (each a path and the methods that count for it)
  requested in order on one host name and port, from the first step to the last inside
  ``window_seconds``. With ``interleaved``, other requests may sit between steps. With
  ``retry_after_405`` set to a method, a request of that method for a step's path right
  after the step's request was answered 405 belongs to that step. Paths compare as in
  ``path_set``.
- ``paired_loads``: inside some ``window_seconds``, at least ``min_urls`` distinct URLs
  (host name, port, path and query) each fetched by two GETs within ``within_ms`` of each
  other, both answered 2xx or 3xx.
- ``secret_files``: inside some ``window_seconds``, at least ``min_kinds`` of the rule's
  ``kinds`` of secret file named by the command arguments of one shell session
  (``RuleSet.evaluate_shell``), or at least ``http_min_kinds`` requested in one HTTP
  campaign. A kind is a name and its file names or path fragments, compared part for part
  with the end of a path (``SecretFiles.kind_of``).

- ``incrementing_names``: inside some ``window_seconds``, at least ``min_files`` distinct
  files written whose names differ only in their digits (each run of digits replaced by
  one marker gives the same shape, the digit values differ), in one letter or digit at
  one position (names of equal length), or short names around one number whose numbers
  lie within ``near_spread`` (``cl1217.jsp``, ``f1219a.jsp``, ``z1219.jsp``). ``extensions`` picks the groups that count: any,
  only those whose extension is in ``script_extensions``, or only the others. It reads the
  campaign's file writes (``Campaign.files``) and is evaluated with
  ``RuleSet.evaluate_files``.
- ``write_then_delete``: at least ``min_pairs`` files written (at most ``max_bytes``, when
  set) and deleted under the same name within ``within_seconds``. It reads the campaign's
  file writes and deletes, and is evaluated with ``RuleSet.evaluate_files``.

Every count is a single pass over at most ``MAX_REQUESTS_KEPT`` requests. A match is
reported on the record (``behaviours``) and nowhere else: it never changes the record's
judgement, high-signal counts, blocklist reasons or exports. A match of a kind in
``NARRATIVE_KINDS`` also asks the model for a narrative; the other kinds do not.
"""

from __future__ import annotations

import datetime
import hashlib
import logging
import re
import tomllib
from collections import Counter, defaultdict
from pathlib import Path
from typing import Annotated, Iterable, Literal, Optional, Union
from urllib.parse import unquote, unquote_plus

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, ValidationError, \
    field_validator, model_validator

from agents import REPO_ROOT
from agents.chain import ITEMS_PER_SLOT, SERVICES, Ledger
from agents.indicators import (ID_PATTERN, MAX_TECHNIQUES, Confidence, IndicatorClass,
                               check_techniques)
from agents.interval import TIMES_KEPT, measure

log = logging.getLogger("agents.behaviours")

DEFAULT_DIR = REPO_ROOT / "detections" / "behaviours"
DEFAULT_DATA_DIR = REPO_ROOT / "detections" / "data"
MAX_RULES = 100
MAX_FILE_BYTES = 1 << 20
LIMIT = 1_000_000
MAX_SET_PATHS = 1000          # paths in one path_set rule
MAX_DISTINCTIVE = 200         # of them in its distinctive subset
PATH_MAX = 200                # characters in one rule path
MAX_PATHS_FILE_BYTES = 256 * 1024     # one paths file, read before parsing
MAX_PATHS_FILE_LINES = 2000           # its lines, comments included
FETCH_COMMAND = "python -m agents wordlists fetch"
_METHOD = re.compile(r"[A-Z]{1,16}")
_RULE_PATH = re.compile(r"/[!-~]{0,%d}" % (PATH_MAX - 1))
_SHA256 = re.compile(r"[0-9a-f]{64}")
_FILE_PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}")
# A raw file URL pinned to a commit: https, a host, then a 40-hex commit as a path segment.
_PINNED_URL = re.compile(r"https://[a-z0-9.-]{1,100}/(?:[A-Za-z0-9_.-]{1,100}/)*[0-9a-f]{40}"
                         r"(?:/[A-Za-z0-9_.-]{1,100})+")


def set_path(path: str) -> str:
    """A path as the path rules compare it: one trailing slash dropped, except on ``/``."""
    return path[:-1] if len(path) > 1 and path.endswith("/") else path


def _rule_path(value: str) -> str:
    """A rule's path: printable ASCII starting with ``/``, no query or fragment, at most
    ``PATH_MAX`` characters, normalised with ``set_path``."""
    if not isinstance(value, str) or not _RULE_PATH.fullmatch(value) or "?" in value \
            or "#" in value:
        raise ValueError(f"path must be printable ASCII starting with /: {str(value)[:60]!r}")
    return set_path(value)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _Rule(Strict):
    id: str = Field(pattern=ID_PATTERN)
    enabled: bool = True
    label: str = Field(min_length=1, max_length=120)
    confidence: Confidence
    description: str = Field(default="", max_length=500)
    # Where the rule's facts come from (links pinned to a commit or tag) and plain notes.
    sources: list[str] = Field(default_factory=list, max_length=5)
    notes: str = Field(default="", max_length=1000)
    # ATT&CK technique ids the rule stands for, when known.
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


class DiscoveryThenUse(_Rule):
    kind: Literal["discovery_then_use"]
    min_routes: int = Field(ge=1, le=LIMIT)
    within_seconds: int = Field(ge=1, le=30 * 86_400)


class AdaptiveRetries(_Rule):
    kind: Literal["adaptive_retries"]
    min_requests: int = Field(ge=2, le=LIMIT)
    window_seconds: int = Field(ge=1, le=86_400)
    min_client_errors: int = Field(ge=1, le=LIMIT)
    min_changes: int = Field(ge=1, le=LIMIT)


class ObjectEnumeration(_Rule):
    kind: Literal["object_enumeration"]
    min_ids: int = Field(ge=2, le=LIMIT)


class RecoveryProbing(_Rule):
    kind: Literal["recovery_probing"]
    min_steps: int = Field(ge=1, le=LIMIT)
    min_flows: int = Field(ge=1, le=4)


class MarkerReuse(_Rule):
    kind: Literal["marker_reuse"]
    min_hits: int = Field(default=1, ge=1, le=LIMIT)
    other_source_only: bool = False


class SingleProbe(_Rule):
    kind: Literal["single_probe"]
    min_targets: int = Field(default=3, ge=2, le=1000)
    max_per_target: int = Field(default=3, ge=1, le=1000)
    follow_seconds: int = Field(default=30, ge=1, le=3600)


class ServiceChain(_Rule):
    kind: Literal["service_chain"]
    window_seconds: int = Field(default=600, ge=60, le=3600)
    min_stages: int = Field(default=3, ge=2, le=4)
    # Each count is exact up to ITEMS_PER_SLOT, the ledger's per-minute cap.
    sweep_min_ports: int = Field(default=3, ge=2, le=ITEMS_PER_SLOT)
    enum_min_paths: int = Field(default=10, ge=2, le=ITEMS_PER_SLOT)
    probe_min_requests: int = Field(default=2, ge=1, le=ITEMS_PER_SLOT)
    auth_min_attempts: int = Field(default=3, ge=1, le=ITEMS_PER_SLOT)

    def thresholds(self) -> dict[str, int]:
        return {"sweep": self.sweep_min_ports, "enumeration": self.enum_min_paths,
                "probing": self.probe_min_requests, "authentication": self.auth_min_attempts}


class ClientMix(_Rule):
    kind: Literal["client_mix"]
    window_seconds: int = Field(default=600, ge=60, le=3600)
    # Exact up to ITEMS_PER_SLOT family and service pairs a minute, the ledger's cap.
    min_families: int = Field(default=3, ge=2, le=ITEMS_PER_SLOT)
    classes: list[IndicatorClass] = Field(default_factory=lambda: ["framework", "tool"],
                                          min_length=1, max_length=3)

    @field_validator("classes")
    @classmethod
    def _classes(cls, v: list[str]) -> list[str]:
        if len(set(v)) != len(v):
            raise ValueError("a class is listed twice")
        return v


USERS_MAX = 1000              # distinct user names a campaign counts (``MAX_DISTINCT``)


class RegularInterval(_Rule):
    kind: Literal["regular_interval"]
    # The attempt count is exact; the gaps are measured over the earliest TIMES_KEPT.
    min_attempts: int = Field(default=200, ge=10, le=TIMES_KEPT)
    min_users: int = Field(default=20, ge=1, le=USERS_MAX)
    min_minutes: int = Field(default=5, ge=1, le=1440)
    max_median_gap_seconds: float = Field(default=2.0, gt=0, le=3600)
    min_regular_share: float = Field(default=0.7, ge=0.5, le=1.0)
    tolerance_seconds: float = Field(default=0.25, ge=0.001, le=60)
    tolerance_ratio: float = Field(default=0.5, ge=0, le=1)


DEFAULT_SCRIPT_EXTENSIONS = ["php", "jsp", "jspx", "asp", "aspx", "ashx"]
_EXTENSION = re.compile(r"[a-z0-9]{1,16}")
FILE_NAME_MAX = 120           # characters of a file name the file rules compare


class IncrementingNames(_Rule):
    kind: Literal["incrementing_names"]
    min_files: int = Field(default=3, ge=2, le=100)
    window_seconds: int = Field(default=600, ge=1, le=3600)
    # Short names around one number (``cl1217.jsp``, ``f1219a.jsp``) also group when their
    # numbers lie within this spread; 0 turns that grouping off.
    near_spread: int = Field(default=100, ge=0, le=100_000)
    extensions: Literal["any", "script", "other"] = "any"
    script_extensions: list[str] = Field(
        default_factory=lambda: list(DEFAULT_SCRIPT_EXTENSIONS), min_length=1, max_length=32)

    @field_validator("script_extensions")
    @classmethod
    def _extensions(cls, v: list[str]) -> list[str]:
        if not all(isinstance(e, str) and _EXTENSION.fullmatch(e) for e in v):
            raise ValueError("an extension is 1 to 16 lower-case letters or digits, no dot")
        if len(set(v)) != len(v):
            raise ValueError("an extension is listed twice")
        return v


class WriteThenDelete(_Rule):
    kind: Literal["write_then_delete"]
    within_seconds: int = Field(default=2, ge=1, le=300)
    max_bytes: int = Field(default=1024, ge=0, le=1 << 30)     # 0: any size
    min_pairs: int = Field(default=1, ge=1, le=100)


def _paths_file_name(value: str) -> str:
    """A ``paths_file`` name: a bare file name or a relative path of plain parts under the
    data folder; no ``..``, no absolute path, no backslash."""
    parts = value.split("/") if isinstance(value, str) and len(value) <= 200 else []
    if not parts or not all(_FILE_PART.fullmatch(p) and p not in (".", "..") for p in parts):
        raise ValueError(f"paths_file must be a relative name inside the data folder: "
                         f"{str(value)[:60]!r}")
    return value


def _check_counts(paths: list[str], distinctive: list[str], min_paths: int,
                  min_distinctive: int) -> None:
    if not set(distinctive) <= set(paths):
        raise ValueError("every distinctive path must also be in paths")
    if min_paths > len(paths):
        raise ValueError("min_paths is larger than paths")
    if min_distinctive > len(distinctive):
        raise ValueError("min_distinctive is larger than distinctive")


class PathSet(_Rule):
    kind: Literal["path_set"]
    paths: list[str] = Field(default_factory=list, max_length=MAX_SET_PATHS)
    distinctive: list[str] = Field(default_factory=list, max_length=MAX_DISTINCTIVE)
    # The paths from a file in the data folder instead, pinned by its download URL and
    # SHA-256, with the distinctive subset named by the SHA-256 of each of its paths.
    paths_file: str = ""
    paths_url: str = ""
    paths_sha256: str = ""
    distinctive_sha256: list[str] = Field(default_factory=list, max_length=MAX_DISTINCTIVE)
    min_paths: int = Field(ge=1, le=MAX_SET_PATHS)
    min_distinctive: int = Field(default=0, ge=0, le=MAX_DISTINCTIVE)
    window_seconds: int = Field(default=600, ge=1, le=3600)

    @field_validator("paths", "distinctive")
    @classmethod
    def _paths(cls, v: list[str]) -> list[str]:
        out = [_rule_path(p) for p in v]
        if len(set(out)) != len(out):
            raise ValueError("a path is listed twice")
        return out

    @field_validator("paths_file")
    @classmethod
    def _file(cls, v: str) -> str:
        return _paths_file_name(v) if v else v

    @field_validator("paths_url")
    @classmethod
    def _url(cls, v: str) -> str:
        if v and (len(v) > 300 or not _PINNED_URL.fullmatch(v)):
            raise ValueError("paths_url must be an https URL pinned to a commit")
        return v

    @field_validator("paths_sha256")
    @classmethod
    def _digest(cls, v: str) -> str:
        if v and not _SHA256.fullmatch(v):
            raise ValueError("paths_sha256 must be 64 lower-case hex digits")
        return v

    @field_validator("distinctive_sha256")
    @classmethod
    def _digests(cls, v: list[str]) -> list[str]:
        if not all(isinstance(d, str) and _SHA256.fullmatch(d) for d in v):
            raise ValueError("each distinctive_sha256 entry must be 64 lower-case hex digits")
        if len(set(v)) != len(v):
            raise ValueError("a distinctive digest is listed twice")
        return v

    @model_validator(mode="after")
    def _counts(self):
        if bool(self.paths) == bool(self.paths_file):
            raise ValueError("give exactly one of paths and paths_file")
        if self.distinctive and self.distinctive_sha256:
            raise ValueError("give at most one of distinctive and distinctive_sha256")
        if self.min_distinctive > self.min_paths:
            raise ValueError("min_distinctive is larger than min_paths")
        if self.paths_file:
            if not (self.paths_url and self.paths_sha256):
                raise ValueError("paths_file needs paths_url and paths_sha256")
            if self.distinctive:
                raise ValueError("a rule with paths_file names distinctive paths with "
                                 "distinctive_sha256")
            if self.min_distinctive > len(self.distinctive_sha256):
                raise ValueError("min_distinctive is larger than distinctive_sha256")
            return self
        if self.paths_url or self.paths_sha256 or self.distinctive_sha256:
            raise ValueError("paths_url, paths_sha256 and distinctive_sha256 go with "
                             "paths_file")
        _check_counts(self.paths, self.distinctive, self.min_paths, self.min_distinctive)
        return self


class SequenceStep(Strict):
    path: str
    methods: list[str] = Field(min_length=1, max_length=8)

    @field_validator("path")
    @classmethod
    def _path(cls, v: str) -> str:
        return _rule_path(v)

    @field_validator("methods")
    @classmethod
    def _methods(cls, v: list[str]) -> list[str]:
        if not all(isinstance(m, str) and _METHOD.fullmatch(m) for m in v):
            raise ValueError("a method is one to sixteen upper-case letters")
        if len(set(v)) != len(v):
            raise ValueError("a method is listed twice")
        return v


class OrderedSequence(_Rule):
    kind: Literal["ordered_sequence"]
    steps: list[SequenceStep] = Field(min_length=2, max_length=16)
    window_seconds: int = Field(default=5, ge=1, le=300)
    interleaved: bool = True
    retry_after_405: str = Field(default="", pattern=r"^(?:[A-Z]{1,16})?$")


class PairedLoads(_Rule):
    kind: Literal["paired_loads"]
    within_ms: int = Field(default=1000, ge=1, le=10_000)
    min_urls: int = Field(default=5, ge=2, le=1000)
    window_seconds: int = Field(default=600, ge=1, le=3600)


# ---- secret_files -----------------------------------------------------------------------

SECRET_KINDS_MAX = 32         # kinds in one secret_files rule
SECRET_FILES_PER_KIND = 16    # file names or path fragments in one kind
SECRET_PARTS_MAX = 8          # path parts in one file name or fragment
SECRET_TOKEN_MAX = 1024       # characters of one argument or request path compared
SECRET_TOKEN_PARTS = 64       # path parts of one argument or request path compared
_SECRET_FILE = re.compile(r"[!-~]{1,100}")
_SECRET_KIND_NAME = re.compile(r"[a-z0-9][a-z0-9 ._/-]{0,39}")


def secret_parts(text: str) -> tuple[str, ...]:
    """A file name, argument or request path as ``secret_files`` compares it: lower case,
    backslashes as slashes, split on ``/`` with empty and ``.`` parts dropped; the last
    ``SECRET_TOKEN_PARTS`` parts of at most ``SECRET_TOKEN_MAX`` characters."""
    parts = text[:SECRET_TOKEN_MAX].lower().replace("\\", "/").split("/")
    return tuple(p for p in parts if p not in ("", "."))[-SECRET_TOKEN_PARTS:]


class SecretKind(Strict):
    """One kind of secret file: a plain name and its file names or path fragments. A
    fragment ending in ``/`` names a directory and matches it and anything under it; any
    other fragment matches a path that ends with it, part for part (``.kube/config``
    matches ``/root/.kube/config``, never ``/root/.kube/config.bak``)."""
    name: str
    files: list[str] = Field(min_length=1, max_length=SECRET_FILES_PER_KIND)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        if not isinstance(v, str) or not _SECRET_KIND_NAME.fullmatch(v):
            raise ValueError(f"kind name must be 1 to 40 lower-case letters, digits, spaces "
                             f"or ._/-: {str(v)[:60]!r}")
        return v

    @field_validator("files")
    @classmethod
    def _files(cls, v: list[str]) -> list[str]:
        for f in v:
            parts = secret_parts(f) if isinstance(f, str) else ()
            if not isinstance(f, str) or not _SECRET_FILE.fullmatch(f) or "\\" in f \
                    or not parts or len(parts) > SECRET_PARTS_MAX or ".." in parts \
                    or f.strip("/") == "":
                raise ValueError(f"file must be printable ASCII without spaces, at most "
                                 f"{SECRET_PARTS_MAX} path parts: {str(f)[:60]!r}")
        return v


class SecretFiles(_Rule):
    kind: Literal["secret_files"]
    kinds: list[SecretKind] = Field(min_length=2, max_length=SECRET_KINDS_MAX)
    min_kinds: int = Field(default=3, ge=2, le=SECRET_KINDS_MAX)
    http_min_kinds: int = Field(default=5, ge=2, le=SECRET_KINDS_MAX)
    window_seconds: int = Field(default=600, ge=1, le=3600)
    _files: dict = PrivateAttr(default_factory=dict)
    _dirs: dict = PrivateAttr(default_factory=dict)

    @model_validator(mode="after")
    def _index(self):
        names = [k.name for k in self.kinds]
        if len(set(names)) != len(names):
            raise ValueError("a kind name is listed twice")
        if max(self.min_kinds, self.http_min_kinds) > len(self.kinds):
            raise ValueError("min_kinds or http_min_kinds is larger than the number of kinds")
        for k in self.kinds:
            for f in k.files:
                key = secret_parts(f)
                index = self._dirs if f.endswith("/") else self._files
                if key in self._files or key in self._dirs:
                    raise ValueError(f"file listed twice: {f[:60]!r}")
                index[key] = k.name
        return self

    def kind_of(self, token: str) -> Optional[str]:
        """The kind a command argument or request path names, or None. Each lookup is a
        dictionary probe, at most ``SECRET_PARTS_MAX`` per path part."""
        parts = secret_parts(token)
        for n in range(min(SECRET_PARTS_MAX, len(parts)), 0, -1):
            found = self._files.get(parts[-n:])
            if found:
                return found
        if self._dirs:
            for i in range(len(parts)):
                for n in range(1, min(SECRET_PARTS_MAX, len(parts) - i) + 1):
                    found = self._dirs.get(parts[i:i + n])
                    if found:
                        return found
        return None


Rule = Annotated[Union[DiscoveryThenUse, AdaptiveRetries, ObjectEnumeration, RecoveryProbing,
                       MarkerReuse, SingleProbe, ServiceChain, ClientMix, PathSet,
                       OrderedSequence, RegularInterval, SecretFiles, PairedLoads,
                       IncrementingNames, WriteThenDelete],
                 Field(discriminator="kind")]

# Kinds whose match asks the model for a narrative of the campaign.
NARRATIVE_KINDS = frozenset({"discovery_then_use", "adaptive_retries", "object_enumeration",
                             "recovery_probing", "marker_reuse"})


class RuleFile(Strict):
    rules: list[Rule] = Field(default_factory=list, max_length=MAX_RULES)


Service = Literal[SERVICES]
STAGE_COUNT_MAX = 10_000


class ChainStage(Strict):
    """One stage of a ``service_chain`` match: when it was seen, how far its count reached
    (capped) and the services it was seen on."""
    name: Literal["sweep", "enumeration", "probing", "authentication"]
    first: str = Field(max_length=40)
    last: str = Field(max_length=40)
    count: int = Field(ge=1, le=STAGE_COUNT_MAX)
    services: list[Service] = Field(default_factory=list, max_length=len(SERVICES))


class ClientFamily(Strict):
    """One client family of a ``client_mix`` match and the services it was seen on. The
    name comes from an indicator file and is shown as text."""
    name: str = Field(min_length=1, max_length=40)
    services: list[Service] = Field(default_factory=list, max_length=len(SERVICES))


FAMILIES_KEPT = 32            # families listed on one match; ``count`` holds the total


class IntervalStats(Strict):
    """What a ``regular_interval`` match measured: the service, its attempts and user
    names, the time from the first to the last attempt, the median gap and the tolerance
    around it, and the percentage of gaps within that tolerance."""
    service: str = Field(max_length=16, pattern=r"^[a-z0-9]{1,16}$")
    attempts: int = Field(ge=1, le=10_000_000)
    users: int = Field(ge=1, le=USERS_MAX)
    span_seconds: int = Field(ge=0, le=30 * 86_400)
    median_gap_ms: int = Field(ge=0, le=3_600_000)
    tolerance_ms: int = Field(ge=0, le=3_600_000)
    regular_percent: int = Field(ge=0, le=100)

RuleKind = Literal["discovery_then_use", "adaptive_retries", "object_enumeration",
                   "recovery_probing", "marker_reuse", "single_probe", "service_chain",
                   "client_mix", "path_set", "ordered_sequence", "regular_interval",
                   "secret_files", "paired_loads", "incrementing_names", "write_then_delete"]
NAMES_KEPT = 8                # file names listed on one match; ``count`` holds the total


class BehaviourMatch(Strict):
    """One rule a record matched: its kind, the count it reached and the requests it spans.
    A ``service_chain`` match counts stages and lists them in ``stages``; a ``client_mix``
    match counts client families and lists them in ``families``. ``kind`` is absent on
    records written before it existed."""
    id: str = Field(pattern=ID_PATTERN)
    kind: Optional[RuleKind] = None
    label: str = Field(max_length=120)
    confidence: Confidence
    count: int = Field(ge=1)
    first_seq: Optional[int] = None
    last_seq: Optional[int] = None
    stages: list[ChainStage] = Field(default_factory=list, max_length=4)
    families: list[ClientFamily] = Field(default_factory=list, max_length=FAMILIES_KEPT)
    # A ``regular_interval`` match: what it measured (``count`` is the attempts).
    interval: Optional[IntervalStats] = None
    # File rules: the file names the match counted (attacker-chosen, shown as text).
    names: list[str] = Field(default_factory=list, max_length=NAMES_KEPT)

    @field_validator("names")
    @classmethod
    def _names(cls, v: list[str]) -> list[str]:
        if not all(isinstance(n, str) and 0 < len(n) <= FILE_NAME_MAX for n in v):
            raise ValueError(f"a file name is 1 to {FILE_NAME_MAX} characters")
        return v


# ---- evaluation (each returns (count, matched requests) or None) ---------------------------

def _discovery_then_use(rule: DiscoveryThenUse, reqs: list):
    hits = [r for r in reqs if r.discovered_via and r.discovered_age is not None
            and r.discovered_age <= rule.within_seconds]
    paths = {r.path for r in hits}
    return (len(paths), hits) if len(paths) >= rule.min_routes else None


def _is_client_error(r) -> bool:
    return r.status is not None and 400 <= r.status < 500


def _adaptive_retries(rule: AdaptiveRetries, reqs: list):
    ordered = sorted(reqs, key=lambda r: r.ts)         # stable: log order within a second
    n = len(ordered)
    # change[i]: request i was a client error and the next request on the same host changed
    # the path, the query or the method.
    errors = [int(_is_client_error(r)) for r in ordered]
    change = [0] * n
    for i in range(n - 1):
        a, b = ordered[i], ordered[i + 1]
        if errors[i] and a.host == b.host and (a.path, a.query, a.method) != (b.path, b.query,
                                                                             b.method):
            change[i] = 1
    best = None
    start = err = chg = 0
    for end in range(n):
        err += errors[end]
        chg += change[end - 1] if end > start else 0
        while (ordered[end].ts - ordered[start].ts).total_seconds() > rule.window_seconds:
            err -= errors[start]
            if start + 1 <= end:
                chg -= change[start]
            start += 1
        size = end - start + 1
        if size >= rule.min_requests and err >= rule.min_client_errors \
                and chg >= rule.min_changes and (best is None or size > best[0]):
            best = (size, ordered[start:end + 1])
    return best


def _object_enumeration(rule: ObjectEnumeration, reqs: list):
    most: dict[str, int] = {}
    hits: dict[str, list] = defaultdict(list)
    for r in reqs:
        if r.object_id_count is None:
            continue
        key = r.route or r.path
        most[key] = max(most.get(key, 0), r.object_id_count)
        hits[key].append(r)
    if not most:
        return None
    key = max(most, key=lambda k: (most[k], k))
    return (most[key], hits[key]) if most[key] >= rule.min_ids else None


def _recovery_probing(rule: RecoveryProbing, reqs: list):
    hits = [r for r in reqs if r.flow]
    flows = {r.flow for r in hits}
    if len(hits) >= rule.min_steps and len(flows) >= rule.min_flows:
        return len(hits), hits
    return None


def _marker_reuse(rule: MarkerReuse, reqs: list):
    hits = [r for r in reqs if r.marker and (r.marker_src or not rule.other_source_only)]
    return (len(hits), hits) if len(hits) >= rule.min_hits else None


def _host_name(host: str) -> str:
    """The host name a request asked for, lower-cased, without a trailing port."""
    name = host.strip().lower()
    head, sep, tail = name.rpartition(":")
    if sep and tail.isdigit() and (not head.startswith("[") or head.endswith("]")):
        return head
    return name


def _single_probe(rule: SingleProbe, reqs: list):
    ordered = sorted(reqs, key=lambda r: r.ts)         # stable: log order within a second
    per_conn = Counter(r.conn for r in ordered)
    places = [(r.dst_port, _host_name(r.host)) for r in ordered]
    # following[i]: index of the next request to the same port and host name, or None.
    following: list[Optional[int]] = [None] * len(ordered)
    latest: dict = {}
    for i in range(len(ordered) - 1, -1, -1):
        following[i] = latest.get(places[i])
        latest[places[i]] = i
    shaped = [r.dst_port is not None and r.method == "GET" and r.conn_close and r.req == 1
              and per_conn[r.conn] == 1 for r in ordered]
    followed: set[int] = set()
    for i, r in enumerate(ordered):
        j = following[i]
        if not shaped[i] or j is None or r.status is None or not 300 <= r.status < 400:
            continue
        nxt = ordered[j]
        if nxt.path != r.path and (nxt.ts - r.ts).total_seconds() <= rule.follow_seconds:
            followed.update((i, j))
    hits = [r for i, r in enumerate(ordered) if shaped[i] and i not in followed]
    targets = Counter((r.dst_port, _host_name(r.host), r.site) for r in hits)
    if len(targets) >= rule.min_targets and max(targets.values()) <= rule.max_per_target:
        return len(targets), hits
    return None


def _path_set(rule: PathSet, reqs: list):
    """The window of at most ``window_seconds`` with the most distinct set paths, when it
    reaches both counts. One pass with two pointers over the requests in time order."""
    paths = set(rule.paths)
    distinctive = set(rule.distinctive)
    ordered = sorted((r for r in reqs if set_path(r.path) in paths), key=lambda r: r.ts)
    keys = [set_path(r.path) for r in ordered]
    held: Counter = Counter()
    rare = 0
    best = None
    start = 0
    for end, key in enumerate(keys):
        held[key] += 1
        rare += held[key] == 1 and key in distinctive
        while (ordered[end].ts - ordered[start].ts).total_seconds() > rule.window_seconds:
            gone = keys[start]
            held[gone] -= 1
            if not held[gone]:
                del held[gone]
                rare -= gone in distinctive
            start += 1
        if len(held) >= rule.min_paths and rare >= rule.min_distinctive \
                and (best is None or len(held) > best[0]):
            best = (len(held), ordered[start:end + 1])
    return best


def _ordered_sequence(rule: OrderedSequence, reqs: list):
    """The first run of the steps in order on one host name and port inside the window,
    with the retries that belong to its steps. Each start reads ahead at most to the end of
    its window."""
    ordered = sorted(reqs, key=lambda r: r.ts)         # stable: log order within a second
    keys = [set_path(r.path) for r in ordered]
    places = [(r.dst_port, _host_name(r.host)) for r in ordered]
    steps = rule.steps

    def fits(i: int, step: SequenceStep) -> bool:
        return ordered[i].method in step.methods and keys[i] == step.path

    for i in range(len(ordered)):
        if not fits(i, steps[0]):
            continue
        hits, done = [i], 1
        for j in range(i + 1, len(ordered)):
            if done == len(steps) or (ordered[j].ts - ordered[i].ts).total_seconds() \
                    > rule.window_seconds:
                break
            last = ordered[hits[-1]]
            same = places[j] == places[i]
            if same and fits(j, steps[done]):
                hits.append(j)
                done += 1
            elif same and rule.retry_after_405 and ordered[j].method == rule.retry_after_405 \
                    and keys[j] == steps[done - 1].path and last.status == 405 \
                    and fits(hits[-1], steps[done - 1]):
                hits.append(j)
            elif not rule.interleaved:
                break
        if done == len(steps):
            return len(steps), [ordered[h] for h in hits]
    return None


def _most_kinds(window_seconds: int, items: list):
    """The window of at most ``window_seconds`` with the most distinct kinds, over
    ``(time, kind, item)`` triples: (kinds, the items inside it) or None. One pass with two
    pointers over the triples in time order."""
    ordered = sorted(items, key=lambda t: t[0])       # stable: log order within a second
    held: Counter = Counter()
    best = None
    start = 0
    for end, (ts, kind, _) in enumerate(ordered):
        held[kind] += 1
        while (ts - ordered[start][0]).total_seconds() > window_seconds:
            gone = ordered[start][1]
            held[gone] -= 1
            if not held[gone]:
                del held[gone]
            start += 1
        if best is None or len(held) > best[0]:
            best = (len(held), [t[2] for t in ordered[start:end + 1]])
    return best


def request_tokens(r) -> list[str]:
    """The texts of one HTTP request ``secret_files`` compares: its path as logged and
    after one percent-decode, and each query value after one percent-decode."""
    path = r.path[:SECRET_TOKEN_MAX]
    out = [path]
    decoded = unquote(path)
    if decoded != path:
        out.append(decoded)
    for pair in r.query[:SECRET_TOKEN_MAX].split("&")[:32]:
        value = pair.partition("=")[2]
        if value:
            out.append(unquote_plus(value))
    return out


def _secret_files(rule: SecretFiles, reqs: list):
    """The HTTP form: the kinds named by the request paths and query values inside a window,
    when they reach ``http_min_kinds``. A request counts each kind its texts name once."""
    items = []
    for r in reqs:
        for kind in sorted({k for k in map(rule.kind_of, request_tokens(r)) if k}):
            items.append((r.ts, kind, r))
    best = _most_kinds(rule.window_seconds, items)
    return best if best and best[0] >= rule.http_min_kinds else None



def _is_answered(r) -> bool:
    return r.status is not None and 200 <= r.status < 400


def _paired_loads(rule: PairedLoads, reqs: list):
    """Distinct URLs (host name, port, path and query) each fetched by two GETs within
    ``within_ms`` of each other, both answered 2xx or 3xx, inside a window: when they reach
    ``min_urls``. A pair is placed at its second request."""
    last: dict = {}
    pairs = []
    for r in sorted(reqs, key=lambda r: r.ts):        # stable: log order within a second
        if r.method != "GET":
            continue
        url = (_host_name(r.host), r.dst_port, r.path, r.query)
        prev = last.get(url)
        if prev is not None and _is_answered(prev) and _is_answered(r) \
                and (r.ts - prev.ts).total_seconds() * 1000 <= rule.within_ms:
            pairs.append((r.ts, url, (prev, r)))
        last[url] = r
    best = _most_kinds(rule.window_seconds, pairs)
    if not best or best[0] < rule.min_urls:
        return None
    return best[0], [x for pair in best[1] for x in pair]


# ---- file rules (each returns (count, names) or None) ---------------------------------------

_DIGITS = re.compile(r"[0-9]+")
ONE_CHAR_NAME_MAX = 64        # names compared position by position for one changed character


def _base_name(name: str) -> str:
    """The last part of a path or key: what a file rule compares and shows."""
    return name.rpartition("/")[2]


def _extension(base: str) -> str:
    head, dot, ext = base.rpartition(".")
    return ext.lower() if dot and head else ""


def _writes(rule: IncrementingNames, files: list) -> list[tuple]:
    """(time, compared name, shown name) of every write of a file name the rule's
    ``extensions`` lets count, in time order; a name written again keeps each time, so a
    later burst is seen. Names longer than ``FILE_NAME_MAX``, empty or holding a character
    that is not printable are left out."""
    scripts = set(rule.script_extensions)
    out: list[tuple] = []
    for f in sorted((f for f in files if f.op == "write"), key=lambda f: f.ts):
        shown = _base_name(f.name)
        if not shown or len(shown) > FILE_NAME_MAX or not shown.isprintable():
            continue
        key = shown.lower()
        script = _extension(key) in scripts
        if rule.extensions == "script" and not script or rule.extensions == "other" and script:
            continue
        out.append((f.ts, key, shown))
    return out


def _distinct(held: list[tuple]) -> list[tuple]:
    """One member per compared name (its earliest in ``held``), in time order."""
    seen: dict[str, tuple] = {}
    for m in held:
        seen.setdefault(m[1], m)
    return list(seen.values())


def _near_key(key: str) -> Optional[tuple]:
    """For a short name around one number (at most three ASCII letters, one run of 2 to 8
    digits, then an extension): its group (extension, digit count) and the number."""
    stem, dot, ext = key.rpartition(".")
    if not dot or not stem:
        return None
    runs = _DIGITS.findall(stem)
    letters = _DIGITS.sub("", stem)
    if len(runs) != 1 or not 2 <= len(runs[0]) <= 8 or len(letters) > 3 \
            or not (letters.isascii() and (letters.isalpha() or not letters)):
        return None
    return ("near", ext, len(runs[0])), int(runs[0])


def _groups(writes: list[tuple], near: bool) -> dict:
    """Groups of names that differ only in their digit values (one shape with each run of
    digits as ``#``), in one letter or digit at one position (equal length), or, with
    ``near``, short names around one number of the same length and extension."""
    groups: dict = defaultdict(list)
    for w in writes:
        key = w[1]
        if any(c.isdigit() for c in key):
            groups[("digits", _DIGITS.sub("#", key))].append(w)
            found = _near_key(key) if near else None
            if found is not None:
                groups[found[0]].append((*w, found[1]))
        if len(key) <= ONE_CHAR_NAME_MAX:
            for i, c in enumerate(key):
                if c.isascii() and c.isalnum():
                    groups[("char", i, key[:i], key[i + 1:])].append(w)
    return groups


def _incrementing_names(rule: IncrementingNames, files: list):
    """The group with the most distinct names written inside one window of
    ``window_seconds``, when it reaches ``min_files``. Every write counts toward its window
    (at most the campaign's 300 file operations); a name written twice in one window is one
    file."""
    best = None
    for group, members in _groups(_writes(rule, files), rule.near_spread > 0).items():
        if len({m[1] for m in members}) < rule.min_files:
            continue
        start = 0
        for end in range(len(members)):
            while (members[end][0] - members[start][0]).total_seconds() > rule.window_seconds:
                start += 1
            held = _distinct(members[start:end + 1])
            if group[0] == "near":
                held = _within_spread(held, rule.near_spread)
            if len(held) >= rule.min_files and (best is None or len(held) > best[0]):
                best = (len(held), [m[2] for m in sorted(held, key=lambda m: m[0])])
    return best


def _within_spread(held: list[tuple], spread: int) -> list[tuple]:
    """The most members whose numbers lie within ``spread`` of each other."""
    ordered = sorted(held, key=lambda m: m[3])
    top: list[tuple] = []
    low = 0
    for high in range(len(ordered)):
        while ordered[high][3] - ordered[low][3] > spread:
            low += 1
        if high - low + 1 > len(top):
            top = ordered[low:high + 1]
    return top


def _write_then_delete(rule: WriteThenDelete, files: list):
    """Deletes of a name the source wrote at most ``within_seconds`` earlier (each write
    pairs with one delete), counting writes of at most ``max_bytes`` when it is set; a
    write whose size the trap did not log does not count then. A write and a delete pair on
    the same full path (FTP, an HTTP PUT) or bucket and key (S3); an HTTP DELETE also pairs
    with a ``multipart/form-data`` upload whose file name is its path's last segment."""
    open_writes: dict[tuple, list] = defaultdict(list)
    pairs: list[str] = []
    for f in sorted(files, key=lambda f: f.ts):          # stable: log order within a ms
        if f.op == "write":
            if not rule.max_bytes or (f.size is not None and f.size <= rule.max_bytes):
                open_writes[("form" if f.form else "path", f.name)].append(f.ts)
            continue
        if f.op != "delete":
            continue
        keys = [("path", f.name)]
        if f.service == "http":
            keys.append(("form", _base_name(f.name)))
        best = None
        for key in keys:
            waiting = open_writes.get(key)
            while waiting and (f.ts - waiting[0]).total_seconds() > rule.within_seconds:
                waiting.pop(0)
            if waiting and (best is None or waiting[-1] > open_writes[best][-1]):
                best = key
        if best is not None:
            open_writes[best].pop()
            pairs.append(f.name)
    if len(pairs) < rule.min_pairs:
        return None
    shown = []
    for name in pairs:
        base = _base_name(name)[:FILE_NAME_MAX]
        if base and base.isprintable() and base not in shown:
            shown.append(base)
    return len(pairs), shown


_FILE_EVAL = {"incrementing_names": _incrementing_names,
              "write_then_delete": _write_then_delete}


_EVAL = {"discovery_then_use": _discovery_then_use, "adaptive_retries": _adaptive_retries,
         "object_enumeration": _object_enumeration, "recovery_probing": _recovery_probing,
         "marker_reuse": _marker_reuse, "single_probe": _single_probe,
         "path_set": _path_set, "ordered_sequence": _ordered_sequence,
         "secret_files": _secret_files, "paired_loads": _paired_loads}


def _seq_span(hits: list) -> tuple[Optional[int], Optional[int]]:
    seqs = [r.seq for r in hits if r.seq is not None]
    return (min(seqs), max(seqs)) if seqs else (None, None)


class RuleSet:
    """The loaded rules (in file order), the errors of files or rules left out, and the
    rules that are inactive until their data file is in place (``inactive``: id, kind,
    file, reason and how to get the file)."""

    def __init__(self, rules: Iterable = (), errors: Iterable[str] = (),
                 inactive: Iterable[dict] = ()):
        self.rules = list(rules)
        self.errors = list(errors)
        self.inactive = list(inactive)

    def narrative(self, matches: Iterable[BehaviourMatch]) -> list[BehaviourMatch]:
        """The matches whose rule kind asks the model for a narrative (``NARRATIVE_KINDS``)."""
        kinds = {rule.id: rule.kind for rule in self.rules}
        return [m for m in matches if kinds.get(m.id) in NARRATIVE_KINDS]

    def evaluate(self, requests: Iterable) -> list[BehaviourMatch]:
        reqs = list(requests)
        if not reqs:
            return []
        out = []
        for rule in self.rules:
            if not rule.enabled or rule.kind not in _EVAL:
                continue
            found = _EVAL[rule.kind](rule, reqs)
            if found is None:
                continue
            count, hits = found
            first, last = _seq_span(hits)
            out.append(BehaviourMatch(id=rule.id, kind=rule.kind, label=rule.label,
                                      confidence=rule.confidence, count=max(1, count),
                                      first_seq=first, last_seq=last))
        return out


    def secret_rules(self) -> list[SecretFiles]:
        return [r for r in self.rules if r.enabled and r.kind == "secret_files"]

    def evaluate_shell(self, lines: Iterable[tuple[datetime.datetime, list[str]]],
                       span_seconds: Optional[float] = None) -> list[BehaviourMatch]:
        """The ``secret_files`` matches of one shell session: ``lines`` are the time of each
        command line and the arguments of its commands (``triage.shell_arguments``); a
        line counts each kind once. Uses ``min_kinds``. With ``span_seconds`` (lines with
        no time of their own), a rule whose window is shorter is not evaluated."""
        rules = self.secret_rules()
        if not rules:
            return []
        lines = list(lines)
        out = []
        for rule in rules:
            if span_seconds is not None and span_seconds > rule.window_seconds:
                continue
            items = []
            for ts, args in lines:
                for kind in {k for k in map(rule.kind_of, args) if k}:
                    items.append((ts, kind, None))
            best = _most_kinds(rule.window_seconds, items)
            if best and best[0] >= rule.min_kinds:
                out.append(BehaviourMatch(id=rule.id, kind=rule.kind, label=rule.label,
                                          confidence=rule.confidence, count=best[0]))
        return out

    def evaluate_files(self, files: Iterable) -> list[BehaviourMatch]:
        """The file rules' matches over a campaign's file writes and deletes
        (``Campaign.files``), with up to ``NAMES_KEPT`` of the names they counted."""
        ops = list(files)
        if not ops:
            return []
        out = []
        for rule in self.rules:
            if not rule.enabled or rule.kind not in _FILE_EVAL:
                continue
            found = _FILE_EVAL[rule.kind](rule, ops)
            if found is None:
                continue
            count, names = found
            out.append(BehaviourMatch(id=rule.id, kind=rule.kind, label=rule.label,
                                      confidence=rule.confidence, count=max(1, count),
                                      names=[n[:FILE_NAME_MAX] for n in names[:NAMES_KEPT]]))
        return out

    def kinds(self) -> dict[str, str]:
        """Each loaded or inactive rule's kind by id (for records whose matches carry no
        kind)."""
        return {**{r["id"]: r["kind"] for r in self.inactive},
                **{r.id: r.kind for r in self.rules}}

    def chain_rules(self) -> list[ServiceChain]:
        return [r for r in self.rules if r.enabled and r.kind == "service_chain"]

    def evaluate_chain(self, ledger: Optional[Ledger], src_ip: str,
                       first: Optional[datetime.datetime],
                       last: Optional[datetime.datetime]) -> list[BehaviourMatch]:
        """The ``service_chain`` matches of a record of ``src_ip`` spanning [first, last]."""
        if ledger is None or first is None or last is None:
            return []
        out = []
        for rule in self.chain_rules():
            met = ledger.best_window(src_ip, first, last, rule.window_seconds,
                                     rule.thresholds(), rule.min_stages)
            if met is None:
                continue
            stages = [ChainStage(**{**s, "count": min(s["count"], STAGE_COUNT_MAX)})
                      for s in met]
            out.append(BehaviourMatch(id=rule.id, kind=rule.kind, label=rule.label,
                                      confidence=rule.confidence, count=len(stages),
                                      stages=stages))
        return out

    def mix_rules(self) -> list[ClientMix]:
        return [r for r in self.rules if r.enabled and r.kind == "client_mix"]

    def evaluate_mix(self, ledger: Optional[Ledger], src_ip: str,
                     first: Optional[datetime.datetime],
                     last: Optional[datetime.datetime]) -> list[BehaviourMatch]:
        """The ``client_mix`` matches of a record of ``src_ip`` spanning [first, last], over
        the ledger's client evidence and its family index (none without one)."""
        if ledger is None or ledger.families is None or first is None or last is None:
            return []
        out = []
        for rule in self.mix_rules():
            met = ledger.best_families(src_ip, first, last, rule.window_seconds,
                                       ledger.families.allowed(rule.classes),
                                       rule.min_families)
            if met is None:
                continue
            families = [ClientFamily(name=f["name"][:40], services=f["services"])
                        for f in met[:FAMILIES_KEPT]]
            out.append(BehaviourMatch(id=rule.id, kind=rule.kind, label=rule.label,
                                      confidence=rule.confidence, count=len(met),
                                      families=families))
        return out


    def interval_rules(self) -> list[RegularInterval]:
        return [r for r in self.rules if r.enabled and r.kind == "regular_interval"]

    def evaluate_interval(self, campaign) -> list[BehaviourMatch]:
        """The ``regular_interval`` matches of a campaign (``agents.sessions.Campaign``):
        its attempt count and distinct user names, the time from its first to its last
        attempt, and the gaps between its kept attempt times."""
        rules = self.interval_rules()
        times = getattr(campaign, "auth_times", None)
        if not rules or times is None or len(times) < 2:
            return []
        attempts, users = campaign.attempts, len(campaign.usernames)
        span_ms = times.last - times.first
        kept = times.kept()
        out = []
        for rule in rules:
            if attempts < rule.min_attempts or users < rule.min_users \
                    or span_ms < rule.min_minutes * 60_000:
                continue
            got = measure(kept, rule.tolerance_seconds * 1000, rule.tolerance_ratio)
            if got is None or got["median_ms"] > rule.max_median_gap_seconds * 1000 \
                    or min(got["gap_share"], got["time_share"]) < rule.min_regular_share:
                continue
            stats = IntervalStats(
                service=campaign.protocol, attempts=min(attempts, 10_000_000),
                users=min(users, USERS_MAX), span_seconds=min(span_ms // 1000, 30 * 86_400),
                median_gap_ms=min(int(round(got["median_ms"])), 3_600_000),
                tolerance_ms=min(int(round(got["tolerance_ms"])), 3_600_000),
                regular_percent=int(got["gap_share"] * 100))
            out.append(BehaviourMatch(id=rule.id, kind=rule.kind, label=rule.label,
                                      confidence=rule.confidence, count=stats.attempts,
                                      interval=stats))
        return out


class PathsFileError(ValueError):
    """A rule's paths file is not usable. ``state`` is ``missing``, ``mismatched`` or
    ``invalid``; the message says why in plain words and never quotes the file."""

    def __init__(self, state: str, reason: str):
        super().__init__(reason)
        self.state = state
        self.reason = reason


def paths_file_target(data_dir: Path, name: str) -> Path:
    """Where ``name`` sits inside ``data_dir``. Refuses a name that leaves the folder,
    directly or through a symbolic link."""
    _paths_file_name(name)
    try:
        root = Path(data_dir).resolve()
        target = (root / name).resolve()
    except (OSError, RuntimeError) as exc:
        raise PathsFileError("invalid", f"the data folder cannot be read ({type(exc).__name__})") \
            from None
    if not target.is_relative_to(root) or target == root:
        raise PathsFileError("invalid", "its name leads outside the data folder")
    return target


def read_pinned_bytes(data_dir: Path, name: str, sha256: str) -> bytes:
    """The bytes of a pinned paths file, at most ``MAX_PATHS_FILE_BYTES``, checked against
    ``sha256``."""
    target = paths_file_target(data_dir, name)
    try:
        if not target.exists():
            raise PathsFileError("missing", "the file is missing")
        if not target.is_file():
            raise PathsFileError("invalid", "it is not a regular file")
        with open(target, "rb") as f:
            raw = f.read(MAX_PATHS_FILE_BYTES + 1)
    except PathsFileError:
        raise
    except OSError as exc:
        raise PathsFileError("invalid", f"it cannot be read ({type(exc).__name__})") from None
    if len(raw) > MAX_PATHS_FILE_BYTES:
        raise PathsFileError("invalid", f"it is larger than {MAX_PATHS_FILE_BYTES} bytes")
    if hashlib.sha256(raw).hexdigest() != sha256:
        raise PathsFileError("mismatched", "its SHA-256 differs from paths_sha256")
    return raw


def parse_paths(raw: bytes) -> list[str]:
    """The paths of a paths file. The format: printable ASCII lines ending in LF (the last
    line end is optional); a line starting with ``#`` is a comment; every other line is one
    path starting with ``/``, as ``paths`` takes it; no blank lines, no carriage returns.
    At most ``MAX_PATHS_FILE_LINES`` lines and ``MAX_SET_PATHS`` paths, none twice."""
    if len(raw) > MAX_PATHS_FILE_BYTES:
        raise PathsFileError("invalid", f"it is larger than {MAX_PATHS_FILE_BYTES} bytes")
    if raw.count(b"\n") + 1 > MAX_PATHS_FILE_LINES + (raw.endswith(b"\n")):
        raise PathsFileError("invalid", f"it has more than {MAX_PATHS_FILE_LINES} lines")
    if any(b < 0x20 and b != 0x0A or b > 0x7E for b in raw):
        raise PathsFileError("invalid", "it holds a byte that is not printable ASCII")
    lines = raw.decode("ascii").split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    paths: list[str] = []
    for number, line in enumerate(lines, 1):
        if line.startswith("#"):
            continue
        try:
            paths.append(_rule_path(line))
        except ValueError:
            raise PathsFileError("invalid", f"line {number} is not a path starting with /") \
                from None
    if not paths:
        raise PathsFileError("invalid", "it holds no paths")
    if len(paths) > MAX_SET_PATHS:
        raise PathsFileError("invalid", f"it has more than {MAX_SET_PATHS} paths")
    if len(set(paths)) != len(paths):
        raise PathsFileError("invalid", "a path is listed twice")
    return paths


def path_digest(path: str) -> str:
    """The SHA-256 of one path as ``distinctive_sha256`` names it: the path's ASCII text,
    with no line end."""
    return hashlib.sha256(path.encode("ascii")).hexdigest()


def read_paths_file(rule: PathSet, data_dir: Path) -> PathSet:
    """``rule`` with ``paths`` and ``distinctive`` filled from its file in ``data_dir``.
    Raises ``PathsFileError`` when the file is missing, over a cap, malformed, differs from
    ``paths_sha256``, or a distinctive digest names none of its paths."""
    paths = parse_paths(read_pinned_bytes(data_dir, rule.paths_file, rule.paths_sha256))
    by_digest = {path_digest(p): p for p in paths}
    unresolved = [d for d in rule.distinctive_sha256 if d not in by_digest]
    if unresolved:
        raise PathsFileError("invalid", f"{len(unresolved)} distinctive_sha256 entr"
                                        f"{'y matches' if len(unresolved) == 1 else 'ies match'}"
                                        " no path in it")
    distinctive = [by_digest[d] for d in rule.distinctive_sha256]
    try:
        _check_counts(paths, distinctive, rule.min_paths, rule.min_distinctive)
    except ValueError as exc:
        raise PathsFileError("invalid", str(exc)) from None
    return rule.model_copy(update={"paths": paths, "distinctive": distinctive})


_LOGGED_INACTIVE: set[tuple[str, str, str]] = set()


def _inactive(rule: PathSet, data_dir: Path, exc: PathsFileError) -> dict:
    where = (Path(data_dir) / rule.paths_file).as_posix()
    entry = {"id": rule.id, "kind": rule.kind, "file": where, "state": exc.state,
             "reason": exc.reason, "fix": f"run {FETCH_COMMAND}",
             "enabled": bool(rule.enabled)}
    key = (rule.id, where, exc.reason)
    if key not in _LOGGED_INACTIVE and len(_LOGGED_INACTIVE) < 4 * MAX_RULES:
        _LOGGED_INACTIVE.add(key)
        log.warning("behaviour rule %s is inactive: %s: %s; run %s to get it", rule.id, where,
                    exc.reason, FETCH_COMMAND)
    return entry


def load_file(path: Path) -> list:
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError("file too large")
    with open(path, "rb") as f:
        raw = tomllib.load(f)
    return RuleFile.model_validate(raw).rules


def load_rules(directory: Optional[Path] = None, data_dir: Optional[Path] = None) -> RuleSet:
    """Every valid ``*.toml`` file under ``directory`` (sorted by name). A file that does
    not load is left out whole and named in ``errors``; a repeated id keeps the first. A
    ``path_set`` rule with ``paths_file`` reads it from ``data_dir`` (default
    ``detections/data``); when that file is not usable the rule is listed in ``inactive``,
    logged once per process, and every other rule loads."""
    rules: list = []
    errors: list[str] = []
    inactive: list[dict] = []
    seen: set[str] = set()
    root = Path(directory or DEFAULT_DIR)
    data = Path(data_dir or DEFAULT_DATA_DIR)
    paths = sorted(root.glob("*.toml")) if root.is_dir() else [root] if root.is_file() else []
    for path in paths:
        try:
            loaded = load_file(path)
        except (OSError, ValueError, tomllib.TOMLDecodeError, ValidationError,
                RecursionError) as exc:
            errors.append(f"{path.name}: {str(exc)[:300]}")
            continue
        for rule in loaded:
            if rule.id in seen:
                errors.append(f"{path.name}: repeated id {rule.id}")
                continue
            if len(rules) + len(inactive) >= MAX_RULES:
                errors.append(f"{path.name}: more than {MAX_RULES} rules")
                break
            seen.add(rule.id)
            if rule.kind == "path_set" and rule.paths_file:
                try:
                    rule = read_paths_file(rule, data)
                except PathsFileError as exc:
                    inactive.append(_inactive(rule, data, exc))
                    continue
            rules.append(rule)
    return RuleSet(rules, errors, inactive)


def _repo_path(raw: str, repo_root: Path, default: Path) -> Path:
    raw = raw.strip()
    return (Path(raw) if Path(raw).is_absolute() else repo_root / raw) if raw else default


def paths_from_config(cp, repo_root: Path = REPO_ROOT) -> tuple[Path, Path]:
    """The rule folder or file (``[behaviours] path``) and the data folder (``[behaviours]
    data_path``), each relative to the repository; empty means the shipped folder."""
    section = cp["behaviours"] if "behaviours" in cp else {}
    return (_repo_path(str(section.get("path", "")), repo_root, DEFAULT_DIR),
            _repo_path(str(section.get("data_path", "")), repo_root, DEFAULT_DATA_DIR))


def from_config(cp, repo_root: Path = REPO_ROOT) -> Optional[RuleSet]:
    """The ``[behaviours]`` rules: None when ``enabled`` is off. ``path`` is a directory of
    TOML files or one file and ``data_path`` the folder of rule data files, each relative
    to the repository; empty means the shipped folders."""
    section = cp["behaviours"] if "behaviours" in cp else {}
    if str(section.get("enabled", "true")).strip().lower() not in ("1", "true", "yes", "on"):
        return None
    path, data = paths_from_config(cp, repo_root)
    found = load_rules(path, data)
    for err in found.errors:
        log.error("behaviour file refused: %s", err)
    return found
