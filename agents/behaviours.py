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
- ``path_set``: inside some ``window_seconds``, at least ``min_paths`` distinct paths of
  the rule's ``paths``, at least ``min_distinctive`` of them from its ``distinctive``
  subset. Paths match exactly and case-sensitively; one trailing slash is ignored on both
  sides (``/api/v1/edges/`` is ``/api/v1/edges``), and the query is never part of a path.
- ``ordered_sequence``: the rule's ``steps`` (each a path and the methods that count for it)
  requested in order on one host name and port, from the first step to the last inside
  ``window_seconds``. With ``interleaved``, other requests may sit between steps. With
  ``retry_after_405`` set to a method, a request of that method for a step's path right
  after the step's request was answered 405 belongs to that step. Paths compare as in
  ``path_set``.

Every count is a single pass over at most ``MAX_REQUESTS_KEPT`` requests. A match is
reported on the record (``behaviours``) and nowhere else: it never changes the record's
judgement, high-signal counts, blocklist reasons or exports. A match of a kind in
``NARRATIVE_KINDS`` also asks the model for a narrative; the other kinds do not.
"""

from __future__ import annotations

import datetime
import logging
import re
import tomllib
from collections import Counter, defaultdict
from pathlib import Path
from typing import Annotated, Iterable, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, \
    model_validator

from agents import REPO_ROOT
from agents.chain import ITEMS_PER_SLOT, SERVICES, Ledger
from agents.indicators import ID_PATTERN, Confidence, IndicatorClass

log = logging.getLogger("agents.behaviours")

DEFAULT_DIR = REPO_ROOT / "detections" / "behaviours"
MAX_RULES = 100
MAX_FILE_BYTES = 1 << 20
LIMIT = 1_000_000
MAX_SET_PATHS = 1000          # paths in one path_set rule
MAX_DISTINCTIVE = 200         # of them in its distinctive subset
PATH_MAX = 200                # characters in one rule path
_METHOD = re.compile(r"[A-Z]{1,16}")
_RULE_PATH = re.compile(r"/[!-~]{0,%d}" % (PATH_MAX - 1))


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


class PathSet(_Rule):
    kind: Literal["path_set"]
    paths: list[str] = Field(min_length=1, max_length=MAX_SET_PATHS)
    distinctive: list[str] = Field(default_factory=list, max_length=MAX_DISTINCTIVE)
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

    @model_validator(mode="after")
    def _counts(self):
        if not set(self.distinctive) <= set(self.paths):
            raise ValueError("every distinctive path must also be in paths")
        if self.min_paths > len(self.paths):
            raise ValueError("min_paths is larger than paths")
        if self.min_distinctive > len(self.distinctive):
            raise ValueError("min_distinctive is larger than distinctive")
        if self.min_distinctive > self.min_paths:
            raise ValueError("min_distinctive is larger than min_paths")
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


Rule = Annotated[Union[DiscoveryThenUse, AdaptiveRetries, ObjectEnumeration, RecoveryProbing,
                       MarkerReuse, SingleProbe, ServiceChain, ClientMix, PathSet,
                       OrderedSequence],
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

RuleKind = Literal["discovery_then_use", "adaptive_retries", "object_enumeration",
                   "recovery_probing", "marker_reuse", "single_probe", "service_chain",
                   "client_mix", "path_set", "ordered_sequence"]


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


_EVAL = {"discovery_then_use": _discovery_then_use, "adaptive_retries": _adaptive_retries,
         "object_enumeration": _object_enumeration, "recovery_probing": _recovery_probing,
         "marker_reuse": _marker_reuse, "single_probe": _single_probe,
         "path_set": _path_set, "ordered_sequence": _ordered_sequence}


def _seq_span(hits: list) -> tuple[Optional[int], Optional[int]]:
    seqs = [r.seq for r in hits if r.seq is not None]
    return (min(seqs), max(seqs)) if seqs else (None, None)


class RuleSet:
    """The loaded rules (in file order) and the errors of files or rules left out."""

    def __init__(self, rules: Iterable = (), errors: Iterable[str] = ()):
        self.rules = list(rules)
        self.errors = list(errors)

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


    def kinds(self) -> dict[str, str]:
        """Each loaded rule's kind by id (for records whose matches carry no kind)."""
        return {r.id: r.kind for r in self.rules}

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


def load_file(path: Path) -> list:
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError("file too large")
    with open(path, "rb") as f:
        raw = tomllib.load(f)
    return RuleFile.model_validate(raw).rules


def load_rules(directory: Optional[Path] = None) -> RuleSet:
    """Every valid ``*.toml`` file under ``directory`` (sorted by name). A file that does
    not load is left out whole and named in ``errors``; a repeated id keeps the first."""
    rules: list = []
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
        for rule in loaded:
            if rule.id in seen:
                errors.append(f"{path.name}: repeated id {rule.id}")
                continue
            if len(rules) >= MAX_RULES:
                errors.append(f"{path.name}: more than {MAX_RULES} rules")
                break
            seen.add(rule.id)
            rules.append(rule)
    return RuleSet(rules, errors)


def from_config(cp, repo_root: Path = REPO_ROOT) -> Optional[RuleSet]:
    """The ``[behaviours]`` rules: None when ``enabled`` is off. ``path`` is a directory of
    TOML files or one file, relative to the repository; empty means the shipped files."""
    section = cp["behaviours"] if "behaviours" in cp else {}
    if str(section.get("enabled", "true")).strip().lower() not in ("1", "true", "yes", "on"):
        return None
    raw = str(section.get("path", "")).strip()
    path = (Path(raw) if Path(raw).is_absolute() else repo_root / raw) if raw else DEFAULT_DIR
    found = load_rules(path)
    for err in found.errors:
        log.error("behaviour file refused: %s", err)
    return found
