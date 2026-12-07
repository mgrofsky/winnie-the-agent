"""Response playbooks: strict schema, fixed vocabulary, deterministic matching.

A playbook (``playbooks/*.toml``) says *when* (conditions from a fixed vocabulary; no
expressions, no eval) and *what* (ordered steps, each an action from a fixed set with typed
parameters). Each action's tier is fixed here in code and cannot be set by a playbook:

- ``local``: changes only this honeypot's behaviour (per-source state). Runs automatically.
- ``notify``: sends information to a destination the operator configured. Runs automatically
  only when that connector is enabled; connectors are off by default.
- ``enforce``: changes something outside the honeypot. Never automatic: queued for
  ``python -m agents approve <id>``.

Matching reads only validated, enum- or number-typed fields of a ``TriageRecord`` plus a
few facts computed by code (``derive_facts``). Attacker strings are never compared against
anything a playbook supplies, so they cannot change which actions run.

Rule match triggers (``rule_ids``, ``rule_sources``, ``rule_level_at_least``,
``rule_techniques``, ``rule_kinds``) read the record's ``rule_matches``: one complete match
must meet every rule condition given. List-feed matches (``feed_matches``) are never read
here. A rule trigger selects a playbook; it never changes an action's tier, so an enforce
step still waits in the approval queue. ``scope_and_rules_met`` decides the protocol and
rule part of a playbook from rule matches alone; ``loop_decidable`` says whether that is
all a block of conditions sets.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Annotated, Literal, Optional, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    ValidationError,
    field_validator,
    model_validator,
)

from agents import REPO_ROOT
from agents.indicators import CONFIDENCE_RANK, ID_PATTERN, Confidence
from agents.sigmamatch import (
    RULE_ID_RE,
    SOURCE_ID_RE,
    STIX_RULE_ID_RE,
    SURICATA_RULE_ID_RE,
    TECHNIQUE_RE,
)
from agents.source_state import MAX_TARPIT_MS, TAG_RE
from agents.triage import (
    JUDGEMENT_RANK,
    Intent,
    IocType,
    Judgement,
    Stage,
    TriageRecord,
)

PLAYBOOKS_DIR = REPO_ROOT / "playbooks"
PLAYBOOK_NAME_RE = r"[a-z][a-z0-9_]{1,40}"

RuleLevel = Literal["informational", "low", "medium", "high", "critical"]
# A match with no level ranks below every level a trigger can ask for.
RULE_LEVEL_RANK = {"": -1, "informational": 0, "low": 1, "medium": 2, "high": 3,
                   "critical": 4}
RULE_CONDITIONS = frozenset({"rule_ids", "rule_sources", "rule_level_at_least",
                             "rule_techniques", "rule_kinds"})

ActionTier = Literal["local", "notify", "enforce"]

# The tier of every action, fixed in code. A playbook cannot change it.
ACTION_TIERS: dict[str, ActionTier] = {
    "tarpit": "local",
    "deepen": "local",
    "shallow": "local",
    "plant_token": "local",
    "tag_source": "local",
    "capture_more": "local",
    "notify": "notify",
    "enrich": "notify",
    "export_blocklist": "enforce",
    "publish_detection": "enforce",
    "open_ticket": "enforce",
    "block_webhook": "enforce",
}

SIGNALS = ("redis_takeover", "sql_exec_attempt", "sql_cred_dump", "smtp_relay_attempt",
           "sip_dialed_number", "quarantine_quota", "http_proxy_attempt", "ftp_upload",
           "s3_upload", "s3_bulk_download", "s3_planted_key",
           # Deterministic SSH session signals (agents.triage.session_signals); hardware_recon
           # is also set on telnet campaigns.
           "download_execute", "persistence", "credential_file_read", "hardware_recon",
           # LLM trap (listeners/llm.py).
           "llm_host_file_read", "llm_pull_internal", "llm_pull_bare_ip", "llm_model_overwrite",
           "llm_jailbreak_persona", "llm_system_prompt_extraction", "llm_model_verification",
           # MCP trap (listeners/mcp.py).
           "mcp_tool_call", "mcp_command_exec", "mcp_secret_read")
# Dialing prefixes treated as international or premium-rate (toll fraud targets).
PREMIUM_PREFIXES = ("1900", "1976", "0900", "0906", "0909", "09", "+1900", "+44909", "+44906")
DOMESTIC_PLUS = ("+1",)
# Words that mark patient or financial data in fake data paths, tables and API routes.
SENSITIVE_WORDS = ("patient", "patients", "observation", "observations", "encounter",
                   "encounters", "mrn", "fhir", "account", "accounts", "card", "cards",
                   "transfer", "transfers", "statement", "statements", "balance", "balances",
                   "iban", "ledger", "payment", "payments")


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Conditions(Strict):
    """All given conditions must hold (AND). Lists mean any-of."""

    kinds: list[Literal["session", "campaign"]] = Field(default_factory=list)
    protocols: list[Literal["ssh", "sip", "ftp", "telnet", "postgres", "mysql", "mssql",
                            "redis", "smtp", "http", "mllp", "s3", "llm", "mcp"]] = \
        Field(default_factory=list)
    judgement_at_least: Optional[Judgement] = None
    stages: list[Stage] = Field(default_factory=list)
    intents: list[Intent] = Field(default_factory=list)
    signals: list[Literal[SIGNALS]] = Field(default_factory=list)  # type: ignore[valid-type]
    honeytoken: Optional[bool] = None
    min_attempts: Optional[int] = Field(default=None, ge=0)
    max_attempts: Optional[int] = Field(default=None, ge=0)
    min_connections: Optional[int] = Field(default=None, ge=0)
    source_verified: Optional[bool] = None
    dialed_international_or_premium: Optional[bool] = None
    sensitive_data_access: Optional[bool] = None
    malware_indicators: Optional[bool] = None
    nothing_novel: Optional[bool] = None
    scenarios: list[str] = Field(default_factory=list, max_length=10)
    # Behaviour rule ids (detections/behaviours) and an indicator confidence floor. They
    # compare code- and operator-set ids and levels only, never attacker text.
    behaviours_any: list[str] = Field(default_factory=list, max_length=20)
    indicator_confidence_at_least: Optional[Confidence] = None
    # Rule match triggers (``TriageRecord.rule_matches``, from the operator's rule sources).
    # One match must meet every rule condition given; a match whose matching did not finish
    # (kind ``incomplete``) meets none. They compare ids, levels and kinds the matcher
    # validated, never rule text or attacker text.
    rule_ids: list[str] = Field(default_factory=list, max_length=50)
    rule_sources: list[str] = Field(default_factory=list, max_length=20)
    rule_level_at_least: Optional[RuleLevel] = None
    rule_techniques: list[str] = Field(default_factory=list, max_length=20)
    rule_kinds: list[Literal["event", "correlation"]] = Field(default_factory=list,
                                                              max_length=2)

    @field_validator("rule_ids")
    @classmethod
    def _rule_ids(cls, v: list[str]) -> list[str]:
        for r in v:
            if not (RULE_ID_RE.fullmatch(r) or STIX_RULE_ID_RE.fullmatch(r)
                    or SURICATA_RULE_ID_RE.fullmatch(r)):
                raise ValueError(f"bad rule id {r[:60]!r}: a rule id is a lower-case UUID "
                                 "(Sigma), a STIX indicator id (indicator--<uuid>) or "
                                 "<gid>:<sid> (Suricata)")
        return v

    @field_validator("rule_sources")
    @classmethod
    def _rule_sources(cls, v: list[str]) -> list[str]:
        for s in v:
            if not SOURCE_ID_RE.fullmatch(s):
                raise ValueError(f"bad rule source id {s[:60]!r}")
        return v

    @field_validator("rule_techniques")
    @classmethod
    def _rule_techniques(cls, v: list[str]) -> list[str]:
        for t in v:
            if not TECHNIQUE_RE.fullmatch(t):
                raise ValueError(f"bad ATT&CK technique id {t[:60]!r}: write T1059 or "
                                 "T1059.004")
        return v

    def rule_trigger(self) -> set[str]:
        """The rule match conditions this block sets."""
        return self.given() & RULE_CONDITIONS

    @field_validator("behaviours_any")
    @classmethod
    def _behaviours(cls, v: list[str]) -> list[str]:
        for b in v:
            if not re.fullmatch(ID_PATTERN, b):
                raise ValueError(f"bad behaviour rule id {b!r}")
        return v

    def given(self) -> set[str]:
        """Names of the conditions this block sets."""
        return {name for name in type(self).model_fields
                if getattr(self, name) not in (None, [])}

    @field_validator("scenarios")
    @classmethod
    def _scen(cls, v: list[str]) -> list[str]:
        for s in v:
            if not re.fullmatch(r"[a-z][a-z0-9_]{1,40}", s):
                raise ValueError(f"bad scenario name {s!r}")
        return v


# ---- actions (typed parameters per action) -----------------------------------------------

class _Action(Strict):
    # Optional per-step guard from the same vocabulary (e.g. a higher attempt threshold).
    only_if: Optional[Conditions] = None


class TarpitAction(_Action):
    action: Literal["tarpit"]
    delay_ms: int = Field(default=1500, ge=1, le=MAX_TARPIT_MS)
    hours: int = Field(default=24, ge=1, le=720)


class DeepenAction(_Action):
    action: Literal["deepen"]
    hours: int = Field(default=24, ge=1, le=720)


class ShallowAction(_Action):
    action: Literal["shallow"]
    hours: int = Field(default=24, ge=1, le=720)


class PlantTokenAction(_Action):
    action: Literal["plant_token"]
    hours: int = Field(default=168, ge=1, le=720)


class TagAction(_Action):
    action: Literal["tag_source"]
    tag: str
    hours: int = Field(default=168, ge=1, le=720)

    @field_validator("tag")
    @classmethod
    def _tag(cls, v: str) -> str:
        if not re.fullmatch(TAG_RE, v):
            raise ValueError("bad tag")
        return v


class CaptureMoreAction(_Action):
    action: Literal["capture_more"]
    hours: int = Field(default=72, ge=1, le=720)


class NotifyAction(_Action):
    action: Literal["notify"]
    connectors: list[Literal["webhook", "siem_http", "email"]] = Field(min_length=1, max_length=3)
    include: list[Literal["dialed_numbers", "hashes", "urls", "credentials", "tags"]] = \
        Field(default_factory=list, max_length=5)


class EnrichAction(_Action):
    action: Literal["enrich"]


class ExportBlocklistAction(_Action):
    action: Literal["export_blocklist"]


class PublishDetectionAction(_Action):
    action: Literal["publish_detection"]


class OpenTicketAction(_Action):
    action: Literal["open_ticket"]
    priority: Literal["low", "medium", "high"] = "medium"


class BlockWebhookAction(_Action):
    action: Literal["block_webhook"]


Step = Annotated[Union[TarpitAction, DeepenAction, ShallowAction, PlantTokenAction, TagAction,
                       CaptureMoreAction, NotifyAction, EnrichAction, ExportBlocklistAction,
                       PublishDetectionAction, OpenTicketAction, BlockWebhookAction],
                 Field(discriminator="action")]


class Playbook(Strict):
    name: str
    description: str = Field(default="", max_length=500)
    enabled: bool = True
    # Priority playbooks may use the share of each notify connector's daily cap that is
    # reserved for them, so a flood of routine alerts cannot starve them.
    priority: StrictBool = False
    cooldown_minutes: int = Field(default=60, ge=0, le=10_080)   # per source
    max_runs_per_day: int = Field(default=100, ge=1, le=10_000)
    when: Conditions
    steps: list[Step] = Field(min_length=1, max_length=12)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        if not re.fullmatch(PLAYBOOK_NAME_RE, v):
            raise ValueError("bad playbook name")
        return v

    @model_validator(mode="after")
    def _enforce_needs_evidence(self) -> "Playbook":
        # An enforce step must rest on more than behaviour or indicator matches: those are
        # pattern and list matches, not proof. Scoping conditions (kinds, protocols,
        # scenarios) do not count as evidence.
        for i, step in enumerate(self.steps):
            if tier_of(step) != "enforce":
                continue
            given = self.when.given() | (step.only_if.given() if step.only_if else set())
            evidence = given - SCOPE_CONDITIONS
            if evidence and evidence <= MATCH_CONDITIONS:
                raise ValueError(
                    f"step {i + 1} ({step.action}) is an enforce action whose only "
                    f"conditions are {', '.join(sorted(evidence))}; add another condition")
        return self


def tier_of(step) -> ActionTier:
    return ACTION_TIERS[step.action]


# Conditions on behaviour, indicator and rule matches, and conditions that only scope a
# playbook.
MATCH_CONDITIONS = frozenset({"behaviours_any", "indicator_confidence_at_least"}) | \
    RULE_CONDITIONS
SCOPE_CONDITIONS = frozenset({"kinds", "protocols", "scenarios"})


# ---- loading -----------------------------------------------------------------------------

class PlaybookError(ValueError):
    pass


def load_playbook(path: Path) -> Playbook:
    try:
        with open(path, "rb") as f:
            raw = tomllib.load(f)
        pb = Playbook.model_validate(raw)
    # ValueError covers TOMLDecodeError and the parser's own limits.
    except (OSError, ValueError, ValidationError, RecursionError) as exc:
        raise PlaybookError(f"{path.name}: {exc}") from exc
    if pb.name != path.stem:
        raise PlaybookError(f"{path.name}: name {pb.name!r} must match the file name")
    return pb


def load_playbooks(directory: Optional[Path] = None) -> tuple[list[Playbook], list[str]]:
    """All valid playbooks (sorted by name) and the errors for invalid ones."""
    out, errors = [], []
    for path in sorted(Path(directory or PLAYBOOKS_DIR).glob("*.toml")):
        try:
            out.append(load_playbook(path))
        except PlaybookError as exc:
            errors.append(str(exc)[:500])
    return out, errors


# ---- facts and matching ------------------------------------------------------------------

def _is_international_or_premium(number: str) -> bool:
    n = re.sub(r"[\s\-().]", "", number)
    if any(n.startswith(p) for p in PREMIUM_PREFIXES):
        return True
    if n.startswith("+") and not any(n.startswith(p) for p in DOMESTIC_PLUS):
        return True
    return n.startswith("00") or n.startswith("011")


def derive_facts(record: TriageRecord, scenario_name: Optional[str] = None) -> dict:
    """Booleans computed by code from validated record fields. Nothing here is copied from
    attacker text into anything that controls execution; strings are only tested."""
    words = re.compile(r"\b(" + "|".join(SENSITIVE_WORDS) + r")\b", re.I)
    sample = " ".join(record.command_sample)[:20_000]
    iocs = record.iocs
    return {
        "dialed_international_or_premium": any(
            _is_international_or_premium(num) for num, _ in record.credentials.dialed_numbers),
        "sensitive_data_access": bool(words.search(sample)) or any(
            i.type == IocType.FILE_PATH and words.search(i.value) for i in iocs),
        "malware_indicators": bool(record.high_signal.get("ftp_upload")
                                   or record.high_signal.get("s3_upload")) or any(
            i.type in (IocType.URL, IocType.MD5, IocType.SHA1, IocType.SHA256) for i in iocs),
        "nothing_novel": (record.kind == "campaign" and not record.high_signal
                          and not record.honeytokens and record.commands == 0),
        "scenario": scenario_name,
    }


def _get(match, name: str):
    """A field of a rule match: a ``RuleMatchInfo`` or a stored match dict."""
    return match.get(name) if isinstance(match, dict) else getattr(match, name, None)


def _technique_met(wanted: str, techniques) -> bool:
    """``T1059`` is met by T1059 and its sub-techniques (T1059.004); ``T1059.004`` only by
    itself."""
    return any(isinstance(t, str) and (t == wanted or ("." not in wanted
                                                       and t.startswith(wanted + ".")))
               for t in techniques or ())


def rule_match_meets(cond: Conditions, match) -> bool:
    """Whether one rule match meets every rule condition of ``cond``. A match of kind
    ``incomplete`` (matching did not finish) and any kind other than event or correlation
    meet nothing."""
    kind = _get(match, "kind")
    if kind not in ("event", "correlation"):
        return False
    if cond.rule_kinds and kind not in cond.rule_kinds:
        return False
    if cond.rule_ids and _get(match, "rule_id") not in cond.rule_ids:
        return False
    if cond.rule_sources and _get(match, "source_id") not in cond.rule_sources:
        return False
    if cond.rule_level_at_least is not None and \
            RULE_LEVEL_RANK.get(_get(match, "level") or "", -1) < \
            RULE_LEVEL_RANK[cond.rule_level_at_least]:
        return False
    if cond.rule_techniques and not any(_technique_met(t, _get(match, "techniques"))
                                        for t in cond.rule_techniques):
        return False
    return True


def rule_matches_meeting(cond: Conditions, rule_matches) -> list:
    """The rule matches that meet ``cond``'s rule conditions; all complete ones when it
    sets none."""
    return [m for m in rule_matches or () if rule_match_meets(cond, m)]


def scope_and_rules_met(cond: Conditions, protocol: str, rule_matches) -> bool:
    """The protocol scope and the rule trigger of ``cond``: the part of a playbook the match
    loop can decide from rule matches alone, and the same test ``matches`` applies."""
    if cond.protocols and protocol not in cond.protocols:
        return False
    return not cond.rule_trigger() or bool(rule_matches_meeting(cond, rule_matches))


# The conditions the match loop can decide without a triage record: the protocol and the
# rule trigger. A playbook or step that sets any other condition waits for the hourly run.
LOOP_CONDITIONS = RULE_CONDITIONS | {"protocols"}


def loop_decidable(cond: Optional[Conditions]) -> bool:
    return cond is None or cond.given() <= LOOP_CONDITIONS


def matches(cond: Conditions, record: TriageRecord, facts: dict) -> bool:
    c = cond
    if c.kinds and record.kind not in c.kinds:
        return False
    if not scope_and_rules_met(c, record.protocol, record.rule_matches):
        return False
    if c.judgement_at_least is not None and \
            JUDGEMENT_RANK[record.judgement] < JUDGEMENT_RANK[c.judgement_at_least]:
        return False
    if c.stages and record.stage not in c.stages:
        return False
    if c.intents and record.intent not in c.intents:
        return False
    if c.signals and not any(record.high_signal.get(s) for s in c.signals):
        return False
    if c.honeytoken is not None and bool(record.honeytokens) != c.honeytoken:
        return False
    if c.min_attempts is not None and record.auth_attempts < c.min_attempts:
        return False
    if c.max_attempts is not None and record.auth_attempts > c.max_attempts:
        return False
    if c.min_connections is not None and record.connections < c.min_connections:
        return False
    if c.source_verified is not None and (not record.unverified_source) != c.source_verified:
        return False
    for name in ("dialed_international_or_premium", "sensitive_data_access",
                 "malware_indicators", "nothing_novel"):
        wanted = getattr(c, name)
        if wanted is not None and bool(facts.get(name)) != wanted:
            return False
    if c.scenarios and facts.get("scenario") not in c.scenarios:
        return False
    if c.behaviours_any and not any(b.id in c.behaviours_any for b in record.behaviours):
        return False
    if c.indicator_confidence_at_least is not None and not any(
            CONFIDENCE_RANK[m.confidence] >= CONFIDENCE_RANK[c.indicator_confidence_at_least]
            for m in record.indicator_matches):
        return False
    return True
