"""MITRE Engage labels: what the sensor did to a visitor, in Engage terms (goals, approaches,
activities), derived from a triage record when it is read. Nothing is stored on the record,
so every record has its labels, old or new.

Two data files under ``detections/engage/``:

- ``matrix.json``: the MITRE Engage v1.0 matrix reduced to what this module uses (goals,
  approaches, activities with their short descriptions, the goal-to-approach and
  approach-to-activity mappings, and the ATT&CK technique ids MITRE maps to each activity).
- ``features.toml``: one table per sensor feature, naming the Engage activities it carries
  out (``activities``), a short ``label`` and a one-line ``why``.

Which features apply to a record is decided in code from fields the record already has
(``RECORD_FEATURES``): its protocol, logins and commands, the request sequence's lure
hits, honeytokens, sites, the acknowledge probe's notes, captured files, rule, behaviour,
indicator and feed matches, and the InternetDB answer. The features in
``SENSOR_FEATURES`` act on every visitor or on a source after triage (the scenario's
identity, the OS profile, response playbooks, the OTX exchange, the actor assessment and
the STIX export); they count for the sensor's coverage but are never claimed for one record.

A record's activity carries the ATT&CK techniques of the record that MITRE maps to that
activity: the overlap of the record's ``techniques`` with the activity's mapped ids, a
sub-technique pairing through its parent technique.

Both files are bounded in size, validated whole (every id in ``features.toml`` must exist
in the matrix, an unknown key is refused) and loaded once per folder. ``[engage]
enabled`` (on by default) turns the labels in the console and the digest on or off; the
``engage`` command reports whatever it says. Labels only local data; sends nothing.
"""

from __future__ import annotations

import functools
import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Literal, Mapping, Optional

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from agents import REPO_ROOT

DATA_DIR = REPO_ROOT / "detections" / "engage"
MATRIX_FILE = "matrix.json"
FEATURES_FILE = "features.toml"
MATRIX_MAX_BYTES = 128 * 1024
FEATURES_MAX_BYTES = 32 * 1024
MAX_GOALS = 20
MAX_APPROACHES = 40
MAX_ACTIVITIES = 200
MAX_MAPPINGS = 1000
MAX_TECHNIQUES = 500           # per activity
MAX_FEATURES = 100
MAX_FEATURE_ACTIVITIES = 8
SECTION = "engage"

GOAL_ID = r"^(EGO|SGO)\d{4}$"
APPROACH_ID = r"^(EAP|SAP)\d{4}$"
ACTIVITY_ID = r"^(EAC|SAC)\d{4}$"
ACTIVITY_RE = re.compile(ACTIVITY_ID)
TECHNIQUE_ID = r"^T\d{4}(\.\d{3})?$"
FEATURE_NAME = re.compile(r"[a-z][a-z0-9_]{1,40}")
TEXT = r"^[^\x00-\x1f\x7f]+$"


class DataError(ValueError):
    """A data file is missing, too large or malformed. Messages name the file and the
    problem."""


# ---- the matrix ------------------------------------------------------------------------------

class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class _Source(_Strict):
    name: str = Field(min_length=1, max_length=80, pattern=TEXT)
    version: str = Field(min_length=1, max_length=20, pattern=TEXT)
    repository: str = Field(pattern=r"^https://[A-Za-z0-9./_-]{1,200}$")
    commit: str = Field(pattern=r"^[0-9a-f]{40}$")
    commit_date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    license: str = Field(min_length=1, max_length=40, pattern=TEXT)


class _Goal(_Strict):
    id: str = Field(pattern=GOAL_ID)
    name: str = Field(min_length=1, max_length=80, pattern=TEXT)
    description: str = Field(min_length=1, max_length=400, pattern=TEXT)


class _Approach(_Strict):
    id: str = Field(pattern=APPROACH_ID)
    name: str = Field(min_length=1, max_length=80, pattern=TEXT)
    description: str = Field(min_length=1, max_length=400, pattern=TEXT)


class _Activity(_Strict):
    id: str = Field(pattern=ACTIVITY_ID)
    name: str = Field(min_length=1, max_length=80, pattern=TEXT)
    description: str = Field(min_length=1, max_length=400, pattern=TEXT)
    type: Literal["Engagement", "Strategic"]


class _Matrix(_Strict):
    source: _Source
    goals: list[_Goal] = Field(min_length=1, max_length=MAX_GOALS)
    approaches: list[_Approach] = Field(min_length=1, max_length=MAX_APPROACHES)
    activities: list[_Activity] = Field(min_length=1, max_length=MAX_ACTIVITIES)
    goal_approaches: list[tuple[str, str]] = Field(max_length=MAX_MAPPINGS)
    approach_activities: list[tuple[str, str]] = Field(max_length=MAX_MAPPINGS)
    activity_techniques: dict[str, list[str]] = Field(max_length=MAX_ACTIVITIES)


class _FeatureEntry(_Strict):
    label: str = Field(min_length=1, max_length=60, pattern=TEXT)
    activities: list[str] = Field(min_length=1, max_length=MAX_FEATURE_ACTIVITIES)
    why: str = Field(min_length=1, max_length=240, pattern=TEXT)


@dataclass(frozen=True)
class Activity:
    id: str
    name: str
    description: str
    type: str                          # "Engagement" or "Strategic"
    approaches: tuple[str, ...]        # approach ids, in matrix order
    goals: tuple[str, ...]             # goal ids of those approaches, in matrix order
    techniques: frozenset[str]         # ATT&CK technique ids MITRE maps to the activity


@dataclass(frozen=True)
class Feature:
    name: str
    label: str
    activities: tuple[str, ...]
    why: str
    scope: str                         # "record" or "sensor"


@dataclass(frozen=True)
class Engage:
    source: dict
    goals: dict[str, tuple[str, str]]          # id -> (name, description), matrix order
    approaches: dict[str, tuple[str, str]]     # id -> (name, description), matrix order
    activities: dict[str, Activity]            # id -> activity, matrix order
    features: dict[str, Feature]               # name -> feature, file order

    def name(self, any_id: str) -> str:
        """The name of a goal, approach or activity id, or the id itself."""
        for table in (self.activities, self.approaches, self.goals):
            if any_id in table:
                hit = table[any_id]
                return hit.name if isinstance(hit, Activity) else hit[0]
        return any_id


def _read(path: Path, cap: int) -> bytes:
    try:
        if path.is_symlink() or not path.is_file():
            raise DataError(f"{path.name}: not a file")
        if path.stat().st_size > cap:
            raise DataError(f"{path.name}: larger than {cap} bytes")
        data = path.read_bytes()
    except OSError as exc:
        raise DataError(f"{path.name}: cannot be read ({type(exc).__name__})") from None
    if len(data) > cap:
        raise DataError(f"{path.name}: larger than {cap} bytes")
    return data


def _first_error(exc: ValidationError) -> str:
    err = exc.errors()[0]
    where = ".".join(str(p) for p in err.get("loc", ()))[:80]
    return f"{where or 'top level'}: {err.get('msg', 'invalid')}"[:200]


def _unique(ids: Iterable[str], what: str) -> None:
    seen: set[str] = set()
    for i in ids:
        if i in seen:
            raise DataError(f"{MATRIX_FILE}: {what} {i} listed twice")
        seen.add(i)


def parse_matrix(raw: bytes) -> tuple[dict, dict, dict, dict]:
    """(source, goals, approaches, activities) from ``matrix.json`` bytes. Raises
    DataError."""
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise DataError(f"{MATRIX_FILE}: not UTF-8 JSON") from None
    try:
        m = _Matrix.model_validate(doc)
    except ValidationError as exc:
        raise DataError(f"{MATRIX_FILE}: {_first_error(exc)}") from None
    _unique((g.id for g in m.goals), "goal")
    _unique((a.id for a in m.approaches), "approach")
    _unique((a.id for a in m.activities), "activity")
    goals = {g.id: (g.name, g.description) for g in m.goals}
    approaches = {a.id: (a.name, a.description) for a in m.approaches}
    act_ids = [a.id for a in m.activities]
    approach_goals: dict[str, list[str]] = {}
    for gid, aid in m.goal_approaches:
        if gid not in goals or aid not in approaches:
            raise DataError(f"{MATRIX_FILE}: goal_approaches names an unknown id")
        approach_goals.setdefault(aid, []).append(gid)
    activity_approaches: dict[str, list[str]] = {}
    for aid, cid in m.approach_activities:
        if aid not in approaches or cid not in act_ids:
            raise DataError(f"{MATRIX_FILE}: approach_activities names an unknown id")
        activity_approaches.setdefault(cid, []).append(aid)
    technique_re = re.compile(TECHNIQUE_ID)
    for cid, techniques in m.activity_techniques.items():
        if cid not in act_ids:
            raise DataError(f"{MATRIX_FILE}: activity_techniques names an unknown activity")
        if len(techniques) > MAX_TECHNIQUES or not all(
                isinstance(t, str) and technique_re.fullmatch(t) for t in techniques):
            raise DataError(f"{MATRIX_FILE}: activity_techniques of {cid} is malformed")
    approach_order = list(approaches)
    goal_order = list(goals)
    activities: dict[str, Activity] = {}
    for a in m.activities:
        mine = sorted(set(activity_approaches.get(a.id, ())), key=approach_order.index)
        if not mine:
            raise DataError(f"{MATRIX_FILE}: activity {a.id} has no approach")
        its_goals = sorted({g for ap in mine for g in approach_goals.get(ap, ())},
                           key=goal_order.index)
        if not its_goals:
            raise DataError(f"{MATRIX_FILE}: activity {a.id} has no goal")
        activities[a.id] = Activity(a.id, a.name, a.description, a.type, tuple(mine),
                                    tuple(its_goals),
                                    frozenset(m.activity_techniques.get(a.id, ())))
    return m.source.model_dump(), goals, approaches, activities


def parse_features(raw: bytes, activities: Mapping[str, Activity]) -> dict[str, Feature]:
    """The features of ``features.toml`` bytes, each checked against the code's list of
    features and the matrix's activities. Raises DataError."""
    try:
        doc = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError):
        raise DataError(f"{FEATURES_FILE}: not UTF-8 TOML") from None
    if len(doc) > MAX_FEATURES:
        raise DataError(f"{FEATURES_FILE}: more than {MAX_FEATURES} features")
    out: dict[str, Feature] = {}
    for name, table in doc.items():
        shown = name[:40] if FEATURE_NAME.fullmatch(name) else "a table"
        if not FEATURE_NAME.fullmatch(name) or not isinstance(table, dict):
            raise DataError(f"{FEATURES_FILE}: {shown} is not a feature table")
        if name in RECORD_FEATURES:
            scope = "record"
        elif name in SENSOR_FEATURES:
            scope = "sensor"
        else:
            raise DataError(f"{FEATURES_FILE}: unknown feature {name}")
        try:
            entry = _FeatureEntry.model_validate(table)
        except ValidationError as exc:
            raise DataError(f"{FEATURES_FILE}: {name}: {_first_error(exc)}") from None
        ids = tuple(dict.fromkeys(entry.activities))
        for aid in ids:
            if not ACTIVITY_RE.fullmatch(aid) or aid not in activities:
                raise DataError(f"{FEATURES_FILE}: {name}: activity "
                                f"{aid[:12] if ACTIVITY_RE.fullmatch(aid) else '(malformed)'}"
                                " is not in the matrix")
        out[name] = Feature(name, entry.label, ids, entry.why, scope)
    return out


@functools.lru_cache(maxsize=8)
def _load(root: str) -> Engage:
    base = Path(root)
    source, goals, approaches, activities = parse_matrix(
        _read(base / MATRIX_FILE, MATRIX_MAX_BYTES))
    features = parse_features(_read(base / FEATURES_FILE, FEATURES_MAX_BYTES), activities)
    return Engage(source, goals, approaches, activities, features)


def load(root: Optional[Path] = None) -> Engage:
    """The matrix and the features under ``root`` (default ``detections/engage``), read and
    validated once per folder. Raises DataError."""
    return _load(str(root or DATA_DIR))


# ---- which features a record shows -----------------------------------------------------------

SHELLS = ("ssh", "telnet")
TRAPS = ("telnet", "ftp", "mysql", "postgres", "mssql", "redis", "smtp", "sip", "http", "s3",
         "mllp", "llm", "mcp")
PLANTED_SECRET_SIGNALS = ("s3_planted_key", "mcp_secret_read")


@functools.lru_cache(maxsize=1)
def _lure_paths() -> frozenset[str]:
    """The canned lure files the HTTP trap serves: the ``.env`` files, ``/.git/config``,
    ``/.git/HEAD`` and the AWS credentials file."""
    try:
        from listeners import http
    except Exception:  # noqa: BLE001 - without the listener there is no lure list
        return frozenset()
    return frozenset(set(http.ENV_PATHS) | {"/.git/config", "/.git/HEAD",
                                            http.AWS_CREDENTIALS_PATH})


def _protocol(name: str) -> Callable[[object], bool]:
    return lambda r: getattr(r, "protocol", "") == name


def _lure_file(r) -> bool:
    paths = _lure_paths()
    return any(e.status == 200 and e.path in paths for e in r.request_sequence)


def _honeytoken(r) -> bool:
    return bool(r.honeytokens) or any(r.high_signal.get(s) for s in PLANTED_SECRET_SIGNALS)


def _ack_note(r) -> bool:
    return r.ack_probe is not None and r.ack_probe.notes > 0


def _feeds(r) -> bool:
    return bool(r.feed_matches) or any(f.feed_matches for f in r.files)


def _bazaar(r) -> bool:
    return any(f.family or f.first_seen or f.file_type for f in r.files)


RECORD_FEATURES: dict[str, Callable[[object], bool]] = {
    "event_log": lambda r: True,
    "session_log": lambda r: r.auth_attempts > 0 or r.commands > 0,
    "ssh_shell": _protocol("ssh"),
    **{f"{p}_trap": _protocol(p) for p in TRAPS},
    "persona_replies": lambda r: r.protocol in SHELLS and r.auth_successes > 0
    and r.commands > 0,
    "lure_files": _lure_file,
    "scenario_lures": lambda r: any(e.lure for e in r.request_sequence),
    "honeytokens": _honeytoken,
    "sites": lambda r: bool(r.sites),
    "ack_probe": _ack_note,
    "captured_files": lambda r: any(f.op == "write" for f in r.files),
    "rule_matching": lambda r: bool(r.rule_matches),
    "behaviour_rules": lambda r: bool(r.behaviours or r.indicator_matches),
    "threat_feeds": _feeds,
    "malwarebazaar": _bazaar,
    "internetdb": lambda r: r.src_shodan is not None,
}
SENSOR_FEATURES = frozenset({"scenario_identity", "os_profiles", "response_playbooks",
                             "otx_exchange", "actor_assessment", "stix_export"})


def features_of(record, data: Optional[Engage] = None) -> list[str]:
    """The names of the record features in ``features.toml`` that apply to ``record``, in
    file order."""
    data = data or load()
    return [f.name for f in data.features.values()
            if f.scope == "record" and RECORD_FEATURES[f.name](record)]


def _pairs(technique: str, mapped: frozenset[str]) -> bool:
    return technique in mapped or technique.split(".", 1)[0] in mapped


def for_record(record, data: Optional[Engage] = None) -> list[dict]:
    """The Engage activities the sensor carried out for ``record``, in matrix order: each
    with its id, name, type, approaches and goals (id and name), the features that carried
    it out (name and label) and the record's ATT&CK techniques MITRE maps to it (id and
    name)."""
    data = data or load()
    by_activity: dict[str, list[Feature]] = {}
    for name in features_of(record, data):
        feature = data.features[name]
        for aid in feature.activities:
            by_activity.setdefault(aid, []).append(feature)
    out = []
    for aid, act in data.activities.items():
        if aid not in by_activity:
            continue
        out.append({
            "id": aid, "name": act.name, "type": act.type,
            "approaches": [{"id": a, "name": data.approaches[a][0]} for a in act.approaches],
            "goals": [{"id": g, "name": data.goals[g][0]} for g in act.goals],
            "features": [{"name": f.name, "label": f.label} for f in by_activity[aid]],
            "techniques": [{"id": t.id, "name": t.name} for t in record.techniques
                           if _pairs(t.id, act.techniques)],
        })
    return out


def activity_ids(record, data: Optional[Engage] = None) -> frozenset[str]:
    """The ids of the activities ``for_record`` lists."""
    data = data or load()
    return frozenset(aid for name in features_of(record, data)
                     for aid in data.features[name].activities)


# ---- coverage --------------------------------------------------------------------------------

def coverage(records: Iterable, data: Optional[Engage] = None) -> dict:
    """Counts over ``records``: records per activity (with the features that carried it out
    and the record techniques it paired), per approach and per goal; the activities the
    sensor-wide features carry out; the record activities no record showed
    (``not_seen``); and the activities of the matrix no feature carries out
    (``not_carried_out``)."""
    data = data or load()
    total = 0
    per_activity: dict[str, int] = {}
    per_feature: dict[str, dict[str, int]] = {}
    per_technique: dict[str, dict[str, int]] = {}
    per_approach: dict[str, int] = {}
    per_goal: dict[str, int] = {}
    for r in records:
        total += 1
        found = for_record(r, data)
        approaches: set[str] = set()
        goals: set[str] = set()
        for a in found:
            per_activity[a["id"]] = per_activity.get(a["id"], 0) + 1
            fc = per_feature.setdefault(a["id"], {})
            for f in a["features"]:
                fc[f["name"]] = fc.get(f["name"], 0) + 1
            tc = per_technique.setdefault(a["id"], {})
            for t in {t["id"] for t in a["techniques"]}:
                tc[t] = tc.get(t, 0) + 1
            approaches.update(x["id"] for x in a["approaches"])
            goals.update(x["id"] for x in a["goals"])
        for ap in approaches:
            per_approach[ap] = per_approach.get(ap, 0) + 1
        for g in goals:
            per_goal[g] = per_goal.get(g, 0) + 1
    by_scope: dict[str, dict[str, list[str]]] = {"record": {}, "sensor": {}}
    for f in data.features.values():
        for aid in f.activities:
            by_scope[f.scope].setdefault(aid, []).append(f.name)
    acts = data.activities
    return {
        "source": dict(data.source),
        "records": total,
        "activities": [
            {"id": aid, "name": a.name, "type": a.type, "records": per_activity[aid],
             "approaches": list(a.approaches), "goals": list(a.goals),
             "features": dict(sorted(per_feature[aid].items(), key=lambda kv: (-kv[1], kv[0]))),
             "techniques": dict(sorted(per_technique[aid].items(),
                                       key=lambda kv: (-kv[1], kv[0])))}
            for aid, a in acts.items() if aid in per_activity],
        "approaches": [{"id": i, "name": v[0], "records": per_approach[i]}
                       for i, v in data.approaches.items() if i in per_approach],
        "goals": [{"id": i, "name": v[0], "records": per_goal[i]}
                  for i, v in data.goals.items() if i in per_goal],
        "sensor_wide": [{"id": aid, "name": a.name, "type": a.type,
                         "features": by_scope["sensor"][aid]}
                        for aid, a in acts.items() if aid in by_scope["sensor"]],
        "not_seen": [{"id": aid, "name": a.name}
                     for aid, a in acts.items()
                     if aid in by_scope["record"] and aid not in per_activity],
        "not_carried_out": [{"id": aid, "name": a.name, "type": a.type}
                            for aid, a in acts.items()
                            if aid not in by_scope["record"] and aid not in by_scope["sensor"]],
    }


def text(report: dict, day: Optional[str] = None) -> str:
    """The coverage report as plain text."""
    lines = [f"MITRE Engage coverage over {report['records']} record(s)"
             + (f" of {day}" if day else "") + "."]
    if report["activities"]:
        lines += ["", "Activities carried out (records):"]
        for a in report["activities"]:
            feats = ", ".join(f"{k} {v}" for k, v in a["features"].items())
            lines.append(f"  {a['id']} {a['name']}: {a['records']} ({feats})")
            if a["techniques"]:
                lines.append("    ATT&CK: " + ", ".join(f"{k} {v}"
                                                      for k, v in a["techniques"].items()))
    if report["approaches"]:
        lines += ["", "Approaches (records): " + ", ".join(
            f"{a['id']} {a['name']} {a['records']}" for a in report["approaches"])]
    if report["goals"]:
        lines += ["Goals (records): " + ", ".join(
            f"{g['id']} {g['name']} {g['records']}" for g in report["goals"])]
    if report["sensor_wide"]:
        lines += ["", "Carried out sensor-wide, not counted per record:"]
        lines += [f"  {a['id']} {a['name']} ({', '.join(a['features'])})"
                  for a in report["sensor_wide"]]
    if report["not_seen"]:
        lines += ["", "Mapped, not seen in these records: " + ", ".join(
            f"{a['id']} {a['name']}" for a in report["not_seen"])]
    lines += ["", "Not carried out by any feature: " + (", ".join(
        f"{a['id']} {a['name']}" for a in report["not_carried_out"]) or "none")]
    src = report["source"]
    lines += ["", f"Data: {src['name']} {src['version']}, {src['repository']} at commit "
              f"{src['commit'][:12]} ({src['license']})."]
    return "\n".join(lines)


def digest_line(records: Iterable, data: Optional[Engage] = None) -> str:
    """One line for the daily digest: each activity carried out with its record count."""
    report = coverage(records, data)
    if not report["activities"]:
        return ""
    return "Engage activities (records): " + ", ".join(
        f"{a['id']} {a['name']} ({a['records']})" for a in report["activities"]) + "."


# ---- settings --------------------------------------------------------------------------------

def flag_value(raw: Optional[str]) -> bool:
    """``[engage] enabled`` as this module reads it: absent is on, an empty value or any
    word other than ``1 true yes on`` is off."""
    return str("true" if raw is None else raw).strip().lower() in ("1", "true", "yes", "on")


def enabled(cp) -> bool:
    """Whether ``[engage]`` is on in ``cp`` (a missing section is on)."""
    if cp is None or not cp.has_section(SECTION):
        return True
    return flag_value(cp[SECTION].get("enabled"))


def from_config(cp, root: Optional[Path] = None) -> tuple[Optional[Engage], str]:
    """(the loaded data, "") when ``[engage]`` is on and the files load; (None, why)
    otherwise."""
    if not enabled(cp):
        return None, "off: [engage] enabled is off"
    try:
        return load(root), ""
    except DataError as exc:
        return None, str(exc)
