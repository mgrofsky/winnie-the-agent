"""The console's Rules screen: the shipped indicator and behaviour rules, the operator's
on/off switch for each (``agents.rulechoices``), what fetched rules also fire on the
records a shipped rule matched, and one action that turns off the shipped rules a rule
source covers.

Everything here is read from the shipped rule files, the records (as the console already
shows them, rule titles hidden as ``show_titles`` says) and the choices file. Nothing shows
a fetched rule's text or pattern; for a shipped rule, only what the record page and the
Detections screen already show (id, label, kind, class, confidence, techniques).

Reading is bounded: at most ``MAX_RECORDS`` records, newest first, inside a window of at
most ``MAX_DAYS`` days, within ``TIME_BUDGET_S`` seconds of the injected clock, and at most
``MAX_COVERED`` fetched rules and ``MAX_COVERED`` technique sources listed per shipped
rule. A cut answer says so.

Each change writes an audit record to ``reports/response`` before the choices file, as the
Feeds screen does; a record that cannot be written stops the change. The bulk action applies
exactly what its preview listed: the preview carries a hash of its list, and the apply
recomputes the list and refuses a different one.
"""

from __future__ import annotations

import contextlib
import datetime
import fcntl
import hashlib
import json
import logging
import os
import secrets
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Optional

from agents import rulechoices
from agents.ui.feedscreen import NOT_FOUND, UNKNOWN_FIELD, Refused, _write_json

log = logging.getLogger("agents.ui.rulescreen")

DEFAULT_DAYS = 7
MAX_DAYS = 30
MAX_RECORDS = 5_000
MAX_COVERED = 10
TIME_BUDGET_S = 2.0
DEFAULT_MIN_RECORDS = 5
MAX_MIN_RECORDS = 10_000
KINDS = {"indicator": "indicators", "behaviour": "behaviours"}

SWITCH_FIELDS = frozenset({"kind", "id", "on"})
BULK_FIELDS = frozenset({"source", "min_records", "days", "preview_hash"})
FILE_REFUSED = (409, {"error": "the rule choices file is refused as it is on disk; fix or "
                               "remove it by hand, then try again"})
WRITE_FAILED = (500, {"error": "the rule choices file could not be written; nothing was "
                               "changed"})
CHANGED = (409, {"error": "the rules this would turn off have changed; preview again"})
NOTHING = (400, {"error": "the source covers no shipped rule that is on"})
WINDOW_CUT = (409, {"error": "the records of the window were not all read (the reading limit "
                             "was reached); preview with fewer days"})
SOURCE_OFF = "source must be a rule source that is on"


@dataclass(frozen=True)
class Shipped:
    """One shipped rule as the screen lists it."""
    kind: str                  # "indicator" or "behaviour"
    id: str
    name: str
    type: str                  # an indicator's type, a behaviour rule's kind
    cls: str                   # an indicator's class; "" for a behaviour rule
    confidence: str
    techniques: tuple
    default_on: bool
    inactive: str = ""         # a behaviour rule waiting for its data file: why
    origin: str = "shipped"    # "operator" for a rule from one of the operator's files


def shipped_rules(indicators=None, behaviours=None) -> list[Shipped]:
    """The rules of ``indicators`` (``IndicatorSet``, the operator's indicators after the
    shipped ones) and ``behaviours`` (``RuleSet``, the operator's rules after the shipped
    ones, with the rules inactive until their data file is in place) as listed, in file
    order."""
    out: list[Shipped] = []
    for e in (indicators.entries if indicators is not None else []):
        out.append(Shipped("indicator", e.id, e.label, e.type, e.cls, e.confidence,
                           tuple(e.techniques), True,
                           origin=getattr(e, "origin", "shipped")))
    for r in (behaviours.rules if behaviours is not None else []):
        out.append(Shipped("behaviour", r.id, r.label, r.kind, "", r.confidence,
                           tuple(r.techniques), bool(r.enabled),
                           origin=getattr(r, "origin", "shipped")))
    for item in (behaviours.inactive if behaviours is not None else []):
        if isinstance(item, dict) and isinstance(item.get("id"), str):
            out.append(Shipped("behaviour", item["id"], str(item.get("label", item["id"])),
                               str(item.get("kind", "")), "", str(item.get("confidence", "")),
                               (), item.get("enabled") is not False,
                               str(item.get("reason", "inactive"))[:200]))
    return out


def _bounded_int(value, default: int, lo: int, hi: int, name: str) -> int:
    if value is None or value == "":
        return default
    if isinstance(value, str) and value.isdigit() and len(value) <= 6:
        value = int(value)
    if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
        raise Refused(f"{name} must be a whole number from {lo} to {hi}", name)
    return value


@dataclass
class _Seen:
    """What the window of records says about one shipped rule."""
    records: int = 0
    covered: dict = None        # signal -> [source, rule id, title, author, records]
    by_source: dict = None      # source -> records that also had a match of it

    def __post_init__(self) -> None:
        self.covered, self.by_source = {}, {}


class RulesScreen:
    """The routes' work. Thread-safe; one per console.

    ``records`` returns the records as the console shows them, newest first, each with its
    time (``[(record, datetime or None)]``). ``shipped`` returns (IndicatorSet or None,
    RuleSet or None, {"indicators": on, "behaviours": on}) for the configured shipped rules.
    ``sources_on`` returns the ids of the rule sources that are on now (``suricata`` when
    ``[suricata]`` is on); a source that is off is never offered or applied, since nothing
    from it would fire in place of the rules it turned off. ``fresh`` makes the next
    ``records`` call read the disk, so the bulk apply never decides from a cached read.
    """

    def __init__(self, *, state: Path, reports: Path, records: Callable[[], list],
                 shipped: Callable[[], tuple], by: Callable[[], str],
                 now: Callable[[], datetime.datetime], clock: Callable[[], float],
                 sources_on: Callable[[], frozenset] = frozenset,
                 fresh: Optional[Callable[[], None]] = None,
                 on_change: Optional[Callable[[], None]] = None) -> None:
        self.state = Path(state)
        self.reports = Path(reports)
        self.records = records
        self.shipped = shipped
        self.by = by
        self.now = now
        self.clock = clock
        self.sources_on = sources_on
        self.fresh = fresh
        self.on_change = on_change
        self._write_lock = threading.Lock()

    # ---- reading ---------------------------------------------------------------------------

    def _choices(self) -> tuple[rulechoices.Choices, str]:
        try:
            return rulechoices.load(rulechoices.path(self.state)), ""
        except rulechoices.ChoicesError as exc:
            return rulechoices.Choices(), str(exc)[:200]

    def _window(self, days: int) -> tuple[list, bool]:
        """The records of the last ``days`` days, newest first, bounded; (records, cut)."""
        since = self.now() - datetime.timedelta(days=days)
        start = self.clock()
        out = []
        for record, stamp in self.records():
            if stamp is not None and stamp < since:
                break
            if len(out) >= MAX_RECORDS or self.clock() - start > TIME_BUDGET_S:
                return out, True
            out.append(record)
        return out, False

    @staticmethod
    def _seen(rules: Iterable[Shipped], window: list) -> tuple[dict, dict]:
        """((kind, id) -> ``_Seen``, (source, technique) -> records) over ``window``: what
        fired on the records each shipped rule matched, and which rule sources have matches
        for each ATT&CK technique on any record."""
        seen = {(r.kind, r.id): _Seen() for r in rules}
        techniques: dict = {}
        for record in window:
            fetched = {}
            for m in record.rule_matches:
                if not m.source_id or m.kind == "incomplete":
                    continue
                fetched.setdefault(f"rule.{m.source_id}.{m.rule_id}", m)
            for pair in {(m.source_id, t.upper()) for m in fetched.values()
                         for t in m.techniques}:
                techniques[pair] = techniques.get(pair, 0) + 1
            hits = [("indicator", m.id) for m in record.indicator_matches] + \
                   [("behaviour", m.id) for m in record.behaviours]
            hits = [h for h in dict.fromkeys(hits) if h in seen]
            sources = {m.source_id for m in fetched.values()}
            for key in hits:
                s = seen[key]
                s.records += 1
                for signal, m in fetched.items():
                    entry = s.covered.setdefault(signal, [m.source_id, m.rule_id, m.title,
                                                          m.author, 0])
                    entry[4] += 1
                for src in sources:
                    s.by_source[src] = s.by_source.get(src, 0) + 1
        return seen, techniques

    def _rows(self, days: int) -> tuple:
        """(rules, seen, techniques, choices, choices error, sections, records read, cut)."""
        indicators, behaviours, sections = self.shipped()
        rules = shipped_rules(indicators, behaviours)
        choices, error = self._choices()
        window, cut = self._window(days)
        seen, techniques = self._seen(rules, window)
        return rules, seen, techniques, choices, error, sections, len(window), cut

    @staticmethod
    def _on(rule: Shipped, choices: rulechoices.Choices) -> bool:
        return choices.of(KINDS[rule.kind]).get(rule.id, rule.default_on)

    def view(self, query: dict) -> tuple[int, object]:
        try:
            days = _bounded_int(query.get("days"), DEFAULT_DAYS, 1, MAX_DAYS, "days")
        except Refused as exc:
            return exc.answer()
        rules, seen, techniques, choices, error, sections, read, cut = self._rows(days)
        items = []
        sources: set = set()
        for r in rules:
            s = seen[(r.kind, r.id)]
            chosen = choices.of(KINDS[r.kind]).get(r.id)
            covered = sorted(s.covered.items(), key=lambda kv: (-kv[1][4], kv[0]))
            mine = {t.upper() for t in r.techniques}
            overlap = sorted(((src, t, n) for (src, t), n in techniques.items() if t in mine),
                             key=lambda x: (-x[2], x[0], x[1]))
            sources.update(s.by_source)
            items.append({
                "kind": r.kind, "id": r.id, "name": r.name, "type": r.type,
                "class": r.cls or None, "confidence": r.confidence,
                "techniques": list(r.techniques), "on": self._on(r, choices),
                "default_on": r.default_on, "chosen": chosen,
                "inactive": r.inactive or None, "records": s.records,
                "covered_by": [{"signal": sig, "source": e[0], "rule_id": e[1], "title": e[2],
                                "author": e[3], "records": e[4]}
                               for sig, e in covered[:MAX_COVERED]],
                "covered_by_more": max(0, len(covered) - MAX_COVERED),
                "technique_sources": [{"source": src, "technique": t, "records": n}
                                      for src, t, n in overlap[:MAX_COVERED]],
                **({"origin": r.origin} if r.origin != "shipped" else {}),
            })
        return 200, {"rules": items, "writable": not error, "error": error or None,
                     "sections": sections, "days": days, "max_days": MAX_DAYS,
                     "records_read": read, "records_cut": cut,
                     "sources": sorted(sources & self._sources_on())[:200],
                     "min_records": DEFAULT_MIN_RECORDS,
                     "limits": {"records": MAX_RECORDS, "listed": MAX_COVERED}}

    # ---- the bulk preview --------------------------------------------------------------------

    def _covered(self, source: str, min_records: int,
                 days: int) -> tuple[list[dict], str, int, bool]:
        """The shipped rules that are on, active and covered by ``source``: every record of
        the window the rule matched (at least ``min_records`` of them) also has a match of a
        rule from ``source``. (list, hash of the list, records read, window cut)."""
        rules, seen, _techniques, choices, error, _sections, read, cut = self._rows(days)
        if error:
            raise Refused(FILE_REFUSED[1]["error"], status=FILE_REFUSED[0])
        out = []
        for r in rules:
            s = seen[(r.kind, r.id)]
            if r.inactive or not self._on(r, choices) or s.records < min_records:
                continue
            if s.by_source.get(source, 0) == s.records:
                out.append({"kind": r.kind, "id": r.id, "name": r.name, "records": s.records})
        digest = hashlib.sha256(json.dumps(
            [source, min_records, days, [[x["kind"], x["id"], x["records"]] for x in out]],
            separators=(",", ":")).encode()).hexdigest()
        return out, digest, read, cut

    def _sources_on(self) -> frozenset:
        try:
            return frozenset(self.sources_on())
        except Exception:  # noqa: BLE001 - unreadable feed settings: no source is on
            log.warning("rules: the rule sources that are on could not be read")
            return frozenset()

    def _source(self, value) -> str:
        from agents.feedstore import FEED_ID_RE

        if not isinstance(value, str) or not FEED_ID_RE.fullmatch(value):
            raise Refused("source must be a rule source id", "source")
        if value not in self._sources_on():
            raise Refused(SOURCE_OFF, "source")
        return value

    def preview(self, query: dict) -> tuple[int, object]:
        try:
            source = self._source(query.get("source"))
            min_records = _bounded_int(query.get("min_records"), DEFAULT_MIN_RECORDS, 1,
                                       MAX_MIN_RECORDS, "min_records")
            days = _bounded_int(query.get("days"), DEFAULT_DAYS, 1, MAX_DAYS, "days")
            rules, digest, read, cut = self._covered(source, min_records, days)
        except Refused as exc:
            return exc.answer()
        return 200, {"source": source, "min_records": min_records, "days": days,
                     "rules": rules, "preview_hash": digest,
                     "records_read": read, "records_cut": cut}

    # ---- changes -------------------------------------------------------------------------------

    @contextlib.contextmanager
    def _locked(self):
        """This process's lock and a file lock beside the choices file (a second console)."""
        with self._write_lock:
            path = rulechoices.path(self.state)
            path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(path.with_name(path.name + ".lock")),
                         os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "r+") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                yield

    def _load_for_change(self) -> rulechoices.Choices:
        try:
            return rulechoices.load(rulechoices.path(self.state))
        except rulechoices.ChoicesError:
            raise Refused(FILE_REFUSED[1]["error"], status=FILE_REFUSED[0]) from None

    def _commit(self, new: rulechoices.Choices, audit: dict) -> None:
        now = self.now()
        record = {"timestamp": now.isoformat(timespec="seconds"),
                  "rule": {**audit, "by": self.by()}}
        name = f"{now.strftime('%Y%m%dT%H%M%SZ')}-rule-{secrets.token_hex(3)}.json"
        try:
            _write_json(self.reports / "response" / name, record)
            rulechoices.write(rulechoices.path(self.state), new)
        except (OSError, rulechoices.ChoicesError) as exc:
            log.error("rules: the console could not write a change (%s)", type(exc).__name__)
            raise Refused(WRITE_FAILED[1]["error"], status=WRITE_FAILED[0]) from None
        log.info("rules: %s by %s", audit.get("action"), record["rule"]["by"])
        if self.on_change is not None:
            self.on_change()

    @staticmethod
    def _fields(body: dict, allowed: frozenset) -> dict:
        if not isinstance(body, dict) or set(body) - allowed:
            raise Refused(UNKNOWN_FIELD[1]["error"])
        return body

    def switch(self, body: dict) -> tuple[int, object]:
        try:
            fields = self._fields(body, SWITCH_FIELDS)
            kind, rid, on = fields.get("kind"), fields.get("id"), fields.get("on")
            if kind not in KINDS:
                raise Refused("kind must be indicator or behaviour", "kind")
            if not isinstance(on, bool):
                raise Refused("on must be true or false", "on")
            if not isinstance(rid, str) or not rulechoices.ID_RE.fullmatch(rid):
                return NOT_FOUND
            indicators, behaviours, _ = self.shipped()
            rule = next((r for r in shipped_rules(indicators, behaviours)
                         if r.kind == kind and r.id == rid), None)
            if rule is None:
                return NOT_FOUND
            with self._locked():
                current = self._load_for_change()
                chosen = current.of(KINDS[kind]).get(rid)
                # Back to the shipped default, the choice is removed rather than written, so a
                # later change of the default is followed.
                if on == rule.default_on:
                    if chosen is None:
                        return 200, {"ok": True, "kind": kind, "id": rid, "on": on,
                                     "changed": False}
                    new = current.without_choice(KINDS[kind], rid)
                else:
                    if chosen == on:
                        return 200, {"ok": True, "kind": kind, "id": rid, "on": on,
                                     "changed": False}
                    new = current.with_choice(KINDS[kind], rid, on)
                self._commit(new, {"action": "on" if on else "off", "kind": kind, "id": rid,
                                   "default_on": rule.default_on,
                                   "choice": "removed" if on == rule.default_on
                                   else "stored"})
            return 200, {"ok": True, "kind": kind, "id": rid, "on": on, "changed": True}
        except Refused as exc:
            return exc.answer()

    def bulk_off(self, body: dict) -> tuple[int, object]:
        try:
            fields = self._fields(body, BULK_FIELDS)
            source = self._source(fields.get("source"))
            min_records = _bounded_int(fields.get("min_records"), DEFAULT_MIN_RECORDS, 1,
                                       MAX_MIN_RECORDS, "min_records")
            days = _bounded_int(fields.get("days"), DEFAULT_DAYS, 1, MAX_DAYS, "days")
            given = fields.get("preview_hash")
            if not isinstance(given, str) or len(given) != 64:
                raise Refused("preview_hash is required: preview first", "preview_hash")
            with self._locked():
                if self.fresh is not None:
                    self.fresh()
                rules, digest, _read, cut = self._covered(source, min_records, days)
                if cut:
                    return WINDOW_CUT
                if not secrets.compare_digest(digest, given):
                    return CHANGED
                if not rules:
                    return NOTHING
                new = self._load_for_change()
                defaults = {(r.kind, r.id): r.default_on
                            for r in shipped_rules(*self.shipped()[:2])}
                for kind in KINDS:
                    # Off is a choice for a rule that ships on; for one that ships off (and
                    # was turned on by choice) the choice is removed, as the switch does.
                    ids = {x["id"]: False for x in rules if x["kind"] == kind
                           and defaults.get((kind, x["id"]), True)}
                    if ids:
                        new = new.with_choices(KINDS[kind], ids)
                    for x in rules:
                        if x["kind"] == kind and not defaults.get((kind, x["id"]), True):
                            new = new.without_choice(KINDS[kind], x["id"])
                batch = "b-" + secrets.token_hex(6)
                self._commit(new, {"action": "bulk off", "batch": batch, "source": source,
                                   "min_records": min_records, "days": days,
                                   "rules": [{"kind": x["kind"], "id": x["id"],
                                              "records": x["records"]} for x in rules]})
            return 200, {"ok": True, "batch": batch, "turned_off": len(rules),
                         "rules": [{"kind": x["kind"], "id": x["id"]} for x in rules]}
        except Refused as exc:
            return exc.answer()
