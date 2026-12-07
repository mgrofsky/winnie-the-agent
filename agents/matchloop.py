"""The match loop: ``python -m agents match --follow``.

A long-running process beside the hourly ``run-all``. Each turn runs the rule match stage
(``agents.rulematch.run``) on the log lines written since its cursor, reads the matches that
stage stored since the loop's own checkpoint, and for each one that meets a playbook's rule
trigger applies that playbook's local steps (tarpit, budget mode, planted token, tag,
fuller capture) to the source's per-source state, the file the front-ends already read. It
leaves a note for the hourly run, which still writes the triage record, makes every model
call and queues every enforce request for a person.

What a turn may do, and nothing else:

- Apply a playbook's *local* steps, and only for a playbook whose ``[when]`` sets a rule
  trigger and nothing the loop cannot decide from a match (``protocols`` and the rule
  conditions; ``playbooks.loop_decidable``), and only the steps whose ``only_if`` is
  decidable the same way. A playbook or step that needs a judgement, a signal or any other
  record field waits for the hourly run.
- Never a notify, enrich or enforce step, never a model call, never a network request.
- The response engine's source gates hold: no action on a non-global source or one inside
  ``[respond] never_act_on``, none while the last response run suspected a proxy, and none
  for a source seen over a protocol that can arrive over UDP (SIP), whose address only the
  hourly run can check. Nothing at all while ``[respond] enabled`` is off.

How it is built:

- Event-driven with a poll floor: the loop stats the event log (size and inode) every
  ``TICK`` seconds and runs a turn when it changed and ``follow_interval_s`` has passed
  since the last turn, or when the last turn left work (``more_pending``, events queued for
  another try). With nothing new, a turn still runs after an idle wait that doubles from
  ``follow_interval_s`` up to ``follow_max_idle_s``, so the heartbeat stays fresh.
- One instance per state directory: ``matchloop.lock``, opened without following a link and
  held for the loop's life; a second instance exits with a message. Each turn holds the
  stage lock (``rulematch.stage_lock``) that ``run-all`` and ``rules match`` take too, so
  the stage never runs twice at once; when another process holds it the turn is skipped,
  not failed.
- Checkpointed and idempotent: the stage keeps its own cursor; the loop keeps a checkpoint
  on the store's insertion counter (``seq``, never a clock time) and a ledger of what it
  applied per (source, playbook), each entry expiring after ``loop_action_ttl_hours`` or
  the playbook's cooldown, whichever is longer. Before a playbook runs the loop also checks
  the response engine's cooldown for the source, one daily cap over its own and the
  engine's runs, and the source's share of that cap (``SOURCE_SHARE``). Write order: stage
  (store, then cursor), ledger with checkpoint, per-source state, notes, heartbeat. A
  ledger that cannot be written fails the turn before anything is applied (so a broken
  ledger never re-applies and snapshots each turn); a stop after it loses that turn's local
  steps, which the hourly run applies with the record.
- Bounded work per turn: the stage's own bounds, at most ``loop_max_matches_per_turn``
  matches read and ``loop_max_actions_per_turn`` playbooks applied; the rest waits for the
  next turn, which comes at the poll floor.
- A heartbeat (``matchloop_heartbeat.json``, mode 0600): last turn time, lag, counts, the
  last error's type and consecutive failures. ``rules status`` and the console show it and
  flag it stale past ``stale_after_s``.
- Clean shutdown: SIGTERM and SIGINT set a flag; the current turn finishes and the loop
  writes a ``stopped`` heartbeat and exits.
- Errors never end the loop: a failed turn is logged by its exception type (never its
  message, which could quote a rule), counted, and retried after a back-off that doubles up
  to ``follow_max_idle_s``; after ``loop_failure_alarm`` consecutive failures the heartbeat
  says so.

Nothing here stores, logs or prints rule text, a pattern or a matched value.
"""

from __future__ import annotations

import contextlib
import dataclasses
import datetime
import fcntl
import logging
import math
import os
import signal
import threading
import time
import types
from pathlib import Path
from typing import Callable, Optional

from agents import rulematch

log = logging.getLogger(__name__)

UTC = datetime.timezone.utc
SECTION = "rules"
INSTANCE_LOCK_FILE = "matchloop.lock"
HEARTBEAT_FILE = "matchloop_heartbeat.json"
LEDGER_FILE = "matchloop_actions.json"
NOTES_FILE = "matchloop_notes.json"
HEARTBEAT_VERSION = 1
LEDGER_VERSION = 2            # 2: checkpoint on the store's insertion counter
# The most of a playbook's daily cap one source may take from the loop.
SOURCE_SHARE = 0.1
NOTES_VERSION = 1
MAX_HEARTBEAT_FILE = 64 * 1024
MAX_LEDGER_FILE = 16 * 1024 * 1024
MAX_NOTES_FILE = 4 * 1024 * 1024
MAX_LEDGER_ENTRIES = 50_000
MAX_NOTES = 2_000
NOTES_DAYS = 7
TICK = 1.0                    # seconds between log stats while waiting
RULES_RELOAD_S = 60.0         # rules and playbooks are re-read at most this often
# Protocols whose source address can arrive over UDP and is checked only by triage.
UDP_PROTOCOLS = frozenset({"sip"})

DEFAULT_INTERVAL = 5.0
DEFAULT_MAX_IDLE = 60.0
DEFAULT_MAX_MATCHES = 1_000
DEFAULT_MAX_ACTIONS = 100
DEFAULT_ACTION_TTL_HOURS = 24.0
DEFAULT_FAILURE_ALARM = 5


class LoopRunning(RuntimeError):
    """Another match loop holds this state directory."""


@dataclasses.dataclass(frozen=True)
class LoopSettings:
    """The loop's keys in ``[rules]``."""
    follow_interval_s: float = DEFAULT_INTERVAL
    follow_max_idle_s: float = DEFAULT_MAX_IDLE
    loop_max_matches_per_turn: int = DEFAULT_MAX_MATCHES
    loop_max_actions_per_turn: int = DEFAULT_MAX_ACTIONS
    loop_action_ttl_hours: float = DEFAULT_ACTION_TTL_HOURS
    loop_failure_alarm: int = DEFAULT_FAILURE_ALARM

    @classmethod
    def from_config(cls, config) -> "LoopSettings":
        """Missing keys keep their defaults. Raises ``rulematch.ConfigError``."""
        local = config[SECTION] if config is not None and config.has_section(SECTION) else {}

        def num(name, default, lo, hi, kind=float):
            raw = (local.get(name, "") or "").strip()
            if not raw:
                return default
            try:
                value = kind(raw)
            except ValueError:
                raise rulematch.ConfigError(f"[rules] {name} must be a number") from None
            if not lo <= value <= hi:
                raise rulematch.ConfigError(f"[rules] {name} must be between {lo} and {hi}")
            return value

        interval = num("follow_interval_s", DEFAULT_INTERVAL, 0.1, 3600)
        idle = num("follow_max_idle_s", max(DEFAULT_MAX_IDLE, interval), 1, 3600)
        if idle < interval:
            raise rulematch.ConfigError("[rules] follow_max_idle_s must be at least "
                                        "follow_interval_s")
        return cls(follow_interval_s=interval, follow_max_idle_s=idle,
                   loop_max_matches_per_turn=num("loop_max_matches_per_turn",
                                                 DEFAULT_MAX_MATCHES, 1, 100_000, int),
                   loop_max_actions_per_turn=num("loop_max_actions_per_turn",
                                                 DEFAULT_MAX_ACTIONS, 1, 10_000, int),
                   loop_action_ttl_hours=num("loop_action_ttl_hours",
                                             DEFAULT_ACTION_TTL_HOURS, 1, 720),
                   loop_failure_alarm=num("loop_failure_alarm", DEFAULT_FAILURE_ALARM, 1,
                                          10_000, int))

    def stale_after(self, max_run_seconds: float) -> float:
        """How old a heartbeat may be before it is flagged: the longest idle wait, one
        stage call at its time bound, and room for both again."""
        return round(2 * self.follow_max_idle_s + max_run_seconds + 30, 1)


# ---- files ---------------------------------------------------------------------------------

def _iso(dt: datetime.datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="seconds")


def _parse(value) -> Optional[datetime.datetime]:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        dt = datetime.datetime.fromisoformat(value)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _write(path: Path, payload) -> None:
    import json

    rulematch._write_private(path, json.dumps(payload, separators=(",", ":"),
                                              sort_keys=True).encode())


@contextlib.contextmanager
def instance_lock(state_dir):
    """Held for the loop's life: one loop per state directory. The lock file is opened
    without following a link. Raises ``LoopRunning``."""
    state_dir = Path(state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    path = state_dir / INSTANCE_LOCK_FILE
    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise LoopRunning(f"another match loop holds {path}; exiting") from None
        yield
    finally:
        os.close(fd)


def source_share(pb) -> int:
    """Runs of one playbook the loop gives one source in a day: a share of the cap."""
    return max(1, math.ceil(pb.max_runs_per_day * SOURCE_SHARE))


def read_ledger(state_dir, now: datetime.datetime) -> dict:
    """The loop's ledger: checkpoint (``{"seq": n}`` or None), once-only entries by
    ``source|playbook`` that have not expired, and today's runs per playbook and per
    ``playbook|source``. A missing, linked, oversized or malformed file reads as empty, as
    does one of an older version. Never raises."""
    raw, note = rulematch._read_private_json(Path(state_dir) / LEDGER_FILE, MAX_LEDGER_FILE)
    if note:
        log.warning("match loop: %s", note)
    today = now.date().isoformat()
    ledger: dict = {"version": LEDGER_VERSION, "checkpoint": None, "applied": {},
                    "day": today, "counts": {}, "by_source": {}}
    if not isinstance(raw, dict) or raw.get("version") != LEDGER_VERSION:
        return ledger
    cp = raw.get("checkpoint")
    if isinstance(cp, dict) and isinstance(cp.get("seq"), int) and \
            not isinstance(cp["seq"], bool) and cp["seq"] >= 0:
        ledger["checkpoint"] = {"seq": cp["seq"]}
    applied = raw.get("applied") if isinstance(raw.get("applied"), dict) else {}
    ledger["applied"] = {k: v for k, v in applied.items()
                         if isinstance(k, str) and len(k) <= 200 and (_parse(v) or now) > now}
    if raw.get("day") == today:
        ledger["counts"] = _tally(raw.get("counts"))
        ledger["by_source"] = _tally(raw.get("by_source"))
    return ledger


def _tally(value) -> dict[str, int]:
    """A {name: count} map read back; anything else is empty."""
    if not isinstance(value, dict):
        return {}
    return {k: v for k, v in value.items()
            if isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool) and v >= 0}


def loop_runs_today(state_dir, now: datetime.datetime) -> dict[str, int]:
    """The loop's runs per playbook today, which the hourly run adds to its own when it
    checks a playbook's daily cap. Never raises."""
    return read_ledger(state_dir, now)["counts"]


def read_notes(state_dir) -> list[dict]:
    """The loop's notes for the hourly run, oldest first. A missing, linked, oversized or
    malformed file reads as none. Never raises."""
    raw, _note = rulematch._read_private_json(Path(state_dir) / NOTES_FILE, MAX_NOTES_FILE)
    if not isinstance(raw, dict) or raw.get("version") != NOTES_VERSION or \
            not isinstance(raw.get("notes"), list):
        return []
    out = []
    for n in raw["notes"][-MAX_NOTES:]:
        if isinstance(n, dict) and isinstance(n.get("source"), str) and \
                isinstance(n.get("playbook"), str) and _parse(n.get("at")) is not None:
            out.append(n)
    return out


_HEARTBEAT_INTS = ("pid", "turns", "ok_turns", "failed_turns", "busy_turns",
                   "consecutive_failures", "matches_total", "actions_total", "repeats_total",
                   "refused_total")
_HEARTBEAT_TEXT = ("started_at", "last_turn_at", "last_ok_at", "state", "last_error")
_HEARTBEAT_STATES = ("starting", "running", "failing", "waiting", "stopped")


def read_heartbeat(state_dir, now: Optional[datetime.datetime] = None) -> Optional[dict]:
    """The loop's heartbeat, checked field by field, with ``age_s`` and ``stale``; None when
    the loop has never run here. A linked, oversized or malformed file reads as
    ``{"state": "unreadable", "stale": True}``. Never raises."""
    path = Path(state_dir) / HEARTBEAT_FILE
    if not path.exists() and not path.is_symlink():
        return None
    now = now or datetime.datetime.now(UTC)
    raw, _note = rulematch._read_private_json(path, MAX_HEARTBEAT_FILE)
    if not isinstance(raw, dict) or raw.get("version") != HEARTBEAT_VERSION:
        return {"state": "unreadable", "stale": True}
    out: dict = {}
    for k in _HEARTBEAT_INTS:
        v = raw.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 2 ** 53:
            out[k] = v
    for k in _HEARTBEAT_TEXT:
        v = raw.get(k)
        if isinstance(v, str) and len(v) <= 64 and v.isprintable():
            out[k] = v
    if out.get("state") not in _HEARTBEAT_STATES:
        out["state"] = "unreadable"
    for k in ("lag_bytes",):
        v = raw.get(k)
        out[k] = v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None
    for k in ("interval_s", "stale_after_s"):
        v = raw.get(k)
        if isinstance(v, (int, float)) and not isinstance(v, bool) and 0 < v <= 86_400:
            out[k] = float(v)
    out["failure_alarm"] = raw.get("failure_alarm") is True
    last = raw.get("last_turn")
    if isinstance(last, dict):
        out["last_turn"] = {k: v for k, v in last.items()
                            if k in ("lines", "matches", "actions", "repeats", "refused")
                            and isinstance(v, int) and not isinstance(v, bool) and v >= 0}
    seen = _parse(out.get("last_turn_at")) or _parse(out.get("started_at"))
    age = (now - seen).total_seconds() if seen is not None else None
    out["age_s"] = round(age, 1) if age is not None else None
    limit = out.get("stale_after_s", 3600.0)
    # A loop that stopped cleanly is not stale; it is not running.
    out["stale"] = out["state"] != "stopped" and (age is None or age > limit)
    return out


def heartbeat_text(hb: Optional[dict]) -> str:
    if hb is None:
        return "match loop: not running here (python -m agents match --follow)"
    if hb.get("state") == "unreadable":
        return "match loop: heartbeat unreadable"
    last = hb.get("last_turn") or {}
    text = (f"match loop: {hb.get('state')}, last turn {hb.get('last_turn_at', '-')}"
            f" ({hb.get('age_s', '-')} s ago), lag "
            f"{hb.get('lag_bytes') if hb.get('lag_bytes') is not None else '-'} bytes, "
            f"{hb.get('turns', 0)} turns, {hb.get('actions_total', 0)} actions, "
            f"last turn {last.get('matches', 0)} matches and {last.get('actions', 0)} actions")
    if hb.get("stale"):
        text += "; STALE: no turn for longer than expected"
    if hb.get("failure_alarm"):
        text += (f"; FAILING: {hb.get('consecutive_failures', 0)} turns in a row "
                 f"({hb.get('last_error', 'unknown')})")
    return text


# ---- the loop --------------------------------------------------------------------------------

def log_signature(log_path) -> Optional[tuple]:
    """The log's (inode, size), or None when it cannot be stat'ed."""
    try:
        st = os.stat(log_path)
    except (OSError, TypeError, ValueError):
        return None
    return (st.st_dev, st.st_ino, st.st_size)


class _TurnFailed(Exception):
    """A turn whose stage returned an error; the message is a fixed text."""


class _LedgerFailed(Exception):
    """The ledger could not be written; nothing was applied."""


class MatchLoop:
    """One loop over one state directory. ``clock`` (seconds, monotonic), ``now`` (aware
    datetime) and ``sleep`` are injected so a test drives time; ``stage`` replaces
    ``rulematch.run`` and ``load_rules`` the rule loading."""

    def __init__(self, rules_settings: rulematch.RulesSettings, settings: LoopSettings,
                 state_dir, log_path, *, source_state_file, reports_dir,
                 respond_settings=None, respond_enabled: bool = True,
                 seed: Optional[str] = None, playbooks_dir=None,
                 clock: Callable[[], float] = time.monotonic,
                 now: Callable[[], datetime.datetime] = lambda: datetime.datetime.now(UTC),
                 sleep: Callable[[float], None] = time.sleep,
                 stage: Optional[Callable] = None, load_rules: Optional[Callable] = None,
                 apply_hook: Optional[Callable] = None,
                 known_now: Optional[Callable] = None) -> None:
        from agents.respond import RespondSettings

        self.rules_settings = rules_settings
        self.settings = settings
        self.state_dir = Path(state_dir)
        self.log_path = log_path
        self.source_state_file = Path(source_state_file)
        self.reports_dir = Path(reports_dir)
        self.respond_settings = respond_settings or RespondSettings()
        self.networks = self.respond_settings.networks()
        self.respond_enabled = respond_enabled
        self.seed = seed
        self.playbooks_dir = playbooks_dir
        self.clock, self.now, self.sleep = clock, now, sleep
        self._stage = stage
        self._load_rules = load_rules
        self._apply_hook = apply_hook
        # Returns (known sources, RespondSettings) as they are on disk now
        # (``knownsources.union`` and ``runtime.respond_settings``); called with each reload
        # of the rules, so an entry added in the console takes effect without a restart.
        self._known_now = known_now
        self.stop_requested = False
        self.stop_reason: Optional[str] = None
        self._rules = None
        self._playbooks: list = []
        self._loaded_at: Optional[float] = None
        self.more = False           # the last turn left work for the next one
        self._start_seq: Optional[int] = None   # the store's counter when the loop began
        self.started_at = self.now()
        self.hb: dict = {"version": HEARTBEAT_VERSION, "pid": os.getpid(),
                         "started_at": _iso(self.started_at), "state": "starting",
                         "turns": 0, "ok_turns": 0, "failed_turns": 0, "busy_turns": 0,
                         "consecutive_failures": 0, "matches_total": 0, "actions_total": 0,
                         "repeats_total": 0, "refused_total": 0, "lag_bytes": None,
                         "interval_s": settings.follow_interval_s,
                         "stale_after_s": settings.stale_after(rules_settings.max_run_seconds),
                         "failure_alarm": False}

    # ---- signals and the outer loop ----

    def request_stop(self, signum=None, _frame=None) -> None:
        """Finish the current turn, then stop."""
        self.stop_requested = True
        self.stop_reason = signal.Signals(signum).name if signum else "requested"

    def run(self, max_turns: Optional[int] = None) -> dict:
        """Run until a signal (or ``max_turns`` turns). Raises ``LoopRunning`` when another
        loop holds the state directory."""
        with instance_lock(self.state_dir):
            previous = {}
            if threading.current_thread() is threading.main_thread():
                for sig in (signal.SIGTERM, signal.SIGINT):
                    previous[sig] = signal.signal(sig, self.request_stop)
            try:
                self._loop(max_turns)
            finally:
                for sig, handler in previous.items():
                    signal.signal(sig, handler)
                self.hb["state"] = "stopped"
                self._save_heartbeat()
        log.info("match loop stopped (%s) after %d turns", self.stop_reason or "done",
                 self.hb["turns"])
        return {"turns": self.hb["turns"], "ok_turns": self.hb["ok_turns"],
                "failed_turns": self.hb["failed_turns"], "busy_turns": self.hb["busy_turns"],
                "actions": self.hb["actions_total"], "stopped": self.stop_reason or "done"}

    def _wait_for(self) -> float:
        """How long after the last turn the next may run, by what it left."""
        s = self.settings
        if self.hb["consecutive_failures"]:
            return min(s.follow_interval_s * 2 ** min(self.hb["consecutive_failures"], 16),
                       s.follow_max_idle_s)
        return s.follow_interval_s if self.more else self._idle_wait

    def _loop(self, max_turns: Optional[int]) -> None:
        s = self.settings
        self._idle_wait = s.follow_interval_s
        last_sig = object()
        last_turn: Optional[float] = None
        while not self.stop_requested and (max_turns is None or self.hb["turns"] < max_turns):
            t = self.clock()
            sig = (log_signature(self.log_path), self._eve_signature())
            since = None if last_turn is None else t - last_turn
            wait = self._wait_for()
            changed = sig != last_sig and not self.hb["consecutive_failures"]
            if since is None or (changed and since >= s.follow_interval_s) or since >= wait:
                last_sig = sig
                worked = self.turn()
                last_turn = self.clock()
                self._idle_wait = s.follow_interval_s if worked else \
                    min(self._idle_wait * 2, s.follow_max_idle_s)
                continue
            floor = s.follow_interval_s if changed else wait
            self.sleep(max(0.001, min(TICK, s.follow_interval_s, floor - since)))

    def _eve_signature(self) -> Optional[tuple]:
        """The Suricata EVE file's (inode, size) when ``[suricata]`` is on, so a new alert
        wakes the loop as a new log line does."""
        alerts = getattr(self.rules_settings, "suricata", None)
        if alerts is None or not getattr(alerts, "enabled", False):
            return None
        return log_signature(alerts.eve_file)

    # ---- one turn ----

    def _known_reload(self) -> None:
        """Take the known sources as they are now, for the stage (``rules_settings.known``)
        and the gate (``networks``). Raises when they cannot be read, which fails the turn:
        the loop never acts on a list it could not read."""
        if self._known_now is None:
            return
        known, respond_settings = self._known_now()
        if known.entries != getattr(self.rules_settings.known, "entries", ()):
            log.info("match loop: the known sources changed (%d entries)", len(known.entries))
        self.rules_settings = dataclasses.replace(self.rules_settings, known=known)
        self.respond_settings = respond_settings
        self.networks = respond_settings.networks()

    def _rules_now(self, now: datetime.datetime):
        t = self.clock()
        if self._loaded_at is None or t - self._loaded_at >= RULES_RELOAD_S:
            from agents import sigmamatch
            from agents.playbooks import load_playbooks, loop_decidable

            if self._loaded_at is not None:
                self._known_reload()
            load = self._load_rules or (lambda n: sigmamatch.load(
                self.rules_settings.feeds, self.rules_settings.limits, now=n))
            self._rules = load(now)
            pbs, errors = load_playbooks(self.playbooks_dir)
            if errors:
                log.warning("match loop: %d playbook file(s) refused", len(errors))
            # Only playbooks a rule match can select, and whose [when] the loop can decide.
            self._playbooks = [p for p in pbs if p.enabled and p.when.rule_trigger()
                               and loop_decidable(p.when)]
            self._loaded_at = t
        return self._rules

    def turn(self) -> bool:
        """One turn; True when it found work. Never raises."""
        now = self.now()
        self.hb["turns"] += 1
        self.hb["last_turn_at"] = _iso(now)
        last = {"lines": 0, "matches": 0, "actions": 0, "repeats": 0, "refused": 0}
        worked = False
        try:
            with rulematch.stage_lock(self.state_dir, 0.0):
                if self._start_seq is None:
                    # Before this process's first stage call: what is stored by then
                    # belongs to the hourly run (used only when the ledger has no
                    # checkpoint yet).
                    self._start_seq = rulematch.MatchReader(
                        rulematch.store_path(self.state_dir)).last_seq()
                rules = self._rules_now(now)
                stage = (self._stage or rulematch.run)(self.rules_settings, self.state_dir,
                                                       self.log_path, rules=rules, now=now)
                if not isinstance(stage, dict) or "error" in stage:
                    raise _TurnFailed("the match stage reported an error")
                last["lines"] = int(stage.get("lines") or 0)
                self.hb["lag_bytes"] = stage.get("lag_bytes") if isinstance(
                    stage.get("lag_bytes"), int) else self.hb["lag_bytes"]
                acted = self._act(now, last)
            self.more = bool(stage.get("more_pending") or stage.get("pending")
                             or acted.get("more"))
            worked = bool(last["lines"] or last["matches"] or self.more)
            self.hb.update(state="running", last_ok_at=_iso(now), consecutive_failures=0,
                           failure_alarm=False)
            self.hb["ok_turns"] += 1
        except rulematch.StageBusy:
            # run-all or rules match is running the stage: not a failure, try again soon.
            self.hb["busy_turns"] += 1
            self.hb["state"] = "waiting"
            self.more = True
        except Exception as exc:  # noqa: BLE001 - the type only; a message may quote a rule
            self.hb["failed_turns"] += 1
            self.hb["consecutive_failures"] += 1
            self.hb["last_error"] = "stage_error" if isinstance(exc, _TurnFailed) else \
                "ledger_not_written" if isinstance(exc, _LedgerFailed) else type(exc).__name__
            alarm = self.hb["consecutive_failures"] >= self.settings.loop_failure_alarm
            self.hb.update(state="failing", failure_alarm=alarm)
            self.more = False
            log.error("match loop turn failed (%s); %d in a row", self.hb["last_error"],
                      self.hb["consecutive_failures"])
        for k in ("matches", "actions", "repeats", "refused"):
            self.hb[f"{k}_total"] += last[k]
        self.hb["last_turn"] = last
        self._save_heartbeat()
        return worked

    def _save_heartbeat(self) -> None:
        try:
            _write(self.state_dir / HEARTBEAT_FILE, self.hb)
        except OSError as exc:
            log.error("match loop heartbeat not written (%s)", type(exc).__name__)

    # ---- deciding and applying ----

    def _load_ledger(self, now: datetime.datetime) -> dict:
        ledger = read_ledger(self.state_dir, now)
        if ledger["checkpoint"] is None:
            # The first turn: matches stored before the loop first ran belong to records the
            # hourly run handles.
            ledger["checkpoint"] = {"seq": self._start_seq or 0}
        return ledger

    def _proxy_suspected(self, engine, now: datetime.datetime) -> bool:
        proxy = engine.proxy
        if not proxy:
            return False
        at = _parse(proxy.get("at"))
        return at is None or now - at < datetime.timedelta(
            hours=self.respond_settings.lookback_hours)

    @staticmethod
    def _limit(pb, source: str, ledger: dict, engine, now: datetime.datetime) -> Optional[str]:
        """Why this playbook may not run for this source now, or None: the once-only entry,
        the playbook's cooldown (the hourly run's last run for the source), the daily cap
        (the loop's and the hourly run's runs together) and one source's share of it."""
        if f"{source}|{pb.name}" in ledger["applied"]:
            return "repeat"
        last = _parse(engine.cooldowns.get(f"{pb.name}|{source}"))
        if last is not None and now - last < datetime.timedelta(minutes=pb.cooldown_minutes):
            return "cooldown"
        engine_runs = engine.counts.get(pb.name, 0) if engine.day == now.date().isoformat() \
            else 0
        if engine_runs + ledger["counts"].get(pb.name, 0) >= pb.max_runs_per_day:
            return "daily cap"
        if ledger["by_source"].get(f"{pb.name}|{source}", 0) >= source_share(pb):
            return "source share"
        return None

    def _gate(self, match: dict) -> Optional[str]:
        """Why no local step may touch this match's source, or None."""
        from agents.budget import ip_key
        from agents.respond import source_refusal

        if match.get("protocol") in UDP_PROTOCOLS:
            return "protocol may arrive over UDP"
        if match.get("format") == "suricata" and not match.get("protocol"):
            # Kept by source address only (not over TCP, or no sensor activity of the
            # source near it): the address may be forged.
            return "alert not tied to a sensor connection"
        try:
            return source_refusal(ip_key(str(match.get("src_ip", ""))), self.networks)
        except ValueError:
            return "no source key"

    def _act(self, now: datetime.datetime, last: dict) -> dict:
        from agents.budget import ip_key
        from agents.playbooks import loop_decidable, scope_and_rules_met, tier_of
        from agents.respond import EngineState

        s = self.settings
        ledger = self._load_ledger(now)
        cp = ledger["checkpoint"]
        reader = rulematch.MatchReader(rulematch.store_path(self.state_dir),
                                       titles=self.rules_settings.titles())
        rows = reader.after_seq(cp["seq"], s.loop_max_matches_per_turn)
        engine = EngineState(self.state_dir)
        proxy = self._proxy_suspected(engine, now) if rows else False
        ops: list = []                # (step, source holder, playbook)
        notes: list = []
        applied_now = 0
        more = len(rows) >= s.loop_max_matches_per_turn
        for row in rows:
            if applied_now >= s.loop_max_actions_per_turn:
                more = True
                break
            before = cp
            cp = {"seq": row["seq"]}
            if row.get("kind") not in ("event", "correlation"):
                continue
            last["matches"] += 1
            selected = [p for p in self._playbooks
                        if scope_and_rules_met(p.when, row.get("protocol", ""), [row])]
            if not selected:
                continue
            if not self.respond_enabled:
                last["refused"] += len(selected)
                continue
            gate = "proxy suspected" if proxy else self._gate(row)
            if gate is not None:
                last["refused"] += len(selected)
                continue
            source = ip_key(str(row["src_ip"]))
            for pb in selected:
                if applied_now >= s.loop_max_actions_per_turn:
                    # The turn's allowance ends inside this match: the checkpoint stays
                    # before it, and the next turn passes over the playbooks applied here
                    # (their ledger entries) and goes on with the rest.
                    cp, more = before, True
                    break
                why = self._limit(pb, source, ledger, engine, now)
                if why is not None:
                    last["repeats" if why == "repeat" else "refused"] += 1
                    continue
                steps = [st for st in pb.steps if tier_of(st) == "local"
                         and loop_decidable(st.only_if)
                         and (st.only_if is None or scope_and_rules_met(
                             st.only_if, row.get("protocol", ""), [row]))
                         and not (st.action == "plant_token" and not self.seed)]
                if not steps:
                    # Nothing here for the loop to apply: no run is counted and no entry
                    # is kept, so a later match that does meet a step still applies it.
                    continue
                hours = max(s.loop_action_ttl_hours, pb.cooldown_minutes / 60)
                ledger["applied"][f"{source}|{pb.name}"] = _iso(
                    now + datetime.timedelta(hours=hours))
                ledger["counts"][pb.name] = ledger["counts"].get(pb.name, 0) + 1
                share = f"{pb.name}|{source}"
                ledger["by_source"][share] = ledger["by_source"].get(share, 0) + 1
                applied_now += 1
                holder = types.SimpleNamespace(src_ip=str(row["src_ip"]))
                ops.extend((st, holder, pb) for st in steps)
                last["actions"] += 1
                notes.append({"at": _iso(now), "source": source, "playbook": pb.name,
                              "rules": [{"source_id": row["source_id"],
                                         "rule_id": row["rule_id"], "kind": row["kind"]}],
                              "steps": [st.action for st in steps]})
        ledger["checkpoint"] = cp
        if len(ledger["applied"]) > MAX_LEDGER_ENTRIES:
            ledger["applied"] = dict(sorted(ledger["applied"].items(),
                                            key=lambda kv: kv[1])[-MAX_LEDGER_ENTRIES:])
        # The ledger first: when it cannot be written nothing is applied (the turn fails
        # and backs off), so a broken ledger never re-applies and snapshots every turn. A
        # stop after it and before the update loses this turn's local steps; the hourly run
        # applies them with the record.
        try:
            _write(self.state_dir / LEDGER_FILE, ledger)
        except OSError:
            raise _LedgerFailed("the match loop ledger was not written") from None
        if ops:
            self._apply(ops, now)
        if notes:
            self._save_notes(notes, now)
        return {"more": more}

    def _apply(self, ops: list, now: datetime.datetime) -> None:
        """Every local step of the turn in one per-source state update (under its lock);
        planted tokens are added to the honeytoken registry, as the hourly run does."""
        from agents.respond import _apply_local, register_source_tokens
        from agents.source_state import SourceState, update

        if self._apply_hook is not None:
            self._apply_hook(ops)

        def mutate(state: SourceState) -> SourceState:
            entries = dict(state.entries)
            for step, holder, pb in ops:
                _apply_local(entries, step, holder, pb, now)
            return SourceState(entries=entries)

        rs = self.respond_settings
        new_state, _snapshot = update(self.source_state_file, self.state_dir, mutate, now,
                                      keep_snapshots=rs.snapshot_keep,
                                      keep_days=rs.snapshot_keep_days)
        if self.seed and any(step.action == "plant_token" for step, _h, _p in ops):
            register_source_tokens(self.reports_dir, new_state, self.seed)

    def _save_notes(self, new: list, now: datetime.datetime) -> None:
        cutoff = now - datetime.timedelta(days=NOTES_DAYS)
        kept = [n for n in read_notes(self.state_dir) if (_parse(n.get("at")) or now) >= cutoff]
        _write(self.state_dir / NOTES_FILE,
               {"version": NOTES_VERSION, "notes": (kept + new)[-MAX_NOTES:]})
