"""Spend and concurrency limits for model calls, enforced in code.

Attackers can try to burn money, so every model call is checked here first. When a limit
is hit the caller does not call the model; it returns a canned response.

- Per-session counters (commands, tokens) and concurrency are in memory.
- Daily counters (global and per source) live in a small JSON state file updated
  read-modify-write under an exclusive file lock, so several processes on one host (SSH
  server, listeners) share one daily cap and a restart does not reset the day.
- Tokens are reserved (charged) before the call from an estimate and corrected afterwards,
  so admission is exact against estimates: the daily caps are checked and the estimate
  charged in one locked transaction, and processes sharing the state file cannot both take
  the last of a cap. A call's real usage can differ from its estimate, and the correction
  is applied after the call, so with several calls in flight a cap can be passed by the sum
  of their estimate errors (up to the number of simultaneous calls times one error).
  Failed and timed-out calls keep their reserved charge. The limits count estimated
  tokens, not provider billing. If the state file cannot be written, charges accepted here
  are kept in memory and added back on every later read of the file.
- IPv6 sources are keyed on their /64.
- Per session, at most ``max_model_commands_per_session`` commands are answered by the
  model; after that the deterministic shell answers (the session stays open). Answers
  given without a model call (local, cached, learned) do not count toward it.
- Per-source mode from the response playbooks (``mode_provider``): ``shallow`` refuses all
  model calls for that source (canned replies); ``deep`` doubles its per-session and
  per-source limits. The global daily cap never changes.
"""

from __future__ import annotations

import contextlib
import datetime
import fcntl
import ipaddress
import json
import logging
import math
import os
import tempfile
import time
from configparser import ConfigParser
from dataclasses import dataclass, field
from typing import Optional

CANNED_INTERACTIVE = "-bash: fork: retry: Resource temporarily unavailable\r\n"
CANNED_NON_INTERACTIVE = "bash: fork: Resource temporarily unavailable\n"
CANNED_CONNECTION_REFUSED = "ssh_exchange_identification: read: Connection reset by peer\r\n"
SUMMARY_SKIPPED = "Summary skipped: no model-backed commands or budget exhausted. Judgement: UNKNOWN"

OUTPUT_ESTIMATE_TOKENS = 512    # reserved per call for the response
MAX_IP_ENTRIES = 20_000         # bound on per-source daily entries in the state file

log = logging.getLogger(__name__)


def ip_key(ip: str) -> str:
    """Per-source key: the address for IPv4, the /64 for IPv6."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip[:64]
    if addr.version == 6:
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(ipaddress.ip_network(f"{addr}/64", strict=False))
    return str(addr)


@dataclass
class BudgetConfig:
    max_line_bytes: int = 2048
    max_commands_per_session: int = 200
    max_model_commands_per_session: int = 50
    max_tokens_per_session: int = 400_000
    max_tokens_per_ip_per_day: int = 1_000_000
    max_tokens_per_day: int = 3_000_000
    max_concurrent_sessions: int = 20
    max_concurrent_sessions_per_ip: int = 3
    reply_cache_entries: int = 2000      # model replies kept for identical replays; 0 = off
    reply_cache_max_age: int = 21600     # seconds a cached reply may be served
    state_file: Optional[str] = None

    @classmethod
    def from_config(cls, config: ConfigParser, base_dir: str,
                    data_dir: Optional[str] = None) -> "BudgetConfig":
        """Build from ``[budget]``. A relative ``state_file`` resolves under ``data_dir``
        (the writable data directory) when given, else under ``base_dir``."""
        section = config["budget"] if "budget" in config else {}
        defaults = cls()
        values: dict = {}
        for name in ("max_line_bytes", "max_commands_per_session",
                     "max_model_commands_per_session", "max_tokens_per_session",
                     "max_tokens_per_ip_per_day", "max_tokens_per_day",
                     "max_concurrent_sessions", "max_concurrent_sessions_per_ip",
                     "reply_cache_entries", "reply_cache_max_age"):
            raw = section.get(name) if name in section else None
            value = int(raw) if raw is not None else getattr(defaults, name)
            if value < 0:
                raise ValueError(f"[budget] {name} must be >= 0")
            values[name] = value
        state_file = str(section.get("state_file", "budget_state.json")).strip()
        if state_file and not os.path.isabs(state_file):
            state_file = os.path.join(data_dir or base_dir, state_file)
        values["state_file"] = state_file or None
        return cls(**values)


def text_units(text: str) -> int:
    """Length in ASCII-character units: an ASCII character is 1, any other character twice
    its UTF-8 size (a CJK character 6, so 1.5 tokens), which keeps estimates for non-ASCII
    text at or above what common tokenizers charge for it."""
    if text.isascii():
        return len(text)
    return sum(1 if c.isascii() else 2 * len(c.encode("utf-8", "surrogatepass")) for c in text)


def estimate_tokens(units: int) -> int:
    """Tokens for ``units`` ASCII-character units (``text_units``), four per token."""
    return max(1, int(units) // 4)


def estimate_text_tokens(text: str) -> int:
    return estimate_tokens(text_units(text))


def count_message_tokens(messages) -> int:
    """History trim counter: LangChain's approximate count (four characters per token plus
    per-message overhead) raised by the extra weight of non-ASCII text."""
    from langchain_core.messages.utils import count_tokens_approximately

    base = count_tokens_approximately(messages)
    extra = 0
    for m in messages:
        content = m.content if isinstance(m.content, str) else str(m.content)
        extra += text_units(content) - len(content)
    return base + extra // 4


def _today() -> str:
    return datetime.datetime.now(datetime.timezone.utc).date().isoformat()


def _valid_count(value) -> bool:
    return (isinstance(value, int) and not isinstance(value, bool) and value >= 0) or (
        isinstance(value, float) and math.isfinite(value) and value >= 0 and value.is_integer())


def _prune(counters: dict, key) -> None:
    """Keep at most MAX_IP_ENTRIES entries, dropping those with the smallest ``key``."""
    if len(counters) > MAX_IP_ENTRIES:
        for k, _ in sorted(counters.items(), key=key)[: len(counters) - MAX_IP_ENTRIES]:
            counters.pop(k, None)


class DailyState:
    """{day, global_tokens, ip_tokens} shared through a locked JSON file (or memory only)."""

    def __init__(self, path: Optional[str]) -> None:
        self.path = path
        self.day = _today()
        self.global_tokens = 0
        self.ip_tokens: dict[str, int] = {}
        self._last_error_log = float("-inf")
        self._unsaved_global = 0                 # accepted here, not yet in the state file
        self._unsaved_ip: dict[str, int] = {}

    def _error(self, message: str, *args) -> None:
        now = time.monotonic()
        if now - self._last_error_log > 60:
            self._last_error_log = now
            log.error(message, *args)

    def _parse(self, text: str) -> tuple[int, dict[str, int]]:
        data = json.loads(text) if text.strip() else {}
        if not isinstance(data, dict):
            raise ValueError("state is not an object")
        if data.get("day") != _today():
            return 0, {}
        g = data.get("global_tokens", 0)
        ips = data.get("ip_tokens", {})
        if not _valid_count(g) or not isinstance(ips, dict):
            raise ValueError("invalid counters")
        out: dict[str, int] = {}
        for k, v in ips.items():
            if not isinstance(k, str) or not _valid_count(v):
                raise ValueError("invalid per-source counter")
            out[k] = int(v)
        return int(g), out

    def update(self, ip: Optional[str], delta: int) -> None:
        """Add ``delta`` tokens (may be negative) and refresh the in-memory view."""
        self.transact(ip, delta)

    def transact(self, ip: Optional[str], delta: int, check=None) -> Optional[str]:
        """Charge ``delta`` tokens in one exclusive transaction on the shared lock file.

        Under the lock the day's counters are reloaded, ``check(global_used, ip_used)``
        (when given) decides from those fresh counters, and only an accepted charge is
        persisted. Returns the refusal reason from ``check``, or None once charged. A
        refusal writes nothing.

        If the state cannot be read or written, the decision is made on the in-memory
        counters, the failure is logged, and every accepted charge that is not on disk is
        remembered (``_unsaved``) and added back whenever the file is read again, so a
        later reload of an older file cannot reset spend this process already accepted.
        """
        self._new_day()
        if not self.path:
            return self._admit(ip, delta, check, remember=False)
        decided = False
        reason: Optional[str] = None
        try:
            directory = os.path.dirname(os.path.abspath(self.path))
            os.makedirs(directory, exist_ok=True)
            with open(self.path + ".lock", "a+") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)      # released when the file is closed
                try:
                    with open(self.path, encoding="utf-8") as f:
                        text = f.read()
                except FileNotFoundError:
                    text = ""
                self._load(text)
                reason = self._admit(ip, delta, check)
                decided = True
                if reason is None:
                    self._write(directory)
        except OSError as exc:
            if not decided:
                reason = self._admit(ip, delta, check)
            if reason is None:
                # Enforced in memory, but the day resets on restart and other processes do
                # not see this spend. Make that loud.
                self._error("BUDGET STATE NOT PERSISTED: cannot write %s (%s); daily caps "
                            "reset on restart and are not shared across processes",
                            self.path, exc)
        return reason

    def _new_day(self) -> None:
        today = _today()
        if today != self.day:
            self.day, self.global_tokens, self.ip_tokens = today, 0, {}
            self._unsaved_global, self._unsaved_ip = 0, {}

    def _load(self, text: str) -> None:
        """Counters from the file's text, plus charges accepted here but never saved."""
        try:
            g, ips = self._parse(text)
        except (ValueError, TypeError):
            log.warning("budget state %s is malformed; starting the day from zero", self.path)
            g, ips = 0, {}
        self.day = _today()
        self.global_tokens = max(0, g + self._unsaved_global)
        self.ip_tokens = ips
        for key, delta in self._unsaved_ip.items():
            self.ip_tokens[key] = max(0, self.ip_tokens.get(key, 0) + delta)

    def _admit(self, ip: Optional[str], delta: int, check, remember: bool = True) -> Optional[str]:
        """Check, then charge, the in-memory counters. The charge is remembered as unsaved
        until a write succeeds."""
        if check is not None:
            reason = check(self.global_tokens, self.ip_tokens.get(ip, 0) if ip is not None else 0)
            if reason is not None:
                return reason
        self._apply(ip, delta)
        if remember:
            self._unsaved_global += delta
            if ip is not None:
                self._unsaved_ip[ip] = self._unsaved_ip.get(ip, 0) + delta
                _prune(self._unsaved_ip, key=lambda kv: abs(kv[1]))
        return None

    def _write(self, directory: str) -> None:
        """Replace the state file atomically; a failed write leaves no temporary file."""
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".budget-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"day": self.day, "global_tokens": self.global_tokens,
                           "ip_tokens": self.ip_tokens}, f)
            os.replace(tmp, self.path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
        self._unsaved_global, self._unsaved_ip = 0, {}

    def refresh(self) -> None:
        """Re-read the shared file (other processes' spend). Never writes or creates files."""
        self._new_day()
        if not self.path or not os.path.exists(self.path):
            return
        try:
            with open(self.path, encoding="utf-8") as f:
                fcntl.flock(f, fcntl.LOCK_SH)
                text = f.read()
            self._load(text)
        except OSError as exc:
            self._error("cannot read budget state %s: %s", self.path, exc)

    def _apply(self, ip: Optional[str], delta: int) -> None:
        self.global_tokens = max(0, self.global_tokens + delta)
        if ip is not None:
            self.ip_tokens[ip] = max(0, self.ip_tokens.get(ip, 0) + delta)
            _prune(self.ip_tokens, key=lambda kv: kv[1])


@dataclass
class _SessionState:
    ip: str                     # the source key (IPv4 address or IPv6 /64) the caps count by
    addr: str = ""              # the session's own address, which the source mode is read for
    commands: int = 0
    answered_locally: int = 0   # commands counted without a model call (local, cached, capped)
    cached: int = 0             # of those, model replies served from the reply cache
    learned: int = 0            # of those, replies served from the learned store
    model_cap_logged: bool = False
    tokens: int = 0
    history_chars: int = 0
    registered: bool = False


@dataclass
class Reservation:
    session_id: str
    ip: str
    tokens: int
    counts_as_command: bool


@dataclass
class Budget:
    config: BudgetConfig = field(default_factory=BudgetConfig)

    def __post_init__(self) -> None:
        # key -> "normal" | "deep" | "shallow"; set by entry points from per-source state.
        self.mode_provider = None
        self._sessions: dict[str, _SessionState] = {}
        self._open_by_ip: dict[str, int] = {}
        self.daily = DailyState(self.config.state_file)
        self.daily.refresh()

    # ---- input --------------------------------------------------------------------------

    def clip(self, text: str) -> str:
        limit = self.config.max_line_bytes
        encoded = text.encode("utf-8", errors="replace")
        if len(encoded) <= limit:
            return text
        return encoded[:limit].decode("utf-8", errors="ignore")

    # ---- sessions -----------------------------------------------------------------------

    def session_open(self, session_id: str, ip: str) -> Optional[str]:
        """Admit a session or return the reason it was refused."""
        key = ip_key(ip)
        if sum(self._open_by_ip.values()) >= self.config.max_concurrent_sessions:
            return "max_concurrent_sessions"
        if self._open_by_ip.get(key, 0) >= self.config.max_concurrent_sessions_per_ip:
            return "max_concurrent_sessions_per_ip"
        self._open_by_ip[key] = self._open_by_ip.get(key, 0) + 1
        self._sessions[session_id] = _SessionState(ip=key, addr=ip, registered=True)
        return None

    def session_close(self, session_id: str) -> None:
        state = self._sessions.pop(session_id, None)
        if state is None or not state.registered:
            return
        remaining = self._open_by_ip.get(state.ip, 0) - 1
        if remaining > 0:
            self._open_by_ip[state.ip] = remaining
        else:
            self._open_by_ip.pop(state.ip, None)

    def _session(self, session_id: str, ip: str) -> _SessionState:
        state = self._sessions.get(session_id)
        if state is None:  # not admitted via session_open (direct callers, tests)
            state = _SessionState(ip=ip_key(ip), addr=ip)
            self._sessions[session_id] = state
        return state

    def session_commands(self, session_id: str) -> Optional[int]:
        """Commands counted so far (model and canned), or None if never admitted."""
        state = self._sessions.get(session_id)
        return state.commands if state is not None and state.registered else None

    def session_started(self, session_id: str) -> bool:
        """Whether the session has had any turn counted or charged (admitted or not)."""
        state = self._sessions.get(session_id)
        return state is not None and (state.commands > 0 or state.tokens > 0
                                      or state.history_chars > 0)

    def model_commands(self, session_id: str) -> Optional[int]:
        """Commands the model answered so far, or None if the session was never admitted."""
        state = self._sessions.get(session_id)
        return state.commands - state.answered_locally \
            if state is not None and state.registered else None

    def model_answered(self, session_id: str) -> bool:
        """Whether a model reply (fresh, from the reply cache or learned) has answered a
        command in this session, so the session's state may differ from the host profile."""
        state = self._sessions.get(session_id)
        return state is not None and (state.commands > state.answered_locally
                                      or state.cached > 0 or state.learned > 0)

    def cached_commands(self, session_id: str) -> int:
        """Commands answered from the reply cache in this session."""
        state = self._sessions.get(session_id)
        return state.cached if state is not None else 0

    def learned_commands(self, session_id: str) -> int:
        """Commands answered from the learned store in this session."""
        state = self._sessions.get(session_id)
        return state.learned if state is not None else 0

    def model_cap(self, session_id: str, ip: str) -> int:
        """The session's ``max_model_commands_per_session`` (doubled for a ``deep``
        source)."""
        state = self._session(session_id, ip)
        factor = 2 if self._mode_of(state) == "deep" else 1
        return self.config.max_model_commands_per_session * factor

    def model_cap_reached(self, session_id: str, ip: str) -> bool:
        """True once the model has answered ``model_cap`` commands in the session."""
        state = self._session(session_id, ip)
        return state.commands - state.answered_locally >= self.model_cap(session_id, ip)

    def note_model_cap(self, session_id: str) -> bool:
        """True the first time it is called for a session (log the cap once)."""
        state = self._sessions.get(session_id)
        if state is None or state.model_cap_logged:
            return False
        state.model_cap_logged = True
        return True

    # ---- model calls --------------------------------------------------------------------

    def mode(self, address: str) -> str:
        """The source mode for ``address``. The provider is given the session's own address,
        not its /64 key, so a ``[known_sources]`` /128 inside a /64 with a mode stays exempt
        while the other addresses of that /64 keep the mode."""
        if self.mode_provider is None:
            return "normal"
        try:
            mode = self.mode_provider(address)
        except Exception:  # noqa: BLE001 - a broken state view must not lift limits
            return "normal"
        return mode if mode in ("normal", "deep", "shallow") else "normal"

    def _mode_of(self, state: _SessionState) -> str:
        return self.mode(state.addr or state.ip)

    def _session_reason(self, state: _SessionState, counts_as_command: bool,
                        extra_tokens: int = 0) -> Optional[str]:
        """Caps that depend only on this process's view of the session and the source mode."""
        mode = self._mode_of(state)
        if mode == "shallow":
            return "shallow_source"
        factor = 2 if mode == "deep" else 1
        if counts_as_command and state.commands >= self.config.max_commands_per_session * factor:
            return "max_commands_per_session"
        session_cap = self.config.max_tokens_per_session * factor
        if state.tokens + extra_tokens > session_cap or state.tokens >= session_cap:
            return "max_tokens_per_session"
        return None

    def _daily_reason(self, state: _SessionState, global_used: int, ip_used: int,
                      extra_tokens: int = 0) -> Optional[str]:
        """The per-source and host-wide daily caps, judged from the given counters."""
        factor = 2 if self._mode_of(state) == "deep" else 1
        ip_cap = self.config.max_tokens_per_ip_per_day * factor
        if ip_used >= ip_cap or ip_used + extra_tokens > ip_cap:
            return "max_tokens_per_ip_per_day"
        if global_used >= self.config.max_tokens_per_day or \
                global_used + extra_tokens > self.config.max_tokens_per_day:
            return "max_tokens_per_day"
        return None

    def estimate(self, session_id: str, ip: str, input_text: str) -> int:
        state = self._session(session_id, ip)
        return estimate_tokens(state.history_chars + text_units(input_text)) + OUTPUT_ESTIMATE_TOKENS

    def reserve(self, session_id: str, ip: str, input_text: str,
                counts_as_command: bool = True) -> tuple[Optional[str], Optional[Reservation]]:
        """Check every cap against the estimated cost and charge the estimate up front.

        The daily caps are checked and the estimate charged in one transaction on the shared
        state file, so concurrent processes cannot both take the last of a cap. The
        session's own counters change only once the charge is accepted."""
        state = self._session(session_id, ip)
        est = self.estimate(session_id, ip, input_text)
        reason = self._session_reason(state, counts_as_command, est)
        if reason is not None:
            return reason, None
        reason = self.daily.transact(
            state.ip, est,
            lambda global_used, ip_used: self._daily_reason(state, global_used, ip_used, est))
        if reason is not None:
            return reason, None
        if counts_as_command:
            state.commands += 1
        state.tokens += est
        return None, Reservation(session_id, state.ip, est, counts_as_command)

    def count_command(self, session_id: str, ip: str, cached: bool = False,
                      learned: bool = False) -> Optional[str]:
        """Count a command answered without a model call (canned, local, ``cached`` or
        ``learned``).
        Only the per-session command cap and the source's mode apply; no tokens are
        charged, and it does not count toward the model cap."""
        state = self._session(session_id, ip)
        mode = self._mode_of(state)
        if mode == "shallow":
            return "shallow_source"
        factor = 2 if mode == "deep" else 1
        if state.commands >= self.config.max_commands_per_session * factor:
            return "max_commands_per_session"
        state.commands += 1
        state.answered_locally += 1
        state.cached += 1 if cached else 0
        state.learned += 1 if learned else 0
        return None

    def add_history(self, session_id: str, ip: str, input_text: str, output_text: str) -> None:
        """A turn answered without the model that was still added to the chat history: it
        is resent with every later model call, so the pre-call estimate counts it."""
        state = self._session(session_id, ip)
        state.history_chars += text_units(input_text) + text_units(output_text)

    def commit(self, res: Reservation, input_text: str, output_text: str,
               usage_tokens: Optional[int] = None) -> int:
        """Replace the reserved estimate with the actual cost. Returns tokens charged."""
        state = self._sessions.get(res.session_id) or _SessionState(ip=res.ip)
        state.history_chars += text_units(input_text) + text_units(output_text)
        if usage_tokens is not None and usage_tokens > 0:
            actual = int(usage_tokens)
        else:
            # The whole session history is resent each call, so estimate from it.
            actual = estimate_tokens(state.history_chars)
        delta = actual - res.tokens
        state.tokens = max(0, state.tokens + delta)
        if delta:
            self.daily.update(res.ip, delta)
        return actual

    def record(self, session_id: str, ip: str, input_text: str, output_text: str,
               usage_tokens: Optional[int] = None, counts_as_command: bool = True) -> int:
        """Charge a call that was not reserved (reserve + commit in one step)."""
        state = self._session(session_id, ip)
        if counts_as_command:
            state.commands += 1
        res = Reservation(session_id, state.ip, 0, counts_as_command)
        return self.commit(res, input_text, output_text, usage_tokens)

    # ---- introspection ------------------------------------------------------------------

    @property
    def global_tokens(self) -> int:
        return self.daily.global_tokens

    def ip_tokens(self, ip: str) -> int:
        return self.daily.ip_tokens.get(ip_key(ip), 0)

    def open_sessions(self) -> int:
        return sum(self._open_by_ip.values())
