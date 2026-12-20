"""Telnet trap: login/password prompts, then the persona shell (or a tiny canned shell).

After login every line goes through ``agents.hooks.persona_invoke`` when
``ctx.persona_history`` is set (budgets enforced there); otherwise a deterministic minimal
shell answers (``agents.shell``, shared with the SSH fallback). Nothing is ever executed.

Replies can carry binary bytes (a loader reading ``/bin/echo``): they go out exactly as the
shell made them (``shell.wire``), with a 0xFF byte doubled as Telnet requires, and the event
log keeps a printable copy (``shell.printable``).
"""

from __future__ import annotations

from typing import Optional

from listeners.base import ConnClosed, Conn, ListenerContext, ServiceSettings, start_tcp

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
ECHO, SGA = 1, 3
END_OF_SESSION = "YYY-END-OF-SESSION-YYY"
MAX_LOGIN_TRIES = 3
RESPONSE_LOG_CAP = 2048


class TelnetReader:
    """Line reader that strips IAC negotiation (state survives chunk boundaries).

    ``iac_seen``: the client sent Telnet negotiation at least once. With ``timing`` attached
    (``attach``, the acknowledge probe), each chunk's line characters, backspaces and line
    end are counted for ``agents.keytiming``; nothing of their content is kept."""

    def __init__(self, conn: Conn) -> None:
        self.conn = conn
        self.buf = bytearray()
        self.lines: list[bytes] = []
        self.state = "data"     # data | iac | opt | sb | sb_iac
        self.last_cr = False
        self.iac_seen = False
        self.timing = None      # agents.keytiming.KeyTiming while the first line is measured

    def attach(self, timing) -> None:
        """Measure the next line with ``timing``. A line already waiting arrived ahead of
        the prompt; a partial one counts as one chunk."""
        self.timing = timing
        if timing is None:
            return
        timing.terminal = timing.terminal or self.iac_seen
        if self.lines:
            timing.mark_ahead()
        elif self.buf:
            timing.chunk(min(len(self.buf), self.conn.ctx.limits.max_line_bytes))

    def feed(self, chunk: bytes) -> None:
        timing = self.timing if self.timing is not None and not self.timing.done else None
        keys = backspaces = 0
        ended = followed = False
        for b in chunk:
            st = self.state
            if st == "iac":
                if b == IAC:
                    self.buf.append(IAC)
                    self.state = "data"
                elif b in (DO, DONT, WILL, WONT):
                    self.state = "opt"
                elif b == SB:
                    self.state = "sb"
                else:
                    self.state = "data"
                continue
            if st == "opt":
                self.state = "data"
                continue
            if st == "sb":
                if b == IAC:
                    self.state = "sb_iac"
                continue
            if st == "sb_iac":
                self.state = "data" if b == SE else "sb"
                continue
            if b == IAC:
                self.state = "iac"
                if not self.iac_seen:
                    self.iac_seen = True
                    if self.timing is not None:
                        self.timing.terminal = True
                continue
            if b in (0x0A, 0x00) and self.last_cr:
                self.last_cr = False
                continue
            if b == 0x00:       # NUL is padding on the wire, never part of a line
                continue
            self.last_cr = b == 0x0D
            if timing is not None:
                if ended:
                    followed = True
                elif b in (0x0D, 0x0A):
                    if self.buf or keys or timing.chunks:
                        ended = True
                    else:
                        timing.chunk(0, empty_line=True)    # an empty line starts again
                else:
                    keys += 1
                    backspaces += b in (0x08, 0x7F)
            if b in (0x0D, 0x0A):
                self.lines.append(bytes(self.buf))
                self.buf.clear()
            elif b in (0x08, 0x7F):
                if self.buf:
                    self.buf.pop()
            else:
                self.buf.append(b)
            if len(self.buf) > self.conn.ctx.limits.max_line_bytes:
                self.conn.emit("limit", "Line too long", data={"reason": "max_line_bytes"})
                raise ConnClosed("max_line_bytes")
        if timing is not None and (keys or ended):
            timing.chunk(keys, backspaces, ended=ended, followed=followed)

    async def readline(self) -> str:
        while not self.lines:
            self.feed(await self.conn.read_some(4096))
        return self.lines.pop(0).decode("utf-8", errors="replace")


def _identity(ctx: ListenerContext) -> tuple[str, str, str]:
    """(hostname, os_pretty_name, kernel) from the scenario or neutral defaults."""
    if ctx.scenario is not None:
        ident = ctx.scenario.scenario.identity
        return ctx.scenario.hostname, ident.os_pretty_name, ident.kernel
    from agents.shell import Host

    host = Host()
    return host.hostname, host.os_pretty_name, host.kernel


def canned_shell(ctx: ListenerContext, user: str, line: str, cwd: str,
                 src_ip: Optional[str] = None, session=None) -> tuple[str, bool]:
    """Deterministic shell (``agents.shell``, the same answers as the SSH fallback).
    ``session`` (``shell.Session``) carries the working directory and the files the session
    wrote between lines. Returns (output, close)."""
    from agents import shell

    parts = line.split()
    if not parts:
        return "", False
    if parts[0] in ("exit", "logout", "quit"):
        return "logout\r\n", True
    out = shell.reply(shell.host_for(ctx.scenario, ctx.seed), line, user=user,
                      interactive=True, cwd=cwd, src_ip=src_ip, session=session)
    return _crlf(out), False


def _windows(ctx: ListenerContext) -> bool:
    """True when the scenario names a Windows OS profile (``[identity] os``)."""
    prof = getattr(ctx.scenario, "os_profile", None) if ctx.scenario is not None else None
    return prof is not None and prof.windows


# What Microsoft Telnet Server prints after a login, before the first prompt.
WINDOWS_WELCOME = ("*" + "=" * 63 + "\r\nMicrosoft Telnet Server.\r\n*" + "=" * 63 + "\r\n")


async def _login(conn: Conn, reader: TelnetReader, host: str) -> Optional[str]:
    windows = _windows(conn.ctx)
    for _ in range(MAX_LOGIN_TRIES):
        await conn.write("login: " if windows else f"{host} login: ")
        user = (await reader.readline()).strip()
        if not conn.command():
            return None
        if not user:
            continue
        await conn.write(bytes([IAC, WILL, ECHO]) + (b"password: " if windows else b"Password: "))
        password = await reader.readline()
        await conn.write(bytes([IAC, WONT, ECHO]) + b"\r\n")
        if conn.login(user, password):
            return user
        await conn.write("\r\nThe handle is invalid.\r\n\r\nLogin Failed\r\n\r\n" if windows
                         else "\r\nLogin incorrect\r\n")
    return None


def _crlf(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\n", "\r\n")


def _wire(text: str) -> bytes:
    """A reply as Telnet data: its exact bytes, with IAC (0xFF) doubled."""
    from agents.shell import wire

    return wire(text).replace(b"\xff", b"\xff\xff")


def _logged(text: str) -> str:
    from agents.shell import printable

    return printable(text[:RESPONSE_LOG_CAP])[:RESPONSE_LOG_CAP]


def _step(resp) -> dict:
    """The reply step (``agents.hooks.persona_invoke``) for the command event."""
    step = getattr(resp, "reply_step", None)
    return {"step": step[:16]} if isinstance(step, str) else {}


def _note_cut(conn: Conn, user: str, resp) -> None:
    """One ``notice`` event when the persona reply was cut back to one round
    (``agents.onereply``): counts and a short sample of what the model invented, which is
    never an input of the client's. One ``notice`` event per persona retry, with its
    reason, and one when a learned reply answered (``agents.learned``)."""
    cut = getattr(resp, "reply_cut", None)
    if isinstance(cut, dict):
        conn.emit("notice", "Reply cut", username=user, data=cut)
    learned = getattr(resp, "learned_reply", None)
    if isinstance(learned, dict):
        conn.emit("notice", "Learned reply", username=user, data=learned)
    retries = getattr(resp, "persona_retry", None)
    if isinstance(retries, list):
        for attempt, reason in enumerate(retries, 1):
            conn.emit("notice", "Persona retry", username=user,
                      data={"reason": str(reason)[:32], "attempt": attempt})
    _note_ack(conn, user, getattr(resp, "ack_events", None))


def _note_ack(conn: Conn, user: str, events) -> None:
    """One ``notice`` event per acknowledge probe step (``agents.ackprobe``)."""
    if isinstance(events, list):
        for message, fields in events:
            conn.emit("notice", message, username=user, data=dict(fields))


async def _persona_session(conn: Conn, reader: TelnetReader, user: str) -> None:
    from agents import hooks

    ctx = conn.ctx
    refusal = hooks.session_open(conn.task_name, conn.src_ip)
    if refusal is not None:
        conn.emit("limit", "Persona session refused", data={"reason": "budget_session"})
        await conn.write(_crlf(refusal))
        return
    llm_config = {"configurable": {"session_id": conn.task_name}}
    try:
        async def ask(text: str, counts: bool = True):
            return await hooks.persona_invoke(
                ctx.persona_history, session_id=conn.task_name, src_ip=conn.src_ip,
                username=user, text=text, interactive=True, llm_config=llm_config,
                counts_as_command=counts, scenario=ctx.scenario)

        first = await ask("", counts=False)
        _note_cut(conn, user, first)
        content = str(getattr(first, "content", ""))
        await conn.write(_crlf(content))
        if getattr(first, "budget_exceeded", False):
            conn.emit("limit", "Persona budget exceeded", data={"reason": "budget"})
            return
        while True:
            line = hooks.clip_input(await reader.readline())
            if not conn.command():
                return
            resp = await ask(line)
            content = str(getattr(resp, "content", ""))
            exceeded = bool(getattr(resp, "budget_exceeded", False))
            conn.emit("command", "Telnet input", username=user,
                      data={"input": line, "response": _logged(content),
                            "persona": True, "budget_exceeded": exceeded,
                            **_step(resp)})
            conn.capture("telnet_input", line)
            _note_cut(conn, user, resp)
            if content == END_OF_SESSION:
                return
            await conn.write(_wire(_crlf(content)))
            if exceeded:
                return
    finally:
        _note_ack(conn, user, hooks.ack_close(conn.task_name))
        hooks.session_close(conn.task_name, ctx.persona_sessions)


async def _windows_session(conn: Conn, reader: TelnetReader, user: str) -> None:
    """The deterministic cmd.exe (``agents.winshell``) behind Microsoft Telnet Server."""
    from agents import winshell
    from agents.shell import Session

    host = winshell.host_for(conn.ctx.scenario, conn.ctx.seed)
    logged = user                      # the events keep the name as typed
    user = winshell.safe_user(user)    # the shell shows it without escapes, bounded
    session = Session(cwd=host.home(user))
    await conn.write(WINDOWS_WELCOME)
    while True:
        await conn.write(f"{session.cwd}>")     # Telnet Server's cmd.exe: the plain $P$G prompt
        line = await reader.readline()
        if not conn.command():
            return
        text = line.strip()
        close = text.lower() in ("exit", "logout")
        out = "" if not text or close else winshell.reply(
            host, text, user=user, interactive=True, cwd=session.cwd, src_ip=conn.src_ip,
            session=session)
        conn.emit("command", "Telnet input", username=logged,
                  data={"input": line, "response": _logged(out), "persona": False})
        conn.capture("telnet_input", line)
        if close:
            return
        await conn.write(_wire(_crlf(out)))


async def _canned_session(conn: Conn, reader: TelnetReader, user: str) -> None:
    from agents import hooks
    from agents.shell import Session, prompt_path

    if _windows(conn.ctx):
        await _windows_session(conn, reader, user)
        return
    host, os_name, _ = _identity(conn.ctx)
    home = "/root" if user == "root" else f"/home/{user}"
    sigil = "#" if user == "root" else "$"
    session = Session(cwd=home)
    await conn.write(f"Welcome to {os_name}\r\n\r\n")
    try:
        while True:
            await conn.write(f"{user}@{host}:{prompt_path(session.cwd, home)}{sigil} ")
            line = await reader.readline()
            if not conn.command():
                return
            # The acknowledge probe (agents.ackprobe): its command is answered here.
            local, events = hooks.ack_line(conn.task_name, conn.src_ip, line,
                                           interactive=True, scenario=conn.ctx.scenario)
            if local is not None:
                out, close = local + "\r\n", False
            else:
                out, close = canned_shell(conn.ctx, user, line.strip(), home, conn.src_ip,
                                          session)
                if not close:
                    out, more = hooks.ack_mark(conn.task_name, out, prompt_follows=False)
                    events += more
            conn.emit("command", "Telnet input", username=user,
                      data={"input": line, "response": _logged(out), "persona": False})
            conn.capture("telnet_input", line)
            _note_ack(conn, user, events)
            await conn.write(_wire(out))
            if close:
                return
    finally:
        _note_ack(conn, user, hooks.ack_close(conn.task_name))


async def start(ctx: ListenerContext, settings: ServiceSettings) -> list:
    from agents import hooks

    async def handle(conn: Conn) -> None:
        reader = TelnetReader(conn)
        host, os_name, _ = _identity(ctx)
        await conn.write(bytes([IAC, WILL, SGA, IAC, DO, 24]))   # SGA, ask terminal type
        banner = settings.banner or f"{os_name}"
        await conn.write(f"{banner}\r\n\r\n")
        user = await _login(conn, reader, host)
        if user is None:
            return
        if hooks.ack_probe() is not None:
            # The acknowledge probe measures the first command line (agents.keytiming): a
            # client that never negotiated Telnet options counts as no terminal, and one
            # whole line may come from a client in line mode, typed or not.
            reader.attach(hooks.ack_timing(conn.task_name, conn.src_ip,
                                           terminal=reader.iac_seen, scenario=ctx.scenario,
                                           line_mode=True))
        if ctx.persona_history is not None:
            await _persona_session(conn, reader, user)
        else:
            await _canned_session(conn, reader, user)

    return [await start_tcp(ctx, "telnet", settings.port, handle)]
