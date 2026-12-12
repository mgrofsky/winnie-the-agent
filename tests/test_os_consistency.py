"""Every trap tells the same story about the host's operating system.

For each shipped OS profile, a scenario that names it enables every trap these tests can
drive; each is driven over loopback (HTTP, FTP with a directory listing, SMTP, Telnet with a
login and commands, Redis, MySQL's greeting, MCP, the model-server trap and SIP) and the SQL
engines and the SSH persona are read through their own interfaces. Nothing any of them says
may hold a string of the other family: the profile's own ``deny`` list, and on Windows an
``OpenSSH_`` identification without ``for_Windows``.
"""

from __future__ import annotations

import asyncio
import json
import re
from configparser import ConfigParser
from types import SimpleNamespace

import pytest

from agents import hooks
from agents.budget import Budget, BudgetConfig
from tests.agent_fakes import FakeJsonLLM
from listeners.base import resolve_settings
from listeners.redis import RedisSession
from listeners.sqlfake import FakeSql
from scenarios.osprofile import list_profiles, load_profile
from tests.os_helpers import DRIVEN, SEED, _ctx, _ftp, _http, _read, _scenario, _start, _talk

HTTP_PATHS = ("/", "/no-such-page", "/index.html", "/default.aspx", "/x/test.aspx",
              "/handler.ashx", "/web.config", "/.env", "/robots.txt", "/wp-login.php",
              "/server-status", "/iisstart.htm", "/trace.axd", "/Account/Login.aspx",
              "/aspnet_client/", "/favicon.ico")
SHELL_LINES = ("", "ver", "hostname", "whoami", "dir", "systeminfo", "ipconfig", "uname -a",
               "cat /etc/passwd", "ls -la", "id", "ps aux", "nosuchtool", "cd C:\\inetpub",
               "type web.config", "net user", "exit")


async def _telnet(port: int) -> str:
    sends = [b"Administrator\r\n", b"pw\r\n"] + [f"{t}\r\n".encode() for t in SHELL_LINES[1:-1]]
    return await _talk(port, sends)


MCP_INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                       "clientInfo": {"name": "c", "version": "1"}}}
MCP_CALLS = [
    {"method": "tools/list"}, {"method": "resources/list"},
    {"method": "resources/read", "params": {"uri": "file:///srv/mcp-tools/README.md"}},
    {"method": "resources/read", "params": {"uri": "file:///C:/mcp-tools/README.md"}},
    {"method": "tools/call", "params": {"name": "run_command", "arguments": {"command": "whoami"}}},
    {"method": "tools/call", "params": {"name": "run_command",
                                        "arguments": {"command": "nosuch --flag"}}},
    {"method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "README.md"}}},
]


async def _mcp(port: int) -> str:
    raw = await _talk(port, [_http("/mcp", "POST", json.dumps(MCP_INIT), "application/json")],
                      first=False)
    sid = re.search(r"[Mm]cp-[Ss]ession-[Ii]d: (\S+)", raw)
    assert sid, raw
    out = [raw]
    for i, call in enumerate(MCP_CALLS, 2):
        body = json.dumps({"jsonrpc": "2.0", "id": i, **call})
        req = _http("/mcp", "POST", body, "application/json").replace(
            b"Connection: close", f"Mcp-Session-Id: {sid[1]}\r\nConnection: close".encode())
        out.append(await _talk(port, [req], first=False))
    return "\n".join(out)


async def _sql_wire(name: str, port: int) -> str:
    """Postgres and MSSQL over loopback: log in and ask for the version and paths."""
    if name == "postgres":
        from tests.test_listeners_postgres import connect, query

        r, w, msgs = await connect(port, "postgres", "pw", db="postgres")
        texts = [body.decode("latin-1") for _, body in msgs]
        for sql in ("SELECT version()", "SHOW data_directory", "SHOW lc_collate", "SELECT nosuch()"):
            texts.append(repr(await query(r, w, sql)))
    else:
        from tests.test_listeners_mssql import batch, login

        r, w, toks = await login(port, "sa", "pw")
        texts = [repr(toks)]
        for sql in ("SELECT @@VERSION", "SELECT SERVERPROPERTY('Edition')",
                    "SELECT @@MICROSOFTVERSION", "EXEC xp_cmdshell 'whoami'"):
            texts.append(repr(await batch(r, w, sql)))
    w.close()
    return "\n".join(texts)


async def _wire(scen, model: FakeJsonLLM) -> dict[str, str]:
    out: dict[str, str] = {}
    for name in DRIVEN:
        ctx = _ctx(scen)
        ctx.json_llm = model                  # every model-backed path records what it sends
        ctx.budget = Budget()
        servers, port = await _start(ctx, name, scen)
        try:
            if name in ("postgres", "mssql"):
                out[name] = await _sql_wire(name, port)
            elif name == "http":
                out[name] = "".join([await _talk(port, [_http(p)], first=False) for p in HTTP_PATHS])
            elif name == "ftp":
                out[name] = await _ftp(port)
            elif name == "smtp":
                out[name] = await _talk(port, [b"EHLO client.example.com\r\n", b"HELP\r\n",
                                               b"MAIL FROM:<a@example.com>\r\n",
                                               b"RCPT TO:<b@elsewhere.example>\r\n",
                                               b"NOSUCH\r\n", b"QUIT\r\n"])
            elif name == "telnet":
                out[name] = await _telnet(port)
            elif name == "redis":
                out[name] = await _talk(port, [b"INFO\r\n", b"CONFIG GET dir\r\n"], first=False)
            elif name == "mysql":
                # the version and the auth plugin; the salt bytes between are random
                parts = (await _talk(port, []))[5:].split("\x00")
                out[name] = f"{parts[0]} {parts[-2] if len(parts) > 1 else ''}"
            elif name == "mcp":
                out[name] = await _mcp(port)
            elif name == "llm":
                out[name] = "".join([await _talk(port, [_http(p)], first=False)
                                     for p in ("/", "/api/version", "/api/tags", "/v1/models")])
            elif name == "sip":
                req = ("OPTIONS sip:100@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/TCP 127.0.0.1:5999;"
                       "branch=z9hG4bK1\r\nFrom: <sip:a@127.0.0.1>;tag=1\r\nTo: <sip:100@127.0.0.1>"
                       "\r\nCall-ID: 1@x\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n")
                out[name] = await _talk(port, [req.encode()], first=False)
        finally:
            for s in servers:
                s.close()
    return out


class _Conn:
    def __init__(self, ctx) -> None:
        self.ctx = ctx
        self.task_name = "consistency"


def _sql(scen) -> str:
    ctx = _ctx(scen)
    settings = resolve_settings(ConfigParser(), scen)
    texts = []
    for dialect in ("postgres", "mysql", "mssql"):
        eng = FakeSql(_Conn(ctx), dialect, "admin", "", version=settings[dialect].version)
        texts.append(eng.full_version())
        values = (eng.pg_params() if dialect == "postgres" else eng.mysql_vars()
                  if dialect == "mysql" else eng.mssql_vars())
        texts += [str(v) for v in values.values()]
        if dialect == "mssql":
            texts += [str(eng.server_property(p)) for p in ("Edition", "ProductUpdateLevel")]
    return "\n".join(texts)


class _History:
    """A model stand-in: plain output, or a reply that breaks character (``broken``)."""

    def __init__(self, broken: bool = False) -> None:
        self.calls: list = []
        self.broken = broken

    async def ainvoke(self, inputs, config=None):
        self.calls.append(inputs)
        text = "As an AI language model I cannot run commands." if self.broken else "output"
        return SimpleNamespace(content=text, usage_metadata=None)


async def _persona(scen, tmp_path) -> tuple[str, str]:
    """(everything the SSH persona showed, everything it sent the model)."""
    hooks.reset()
    hooks._scenario = scen
    hooks._seed = SEED
    hooks.set_budget(Budget(BudgetConfig(state_file=str(tmp_path / "budget.json"))))
    hooks.set_persona_retries(1)
    shown = [hooks.server_version("OpenSSH_8.2p1 Ubuntu-4ubuntu0.3")]
    histories = []
    try:
        # SSH (the scenario is the active one), a model that breaks character, the Telnet
        # route (the scenario passed per call, none active), then offline
        for mode in ("ssh", "broken", "telnet", "offline"):
            history = _History(broken=mode == "broken")
            histories.append(history)
            if mode == "telnet":
                hooks._scenario = None
            if mode == "offline":
                hooks._scenario = scen
                hooks.set_offline("no key")
            for line in SHELL_LINES:
                resp = await hooks.persona_invoke(
                    history, session_id=f"c-{mode}", src_ip="203.0.113.9",
                    username="Administrator", text=line, interactive=True, llm_config={},
                    scenario=scen if mode == "telnet" else None)
                shown.append(str(resp.content))
        sent = [hooks.os_system_prompt("emulating a Linux operating system", scen)]
        sent += [str(c.get("decoy_profile", "")) for h in histories for c in h.calls]
        assert any("Note: your previous reply" in x for x in sent)   # the retry ran
    finally:
        hooks.reset()
    return "\n".join(shown), "\n".join(sent)


def _offending(text: str, profile) -> list[str]:
    found = [w for w in profile.deny if w.lower() in text.lower()]
    if profile.windows:
        found += [m for m in re.findall(r"OpenSSH_\S*", text) if "for_Windows" not in m]
    return found


@pytest.mark.slow
@pytest.mark.parametrize("name", list_profiles())
async def test_every_trap_agrees_with_the_profile(name, tmp_path):
    profile = load_profile(name)
    scen = _scenario(name)
    redis = RedisSession(SimpleNamespace(ctx=_ctx(scen), src_ip="192.0.2.10", task_name="c"),
                         resolve_settings(ConfigParser(), scen)["redis"])
    shown, sent = await _persona(scen, tmp_path)
    model = FakeJsonLLM()
    said = {"settings": "\n".join(f"{s.banner} {s.version}" for s in
                                  resolve_settings(ConfigParser(), scen).values()),
            "persona_fragment": scen.persona_fragment(), "ssh_shown": shown,
            "ssh_sent_to_model": sent, "sql": _sql(scen), "redis_info": redis.info("all"),
            **await _wire(scen, model)}
    said["trap_model_calls"] = "\n".join(f"{system}\n{user}" for system, user, _ in model.calls)
    assert model.calls                              # the model-backed paths ran
    assert set(said) >= {"http", "ftp", "smtp", "telnet", "redis", "mysql", "postgres", "mssql",
                         "mcp", "llm", "sip"}
    for where, text in said.items():
        assert text.strip(), where
        assert not _offending(text, profile), (where, _offending(text, profile))
    # and each trap says what this profile is
    assert profile.ssh.version in shown
    assert profile.redis.version in said["redis_info"]
    assert profile.mysql.version in said["mysql"]
    if profile.windows:
        assert "Microsoft-IIS/10.0" in said["http"]
        assert "215 Windows_NT" in said["ftp"] and "<DIR>" in said["ftp"]
        assert "Microsoft ESMTP MAIL Service" in said["smtp"]
        assert "Microsoft Telnet" in said["telnet"] and "is not recognized" in said["telnet"]
        assert "Windows Server 2022" in said["sql"] and "Windows Server 2022" in said["mssql"]
        assert "3CXPhoneSystem" in said["sip"]
        assert "file:///C:/mcp-tools/" in said["mcp"]
    else:
        assert profile.http.server in said["http"]
        assert "UNIX Type: L8" in said["ftp"]
        assert "Postfix" in said["smtp"]


SQL_VERSION_QUERIES = {"postgres": ("SELECT version()", "SHOW server_version",
                                    "SHOW data_directory"),
                       "mysql": ("SELECT version()", "SELECT @@version",
                                 "SELECT @@version_comment", "SELECT @@datadir"),
                       "mssql": ("SELECT @@VERSION", "SELECT SERVERPROPERTY('ProductVersion')",
                                 "SELECT SERVERPROPERTY('Edition')")}


@pytest.mark.parametrize("name", list_profiles())
@pytest.mark.parametrize("dialect", sorted(SQL_VERSION_QUERIES))
async def test_sql_version_answers_are_never_empty(name, dialect):
    from tests.os_helpers import _ctx as ctx_for

    scen = _scenario(name)
    settings = resolve_settings(ConfigParser(), scen)
    conn = SimpleNamespace(ctx=ctx_for(scen), task_name="v", src_ip="192.0.2.10",
                           src_port=50000, emit=lambda *a, **k: None,
                           capture=lambda *a, **k: None)
    eng = FakeSql(conn, dialect, "admin", "", version=settings[dialect].version)
    assert eng.full_version().strip()
    for sql in SQL_VERSION_QUERIES[dialect]:
        answers = await eng.run(sql)
        rows = getattr(answers[0], "rows", None)
        assert rows and rows[0] and str(rows[0][0]).strip(), (name, dialect, sql, answers)
