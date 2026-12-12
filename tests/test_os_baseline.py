"""A scenario without ``[identity] os`` behaves as it did before OS profiles existed.

``tests/data/os_baseline.json`` was recorded from the tree before profiles were added: for
the default host and every shipped scenario, the persona text, the deterministic shell's
answers, each service's resolved banner and version, the SQL engines' version values and
the wire bytes of every enabled trap for a fixed set of requests. Each must still match
byte for byte, after per-request values (dates, session IDs, nonces, counters that depend
on the clock) are normalised. ``WINNIE_RECORD_OS_BASELINE=1`` rewrites the file.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
from configparser import ConfigParser
from pathlib import Path
from types import SimpleNamespace

import pytest

from agents import hooks, shell
from listeners.base import Limits, ListenerContext, LoginPolicy, resolve_settings
from listeners.events import EventWriter
from listeners.redis import RedisSession
from listeners.sqlfake import FakeSql
from scenarios.loader import list_scenarios, load_scenario

BASELINE = Path(__file__).parent / "data" / "os_baseline.json"
SEED = "os-baseline"
RECORD = os.environ.get("WINNIE_RECORD_OS_BASELINE") == "1"

SHELL_LINES = ("uname -a", "cat /etc/os-release", "cat /etc/issue", "cat /proc/version",
               "id", "hostname", "ls /", "ls /home", "cat /etc/passwd", "ps aux", "w",
               "nosuchtool", "dir", "ver", "type C:\\Windows\\win.ini", "ipconfig")

HTTP_PATHS = ("/", "/no-such-page", "/index.html", "/default.aspx", "/x/test.aspx",
              "/handler.ashx", "/web.config", "/.env", "/robots.txt", "/wp-login.php",
              "/server-status", "/iisstart.htm", "/aspnet_client/", "/trace.axd",
              "/etc/passwd", "/" + "../" * 400 + "Windows/WinSxS/amd64_x/shell.q7x")
# Event fields that differ per run: when, which connection, which ports.
EVENT_VOLATILE = ("timestamp", "task_name", "src_port", "dst_port")
# A pack without ``os`` whose HTTP Server header names IIS: the header changes, nothing else.
IIS_HEADER = "iis_header"

VOLATILE = [
    (re.compile(r"(Date|Set-Cookie|Last-Modified|ETag|Expires): [^\r\n]*"), r"\1: <v>"),
    (re.compile(r"session_id=[0-9a-f]{32}|nonce=\"[^\"]+\"|\d{10}/[0-9a-f]{16}"), "<v>"),
    (re.compile(r"(uptime_in_seconds|uptime_in_days|rdb_last_save_time):\d+"), r"\1:<v>"),
    (re.compile(r"\b(Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{1,2} \w{3} \d{4} \d\d:\d\d:\d\d"
                r"( [+-]\d{4}| GMT)?"), "<date>"),
    (re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z?"), "<ts>"),
]


def _norm(text: str) -> str:
    for pattern, repl in VOLATILE:
        text = pattern.sub(repl, text)
    return text


def _events(ctx) -> list[str]:
    """The events a trap logged: every key and value but the per-run ones, normalised."""
    out = []
    for e in ctx.writer.events:
        kept = {k: v for k, v in e.items() if k not in EVENT_VOLATILE}
        text = re.sub(r'"session": "[0-9a-f]{32}"', '"session": "<v>"',
                      json.dumps(kept, sort_keys=True))
        out.append(_norm(text))
    return out


def _ctx(scen) -> ListenerContext:
    return ListenerContext(EventWriter(None), scenario=scen, bind_host="127.0.0.1", seed=SEED,
                           honeytokens=scen.recognised_tokens() if scen else {},
                           limits=Limits(rate_per_ip_per_minute=10_000))


def _persona(scen) -> dict:
    host = shell.host_for(scen, SEED)
    out = {"fragment": scen.persona_fragment() if scen else None,
           "facts": shell.persona_facts(host),
           "not_found": shell.not_found(host, True, "nosuchtool"),
           "prompt": hooks.shell_prompt("root", host.hostname),
           "prompt_user": hooks.shell_prompt("deploy", host.hostname),
           "fallback_open": hooks.fallback_reply("", True, "root", host=host),
           "shell": {}}
    for line in SHELL_LINES:
        out["shell"][line] = shell.reply(host, line, user="root", now=1_767_225_600.0,
                                         src_ip="192.0.2.10")
    return out


class _Conn:
    def __init__(self, ctx) -> None:
        self.ctx = ctx
        self.task_name = "baseline"


def _sql(scen) -> dict:
    ctx = _ctx(scen)
    out = {}
    for dialect in ("postgres", "mysql", "mssql"):
        svc = getattr(scen.scenario.services, dialect, None) if scen else None
        eng = FakeSql(_Conn(ctx), dialect, "admin", "", version=getattr(svc, "version", None))
        item = {"full_version": eng.full_version()}
        if dialect == "postgres":
            item["params"] = eng.pg_params()
        elif dialect == "mysql":
            item["vars"] = {k: str(v) for k, v in eng.mysql_vars().items()}
        else:
            item["vars"] = {k: str(v) for k, v in eng.mssql_vars().items() if k != "spid"}
            item["edition"] = eng.server_property("Edition")
        out[dialect] = item
    return out


def _redis(scen) -> str:
    ctx = _ctx(scen)
    settings = resolve_settings(ConfigParser(), scen)["redis"]
    session = RedisSession(SimpleNamespace(ctx=ctx, src_ip="192.0.2.10", task_name="baseline"), settings)
    return _norm(session.info("server"))


def _settings(scen) -> dict:
    return {name: [s.banner, s.version, s.enabled, s.port]
            for name, s in resolve_settings(ConfigParser(), scen).items()}


async def _talk(port: int, sends: list[bytes], first: bool = True, idle: float = 0.25) -> str:
    r, w = await asyncio.open_connection("127.0.0.1", port)
    got = b""

    async def drain() -> bytes:
        data = b""
        while True:
            try:
                chunk = await asyncio.wait_for(r.read(65536), idle)
            except asyncio.TimeoutError:
                return data
            if not chunk:
                return data
            data += chunk

    try:
        if first:
            got += await drain()
        for item in sends:
            w.write(item)
            await w.drain()
            got += b"\n--\n" + await drain()
    finally:
        w.close()
    return _norm(got.decode("latin-1"))


async def _start(ctx, name: str, scen):
    import importlib

    settings = resolve_settings(ConfigParser(), scen)[name]
    settings.port = 0
    settings.policy = LoginPolicy(accept="all")
    ctx.settings[name] = settings
    module = importlib.import_module(f"listeners.{name}")
    servers = await module.start(ctx, settings)
    tcp = [s for s in servers if hasattr(s, "sockets") and s.sockets]
    return servers, tcp[0].sockets[0].getsockname()[1]


def _http_req(path: str, host: str = "web01") -> bytes:
    return (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: baseline/1.0\r\n"
            "Connection: close\r\n\r\n").encode()


CONVERSATIONS = {
    "ftp": (True, [b"USER anonymous\r\n", b"PASS a@example.com\r\n", b"SYST\r\n",
                   b"PWD\r\n", b"STAT\r\n", b"FEAT\r\n", b"QUIT\r\n"]),
    "smtp": (True, [b"EHLO client.example.com\r\n", b"HELP\r\n", b"QUIT\r\n"]),
    "redis": (False, [b"INFO server\r\n"]),
    "telnet": (True, []),
    "mysql": (True, []),
}


async def _wire(scen) -> dict:
    out: dict = {}
    enabled = [n for n, s in resolve_settings(ConfigParser(), scen).items() if s.enabled]
    if scen is None:     # the default host: every trap this file can drive, on defaults
        enabled = ["http", "mcp", "llm", *CONVERSATIONS]
    for name in enabled:
        ctx = _ctx(scen)
        if name == "http":
            servers, port = await _start(ctx, name, scen)
            try:
                out["http"] = {p: await _talk(port, [_http_req(p)], first=False)
                               for p in HTTP_PATHS}
            finally:
                for s in servers:
                    s.close()
        elif name in CONVERSATIONS:
            first, sends = CONVERSATIONS[name]
            servers, port = await _start(ctx, name, scen)
            try:
                text = await _talk(port, sends, first=first)
                if name == "redis":
                    text = re.sub(r"\$\d+\r\n", "$<n>\r\n", text)
                if name == "mysql":
                    # thread id and salt bytes vary per connection; keep the version text
                    text = re.split(r"\x00", text[5:], maxsplit=1)[0]
                out[name] = text
            finally:
                for s in servers:
                    s.close()
        elif name == "mcp":
            servers, port = await _start(ctx, name, scen)
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                               "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                                          "clientInfo": {"name": "b", "version": "1"}}})
            req = (f"POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                   f"Accept: application/json, text/event-stream\r\n"
                   f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}").encode()
            try:
                out["mcp"] = re.sub(r"[Mm]cp-[Ss]ession-[Ii]d: \S+", "mcp-session-id: <v>",
                                    await _talk(port, [req], first=False))
            finally:
                for s in servers:
                    s.close()
        elif name == "llm":
            servers, port = await _start(ctx, name, scen)
            try:
                out["llm"] = await _talk(port, [_http_req("/api/version")], first=False)
            finally:
                for s in servers:
                    s.close()
        await asyncio.sleep(0.1)          # the last close events
        if name in out:
            out[f"{name}:events"] = _events(ctx)
    return out


def _mask(obj, tokens: dict[str, str]):
    """Honeytoken values replaced by their names, so the file holds no key-shaped value."""
    if isinstance(obj, str):
        for value in sorted(tokens, key=len, reverse=True):
            obj = obj.replace(value, f"<ht:{tokens[value]}>")
        return obj
    if isinstance(obj, list):
        return [_mask(x, tokens) for x in obj]
    if isinstance(obj, dict):
        return {k: _mask(v, tokens) for k, v in obj.items()}
    return obj


def _load(name):
    if name == IIS_HEADER:
        scen = load_scenario("saas", seed=SEED)
        scen.scenario.services.http.server_header = "Microsoft-IIS/10.0"
        return scen
    return load_scenario(name, seed=SEED) if name else None


async def _snapshot(name):
    scen = _load(name)
    snap = {"persona": _persona(scen), "sql": _sql(scen), "redis_info": _redis(scen),
            "settings": _settings(scen), "wire": await _wire(scen)}
    return _mask(snap, scen.recognised_tokens() if scen else {})


def _no_os(name: str) -> bool:
    import tomllib

    raw = tomllib.loads((Path(load_scenario.__globals__["SCENARIOS_DIR"]) / name
                         / "scenario.toml").read_text(encoding="utf-8"))
    return "os" not in (raw.get("identity") or {})


# The packs that name no OS profile; a pack with one is not part of the baseline.
NAMES = [None] + [n for n in list_scenarios() if _no_os(n)] + [IIS_HEADER]


@pytest.fixture(scope="module")
def baseline() -> dict:
    if RECORD or not BASELINE.exists():
        return {}
    return json.loads(BASELINE.read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", NAMES, ids=lambda n: n or "default")
async def test_no_os_key_matches_the_recorded_baseline(name, baseline):
    snap = json.loads(json.dumps(await _snapshot(name)))
    key = name or "default"
    if RECORD:
        data = json.loads(BASELINE.read_text(encoding="utf-8")) if BASELINE.exists() else {}
        data[key] = snap
        BASELINE.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        return
    assert key in baseline, f"no recorded baseline for {key}"
    want = baseline[key]
    for part in want:
        assert snap[part] == want[part], f"{key}: {part} differs from the recorded baseline"
