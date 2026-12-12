"""Shared helpers for the OS profile tests: a shipped pack on a profile with every driven trap
enabled, and loopback drivers for the traps."""

from __future__ import annotations

import asyncio
import copy
import re
from configparser import ConfigParser

from listeners.base import Limits, ListenerContext, LoginPolicy, resolve_settings
from listeners.events import EventWriter
from scenarios.loader import LoadedScenario, load_scenario
from scenarios.osprofile import load_profile
from scenarios.schema import Scenario

SEED = "os-consistency"
DRIVEN = ("http", "ftp", "smtp", "telnet", "redis", "mysql", "postgres", "mssql", "mcp", "llm",
          "sip")


def _scenario(profile: str) -> LoadedScenario:
    """A shipped pack on ``profile`` (the Windows pack for Windows, a Linux pack otherwise)
    with every driven trap enabled and no OS strings of its own."""
    pack = "iis_intranet" if load_profile(profile).windows else "saas"
    data = copy.deepcopy(load_scenario(pack, seed=SEED).scenario.model_dump(
        mode="json", exclude_unset=True, by_alias=True))
    data["identity"]["os"] = profile
    for key in ("os_pretty_name", "kernel"):
        data["identity"].pop(key, None)
    services = data.setdefault("services", {})
    for name in DRIVEN:
        svc = services.setdefault(name, {})
        svc["enabled"] = True
        for key in ("banner", "version", "server_header"):
            svc.pop(key, None)
    return LoadedScenario(Scenario.model_validate(data), seed=SEED)


def _ctx(scen) -> ListenerContext:
    return ListenerContext(EventWriter(None), scenario=scen, bind_host="127.0.0.1", seed=SEED,
                           honeytokens=scen.recognised_tokens(),
                           limits=Limits(rate_per_ip_per_minute=10_000))


async def _read(r, idle: float = 0.25) -> bytes:
    data = b""
    while True:
        try:
            chunk = await asyncio.wait_for(r.read(65536), idle)
        except asyncio.TimeoutError:
            return data
        if not chunk:
            return data
        data += chunk


async def _talk(port: int, sends: list[bytes], first: bool = True) -> str:
    r, w = await asyncio.open_connection("127.0.0.1", port)
    got = await _read(r) if first else b""
    try:
        for item in sends:
            w.write(item)
            await w.drain()
            got += b"\n" + await _read(r)
    finally:
        w.close()
    return got.decode("latin-1")


async def _start(ctx, name: str, scen):
    import importlib

    settings = resolve_settings(ConfigParser(), scen)[name]
    settings.port = 0
    settings.policy = LoginPolicy(accept="all")
    ctx.settings[name] = settings
    servers = await importlib.import_module(f"listeners.{name}").start(ctx, settings)
    tcp = [s for s in servers if hasattr(s, "sockets") and s.sockets]
    return servers, tcp[0].sockets[0].getsockname()[1]


def _http(path: str, method: str = "GET", body: str = "", ctype: str = "") -> bytes:
    head = f"{method} {path} HTTP/1.1\r\nHost: web01\r\nUser-Agent: check/1.0\r\n"
    if body:
        head += f"Content-Type: {ctype}\r\nAccept: application/json, text/event-stream\r\n" \
                f"Content-Length: {len(body)}\r\n"
    return (head + "Connection: close\r\n\r\n" + body).encode()


async def _ftp(port: int) -> str:
    r, w = await asyncio.open_connection("127.0.0.1", port)
    out = [await _read(r)]
    try:
        for line in (b"USER anonymous\r\n", b"PASS a@example.com\r\n", b"SYST\r\n", b"PWD\r\n",
                     b"STAT\r\n", b"FEAT\r\n", b"HELP\r\n", b"CWD /nowhere\r\n", b"SITE CHMOD 777 x\r\n",
                     b"TYPE I\r\n", b"SIZE /nothing\r\n", b"PASV\r\n"):
            w.write(line)
            await w.drain()
            out.append(await _read(r))
        m = re.search(rb"\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)", out[-1])
        assert m, out[-1]
        dr, dw = await asyncio.open_connection("127.0.0.1", int(m[5]) * 256 + int(m[6]))
        w.write(b"LIST\r\n")
        await w.drain()
        out.append(await _read(dr, 0.5))
        dw.close()
        out.append(await _read(r))
        w.write(b"QUIT\r\n")
        await w.drain()
        out.append(await _read(r))
    finally:
        w.close()
    return b"\n".join(out).decode("latin-1")
