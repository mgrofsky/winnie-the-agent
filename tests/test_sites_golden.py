"""A scenario's answers and events for requests that name no site are the same as before
sites existed. The golden file was recorded from the tree before sites were added; a
request to a site-less host must still match it byte for byte (after the per-request
values, such as dates, session IDs, nonces and task names, are normalised)."""

from __future__ import annotations

import json
import re
from pathlib import Path

from listeners import http, sip
from listeners.base import Limits, ListenerContext, ServiceSettings
from listeners.events import EventWriter
from scenarios.loader import load_scenario

GOLDEN = Path(__file__).parent / "data" / "sites_golden.json"
SEED = "golden"

HTTP_CASES = (
    ("GET", "/", {"Host": "web01"}, b""),
    ("GET", "/no-such-page", {"Host": "web01:8080"}, b""),
    ("GET", "/admin", {}, b""),
    ("GET", "/robots.txt", {"Host": "WEB01"}, b""),
    ("POST", "/login", {"Host": "web01",
                        "Content-Type": "application/x-www-form-urlencoded"},
     b"username=admin&password=hunter2"),
    ("POST", "/signin", {"Host": "web01", "Content-Type": "application/x-www-form-urlencoded"},
     b"username=admin&password=hunter2"),
    ("POST", "/admin/config.php", {"Host": "web01",
                                   "Content-Type": "application/x-www-form-urlencoded"},
     b"username=admin&password=hunter2"),
    ("GET", "/api/v1/health", {"Host": "web01"}, b""),
)
VOLATILE_HEADERS = re.compile(r"^(Date|Set-Cookie|Last-Modified|ETag): .*$", re.M)
VOLATILE_TEXT = re.compile(r"session_id=[0-9a-f]{32}|nonce=\"[^\"]+\"|"
                           r"\d{10}/[0-9a-f]{16}")


def _norm(text: str) -> str:
    return VOLATILE_TEXT.sub("<v>", VOLATILE_HEADERS.sub(r"\1: <v>", text))


def _event(e: dict) -> dict:
    keep = {k: e.get(k) for k in ("event", "message", "username", "password", "success")}
    # The recorded events hold no conn_close key; every request here asks to close.
    keep["data"] = {k: v for k, v in (e.get("data") or {}).items()
                    if k not in ("nonce", "conn_close")}
    return json.loads(_norm(json.dumps(keep, sort_keys=True)))


async def _http_snapshot(name: str) -> list:
    import asyncio

    scen = load_scenario(name, seed=SEED)
    ctx = ListenerContext(EventWriter(None), scenario=scen, bind_host="127.0.0.1", seed=SEED,
                          honeytokens=scen.recognised_tokens(),
                          limits=Limits(rate_per_ip_per_minute=10_000))
    svc = scen.scenario.services.http
    settings = ServiceSettings(name="http", enabled=True, port=0, policy=svc.policy,
                               accounts=scen.accounts_for("http"))
    ctx.settings["http"] = settings
    servers = await http.start(ctx, settings)
    port = servers[0].sockets[0].getsockname()[1]
    out = []
    try:
        for method, path, headers, body in HTTP_CASES:
            lines = [f"{method} {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in headers.items()]
            lines += ["User-Agent: golden/1.0", "Connection: close"]
            if body:
                lines.append(f"Content-Length: {len(body)}")
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(("\r\n".join(lines) + "\r\n\r\n").encode() + body)
            await w.drain()
            resp = await asyncio.wait_for(r.read(), 5)
            w.close()
            await asyncio.sleep(0.05)
            evs = [_event(e) for e in ctx.writer.events if e["event"] != "connection"]
            ctx.writer.events.clear()
            out.append({"request": f"{method} {path} {sorted(headers.items())}",
                        "response": _norm(resp.decode("utf-8", "replace")), "events": evs})
    finally:
        for s in servers:
            s.close()
            await s.wait_closed()
    return out


def _sip_snapshot() -> list:
    scen = load_scenario("sip_provider", seed=SEED)
    ctx = ListenerContext(EventWriter(None), scenario=scen, bind_host="127.0.0.1", seed=SEED,
                          honeytokens=scen.recognised_tokens())
    svc = scen.scenario.services.sip
    settings = ServiceSettings(name="sip", enabled=True, port=0, policy=svc.policy,
                               accounts=scen.accounts_for("sip"))
    ctx.settings["sip"] = settings
    core = sip.SipCore(ctx, settings)
    out = []
    for method, uri in (("REGISTER", "sip:127.0.0.1"), ("INVITE", "sip:2001@127.0.0.1"),
                        ("OPTIONS", "sip:127.0.0.1")):
        msg = (f"{method} {uri} SIP/2.0\r\nVia: SIP/2.0/TCP 127.0.0.1:5099;branch=z9hG4bK1\r\n"
               f"From: <sip:200@127.0.0.1>;tag=1\r\nTo: <sip:200@127.0.0.1>\r\n"
               f"Call-ID: golden-{method}\r\nCSeq: 1 {method}\r\nContent-Length: 0\r\n\r\n")
        answers = core.handle(msg.encode(), ("127.0.0.1", 5099), ("127.0.0.1", 5060), "tcp")
        evs = [_event(e) for e in ctx.writer.events]
        ctx.writer.events.clear()
        out.append({"request": f"{method} {uri}",
                    "response": [_norm(b.decode()) for _, b in answers], "events": evs})
    return out


async def snapshot() -> dict:
    return {"dev_portal": await _http_snapshot("dev_portal"),
            "sip_provider_http": await _http_snapshot("sip_provider"),
            "sip_provider_sip": _sip_snapshot()}


async def test_answers_and_events_without_a_site_match_the_golden_file():
    got = await snapshot()
    want = json.loads(GOLDEN.read_text(encoding="utf-8"))
    for key in want:
        for g, w in zip(got[key], want[key], strict=True):
            assert g == w, f"{key}: {w['request']}"


if __name__ == "__main__":   # re-record: python -m tests.test_sites_golden
    import asyncio

    GOLDEN.parent.mkdir(exist_ok=True)
    GOLDEN.write_text(json.dumps(asyncio.run(snapshot()), indent=1, sort_keys=True) + "\n",
                      encoding="utf-8")
