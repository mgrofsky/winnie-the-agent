"""Per-hostname sites in the HTTP and SIP traps (``sip_provider``'s two example brands)."""

from __future__ import annotations

import asyncio
import copy
import re
import xml.etree.ElementTree as ET  # noqa: S405 - parses the trap's own answer

import pytest

from agents.budget import Budget
from listeners import http, sip
from listeners.base import Limits, ListenerContext, ServiceSettings
from listeners.events import EventWriter
from scenarios.loader import load_scenario
from scenarios.schema import Scenario

LARK = "voice.thistledown.example"
BRAMBLE = "ivr.bramblecall.test"


def loaded(seed="t", sites=None):
    scen = load_scenario("sip_provider", seed=seed)
    if sites is not None:
        doc = scen.scenario.model_dump()
        doc["sites"] = sites(copy.deepcopy(doc["sites"]))
        scen.scenario = Scenario.model_validate(doc)
    return scen


async def start(scen=None, json_llm=None):
    scen = scen or loaded()
    ctx = ListenerContext(EventWriter(None), scenario=scen, bind_host="127.0.0.1", seed="t",
                          honeytokens=scen.recognised_tokens(), json_llm=json_llm,
                          budget=Budget() if json_llm else None,
                          limits=Limits(rate_per_ip_per_minute=10_000))
    svc = scen.scenario.services.http
    settings = ServiceSettings(name="http", enabled=True, port=0, policy=svc.policy,
                               accounts=scen.accounts_for("http"))
    ctx.settings["http"] = settings
    servers = await http.start(ctx, settings)
    return ctx, servers, servers[0].sockets[0].getsockname()[1]


async def stop(servers):
    for s in servers:
        s.close()
        await s.wait_closed()


async def raw(port, data: bytes) -> bytes:
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(data)
    await w.drain()
    out = await asyncio.wait_for(r.read(), 5)
    w.close()
    await asyncio.sleep(0.03)
    return out


def parse(resp: bytes):
    head, _, body = resp.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    headers = {}
    for line in lines[1:]:
        k, _, v = line.partition(": ")
        headers.setdefault(k.lower(), v)
    return int(lines[0].split()[1]), headers, body


async def get(port, path, host=LARK, method="GET", body=b"", headers=()):
    lines = [f"{method} {path} HTTP/1.1"]
    if host is not None:
        lines.append(f"Host: {host}")
    lines += [f"{k}: {v}" for k, v in headers] + ["User-Agent: t/1", "Connection: close"]
    if body:
        lines += ["Content-Type: application/x-www-form-urlencoded",
                  f"Content-Length: {len(body)}"]
    return parse(await raw(port, ("\r\n".join(lines) + "\r\n\r\n").encode() + body))


def commands(ctx):
    return [e["data"] for e in ctx.writer.events if e["event"] == "command"]


def auths(ctx):
    return [e for e in ctx.writer.events if e["event"] == "auth_attempt"]


@pytest.mark.parametrize("host, site", [
    (LARK, "thistledown"), ("VOICE.ThistleDown.Example", "thistledown"), (f"{LARK}:8443", "thistledown"),
    (f"{LARK}.", "thistledown"), ("billing.thistledown.example", "thistledown"),
    ("a.b.thistledown.example", "thistledown"), ("portal.bramblecall.test", "bramblecall"),
    ("thistledown.example", None), ("unknown.test", None), ("10.0.0.5", None), (None, None),
    ("bad_host!", None), ("a" * 300, None), ("[::1]:80", None),
])
async def test_the_host_header_selects_the_site(host, site):
    ctx, servers, port = await start()
    try:
        status, _, body = await get(port, "/", host=host)
    finally:
        await stop(servers)
    data = commands(ctx)[-1]
    if site is None:
        assert status == 302 and "site" not in data
        assert data["host"] == (host or "")[:512]
    else:
        assert data["site"] == site
        assert data["host"] == host.lower().split(":")[0].rstrip(".")
        assert list(data).index("site") == list(data).index("host") + 1
    if site == "thistledown":
        assert status == 200 and b"<h1>Thistledown Voice</h1>" in body


async def test_a_repeated_host_header_is_the_default_identity():
    ctx, servers, port = await start()
    try:
        resp = parse(await raw(port, f"GET / HTTP/1.1\r\nHost: {LARK}\r\nHost: {LARK}\r\n"
                                     "Connection: close\r\n\r\n".encode()))
    finally:
        await stop(servers)
    assert resp[0] == 302 and "site" not in commands(ctx)[-1]


async def test_host_selection_is_per_request_on_a_keep_alive_connection():
    ctx, servers, port = await start()
    try:
        out = await raw(port, (f"GET /status.json HTTP/1.1\r\nHost: {BRAMBLE}\r\n\r\n"
                               f"GET /status.json HTTP/1.1\r\nHost: {LARK}\r\n"
                               "Connection: close\r\n\r\n").encode())
    finally:
        await stop(servers)
    assert out.count(b"HTTP/1.1 ") == 2
    assert b'"service": "Bramblecall Telecom IVR", "host": "ivr.bramblecall.test"' in out
    assert [d.get("site") for d in commands(ctx)] == ["bramblecall", "thistledown"]
    assert commands(ctx)[1]["status"] == 404


async def test_site_pages_are_served_with_their_type():
    ctx, servers, port = await start()
    try:
        vxml = await get(port, "/ivr/main.vxml", host=BRAMBLE)
        status_json = await get(port, "/status.json", host="PORTAL.bramblecall.test")
        head = await get(port, "/ivr/main.vxml", host=BRAMBLE, method="HEAD")
        post = await get(port, "/ivr/main.vxml", host=BRAMBLE, method="POST", body=b"a=1")
    finally:
        await stop(servers)
    assert vxml[0] == 200 and vxml[1]["content-type"] == "application/voicexml+xml; charset=utf-8"
    root = ET.fromstring(vxml[2])  # noqa: S314
    assert root.tag == "{http://www.w3.org/2001/vxml}vxml" and root.get("version") == "2.1"
    assert b"Thank you for calling Bramblecall Telecom." in vxml[2]
    assert status_json[1]["content-type"] == "application/json; charset=utf-8"
    assert head[0] == 200 and head[2] == b"" and int(head[1]["content-length"]) == len(vxml[2])
    assert post[0] == 405
    data = commands(ctx)
    assert data[0]["route"] == "site_page" and data[0]["lure_id"] == "bramblecall-ivr"
    assert "lure_id" not in data[1]


async def test_identity_follows_the_site_on_scenario_pages_and_errors():
    ctx, servers, port = await start()
    try:
        lark_login = await get(port, "/admin/config.php", host=LARK)
        own_login = await get(port, "/admin/config.php", host="web01")
        missing = await get(port, "/nothing-here", host=BRAMBLE)
        api = await get(port, "/admin/api/rest/cdr", host=LARK)
    finally:
        await stop(servers)
    assert b"<title>Thistledown Voice customer portal - Thistledown Voice</title>" in lark_login[2]
    assert b"hosted phone systems for small offices" in lark_login[2]
    org = ctx.scenario.scenario.identity.org_name.encode()
    assert org in own_login[2] and b"Thistledown" not in own_login[2]
    # Apache's 404 address line names the host the client asked for.
    assert missing[0] == 404 and b"Server at ivr.bramblecall.test Port 80" in missing[2]
    assert api[1]["www-authenticate"] == 'Basic realm="Thistledown Voice"'


async def test_one_sites_paths_are_another_hosts_plain_404_never_the_model():
    class Llm:
        calls = 0

        def complete_json(self, system, user, schema):
            Llm.calls += 1
            return {"status": 200, "content_type": "text/plain", "body": "model page"}

    ctx, servers, port = await start(json_llm=Llm())
    try:
        cross = await get(port, "/portal/login", host=BRAMBLE)
        own = await get(port, "/ivr/main.vxml", host="web01")
        other = await get(port, "/status.json", host=LARK)
    finally:
        await stop(servers)
    assert [cross[0], own[0], other[0]] == [404, 404, 404]
    assert Llm.calls == 0
    assert all(d["route"] == "not_found" for d in commands(ctx))


async def test_a_site_login_at_the_scenarios_login_path_is_the_scenarios_login_elsewhere():
    def overlap(sites):
        sites[0]["login"]["path"] = "/admin/config.php"
        return sites

    scen = loaded(sites=overlap)
    assert scen.scenario.services.http.login_path == "/admin/config.php"
    ctx, servers, port = await start(scen)
    try:
        site = await get(port, "/admin/config.php", host=LARK)
        site_post = await get(port, "/admin/config.php", host=LARK, method="POST",
                              body=b"email=ops%40thistledown.example&passcode=x")
        plain = await get(port, "/admin/config.php", host="web01")
    finally:
        await stop(servers)
    assert site[0] == 200 and b'<input name="passcode"' in site[2]
    assert b"FreePBX Administration" not in site[2]
    assert site_post[0] == 302 and "set-cookie" not in site_post[1]
    assert plain[0] == 200 and b"FreePBX Administration" in plain[2]
    assert b'<input name="passcode"' not in plain[2]
    routes = [d["route"] for d in commands(ctx)]
    assert routes == ["site_login", "site_login", "login"]
    assert [a["data"]["method"] for a in auths(ctx)] == ["site_form"]


async def test_model_pages_are_cached_per_site():
    class Llm:
        def complete_json(self, system, user, schema):
            org = re.search(r"application for ([A-Za-z ]+) \(", system).group(1)
            return {"status": 200, "content_type": "text/plain", "body": f"page of {org}"}

    ctx, servers, port = await start(json_llm=Llm())
    try:
        a = await get(port, "/about", host=LARK)
        b = await get(port, "/about", host=BRAMBLE)
        a2 = await get(port, "/about", host="x.thistledown.example")
    finally:
        await stop(servers)
    assert a[2] == b"page of Thistledown Voice" and a2[2] == a[2]
    assert b[2] == b"page of Bramblecall Telecom"
    assert commands(ctx)[2].get("cache_hit") is True


async def test_site_login_get_and_post_records_a_failed_attempt_and_redirects():
    ctx, servers, port = await start()
    try:
        page = await get(port, "/portal/login", host=LARK)
        sub = await get(port, "/portal/login", host=LARK, method="POST",
                        body=b"email=ops%40thistledown.example&passcode=Winter2026")
        missing = await get(port, "/portal/login", host=LARK, method="POST", body=b"email=x")
        put = await get(port, "/portal/login", host=LARK, method="PUT", body=b"a=1")
    finally:
        await stop(servers)
    status, headers, body = page
    assert status == 200 and b'<input name="passcode"' in body and b"{site:" not in body
    assert b'<p class="err"></p>' in body
    assert "form-action 'self'" in headers["content-security-policy"]
    assert headers["cache-control"] == "no-store"
    assert sub[0] == 302 and sub[1]["location"] == "/portal/welcome"
    assert "set-cookie" not in sub[1]
    assert missing[0] == 200 and b"Please enter your username and password." in missing[2]
    assert put[0] == 405
    (attempt,) = auths(ctx)
    assert attempt["username"] == "ops@thistledown.example" and attempt["password"] == "Winter2026"
    assert attempt["success"] is False
    assert attempt["data"] == {"method": "site_form", "path": "/portal/login",
                               "site": "thistledown", "host": LARK}
    data = commands(ctx)
    assert data[1]["route"] == "site_login" and data[1]["lure_id"] == "thistledown-login"
    assert data[1]["form_keys"] == "email,passcode" and data[1]["site"] == "thistledown"


async def test_site_login_failure_page_and_honeytoken_hit():
    def with_fail(sites):
        sites[0]["login"] = {"path": "/portal/login", "title": "Sign in to Thistledown Voice",
                             "failure_message": "That passcode is not right."}
        return sites

    scen = loaded(sites=with_fail)
    token = scen.honeytokens["trunk_password"].value
    ctx, servers, port = await start(scen)
    try:
        page = await get(port, "/portal/login", host=LARK)
        sub = await get(port, "/portal/login", host=LARK, method="POST",
                        body=f"username=admin&password={token}".encode())
    finally:
        await stop(servers)
    assert b"<title>Sign in to Thistledown Voice - Thistledown Voice</title>" in page[2]
    assert b'name="username"' in page[2] and b"<script" not in page[2]
    assert not re.search(rb"(src|href)=\"(https?:)?//", page[2])
    assert sub[0] == 200 and b"That passcode is not right." in sub[2]
    (attempt,) = auths(ctx)
    assert attempt["data"]["honeytoken"] == "trunk_password"
    assert attempt["success"] is False


async def test_auth_headers_on_a_site_carry_the_site():
    ctx, servers, port = await start()
    try:
        await get(port, "/admin/api/rest/cdr", host=LARK,
                  headers=[("Authorization", "Bearer abcdefgh12345678")])
    finally:
        await stop(servers)
    (attempt,) = auths(ctx)
    assert attempt["data"]["site"] == "thistledown" and attempt["data"]["host"] == LARK


async def test_markers_in_site_pages_are_issued_and_recognised(monkeypatch):
    def with_marker(sites):
        sites[1]["pages"][1]["body"] = '{"build": "{marker:ivr_build}"}'
        return sites

    ctx, servers, port = await start(loaded(sites=with_marker))
    try:
        first = await get(port, "/status.json", host=BRAMBLE)
        value = first[2].decode().split('"')[3]
        assert re.fullmatch(r"[0-9a-f]{6,40}", value)
        await get(port, f"/x?b={value}", host=BRAMBLE)
    finally:
        await stop(servers)
    assert commands(ctx)[1]["marker"] == "ivr_build"


async def test_absolute_form_to_a_site_host_is_not_a_proxy_attempt():
    ctx, servers, port = await start()
    try:
        own = parse(await raw(port, f"GET http://{LARK}/ HTTP/1.1\r\nHost: {LARK}\r\n"
                                    "Connection: close\r\n\r\n".encode()))
        proxy = parse(await raw(port, b"GET http://elsewhere.example/ HTTP/1.1\r\n"
                                      b"Host: elsewhere.example\r\nConnection: close\r\n\r\n"))
    finally:
        await stop(servers)
    assert own[0] == 200 and proxy[0] == 400
    assert commands(ctx)[1].get("signal") == "http_proxy_attempt"


async def test_a_default_site_answers_unknown_hosts():
    def with_default(sites):
        sites[1]["default"] = True
        return sites

    ctx, servers, port = await start(loaded(sites=with_default))
    try:
        unknown = await get(port, "/status.json", host="who.test")
        absent = await get(port, "/status.json", host=None)
        named = await get(port, "/", host=LARK)
    finally:
        await stop(servers)
    assert unknown[0] == absent[0] == 200 and b"Bramblecall" in unknown[2]
    data = commands(ctx)
    assert data[0]["site"] == data[1]["site"] == "bramblecall"
    assert data[0]["host"] == "who.test" and data[1]["host"] == ""    # raw: no name matched
    assert data[2]["site"] == "thistledown" and named[0] == 200


async def test_hostile_host_values_are_bounded_and_never_reflected_raw():
    ctx, servers, port = await start()
    hostile = ['<script>alert(1)</script>', '"><img src=x onerror=1>', "a" * 4000,
               "voice.thistledown.example\x00.evil", "%0d%0aSet-Cookie:x=1", "*.thistledown.example"]
    try:
        for value in hostile:
            status, headers, body = await get(port, "/nothing", host=value)
            assert status == 404
            assert b"<script>" not in body and b"<img" not in body
            assert "set-cookie" not in headers
    finally:
        await stop(servers)
    for data in commands(ctx):
        assert "site" not in data
        assert len(data["host"]) <= 512


# ---- SIP ------------------------------------------------------------------------------------

def sip_core(scen=None):
    scen = scen or loaded()
    ctx = ListenerContext(EventWriter(None), scenario=scen, bind_host="127.0.0.1", seed="t",
                          honeytokens=scen.recognised_tokens())
    svc = scen.scenario.services.sip
    settings = ServiceSettings(name="sip", enabled=True, port=0, policy=svc.policy,
                               accounts=scen.accounts_for("sip"))
    ctx.settings["sip"] = settings
    return sip.SipCore(ctx, settings), ctx


def sip_request(method, uri, to="<sip:200@127.0.0.1>", extra=""):
    return (f"{method} {uri} SIP/2.0\r\nVia: SIP/2.0/TCP 127.0.0.1:5099;branch=z9hG4bK1\r\n"
            f"From: <sip:200@127.0.0.1>;tag=1\r\nTo: {to}\r\nCall-ID: c-{method}\r\n"
            f"CSeq: 1 {method}\r\n{extra}Content-Length: 0\r\n\r\n").encode()


def realm_of(answer: bytes) -> str:
    return re.search(rb'realm="([^"]*)"', answer).group(1).decode()


@pytest.mark.parametrize("uri, to, site, realm", [
    ("sip:voice.thistledown.example", "<sip:200@127.0.0.1>", "thistledown", "voice.thistledown.example"),
    ("sip:200@PBX.THISTLEDOWN.example:5060;transport=tcp", "<sip:200@x>", "thistledown",
     "voice.thistledown.example"),
    ("sip:127.0.0.1", "<sip:200@ivr.bramblecall.test>", "bramblecall", "bramblecall.test"),
    ("sips:200@portal.bramblecall.test", "<sip:200@127.0.0.1>", "bramblecall",
     "bramblecall.test"),
    ("sip:127.0.0.1", "<sip:200@127.0.0.1>", None, None),
    ("sip:200@unknown.test", "<sip:200@unknown.test>", None, None),
])
def test_register_is_challenged_with_the_sites_realm(uri, to, site, realm):
    core, ctx = sip_core()
    ((_, answer),) = core.handle(sip_request("REGISTER", uri, to), ("127.0.0.1", 5099),
                                 ("127.0.0.1", 5060), "tcp")
    (event,) = [e for e in ctx.writer.events if e["event"] == "register"]
    assert realm_of(answer) == (realm or ctx.scenario.scenario.services.sip.realm)
    assert event["data"].get("site") == site
    if site is None:
        assert "host" not in event["data"]


def test_invite_challenge_and_auth_attempt_carry_the_site():
    core, ctx = sip_core()
    ((_, answer),) = core.handle(sip_request("INVITE", "sip:2001@voice.thistledown.example"),
                                 ("127.0.0.1", 5099), ("127.0.0.1", 5060), "tcp")
    assert answer.startswith(b"SIP/2.0 407") and realm_of(answer) == "voice.thistledown.example"
    auth = ('Authorization: Digest username="200",realm="voice.thistledown.example",'
            'nonce="n",uri="sip:voice.thistledown.example",response="0123456789abcdef"\r\n')
    core.handle(sip_request("REGISTER", "sip:voice.thistledown.example", extra=auth),
                ("127.0.0.1", 5099), ("127.0.0.1", 5060), "tcp")
    invite = next(e for e in ctx.writer.events if e["event"] == "invite")
    attempt = next(e for e in ctx.writer.events if e["event"] == "auth_attempt")
    assert invite["data"]["site"] == attempt["data"]["site"] == "thistledown"
    assert attempt["data"]["host"] == "voice.thistledown.example"


def test_a_site_without_a_realm_keeps_the_scenarios_realm():
    def no_realm(sites):
        sites[0]["sip_realm"] = None
        return sites

    core, ctx = sip_core(loaded(sites=no_realm))
    ((_, answer),) = core.handle(sip_request("REGISTER", "sip:voice.thistledown.example"),
                                 ("127.0.0.1", 5099), ("127.0.0.1", 5060), "tcp")
    assert realm_of(answer) == ctx.scenario.scenario.services.sip.realm


@pytest.mark.parametrize("value, host", [
    ("sip:200@voice.thistledown.example:5060;transport=udp", "voice.thistledown.example"),
    ("<sips:ivr.bramblecall.test>", "ivr.bramblecall.test"),
    ('"Bob" <sip:bob@Example.NET>;tag=1', "example.net"),
    ("sip:200@10.0.0.1", None), ("sip:200@[2001:db8::1]", None), ("tel:+15550100", None),
    ("sip:" + "a" * 5000, None), ("sip:@", None), ("", None), (None, None),
    ("sip:a@<script>.test", None), ("sip:" + "a@" * 400 + "x.test", None),
])
def test_uri_host(value, host):
    assert sip.uri_host(value) == host


async def test_another_sites_path_under_the_api_prefix_is_a_404_even_signed_in():
    class Llm:
        calls = 0

        def complete_json(self, system, user, schema):
            Llm.calls += 1
            return {"status": 200, "content_type": "application/json", "body": "{}"}

    def api_page(sites):
        sites[1]["pages"].append({"path": "/admin/api/ivr.json",
                                  "content_type": "application/json", "body": "{}"})
        return sites

    scen = loaded(sites=api_page)
    scen.scenario.services.http.llm_unknown_api_routes = True
    ctx, servers, port = await start(scen, json_llm=Llm())
    try:
        own = await get(port, "/admin/api/ivr.json", host=BRAMBLE)
        other = await get(port, "/admin/api/ivr.json", host=LARK,
                          headers=[("Authorization", "Bearer abcdefgh12345678")])
        plain = await get(port, "/admin/api/ivr.json", host="web01")
    finally:
        await stop(servers)
    assert own[0] == 200
    assert other[0] == plain[0] == 404 and Llm.calls == 0


@pytest.mark.parametrize("ctype, body, sent", [
    ("text/html", "<p>{site:org_name}</p>", "text/html; charset=utf-8"),
    ("text/plain", "{site:org_name}", "text/plain; charset=utf-8"),
    ("application/json", '{"o": "{site:org_name}"}', "application/json; charset=utf-8"),
    ("application/xml", "<o>{site:org_name}</o>", "application/xml; charset=utf-8"),
    ("text/xml", "<o>{site:org_name}</o>", "text/xml; charset=utf-8"),
    ("application/voicexml+xml", '<vxml version="2.1"><form/></vxml>',
     "application/voicexml+xml; charset=utf-8"),
    ("text/css", "body{color:#123}", "text/css; charset=utf-8"),
    ("application/javascript", 'var o = "{site:org_name}";',
     "application/javascript; charset=utf-8"),
])
async def test_each_allowed_content_type_is_served_as_itself(ctype, body, sent):
    def one_page(sites):
        sites[1]["org_name"] = "Bramble & Co"
        sites[1]["pages"] = [{"path": "/doc", "content_type": ctype, "body": body}]
        return sites

    ctx, servers, port = await start(loaded(sites=one_page))
    try:
        status, headers, got = await get(port, "/doc", host=BRAMBLE)
    finally:
        await stop(servers)
    assert status == 200 and headers["content-type"] == sent
    if "{site:" in body:
        expected = "Bramble &amp; Co" if "html" in ctype or "xml" in ctype else "Bramble & Co"
        assert expected.encode() in got


# ---- review round 2 -----------------------------------------------------------------------

HEADER_CREDS = [
    ("basic", [("Authorization", "Basic " + __import__("base64").b64encode(
        b"admin:Winter2026").decode())]),
    ("bearer", [("Authorization", "Bearer abcdefgh12345678")]),
    ("api_key", [("X-API-Key", "k-abcdefgh12345678")]),
]


def accept_all(scen):
    scen.scenario.services.http.policy.accept = "all"
    return scen


@pytest.mark.parametrize("scheme, headers", HEADER_CREDS)
@pytest.mark.parametrize("path, method, body", [
    ("/portal/login", "POST", b"email=a&passcode=b"), ("/portal/login", "GET", b""),
    ("/", "GET", b""), ("/portal/welcome", "GET", b"")])
async def test_header_credentials_on_site_paths_are_recorded_but_never_decided(
        scheme, headers, path, method, body):
    scen = accept_all(loaded())
    ctx, servers, port = await start(scen)
    try:
        await get(port, path, host=LARK, method=method, body=body, headers=headers)
    finally:
        await stop(servers)
    header_attempts = [e for e in auths(ctx) if e["data"]["method"] == scheme]
    assert len(header_attempts) == 1
    assert header_attempts[0]["success"] is False
    assert header_attempts[0]["data"]["site"] == "thistledown"
    assert all(e["success"] is False for e in auths(ctx))
    assert commands(ctx)[-1].get("username") is None


async def test_header_credentials_off_site_paths_are_still_decided():
    ctx, servers, port = await start(accept_all(loaded()))
    try:
        await get(port, "/admin/api/rest/cdr", host=LARK, headers=HEADER_CREDS[1][1])
    finally:
        await stop(servers)
    (attempt,) = auths(ctx)
    assert attempt["success"] is True and attempt["data"]["site"] == "thistledown"


async def test_header_honeytoken_on_a_site_page_is_matched():
    scen = loaded()
    token = scen.honeytokens["freepbx_api_secret"].value
    ctx, servers, port = await start(scen)
    try:
        await get(port, "/", host=LARK, headers=[("Authorization", f"Bearer {token}")])
    finally:
        await stop(servers)
    (attempt,) = auths(ctx)
    assert attempt["data"]["honeytoken"] == "freepbx_api_secret" and attempt["success"] is False


async def test_absolute_form_to_the_scenarios_own_name_is_not_a_proxy_with_a_default_site():
    def with_default(sites):
        sites[1]["default"] = True
        return sites

    scen = loaded(sites=with_default)
    own = scen.scenario.identity
    fqdn = f"{scen.hostname}.{own.domain}"
    ctx, servers, port = await start(scen)
    try:
        for name in (scen.hostname, fqdn):
            resp = parse(await raw(port, f"GET http://{name}/status.json HTTP/1.1\r\n"
                                         f"Host: {name}\r\nConnection: close\r\n\r\n".encode()))
            assert resp[0] == 200
    finally:
        await stop(servers)
    assert not any(d.get("signal") == "http_proxy_attempt" for d in commands(ctx))


async def test_basic_cache_is_per_site_across_a_keep_alive_host_switch():
    cred = HEADER_CREDS[0][1][0]
    ctx, servers, port = await start()
    try:
        await raw(port, (f"GET /admin/api/rest/cdr HTTP/1.1\r\nHost: {LARK}\r\n"
                         f"{cred[0]}: {cred[1]}\r\n\r\n"
                         f"GET /admin/api/rest/cdr HTTP/1.1\r\nHost: {LARK}\r\n"
                         f"{cred[0]}: {cred[1]}\r\n\r\n"
                         f"GET /admin/api/rest/cdr HTTP/1.1\r\nHost: {BRAMBLE}\r\n"
                         f"{cred[0]}: {cred[1]}\r\nConnection: close\r\n\r\n").encode())
    finally:
        await stop(servers)
    assert [e["data"]["site"] for e in auths(ctx)] == ["thistledown", "bramblecall"]


async def test_html_site_pages_carry_the_csp_and_other_types_do_not():
    ctx, servers, port = await start()
    try:
        page = await get(port, "/", host=LARK)
        vxml = await get(port, "/ivr/main.vxml", host=BRAMBLE)
    finally:
        await stop(servers)
    assert page[1]["content-security-policy"] == http.SITE_CSP
    assert "content-security-policy" not in vxml[1]
