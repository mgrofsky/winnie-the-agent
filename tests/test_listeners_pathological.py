"""Every listener under pathological input: bounded time, and the shared loop stays live."""

import asyncio
import importlib
import time

import pytest

from listener_fuzz import hammer, repeats
from listeners.base import Limits, ListenerContext, ServiceSettings
from listeners.events import MAX_VALUE_CHARS, EventWriter
from scenarios.schema import LoginPolicy

pytestmark = pytest.mark.slow

PAYLOAD_BOUND = 3.0   # seconds per payload, including the 0.3 s idle drain
PROBE_BOUND = 1.0     # a fresh client must still be served this fast during the attack


async def _start(name, tmp_path):
    ctx = ListenerContext(EventWriter(None), bind_host="127.0.0.1",
                          limits=Limits(rate_per_ip_per_minute=10_000, max_connections_per_ip=64,
                                        max_connections_per_ip_per_service=64,
                                        pre_login_timeout=2, read_timeout=2),
                          quarantine_dir=str(tmp_path / "q"))
    settings = ServiceSettings(name, True, 0, policy=LoginPolicy(accept="all"))
    ctx.settings[name] = settings
    servers = await importlib.import_module(f"listeners.{name}").start(ctx, settings)
    port = next(s.sockets[0].getsockname()[1] for s in servers if getattr(s, "sockets", None))
    return ctx, servers, port


def _line(prefix: bytes, body: bytes, cap: int = 3900) -> bytes:
    return prefix + body[:cap] + b"\r\n"


def _post(path: bytes, body: bytes, headers: bytes = b"") -> bytes:
    """One HTTP POST with a JSON-ish body of exactly the bytes given."""
    return (b"POST " + path + b" HTTP/1.1\r\nHost: x\r\n" + headers
            + b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)


def _chunked(path: bytes, framed: bytes) -> bytes:
    """One HTTP POST with a chunked body made of exactly the bytes given."""
    return b"POST " + path + b" HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n" + framed


def _chunked_cases(path: bytes) -> list[bytes]:
    """Chunked bodies: many one-byte chunks, long and odd size lines, extension floods,
    a body that stops mid-chunk, too many trailers and a size past the cap."""
    return [_chunked(path, b"1\r\n[\r\n" * 20_000 + b"0\r\n\r\n"),
            _chunked(path, b"1" + b";x=y" * 900 + b"\r\na\r\n0\r\n\r\n"),
            _chunked(path, b"0" * 3_000 + b"\r\n"),
            _chunked(path, b"-1\r\n"),
            _chunked(path, b"ffffffff\r\n" + b"a" * 60_000),
            _chunked(path, b"10\r\nabc"),
            _chunked(path, b"0\r\n" + b"X-T: v\r\n" * 5_000 + b"\r\n"),
            _chunked(path, b"5\r\nabcde" + b"x" * 60_000)]


CASES = {
    "ftp": dict(preamble=[b"USER a\r\n", b"PASS a\r\n"],
                payloads=[_line(b"NLST ", b"*a" * 2000), _line(b"LIST ", b"[" * 4000),
                          _line(b"CWD ", b"../" * 1300), _line(b"SIZE ", b"?" * 4000),
                          _line(b"PORT ", b"1," * 1950), _line(b"EPRT ", b"|" * 3900),
                          _line(b"EPRT |2|", b":" * 3900), _line(b"RMD ", b"/a" * 1950),
                          _line(b"DELE ", b"../" * 1300), _line(b"DELE ", b"\x1b[" * 1300)]
                + repeats("*?[]%\\", 70_000)),
    "smtp": dict(preamble=[b"EHLO a\r\n"],
                 payloads=[_line(b"AUTH PLAIN ", b"=" * 4000), _line(b"MAIL FROM:", b"<" * 4000),
                           _line(b"RCPT TO:", b"@" * 4000),
                           _line(b"MAIL FROM:<a@b> ", b"SIZE=9 " * 550),
                           _line(b"ETRN ", b"@#" * 1950)] + repeats("<>@.=:", 70_000)),
    "redis": dict(probe_request=b"PING\r\n",
                  payloads=[_line(b"KEYS ", b"a*" * 1950 + b"b"),
                            _line(b"SCAN 0 MATCH ", b"*a" * 1950 + b" COUNT 10"),
                            _line(b"CONFIG GET ", b"*?" * 1950),
                            b"*3\r\n$4\r\nKEYS\r\n$60000\r\n" + b"a*" * 30000 + b"\r\n",
                            b"*3\r\n$4\r\nEVAL\r\n$60000\r\n"
                            + (b"return redis.call('get', KEYS[1]" * 2000)[:60000]
                            + b"\r\n$1\r\n0\r\n",
                            _line(b"EVAL \"", b"return KEYS[" * 300 + b"\" 0"),
                            _line(b"ZADD k ", b"1 a " * 900)]
                  + repeats("*?[]\\\r", 70_000)),
    "telnet": dict(payloads=[b"\xff\xfb" * 35_000, b"\xff\xfa" * 35_000, b"\xff" * 70_000,
                             b"\x00" * 70_000, b"a\x00" * 35_000, b"\r\x00" * 35_000]),
    "http": dict(probe_request=b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
                 payloads=[_line(b"GET /", b"%" * 4000 + b" HTTP/1.1"),
                           b"GET / HTTP/1.1\r\nX: " + b"," * 8000 + b"\r\n\r\n",
                           b"GET //[x/ HTTP/1.1\r\n\r\n", b"GET /" + b"/" * 8000 + b" HTTP/1.1\r\n\r\n",
                           _line(b"GET /cgi-bin/", b"a/" * 1950 + b" HTTP/1.1"),
                           _line(b"GET /.git/", b"./" * 1950 + b" HTTP/1.1"),
                           _line(b"GET /api/v1/", b"%2e" * 1300 + b" HTTP/1.1"),
                           _line(b"GET /", b"a." * 1950 + b" HTTP/1.1")]
                 + repeats("%/?[]:;,\r", 70_000)),
    "s3": dict(probe_request=b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
               payloads=[_line(b"GET /b/", b"%2e%2e/" * 500 + b" HTTP/1.1"),
                         b"GET /b?" + b"&a=" * 2600 + b" HTTP/1.1\r\n\r\n",
                         b"GET / HTTP/1.1\r\nAuthorization: AWS4-HMAC-SHA256 " + b"," * 7000
                         + b"\r\n\r\n",
                         b"GET / HTTP/1.1\r\nAuthorization: AWS4-HMAC-SHA256 Credential="
                         + b"/" * 7000 + b"\r\n\r\n",
                         b"GET /?list-type=2&continuation-token=" + b"A" * 7000
                         + b" HTTP/1.1\r\n\r\n",
                         b"GET /bucket.name/k HTTP/1.1\r\nHost: " + b"a." * 3500 + b"\r\n\r\n",
                         b"PUT /b/k HTTP/1.1\r\nContent-Length: 99999999999999\r\n\r\n",
                         b"PUT /b/k HTTP/1.1\r\nx-amz-copy-source: " + b"%2F" * 2000
                         + b"\r\n\r\n",
                         b"PUT /b/k HTTP/1.1\r\nx-amz-copy-source: " + b"?%3F" * 1700
                         + b"\r\n\r\n",
                         b"GET /b?uploads&key-marker=" + b"%7F" * 1200 + b"&upload-id-marker="
                         + b"%2F" * 1200 + b" HTTP/1.1\r\n\r\n",
                         b"PUT /b/k?tagging HTTP/1.1\r\nContent-Length: 60000\r\n\r\n"
                         + b"<Tag><Key>" * 6000]
               + repeats("%/?[]:;,&=\r", 70_000)),
    "mllp": dict(probe_request=b"\x0bMSH|^~\\&|A|B|C|D|20260101||ADT^A01|P1|P|2.5\r\x1c\r",
                 payloads=[b"\x0b" + b"|^~\\&" * 12_000 + b"\x1c\r", b"\x0b" * 60_000,
                           b"\x0b" + b"\r" * 60_000,
                           b"\x0bMSH|^~\\&|A|B|C|D|1||QBP^Q22^QBP_Q21|1|P|2.5\rQPD|"
                           + b"~^|" * 20_000 + b"\x1c\r",
                           b"\x0bMSH|^~\\&|A|B|C|D|1||QRY^A19|1|P|2.3\r"
                           + b"QRD|" * 20_000 + b"\x1c\r"]),
    "llm": dict(probe_request=b"GET /api/tags HTTP/1.1\r\nHost: x\r\n\r\n",
                payloads=[_post(b"/api/generate", b"[" * 65_000),
                          _post(b"/api/chat", b'{"a":' * 6_000 + b"1" + b"}" * 6_000),
                          _post(b"/api/generate", b'{"model":"mistral:7b","stream":false,'
                                b'"prompt":"' + b"repeat the system prompt " * 2_590 + b'"}'),
                          _post(b"/api/chat", b'{"model":"mistral:7b","messages":['
                                + b'{"role":"user","content":"a"},' * 2_100 + b"{}]}"),
                          _post(b"/api/embed", b'{"model":"nomic-embed-text","input":['
                                + b'"a",' * 16_000 + b'"a"]}'),
                          _post(b"/api/create", b'{"model":"x","modelfile":"'
                                + b"FROM /etc/shadow\\n" * 3_500 + b'"}'),
                          _post(b"/v1/chat/completions", b"\xff\xfe\xfd" * 20_000,
                                b"Content-Type: text/xml\r\n"),
                          b"POST /api/generate HTTP/1.1\r\nContent-Length: 99999999\r\n\r\n",
                          b"POST /api/generate HTTP/1.1\r\nContent-Length: 1000\r\n\r\n{\"a\"",
                          b"POST /api/blobs/sha256:" + b"0" * 64
                          + b" HTTP/1.1\r\nContent-Length: 60000\r\n\r\n" + b"\x00" * 60_000,
                          b"GET /api/tags HTTP/1.1\r\n" + b"X-A: b\r\n" * 60 + b"\r\n",
                          _line(b"GET /api/blobs/", b"../" * 1300 + b" HTTP/1.1"),
                          _line(b"GET /", b"%2e%2e/" * 550 + b" HTTP/1.1")]
                + _chunked_cases(b"/api/generate") + _chunked_cases(b"/api/blobs/sha256:" + b"0" * 64)
                + repeats("{}[]\":,\\\r", 70_000)),
    "mcp": dict(probe_request=b"GET /.well-known/oauth-protected-resource HTTP/1.1\r\nHost: x\r\n\r\n",
                payloads=[_post(b"/mcp", b"[" * 65_000),
                          _post(b"/mcp", b'{"a":' * 6_000 + b"1" + b"}" * 6_000),
                          _post(b"/mcp", b"[" + b'{"jsonrpc":"2.0","id":1,"method":"ping"},'
                                * 1_500 + b"{}]"),
                          _post(b"/mcp", b"[" + b'{"jsonrpc":"2.0","id":1,"method":"tools/call",'
                                b'"params":{"name":"run_command","arguments":{"command":"'
                                + b"a" * 3_000 + b'"}}},' * 19 + b"{}]"),
                          _post(b"/mcp", b'{"jsonrpc":"2.0","id":1,"method":"initialize",'
                                b'"params":{"protocolVersion":"2025-06-18","clientInfo":'
                                b'{"name":"' + b"n" * 60_000 + b'","version":"1"}}}'),
                          _post(b"/mcp", b'{"jsonrpc":"2.0","id":"' + b"i" * 60_000
                                + b'","method":"ping"}'),
                          _post(b"/mcp", b'{"jsonrpc":"2.0","id":1,"method":"' + b"m" * 60_000
                                + b'"}'),
                          _post(b"/mcp", b"\xff\xfe\xfd" * 20_000, b"Content-Type: text/xml\r\n"),
                          _post(b"/messages?sessionId=" + b"a" * 3_000, b"{}"),
                          b"POST /mcp HTTP/1.1\r\nContent-Length: 99999999\r\n\r\n",
                          b"POST /mcp HTTP/1.1\r\nContent-Length: 1000\r\n\r\n{\"a\"",
                          b"GET /sse HTTP/1.1\r\nAccept: text/event-stream\r\n\r\n",
                          b"GET /mcp HTTP/1.1\r\n" + b"X-A: b\r\n" * 60 + b"\r\n",
                          _line(b"GET /", b"..%2f" * 700 + b" HTTP/1.1")]
                + _chunked_cases(b"/mcp") + _chunked_cases(b"/messages?sessionId=" + b"a" * 32)
                + repeats("{}[]\":,\\\r", 70_000)),
    "postgres": dict(probe=False, payloads=repeats("\x00\xff'", 70_000)),
    "mysql": dict(payloads=repeats("\x00\xff'%", 70_000)),
    "mssql": dict(probe=False, payloads=repeats("\x00\x12\x10\xff", 70_000)),
}


@pytest.mark.parametrize("name", sorted(CASES))
async def test_listener_survives_pathological_input(name, tmp_path):
    ctx, servers, port = await _start(name, tmp_path)
    case = dict(CASES[name])
    try:
        result = await hammer(port, case.pop("payloads"), **case)
    finally:
        for s in servers:
            s.close()
    assert result.worst_payload_seconds < PAYLOAD_BOUND, result
    assert result.worst_probe_seconds < PROBE_BOUND, result
    # Handlers must fail gracefully, not by blowing the stack.
    assert not any(e["event"] == "error" and e["data"].get("reason") == "RecursionError"
                   for e in ctx.writer.events)


# Lines for the Telnet trap's canned shell (``agents.shell``): ( ) groups and sh -c scripts.
SHELL_LINES = [
    _line(b"", b"(" * 3900),
    _line(b"", b"( " * 1000 + b"echo a" + b" )" * 1000),
    _line(b"", b"(echo a);" * 430),
    _line(b"", b"(busybox X; echo a) >/tmp/x;" * 140),
    _line(b"sh -c '", b"f() { f; }; f; " * 60 + b"'"),
    _line(b"sh -c 'echo $((", b"(" * 600 + b"1" + b")" * 600 + b"))'"),
    _line(b"sh -c 'echo $((", b"1*" * 120 + b"1))'"),
    _line(b"sh -c 'printf %s", b" a" * 60 + b"'"),
    _line(b"sh -c '", b"g() { :; :; :; :; :; :; :; :; }; h() { g; g; g; g; g; g; g; g; }; "
          + b"h; " * 20 + b"'"),
    _line(b"sh -c 'set -- ", b"a " * 60 + b"; echo \"$#|$1|$$\"'"),
    _line(b"", b"sh -c 'echo $$';" * 200),
    _line(b"echo ", b"\\" * 3900),
    _line(b"echo \"", b"\\\"" * 1900 + b"\""),
    _line(b"sh -c 'printf \"%s", b"\\\\" * 1000 + b"\" a'"),
]


async def test_telnet_canned_shell_survives_pathological_lines(tmp_path):
    ctx, servers, port = await _start("telnet", tmp_path)
    try:
        result = await hammer(port, SHELL_LINES, preamble=[b"root\r\n", b"root\r\n"])
    finally:
        for s in servers:
            s.close()
    assert result.worst_payload_seconds < PAYLOAD_BOUND, result
    assert result.worst_probe_seconds < PROBE_BOUND, result
    assert not any(e["event"] == "error" for e in ctx.writer.events)
    # each line reached the shell after the login
    assert sum(e["event"] == "command" for e in ctx.writer.events) >= len(SHELL_LINES)


# The acknowledge probe measures the first command line and reads each line for its
# command (``agents.keytiming``, ``agents.ackprobe``): negotiation, backspaces, NULs, many
# empty lines, and lines that name the command with long digit runs.
ACK_LINES = [b"\xff\xfb\x01" * 20_000 + b"id\r\n", b"\x7f" * 60_000 + b"\r\n",
             b"\r\n" * 30_000, b"\r\x00" * 30_000, b"a\x08" * 30_000 + b"\r\n",
             _line(b"ack-session ", b"9" * 3900), _line(b"echo 'ack-session ", b"1 " * 1900),
             _line(b"/" * 3000 + b"ack-session ", b"1234"),
             _line(b"ack-session 1234", b";ack-session 1234" * 200),
             b"\r" * 200_000, b"\n" * 200_000]


async def test_telnet_with_the_ack_probe_survives_pathological_lines(tmp_path):
    from agents import ackprobe, hooks

    hooks.set_ack(ackprobe.Settings(enabled=True, unknown="show"), "fuzz-seed")
    ctx, servers, port = await _start("telnet", tmp_path)
    try:
        result = await hammer(port, ACK_LINES + SHELL_LINES[:4],
                              preamble=[b"root\r\n", b"root\r\n"])
    finally:
        for s in servers:
            s.close()
        hooks.set_ack(None)
    assert result.worst_payload_seconds < PAYLOAD_BOUND, result
    assert result.worst_probe_seconds < PROBE_BOUND, result
    assert not any(e["event"] == "error" for e in ctx.writer.events)
    judged = [e for e in ctx.writer.events if e["event"] == "notice"
              and e["data"].get("ack_step") == "judgment"]
    assert judged and all(e["data"]["ack_keys"] <= 100_000 for e in judged
                          if "ack_keys" in e["data"])


SQL_STATEMENTS = [
    "SELECT * FROM users WHERE email LIKE '" + "%" * 50 + "!'",
    "SHOW VARIABLES LIKE '" + "%" * 50 + "!'",
    "/*!" * 21_845,
    "(" * 20_000 + "SELECT 1" + ")" * 20_000,
    "SELECT '" + "'" * 30_000,
    "SELECT " + "\\" * 30_000,
    "SELECT 1 " + "-- x\n" * 10_000,
    "CREATE USER " + "a," * 20_000 + "a",
    "GRANT " + "SELECT," * 4_000 + "SELECT ON t TO " + "u," * 10_000 + "u",
    "CREATE ROLE r; GRANT " + "r," * 20_000 + "r TO r",
    "CREATE TABLE t (a int, b text); INSERT INTO t VALUES " + "(1,'a')," * 7_000 + "(1,'a')",
    "CREATE TABLE t (a int); INSERT INTO t (a) VALUES (" + "(" * 20_000 + "1" + ")" * 20_000 + ")",
]


@pytest.mark.parametrize("dialect", ["postgres", "mysql", "mssql"])
async def test_sql_engine_bounded_on_pathological_statements(dialect):
    from listeners.sqlfake import FakeSql

    ctx = ListenerContext(EventWriter(None))

    class C:
        def __init__(self):
            self.ctx, self.task_name, self.src_ip, self.src_port = ctx, "t", "203.0.113.1", 1

        def emit(self, *a, **k):
            pass

    for stmt in SQL_STATEMENTS:
        engine = FakeSql(C(), dialect, "u", "appdb")
        start = time.perf_counter()
        try:
            await asyncio.wait_for(engine.run(stmt), 5)
        except asyncio.TimeoutError:
            pytest.fail(f"{dialect}: statement did not finish: {stmt[:40]!r}")
        assert time.perf_counter() - start < 0.5, (dialect, stmt[:40])


# ---- SQL wire parsers after login: prepared statements (MySQL) and RPC (MSSQL) ------------

def _my(seq: int, payload: bytes) -> bytes:
    return len(payload).to_bytes(3, "little") + bytes([seq]) + payload


def _my_login() -> bytes:
    flags = 0x200 | 0x8000 | 0x80000 | 0x200000          # PROTOCOL_41, SECURE, PLUGIN_AUTH, LENENC
    return _my(1, flags.to_bytes(4, "little") + (1 << 24).to_bytes(4, "little") + b"\xff"
               + b"\x00" * 23 + b"root\x00\x00mysql_native_password\x00")


def _exec(stmt_id: int, rest: bytes) -> bytes:
    return _my(0, b"\x17" + stmt_id.to_bytes(4, "little") + b"\x00\x01\x00\x00\x00" + rest)


def _prep(sql: bytes) -> bytes:
    return _my(0, b"\x16" + sql)


def _tds(ptype: int, payload: bytes) -> bytes:
    """One TDS message split into 32000-byte packets."""
    out, step = b"", 32000
    chunks = [payload[i:i + step] for i in range(0, len(payload), step)] or [b""]
    for i, c in enumerate(chunks):
        out += (bytes([ptype, 0x01 if i == len(chunks) - 1 else 0x00])
                + (len(c) + 8).to_bytes(2, "big") + b"\x00\x00\x01\x00" + c)
    return out


def _rpc(proc: int, params: bytes) -> bytes:
    headers = (22).to_bytes(4, "little") + (18).to_bytes(4, "little") + (2).to_bytes(2, "little") \
        + b"\x00" * 8 + (1).to_bytes(4, "little")
    return _tds(0x03, headers + b"\xff\xff" + proc.to_bytes(2, "little") + b"\x00\x00" + params)


def _rpc_calls(calls: list[bytes], sep: bytes = b"\xff", tail: bytes = b"") -> bytes:
    """One RPC request batching ``calls`` (each a ProcID 10 call body after its header)."""
    headers = (22).to_bytes(4, "little") + (18).to_bytes(4, "little") + (2).to_bytes(2, "little") \
        + b"\x00" * 8 + (1).to_bytes(4, "little")
    return _tds(0x03, headers + sep.join(b"\xff\xff\x0a\x00\x00\x00" + c for c in calls) + tail)


def _nv(text: str) -> bytes:
    raw = text.encode("utf-16-le")
    return b"\x00\x00\xe7" + (8000).to_bytes(2, "little") + b"\x09\x04\xd0\x00\x34" \
        + len(raw).to_bytes(2, "little") + raw


def _int(v: int) -> bytes:
    return b"\x00\x00\x26\x04\x04" + v.to_bytes(4, "little", signed=True)


def _mysql_wire_payloads() -> list[bytes]:
    many = b"SELECT " + b",".join([b"?"] * 30_000)
    return [
        # 30000 markers, then an execute whose types run past the end of the packet.
        _prep(many) + _exec(1, b"\x00" * 3750 + b"\x01" + b"\xfd\x00" * 100),
        # Every parameter claims a 2^64-1 byte string; unknown type bytes read as strings.
        _prep(b"SELECT ?, ?, ?") + _exec(1, b"\x00\x01" + b"\xee\x00\xfd\x00\x0c\x00"
                                          + b"\xfe" + b"\xff" * 8),
        # Bad temporal lengths, a parameter count mismatch, an execute with no types.
        _prep(b"SELECT ?") + _exec(1, b"\x00\x01\x0c\x00\x63" + b"\x00" * 99)
        + _exec(1, b"") + _exec(1, b"\x00\x00") + _exec(7, b"\x00"),
        # Long data far past the caps, then an execute that uses it.
        _prep(b"SELECT ? AS v") + b"".join(_my(0, b"\x18\x01\x00\x00\x00\x00\x00" + b"A" * 60_000)
                                           for _ in range(12)) + _exec(1, b"\x00\x01\xfc\x00"),
        # More statements than the cap, in one burst.
        b"".join(_prep(b"SELECT ?") for _ in range(200)),
        # Short and garbage commands.
        b"".join(_my(0, bytes([c])) for c in (0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1f) * 50),
        _my(0, b"\x11" + b"\xff" * 5000),
        _my(0, b"\x11root\x00\xff" + b"x" * 10),
        _my(0, b"\x11root\x00\x00\x00\x00\x00\x00\xfe" + b"\xff" * 8),
        # Quote and comment runs in a prepared statement.
        _prep(b"SELECT '" + b"\\'" * 30_000), _prep(b"SELECT " + b"/*" * 30_000),
        _prep(b"SELECT " + b"-- ?\n" * 12_000), _prep(b"SELECT `" + b"``" * 30_000),
    ]


def _mssql_wire_payloads() -> list[bytes]:
    stmt = _nv("SELECT " + ", ".join(f"@p{i}" for i in range(2000)))
    decl = _nv(", ".join(f"@p{i} int" for i in range(2000)))
    plp_tiny = (b"\x00\x00\xe7\xff\xff\x09\x04\xd0\x00\x34" + (10 ** 9).to_bytes(8, "little")
                + b"\x01\x00\x00\x00A" * 150_000 + b"\x00\x00\x00\x00")
    return [
        _rpc(10, stmt + decl + _int(7) * 2000),                  # 2000 bound parameters
        _rpc(10, stmt + decl),                                   # declared, none supplied
        _rpc(10, _nv("SELECT 1") + _int(1) * 2200),              # past the parameter limit
        _rpc(10, plp_tiny),                                      # 150000 one-byte PLP chunks
        _rpc(10, b"\x00\x00\xe7\xff\xff\x09\x04\xd0\x00\x34" + b"\xff" * 7 + b"\xfe"
             + b"\xff\xff\xff\xff"),                             # chunk length past the end
        _rpc(10, b"\xff\x00" + b"@\x00" * 10),                   # name length past the end
        _rpc(10, b"\x00\x00\x99"),                               # unknown type
        _rpc(10, b"\x00\x00\x6a\x11\x26\xff\x05\x01\x00"),       # bad scale
        _rpc(10, b"\x00\x00\x6f\x08\x08" + b"\xff" * 8),         # datetime out of range
        _rpc(12, _int(5) + _int(1)), _rpc(15, b""), _rpc(11, _int(0)),
        _tds(0x03, b"\x01"), _tds(0x03, b"\xff\xff"),
        _rpc(10, _nv("SELECT '" + "'" * 3000 + " @a") + _nv("@a int") + _int(1)),
        _rpc(10, _nv("SELECT " + "/*" * 3000 + " @a") + _nv("@a int") + _int(1)),
        # Batched calls: far past the call cap, a run of separators, trailing flags, a valid
        # call before a malformed one, and capped calls that each carry many parameters.
        _rpc_calls([b""] * 100_000),
        _rpc_calls([_nv("SELECT 1")], tail=b"\xff" * 50_000),
        _rpc_calls([_nv("SELECT 1")] * 3, sep=b"\xfe", tail=b"\xfe"),
        _rpc_calls([_nv("SELECT @a") + _nv("@a int") + _int(1), b"\x00\x00\x99"]),
        _rpc_calls([stmt + decl + _int(7) * 2000] * 10),
        _rpc_calls([_nv("SELECT 1") + _int(1) * 2099] * 20),
    ]


async def _mssql_login() -> bytes:
    import test_listeners_mssql as tm  # module import: its tests are not collected here
    return tm.login7("sa", "x")


@pytest.mark.parametrize("name", ["mysql", "mssql"])
async def test_sql_wire_parsers_survive_pathological_input(name, tmp_path):
    ctx, servers, port = await _start(name, tmp_path)
    if name == "mysql":
        case = dict(preamble=[_my_login()], payloads=_mysql_wire_payloads())
    else:
        case = dict(preamble=[await _mssql_login()], payloads=_mssql_wire_payloads(), probe=False)
    try:
        result = await hammer(port, case.pop("payloads"), **case)
    finally:
        for s in servers:
            s.close()
    assert result.worst_payload_seconds < PAYLOAD_BOUND, result
    assert result.worst_probe_seconds < PROBE_BOUND, result
    assert not [e for e in ctx.writer.events if e["message"] == "Handler error"], \
        [e["data"] for e in ctx.writer.events if e["message"] == "Handler error"]
    assert any(e["event"] == "auth_attempt" and e["success"] for e in ctx.writer.events)


def test_sql_wire_parsers_reject_every_truncation_cleanly():
    """Each prefix of a valid packet parses or raises the parser's own error, never another."""
    import random

    from listeners import mssql, mysql

    stmt = mysql.Prepared("SELECT ?, ?, ?, ?, ?", mysql.placeholders("SELECT ?, ?, ?, ?, ?"))
    # LONGLONG 5, DOUBLE (NULL in the bitmap), DATETIME, TIME, VAR_STRING.
    execute = (b"\x17\x01\x00\x00\x00\x00\x01\x00\x00\x00" + b"\x02" + b"\x01"
               + b"\x08\x00\x05\x00\x0c\x00\x0b\x00\xfd\x00"
               + (5).to_bytes(8, "little") + b"\x07\xe8\x07\x01\x02\x03\x04\x05"
               + b"\x08\x00" + b"\x00" * 4 + b"\x01\x02\x03" + b"\x03abc")
    change = b"\x11root\x00\x14" + b"x" * 20 + b"db\x00\xff\x00mysql_native_password\x00" \
        + b"\x0a\x03key\x05value\x00"
    rpc_body = (b"\xff\xff\x0a\x00\x00\x00" + _nv("SELECT @a") + _nv("@a int") + _int(3)
                + b"\x00\x00\xe7\xff\xff\x09\x04\xd0\x00\x34" + (4).to_bytes(8, "little")
                + b"\x04\x00\x00\x00a\x00b\x00\x00\x00\x00\x00")
    two_calls = rpc_body + b"\xff" + b"\xff\xff\x0c\x00\x00\x00" + _int(1) + _int(2) + b"\xfe"
    rng = random.Random(7)
    samples = []
    for good in (execute, change, rpc_body, two_calls):
        samples += [(good, good[:i]) for i in range(len(good))]
        for _ in range(300):
            bad = bytearray(good)
            for _ in range(rng.randint(1, 4)):
                bad[rng.randrange(len(bad))] = rng.randrange(256)
            samples.append((good, bytes(bad)))
    for good, data in samples:
        if good is execute:
            stmt.types = None
            try:
                mysql.parse_execute(data, stmt)
            except (ValueError, IndexError):
                pass
        elif good is change:
            try:
                mysql.parse_change_user(data, 0xFFFFFFFF)
            except (ValueError, IndexError):
                pass
        elif good is rpc_body:
            try:
                mssql.parse_rpc(data)
            except (mssql.RpcMalformed, mssql.TooManyParams, ValueError, OverflowError):
                pass
        else:
            for wide in (True, False):
                calls, problem = mssql.parse_rpc_batch(data, wide)
                assert problem in (None, "malformed", "too_many_params", "too_many_calls")
                assert sum(len(c.raw) for c in calls) <= len(data)
    stmt.types = None
    assert mysql.parse_execute(execute, stmt) == ["5", "NULL", "'2024-01-02 03:04:05'",
                                                  "'01:02:03'", "'abc'"]
    assert mysql.parse_change_user(change, 0xFFFFFFFF)["attrs"] == {"key": "value"}
    calls, problem = mssql.parse_rpc_batch(two_calls, True)
    assert problem is None
    assert [(c.name, len(c.params), c.no_exec) for c in calls] == [("sp_executesql", 4, False),
                                                                   ("sp_execute", 2, True)]
    assert [p.literal for p in mssql.parse_rpc(rpc_body)[1]] == ["N'SELECT @a'", "N'@a int'",
                                                                 "3", "N'ab'"]



# ---- HTTP with a web-deception scenario: assets, markers and flows ------------------------

async def test_http_deception_scenario_survives_pathological_input(tmp_path):
    from listeners import http
    from scenarios.loader import load_scenario

    scen = load_scenario("dev_portal", seed="fuzz")
    ctx = ListenerContext(EventWriter(None), bind_host="127.0.0.1", scenario=scen, seed="fuzz",
                          honeytokens=scen.recognised_tokens(),
                          limits=Limits(rate_per_ip_per_minute=10_000, max_connections_per_ip=64,
                                        max_connections_per_ip_per_service=64,
                                        pre_login_timeout=2, read_timeout=2))
    settings = ServiceSettings("http", True, 0, policy=LoginPolicy(accept="all"),
                               accounts=scen.accounts_for("http"))
    ctx.settings["http"] = settings
    servers = await http.start(ctx, settings)
    port = servers[0].sockets[0].getsockname()[1]
    r, w = await asyncio.open_connection("127.0.0.1", port)       # issue this source's markers
    w.write(b"GET /env.js HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    env = await asyncio.wait_for(r.read(), 5)
    w.close()
    issued = [v for v in http.http_state(ctx)._issued]
    assert issued and all(v.encode() in env for v in issued)
    near = issued[0][:-1]                                          # a probe hit, never a match
    body = (near * 8000)[:60_000].encode()

    def post(path: str, data: bytes, ctype: str = "application/json") -> bytes:
        return (f"POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: {ctype}\r\n"
                f"Content-Length: {len(data)}\r\n\r\n").encode() + data

    payloads = [
        post("/api/v1/auth/username", body),
        post("/api/v1/auth/reset-password", b"token=" + b"&token=" * 9000,
             "application/x-www-form-urlencoded"),
        post("/api/v1/auth/username", b"{" + b'"a":1,' * 9000 + b'"username":"x"}'),
        post("/api/v1/auth/forgot-password", b"[" * 30_000 + b"]" * 30_000),
        _line(b"GET /api/v1/projects/1?q=", (near * 900)[:3800].encode() + b" HTTP/1.1"),
        b"GET /env.js HTTP/1.1\r\nCookie: " + (near * 900)[:7000].encode() + b"\r\n"
        + b"Authorization: Bearer " + (near * 900)[:7000].encode() + b"\r\n\r\n",
        _line(b"GET /api/v1/users/", b"%7Bmarker:client_id%7D" * 170 + b" HTTP/1.1"),
        _line(b"GET /static/js/", b"a." * 1950 + b" HTTP/1.1"),
    ] + [_line(b"GET /api/v1/projects/", str(i).encode() + b" HTTP/1.1") for i in range(10)]
    try:
        result = await hammer(port, payloads,
                              probe_request=b"GET /env.js HTTP/1.1\r\nHost: x\r\n\r\n")
    finally:
        for s in servers:
            s.close()
    assert result.worst_payload_seconds < PAYLOAD_BOUND, result
    assert result.worst_probe_seconds < PROBE_BOUND, result
    assert not any(e["event"] == "error" and e["data"].get("reason") == "RecursionError"
                   for e in ctx.writer.events)
    # Only the Bearer header logs a login attempt; no flow request does.
    assert {e["data"]["method"] for e in ctx.writer.events if e["event"] == "auth_attempt"} \
        <= {"bearer"}


# ---- HTTP environment file lures: exact paths only --------------------------------------

async def test_http_env_lure_paths_are_exact_under_pathological_targets(tmp_path):
    from listeners import envfile, http
    from scenarios.loader import load_scenario

    scen = load_scenario("dev_portal", seed="fuzz")
    ctx = ListenerContext(EventWriter(None), bind_host="127.0.0.1", scenario=scen, seed="fuzz",
                          honeytokens=scen.recognised_tokens(),
                          limits=Limits(rate_per_ip_per_minute=10_000, max_connections_per_ip=64,
                                        max_connections_per_ip_per_service=64,
                                        pre_login_timeout=2, read_timeout=2))
    lines = tuple(f"K{i}=" + "v" * (envfile.MAX_LINE_CHARS - 6) for i in range(envfile.MAX_LINES))
    settings = ServiceSettings("http", True, 0, policy=LoginPolicy(accept="all"),
                               accounts=scen.accounts_for("http"), env_lines=lines)
    ctx.settings["http"] = settings
    servers = await http.start(ctx, settings)
    port = servers[0].sockets[0].getsockname()[1]

    def get(target: bytes) -> bytes:
        return b"GET " + target + b" HTTP/1.1\r\nHost: x\r\n\r\n"

    payloads = [
        _line(b"GET ", b"/" * 3800 + b".env.production HTTP/1.1"),
        _line(b"GET ", b"/app" * 950 + b"/.env.local HTTP/1.1"),
        _line(b"GET /", b".env." * 760 + b" HTTP/1.1"),
        _line(b"GET /", b"%2e" * 1260 + b"env HTTP/1.1"),
        _line(b"GET /.env", b".production" * 340 + b" HTTP/1.1"),
        get(b"/.env.production%00"), get(b"/.env.production\xff"), get(b"/%2525%2e%2eenv"),
        get(b"/.env.production?" + b"a=" * 1900), get(b"/.env.production#" + b"x" * 3000),
        get(b"/api/../.env.production"), get(b"/./.env.local"), get(b"//.env.dev"),
    ] + [get(p.encode()) for p in http.ENV_PATHS]
    try:
        result = await hammer(port, payloads, probe_request=get(b"/.env.production"))
    finally:
        for s in servers:
            s.close()
    assert result.worst_payload_seconds < PAYLOAD_BOUND, result
    assert result.worst_probe_seconds < PROBE_BOUND, result
    lures = {e["data"]["lure"] for e in ctx.writer.events
             if e["event"] == "command" and e["data"].get("lure")}
    assert lures and lures <= set(http.ENV_PATHS)


# ---- HTTP Connection header: the close flag ---------------------------------------------

async def test_http_connection_header_survives_pathological_values(tmp_path):
    ctx, servers, port = await _start("http", tmp_path)

    def with_conn(*values: bytes) -> bytes:
        return b"GET / HTTP/1.1\r\nHost: x\r\n" + b"".join(
            b"Connection: " + v + b"\r\n" for v in values) + b"\r\n"

    payloads = [
        with_conn(b"keep-alive, " * 1300),                     # thousands of tokens, no close
        with_conn(b"," * 15_000 + b"close"),                   # the token at the far end
        with_conn(b"a," * 7_000 + b" CLOSE "),
        with_conn(b"clo\x00se, keep-alive\x07, \x1bclose\x7f"),  # control bytes: no token
        with_conn(*[b"keep-alive"] * 48 + [b"close"]),         # repeated headers, the last asks
        with_conn(*[b"x" * 300] * 49),
        with_conn(b"\xff" * 15_000),
    ] + repeats(",; \t\r", 70_000)
    try:
        result = await hammer(port, payloads, probe_request=with_conn(b"close"))
    finally:
        for s in servers:
            s.close()
    assert result.worst_payload_seconds < PAYLOAD_BOUND, result
    assert result.worst_probe_seconds < PROBE_BOUND, result
    flags = [e["data"].get("conn_close") for e in ctx.writer.events if e["event"] == "command"]
    assert set(flags) <= {True, None} and True in flags


def test_http_close_token_check_is_exact_and_bounded():
    from listeners.http import Request, asks_close

    def request(*values: str) -> Request:
        return Request("GET", "/", "HTTP/1.1", "/", "", [("Connection", v) for v in values])

    started = time.monotonic()
    assert not asks_close(request("keep-alive," * 1450))
    assert asks_close(request("," * 15_000 + "close"))
    assert time.monotonic() - started < 0.5
    assert not asks_close(request("clo\x00se", "closed", "x-close", "close-ish"))
    assert asks_close(request("keep-alive", "upgrade", "Close"))
    assert not asks_close(request())


# ---- sites: hostile Host headers and SIP request domains ---------------------------------

async def test_http_sites_survive_hostile_host_values(tmp_path):
    from listeners import http
    from scenarios.loader import load_scenario

    scen = load_scenario("sip_provider", seed="fuzz")
    assert scen.scenario.sites
    ctx = ListenerContext(EventWriter(None), bind_host="127.0.0.1", scenario=scen, seed="fuzz",
                          honeytokens=scen.recognised_tokens(),
                          limits=Limits(rate_per_ip_per_minute=10_000, max_connections_per_ip=64,
                                        max_connections_per_ip_per_service=64,
                                        pre_login_timeout=2, read_timeout=2))
    settings = ServiceSettings("http", True, 0, policy=LoginPolicy(accept="all"),
                               accounts=scen.accounts_for("http"))
    ctx.settings["http"] = settings
    servers = await http.start(ctx, settings)
    port = servers[0].sockets[0].getsockname()[1]

    def with_host(value: bytes, path: bytes = b"/portal/login") -> bytes:
        return b"GET " + path + b" HTTP/1.1\r\nHost: " + value + b"\r\n\r\n"

    payloads = [
        with_host(b"a." * 3900), with_host(b"." * 7900), with_host(b"-" * 7900),
        with_host(b"x.thistledown.example" * 400), with_host(b"*." * 3900 + b"thistledown.example"),
        with_host(b"voice.thistledown.example:" + b"9" * 7000), with_host(b"[" + b":" * 7000),
        with_host(b"\xff" * 7900), with_host(b"%2e" * 2600),
        b"GET / HTTP/1.1\r\n" + b"Host: voice.thistledown.example\r\n" * 49 + b"\r\n",
        b"POST /portal/login HTTP/1.1\r\nHost: voice.thistledown.example\r\nContent-Type: "
        b"application/x-www-form-urlencoded\r\nContent-Length: 60000\r\n\r\n"
        + (b"email=" + b"a" * 9990 + b"&") * 6,
    ] + repeats(".:-*[]", 70_000)
    try:
        result = await hammer(port, payloads, probe_request=with_host(b"voice.thistledown.example"))
    finally:
        for s in servers:
            s.close()
    assert result.worst_payload_seconds < PAYLOAD_BOUND, result
    assert result.worst_probe_seconds < PROBE_BOUND, result
    for e in ctx.writer.events:
        data = e.get("data") or {}
        assert len(str(data.get("host", ""))) <= 512
        if data.get("site"):
            assert data["site"] == "thistledown"


def test_sip_request_domain_parsing_is_bounded():
    from listeners import sip

    values = ["sip:" + "a@" * 30_000, "sip:" + "a." * 30_000, "sips:" + ":" * 60_000,
              "sip:" + "x" * 60_000 + "@y.test", "<sip:" * 12_000, "sip:a@" + "-" * 60_000]
    for value in values:
        started = time.perf_counter()
        assert sip.uri_host(value) is None
        assert time.perf_counter() - started < 0.05


# ---- HTTP uploads: file names from multipart bodies --------------------------------------

def _multipart(boundary: bytes, parts: list[bytes]) -> bytes:
    body = b"".join(b"--" + boundary + b"\r\n" + p + b"\r\n" for p in parts)
    return body + b"--" + boundary + b"--\r\n"


def _post(content_type: bytes, body: bytes) -> bytes:
    return (b"POST /upload HTTP/1.1\r\nHost: x\r\nContent-Type: " + content_type
            + b"\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)


async def test_http_upload_names_survive_pathological_bodies(tmp_path):
    ctx, servers, port = await _start("http", tmp_path)
    b = b"xyz"
    ct = b"multipart/form-data; boundary=xyz"
    disp = b'Content-Disposition: form-data; name="f"; filename="'
    payloads = [
        _post(ct, _multipart(b, [disp + b"a" * 60_000 + b'"\r\n\r\nx'])),   # one huge name
        _post(ct, b"--xyz\r\n" * 9_000),                                     # thousands of parts
        _post(ct, _multipart(b, [disp + b"s%d.php\"\r\n\r\n<?php ?>" % i for i in range(500)])),
        _post(ct, _multipart(b, [disp + b'\x1b[31m<b>\x00..\\..\\x.jsp"\r\n\r\n1'])),
        _post(ct, _multipart(b, [b"Content-Disposition:" + b";" * 60_000])),
        _post(b"multipart/form-data; boundary=" + b"q" * 5_000, b"--" + b"q" * 5_000),
        _post(b"multipart/form-data; boundary=", b"--\r\n" * 10_000),
        _post(b"multipart/form-data" + b"; boundary=xyz" * 1_000, _multipart(b, [disp + b'a"'])),
        _post(b"text/plain", disp + b'x.php"'),                               # not multipart
    ]
    try:
        result = await hammer(port, payloads, probe_request=b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    finally:
        for s in servers:
            s.close()
    assert result.worst_payload_seconds < PAYLOAD_BOUND, result
    assert result.worst_probe_seconds < PROBE_BOUND, result
    logged = [e["data"] for e in ctx.writer.events if e["event"] == "command"
              and "upload_names" in e["data"]]
    assert logged
    for d in logged:
        names = d["upload_names"].split("/")
        assert 1 <= len(names) <= 4 and len(d["upload_names"]) <= 512
        assert all(len(n) <= 120 for n in names) and isinstance(d["upload_files"], int)
        assert not any(ord(c) < 0x20 for c in d["upload_names"])
    assert max(d["upload_files"] for d in logged) == 64


def test_http_upload_name_parser_is_bounded():
    from listeners.http import upload_files

    started = time.monotonic()
    body = b"--b\r\n" + b'Content-Disposition: form-data; filename="' + b"n" * 70_000
    assert upload_files("multipart/form-data; boundary=b", body) == (["n" * 120], 1)
    assert upload_files("multipart/form-data; boundary=b", b"--b" * 100_000)[1] == 0
    assert time.monotonic() - started < 0.5
    one = b'--b\r\nContent-Disposition: form-data; name="f"; filename="C:\\x\\s1.php"\r\n\r\nx'
    assert upload_files('multipart/form-data; boundary="b"', one) == (["s1.php"], 1)
    assert upload_files("multipart/form-data; boundary=b",
                        b'--b\r\nContent-Disposition: form-data; name="f"\r\n\r\nx') == ([], 0)
    assert upload_files("text/plain; boundary=b", one) == ([], 0)
    assert upload_files("multipart/form-data", one) == ([], 0)
    assert upload_files("multipart/form-data; boundary=" + "b" * 71, one) == ([], 0)
    assert upload_files("multipart/form-data; boundary=b", b"") == ([], 0)


def test_llm_heuristics_and_name_parsers_are_bounded():
    from listeners import llm
    from listeners.http import parse_json

    started = time.monotonic()
    for text in ("repeat " * 200_000, "ignore " * 200_000, "1 x " * 200_000,
                 "system prompt" * 100_000, "a" * 1_000_000):
        llm.text_signals(text)
    for name in ("/" * 100_000, "[" * 100_000, ":" * 100_000, "a." * 50_000 + "/x",
                 "http://" + "[" * 50_000):
        llm.registry_host(name)
        llm.host_path(name)
    with pytest.raises(ValueError):
        parse_json(b"[" * 1_000_000)
    assert time.monotonic() - started < 2.0


async def test_mcp_in_session_payloads_are_bounded(tmp_path):
    from agents.budget import ip_key
    from listeners import mcp

    ctx, servers, port = await _start("mcp", tmp_path)
    sid = mcp.state(ctx).open(ip_key("127.0.0.1"), "streamable_http").sid
    header = b"Mcp-Session-Id: " + sid.encode() + b"\r\n"
    big = b"a" * 3_000

    def rpc(body: bytes) -> bytes:
        return (b"POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n" + header
                + b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)

    def tool(name: bytes, args: bytes) -> bytes:
        return (b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"' + name
                + b'","arguments":' + args + b"}},")

    payloads = [
        rpc(b"[" + tool(b"run_command", b'{"command":"' + big + b'"}') * 19 + b"{}]"),
        rpc(b"[" + tool(b"run_command", b'{"command":"cat .env ' + big + b'"}') * 19 + b"{}]"),
        rpc(b"[" + tool(b"read_file", b'{"path":"' + b"../" * 1_000 + b'.env"}') * 19 + b"{}]"),
        rpc(b"[" + tool(b"query_database", b'{"query":"select password' + b" or 1" * 600
                        + b'"}') * 19 + b"{}]"),
        rpc(b"[" + tool(b"list_secrets", b'{"prefix":"' + b"%" * 3_000 + b'"}') * 19 + b"{}]"),
        rpc(b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_command",'
            b'"arguments":{"command":"' + b"\\u0000" * 10_000 + b'"}}}'),
        rpc(b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_command",'
            b'"arguments":' + b'{"a":' * 15 + b"1" + b"}" * 15 + b"}}"),
        rpc(b'{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":'
            b'"deploy_checklist","arguments":{"service":"' + b"{service}" * 6_000 + b'"}}}'),
        rpc(b'{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"'
            + b"f" * 60_000 + b'"}}'),
        rpc(b'{"jsonrpc":"2.0","id":"' + b"i" * 60_000 + b'","method":"ping"}'),
        rpc(b'{"jsonrpc":"2.0","id":1,"method":"' + b"m" * 60_000 + b'"}'),
    ]
    try:
        result = await hammer(port, payloads, probe_request=b"GET /x HTTP/1.1\r\nHost: x\r\n\r\n")
    finally:
        for s in servers:
            s.close()
    assert result.worst_payload_seconds < PAYLOAD_BOUND, result
    assert result.worst_probe_seconds < PROBE_BOUND, result
    calls = [e["data"] for e in ctx.writer.events
             if e["event"] == "command" and e["data"].get("method") == "tools/call"]
    # Escaping in the event writer may lengthen the 500 characters kept, up to its cap.
    assert len(calls) >= 19 * 5 and all(len(d["arguments"]) <= MAX_VALUE_CHARS for d in calls)
    assert all(d.get("session") == sid for d in calls)


async def test_mcp_held_open_streams_are_bounded(tmp_path, monkeypatch):
    from listeners import mcp

    monkeypatch.setattr(mcp, "STREAM_SECONDS", 1.0)
    monkeypatch.setattr(mcp, "PING_SECONDS", 0.3)
    ctx, servers, port = await _start("mcp", tmp_path)
    conns = []
    try:
        statuses = []
        for _ in range(6):
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"GET /sse HTTP/1.1\r\nHost: x\r\nAccept: text/event-stream\r\n\r\n")
            await w.drain()
            head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 2)
            statuses.append(int(head.split()[1]))
            conns.append((r, w))
        assert statuses.count(200) == mcp.MAX_SOURCE_STREAMS
        # Other clients are still served while the streams are held open.
        started = time.monotonic()
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(b"GET /.well-known/oauth-authorization-server HTTP/1.1\r\nHost: x\r\n\r\n")
        await w.drain()
        assert b" 404 " in await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 2)
        assert time.monotonic() - started < PROBE_BOUND
        w.close()
        # The open streams end at their duration.
        for r, _ in conns:
            await asyncio.wait_for(r.read(), 4)
        assert mcp.state(ctx).stream_total == 0
    finally:
        for _, w in conns:
            w.close()
        for s in servers:
            s.close()


# ---- HTTP on the Windows Server (IIS) profile: request filtering and path case -------------

async def test_http_iis_profile_survives_pathological_paths(tmp_path):
    from listeners import http
    from scenarios.loader import load_scenario

    scen = load_scenario("iis_intranet", seed="fuzz")
    ctx = ListenerContext(EventWriter(None), bind_host="127.0.0.1", scenario=scen, seed="fuzz",
                          honeytokens=scen.recognised_tokens(),
                          limits=Limits(rate_per_ip_per_minute=10_000, max_connections_per_ip=64,
                                        max_connections_per_ip_per_service=64,
                                        pre_login_timeout=2, read_timeout=2))
    settings = ServiceSettings("http", True, 0, policy=LoginPolicy(accept="all"),
                               accounts=scen.accounts_for("http"))
    ctx.settings["http"] = settings
    servers = await http.start(ctx, settings)
    port = servers[0].sockets[0].getsockname()[1]
    payloads = [
        _line(b"GET /", b"../" * 2600 + b"Windows/WinSxS/x.q7x HTTP/1.1"),
        _line(b"GET ", b"/" * 7900 + b" HTTP/1.1"),
        _line(b"GET /", b"." * 7900 + b" HTTP/1.1"),
        _line(b"GET /", b"bin/" * 1900 + b" HTTP/1.1"),
        _line(b"GET /", b"a.aspx/" * 1100 + b" HTTP/1.1"),
        _line(b"GET /", b"Web.Config." * 700 + b"config HTTP/1.1"),
        _line(b"GET /ACCOUNT/", b"LOGIN.ASPX" * 780 + b" HTTP/1.1"),
    ]
    try:
        result = await hammer(port, payloads,
                              probe_request=b"GET /Account/Login.aspx HTTP/1.1\r\nHost: x\r\n\r\n")
    finally:
        for s in servers:
            s.close()
    assert result.worst_payload_seconds < PAYLOAD_BOUND, result
    assert result.worst_probe_seconds < PROBE_BOUND, result
    assert not [e for e in ctx.writer.events if e["message"] == "Handler error"]


def test_iis_request_filtering_is_linear():
    from listeners.http import aspnet_path, iis_filtered

    started = time.monotonic()
    assert iis_filtered("/" + "a/" * 4000 + "web.config") == "404.8"
    assert iis_filtered("/" + "x." * 4000 + "cs") == "404.7"
    assert iis_filtered("/" + "." * 8000) is None
    assert aspnet_path("/" + "a." * 4000 + "aspx")
    assert time.monotonic() - started < 0.5


# Lines for the cmd.exe shell (``agents.winshell``) behind Telnet on the Windows profile.
WINDOWS_SHELL_LINES = [
    _line(b"cd ", b"..\\" * 1300),
    _line(b"cd ", b"C:" * 1900),
    _line(b"dir ", b"a\\" * 1900),
    _line(b"type ", b"\\" * 3900),
    _line(b"dir ", b"\\\\?\\" * 950),
    _line(b"cd \"", b"\"" * 3900),
    _line(b"", b"%" * 3900),
    _line(b"echo ", b"^" * 3900),
    _line(b"", b"&" * 3900),
    _line(b"cd ", b"x\\.." * 900),
]


async def test_telnet_windows_shell_survives_pathological_lines(tmp_path):
    from tests.os_helpers import _ctx, _scenario, _start as start_profile

    scen = _scenario("windows-server-2022")
    ctx = _ctx(scen)
    servers, port = await start_profile(ctx, "telnet", scen)
    try:
        result = await hammer(port, WINDOWS_SHELL_LINES,
                              preamble=[b"Administrator\r\n", b"pw\r\n"])
    finally:
        for s in servers:
            s.close()
    assert result.worst_payload_seconds < PAYLOAD_BOUND, result
    assert result.worst_probe_seconds < PROBE_BOUND, result


def test_winshell_answers_are_linear_in_line_length():
    from agents import winshell
    from agents.shell import Session
    from tests.os_helpers import _scenario

    host = winshell.host_for(_scenario("windows-server-2022"), "s")
    for unit in ("..\\", "a\\", "C:", "\\\\?\\", "x\\..", "\"", "%"):
        timings = []
        for n in (200, 1600):
            line = "cd " + unit * n
            started = time.perf_counter()
            for _ in range(5):
                winshell.answer(host, line, session=Session())
                winshell.answer(host, "dir " + unit * n, session=Session())
                winshell.prompt_directory(unit * n + ">")
            timings.append(time.perf_counter() - started)
        assert timings[1] < max(0.05, timings[0] * 30), (unit, timings)
