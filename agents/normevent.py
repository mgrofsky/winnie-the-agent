"""One flat event vocabulary over every protocol the sensor logs, for rule matching.

``normalize`` turns one parsed log line (an SSH line from ``SSH/ssh_server.py`` or a
listener ``ListenerEvent``) into a flat record with fixed field names.

Fields (each present only when the line carries it):

- every line: ``protocol``, ``event``, ``time``, ``session`` (the connection id),
  ``message``, ``sensor``, ``transport``, ``src_ip``, ``src_port``, ``dst_ip``,
  ``dst_port``, ``site``, ``signal``
- logins and clients: ``username``, ``password``, ``client``, ``success``
- typed input: ``command`` (SSH, Telnet, FTP, SMTP, Redis), ``redis_cmd``, ``ftp_cmd``,
  ``smtp_cmd``
- SQL: ``statement``, ``sql_database``
- HTTP, S3, the model server trap (``llm``) and the MCP trap (``mcp``): ``http_method``,
  ``http_path``, ``http_query``, ``http_host``, ``http_user_agent``, ``http_referer``,
  ``http_body``, ``http_status``, ``http_content_type``, ``http_origin``,
  ``http_x_forwarded_for``; S3: ``s3_operation``, ``s3_bucket``, ``s3_key``
- model server trap: ``llm_operation`` (inventory, generate, chat, embed, pull, push,
  create, copy, delete, key, blob, other), ``llm_route``, ``llm_model``
- MCP trap: ``mcp_method`` (the JSON-RPC method), ``mcp_tool``, ``mcp_prompt``,
  ``mcp_resource``
- both traps: ``signals``, the trap's signal names joined by commas (``signal`` is the
  strongest)
- files: ``file_name``, ``file_sha256``, ``file_size``
- the acknowledge probe on the SSH and Telnet shells (``agents.ackprobe``; event
  ``notice``): ``ack_step`` (judgment, note, reaction, no_reaction, close), ``ack_arm``
  (probe, control), ``ack_judgment`` (typed, sent, unknown), ``ack_reaction`` (strict,
  loose, stale; ``none`` on a close event without a reaction), ``ack_meaning``
  (ai_agent, replayed_script), ``ack_terminal``, ``ack_note``; counts ``ack_chunks``,
  ``ack_keys``, ``ack_backspaces``, ``ack_gap_min_ms``, ``ack_gap_median_ms`` (whole
  milliseconds), ``ack_connection``, ``ack_reply``, ``ack_command``, ``ack_commands``,
  ``ack_notes``, ``ack_source_notes``
- SMTP: ``mail_from``, ``mail_rcpt``, ``mail_subject``, ``mail_sha256``
- SIP: ``sip_method``, ``sip_uri``, ``sip_from``, ``sip_to``, ``sip_contact``,
  ``sip_dialed``
- HL7: ``hl7_message``, ``hl7_message_type``, ``hl7_sending_app``,
  ``hl7_sending_facility``, ``hl7_receiving_app``, ``hl7_receiving_facility``,
  ``hl7_version``

Every value is a string, an integer or a boolean; every string is length-bounded and none
is empty. Listener values are written through ``listeners.events.clean`` (backslashes
doubled, control characters as ``\\xNN``); that escaping is undone here, so a rule sees the
characters the client sent. SSH values are written by ``json.dumps`` and are taken as they
are; the typed command is base64 in ``details`` and is decoded.

Every value read here is attacker-controlled. Nothing raises on a hostile line: a field of
the wrong type, too long to decode, or invalid is left out.
"""

from __future__ import annotations

import base64
import binascii
import datetime
import re
from typing import Optional, Union

from agents import ackprobe
from agents.sessions import SQL_PROTOCOLS, SSH_PROTOCOL, captured_sha256, valid_port

Value = Union[str, int, bool]

MAX_TEXT = 512          # most string fields
MAX_LONG = 4096         # command, statement, HTTP body and path, HL7 message
MAX_SHORT = 64          # names, verbs, ids
MAX_B64 = 8192          # SSH ``details`` characters decoded (a multiple of 4); the rest is cut
MAX_NAME = 128          # a model, tool or prompt name
MAX_SIGNALS = 16        # signal names kept from a trap's ``signals`` list

PROTOCOL_RE = re.compile(r"[a-z0-9]{1,16}")
SIGNAL_RE = re.compile(r"[a-z0-9_]{1,48}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")
HEX = "0123456789abcdefABCDEF"
ADDRESS_RE = re.compile(r"<([^<>]{0,512})>")

LISTENER_EVENTS = {"connection", "auth_attempt", "command", "register", "invite", "options",
                   "limit", "error", "close", "notice"}

# SSH lines carry no ``event``; the message names what happened.
SSH_EVENTS = {
    "SSH connection received": "connection",
    "User attempting to authenticate": "auth_start",
    "Authentication success": "auth_attempt",
    "Authentication failed": "auth_attempt",
    "SSH client version": "client_version",
    "User input": "command",
    "LLM response": "response",
    "Session summary": "summary",
    "Session timeout": "limit",
    "Budget exceeded": "limit",
    "SSH connection closed": "close",
    "SSH connection error": "error",
    **{message: "notice" for message in ackprobe.EVENTS},
}

# The acknowledge probe's fields: each word field with the words it may hold.
ACK_WORDS = {"ack_step": ackprobe.STEPS, "ack_arm": ackprobe.ARMS,
             "ack_judgment": ackprobe.JUDGMENTS,
             "ack_reaction": (*ackprobe.REACTIONS, ackprobe.NO_REACTION),
             "ack_meaning": tuple(sorted(set(ackprobe.MEANING.values())))}
ACK_COUNTS = ("ack_chunks", "ack_keys", "ack_backspaces", "ack_connection", "ack_reply",
              "ack_command", "ack_commands", "ack_notes", "ack_source_notes")
ACK_FLAGS = ("ack_terminal", "ack_note")
ACK_GAPS = ("ack_gap_min_ms", "ack_gap_median_ms")


def unescape(text: str) -> str:
    """Undo ``listeners.events.clean``: ``\\\\`` back to one backslash and ``\\xNN`` back to
    the control character it stands for. An escape cut off at the end of the value (the
    writer caps a value after escaping it) is dropped. A backslash followed by anything
    ``clean`` never writes is kept as text."""
    if "\\" not in text:
        return text
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c != "\\":
            out.append(c)
            i += 1
            continue
        nxt = text[i + 1] if i + 1 < n else ""
        if nxt == "\\":
            out.append("\\")
            i += 2
        elif nxt == "x":
            hexpart = text[i + 2:i + 4]
            if len(hexpart) < 2 and i + 2 + len(hexpart) == n \
                    and all(h in HEX for h in hexpart):
                break                               # cut mid-escape at the end
            if len(hexpart) == 2 and all(h in HEX for h in hexpart):
                code = int(hexpart, 16)
                if code < 0x20 or code == 0x7F or 0x80 <= code < 0xA0:
                    out.append(chr(code))
                    i += 4
                    continue
            out.append(c)
            i += 1
        elif nxt == "":
            break                                   # a lone backslash cut at the end
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _text(value, cap: int = MAX_TEXT, escaped: bool = True) -> Optional[str]:
    """A non-empty string field, un-escaped when the listener wrote it, then capped."""
    if not isinstance(value, str) or not value:
        return None
    # The writer caps at 512 escaped characters; reading a few times that bounds the work.
    raw = value[:cap * 4 + 8]
    text = unescape(raw) if escaped else raw
    return text[:cap] or None


def _int(value) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return min(value, 1 << 53)


def _time(value) -> Optional[datetime.datetime]:
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        dt = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def decode_command(value) -> Optional[str]:
    """An SSH command from its base64 ``details``: strict base64, UTF-8 with undecodable
    bytes replaced, capped: a longer command keeps its start. None for anything else."""
    if not isinstance(value, str) or not value:
        return None
    # A longer command is matched on its start, so padding does not hide it from a rule.
    value = value[:MAX_B64]
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw.decode("utf-8", errors="replace")[:MAX_LONG] or None


def _put(out: dict, key: str, value: Optional[Value]) -> None:
    if value is not None and value != "":
        out[key] = value


def _address(line: Optional[str]) -> Optional[str]:
    """The address inside ``<...>`` of an SMTP ``MAIL FROM`` or ``RCPT TO`` line."""
    if not line:
        return None
    m = ADDRESS_RE.search(line)
    return (m.group(1)[:MAX_TEXT] or None) if m else None


def _http(out: dict, data: dict, client: Optional[str], method_key: str = "method") -> None:
    _put(out, "http_method", _text(data.get(method_key), 16))
    _put(out, "http_path", _text(data.get("path"), MAX_LONG))
    _put(out, "http_query", _text(data.get("query"), MAX_LONG))
    _put(out, "http_host", _text(data.get("host")))
    _put(out, "http_user_agent", client)
    _put(out, "http_status", _int(data.get("status")))


def _http_headers(out: dict, data: dict) -> None:
    _put(out, "http_content_type", _text(data.get("content_type")))
    _put(out, "http_origin", _text(data.get("origin")))
    _put(out, "http_x_forwarded_for", _text(data.get("x_forwarded_for")))


def _signals(value) -> Optional[str]:
    """The trap's comma-joined signal names, each checked, at most ``MAX_SIGNALS``."""
    text = _text(value, MAX_TEXT)
    if text is None:
        return None
    names = [n for n in text.split(",")[:MAX_SIGNALS] if SIGNAL_RE.fullmatch(n)]
    return ",".join(names) or None


def _name(value, cap: int) -> Optional[str]:
    """A model, tool, prompt or method name: printable, capped."""
    text = _text(value, cap)
    return text if text is not None and text.isprintable() else None


def _ack(out: dict, fields: dict) -> None:
    """The acknowledge probe's fields of one event, each checked."""
    for key, words in ACK_WORDS.items():
        value = fields.get(key)
        if isinstance(value, str) and value in words:
            out[key] = value
    for key in ACK_COUNTS:
        _put(out, key, _int(fields.get(key)))
    for key in ACK_FLAGS:
        if isinstance(fields.get(key), bool):
            out[key] = fields[key]
    for key in ACK_GAPS:
        value = fields.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool) \
                and 0 <= value < 1e12:
            out[key] = int(round(value))


def _ssh(out: dict, rec: dict) -> None:
    message = rec.get("message")
    event = SSH_EVENTS.get(message) if isinstance(message, str) else None
    _put(out, "event", event)
    _put(out, "message", _text(message, MAX_TEXT, escaped=False))
    _put(out, "username", _text(rec.get("username"), MAX_TEXT, escaped=False))
    if event == "auth_attempt":
        _put(out, "password", _text(rec.get("password"), MAX_TEXT, escaped=False))
        out["success"] = message == "Authentication success"
    elif event == "client_version":
        _put(out, "client", _text(rec.get("client"), 255, escaped=False))
    elif event == "command":
        _put(out, "command", decode_command(rec.get("details")))
    elif event == "notice":
        _ack(out, rec)


def _listener(out: dict, rec: dict, protocol: str) -> None:
    event = rec.get("event")
    if isinstance(event, str) and event in LISTENER_EVENTS:
        out["event"] = event
    _put(out, "message", _text(rec.get("message")))
    _put(out, "username", _text(rec.get("username")))
    _put(out, "password", _text(rec.get("password")))
    client = _text(rec.get("client"))
    _put(out, "client", client)
    if isinstance(rec.get("success"), bool):
        out["success"] = rec["success"]
    data = rec.get("data")
    if not isinstance(data, dict):
        return
    _put(out, "site", _text(data.get("site"), MAX_SHORT))
    _put(out, "signal", _text(data.get("signal"), MAX_SHORT))
    if out.get("event") == "notice" and "ack_step" in data:
        _ack(out, data)
    if protocol in ("telnet", "redis", "ftp", "smtp"):
        command = _text(data.get("input"), MAX_LONG)
        if command and protocol in ("ftp", "smtp"):
            command = command.rstrip("\r\n") or None      # the raw line, with its CRLF
        _put(out, "command", command)
    if protocol == "redis":
        _put(out, "redis_cmd", _text(data.get("cmd"), MAX_SHORT))
    elif protocol in SQL_PROTOCOLS:
        statement = _text(data.get("statement"), MAX_LONG)
        if statement is None and protocol == "mssql":
            statement = _text(data.get("text"), MAX_LONG)  # an RPC call as EXEC text
        _put(out, "statement", statement)
        _put(out, "sql_database", _text(data.get("database"), MAX_SHORT * 2))
    elif protocol == "http":
        _http(out, data, client)
        _put(out, "http_referer", _text(data.get("referer")))
        _put(out, "http_body", _text(data.get("body"), MAX_LONG))
        _http_headers(out, data)
        names = _text(data.get("upload_names"))
        if names and data.get("method") in ("POST", "PUT"):
            _put(out, "file_name", names.split("/", 1)[0][:255] or None)
    elif protocol == "llm":
        # One event per request: the route the request took and what the trap made of it.
        if out.get("event") == "command":
            _http(out, data, client)
            _http_headers(out, data)
        _put(out, "llm_operation", _name(data.get("operation"), MAX_SHORT))
        _put(out, "llm_route", _name(data.get("route"), MAX_SHORT))
        _put(out, "llm_model", _name(data.get("model"), MAX_NAME))
        _put(out, "signals", _signals(data.get("signals")))
    elif protocol == "mcp":
        # One event per JSON-RPC message: ``method`` is the JSON-RPC method and
        # ``http_method`` the request's; ``client`` may be the MCP client's own name, with
        # the request's User-Agent in ``user_agent``.
        if out.get("event") == "command":
            _http(out, data, _text(data.get("user_agent")) or client, "http_method")
            _http_headers(out, data)
        _put(out, "mcp_method", _name(data.get("method"), MAX_SHORT))
        _put(out, "mcp_tool", _name(data.get("tool"), MAX_NAME))
        _put(out, "mcp_prompt", _name(data.get("prompt"), MAX_NAME))
        _put(out, "mcp_resource", _name(data.get("resource"), MAX_TEXT))
        _put(out, "signals", _signals(data.get("signals")))
    elif protocol == "s3":
        if out.get("event") == "command":
            _http(out, data, client)
        operation = _text(data.get("operation"), MAX_SHORT)
        _put(out, "s3_operation", operation)
        _put(out, "s3_bucket", _text(data.get("bucket"), MAX_SHORT))
        key = _text(data.get("key"), MAX_TEXT)
        _put(out, "s3_key", key)
        if key:
            _put(out, "file_name", key.rstrip("/").rsplit("/", 1)[-1][:255] or None)
        if operation == "PutObject":
            _put(out, "file_sha256", captured_sha256(data) or None)
        _put(out, "file_size", _int(data.get("size")))
    elif protocol == "ftp":
        cmd = _text(data.get("cmd"), 16)
        _put(out, "ftp_cmd", cmd)
        name = _text(data.get("filename"), 255)
        path = _text(data.get("path"), MAX_TEXT)
        if name is None and path and cmd in ("RETR", "STOR", "APPE", "STOU", "DELE"):
            name = path.rstrip("/").rsplit("/", 1)[-1][:255] or None
        _put(out, "file_name", name)
        _put(out, "file_sha256", captured_sha256(data) or None)
        _put(out, "file_size", _int(data.get("size")))
    elif protocol == "smtp":
        cmd = _text(data.get("cmd"), 16)
        _put(out, "smtp_cmd", cmd)
        mail_from = _text(data.get("mail_from"))
        rcpt = _text(data.get("rcpt")) or _text(data.get("recipients"))
        if mail_from is None and cmd and cmd.upper() == "MAIL":
            mail_from = _address(out.get("command"))
        if rcpt is None and cmd and cmd.upper() == "RCPT":
            rcpt = _address(out.get("command"))
        _put(out, "mail_from", mail_from)
        _put(out, "mail_rcpt", rcpt)
        _put(out, "mail_subject", _text(data.get("subject")))
        sha = data.get("sha256")
        if isinstance(sha, str) and SHA256_RE.fullmatch(sha):
            out["mail_sha256"] = sha
    elif protocol == "sip":
        _put(out, "sip_method", _text(data.get("method"), 32))
        _put(out, "sip_uri", _text(data.get("uri")))
        _put(out, "sip_from", _text(data.get("from")))
        _put(out, "sip_to", _text(data.get("to")))
        _put(out, "sip_contact", _text(data.get("contact")))
        _put(out, "sip_dialed", _text(data.get("dialed"), MAX_SHORT))
    elif protocol == "mllp":
        _put(out, "hl7_message", _text(data.get("copy"), MAX_LONG))
        for key in ("message_type", "sending_app", "sending_facility", "receiving_app",
                    "receiving_facility", "version"):
            _put(out, f"hl7_{key}", _text(data.get(key), MAX_SHORT * 2))


def normalize(rec) -> dict[str, Value]:
    """The flat record for one parsed log line; empty for anything that is not a JSON
    object. Never raises."""
    out: dict[str, Value] = {}
    if not isinstance(rec, dict):
        return out
    protocol = rec.get("sensor_protocol")
    protocol = protocol.lower() if isinstance(protocol, str) and len(protocol) <= 16 else ""
    if not PROTOCOL_RE.fullmatch(protocol):
        return out
    out["protocol"] = protocol
    ssh = protocol == SSH_PROTOCOL and "event" not in rec
    escaped = not ssh
    dt = _time(rec.get("timestamp"))
    if dt is not None:
        out["time"] = dt.isoformat(timespec="milliseconds")
    _put(out, "session", _text(rec.get("task_name"), 128, escaped))
    _put(out, "sensor", _text(rec.get("sensor_name"), MAX_SHORT, escaped))
    transport = rec.get("transport")
    if transport in ("tcp", "udp"):
        out["transport"] = transport
    for key in ("src_ip", "dst_ip"):
        value = _text(rec.get(key), MAX_SHORT, escaped)
        if value and value != "-":
            out[key] = value
    _put(out, "src_port", valid_port(rec.get("src_port")))
    _put(out, "dst_port", valid_port(rec.get("dst_port")))
    if ssh:
        _ssh(out, rec)
    else:
        _listener(out, rec, protocol)
    return out
