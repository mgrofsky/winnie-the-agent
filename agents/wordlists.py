"""Rule data files fetched at install: ``python -m agents wordlists fetch`` and
``python -m agents wordlists verify``.

A ``path_set`` rule with ``paths_file`` names a file in the data folder (``detections/data``
or ``[behaviours] data_path``), the raw URL it is downloaded from (``paths_url``, pinned to
a commit) and its SHA-256 (``paths_sha256``). The rule is inactive until the file is there
and matches.

``fetch`` reads the rule files, and for each such rule downloads ``paths_url`` and writes
it into the data folder byte for byte: https only, a host on ``ALLOWED_HOSTS``, the address
resolved once and pinned, no redirects, no proxies, a ``TIMEOUT`` deadline and a size cap
enforced while reading (``agents.connectors.http.UrlTransport``). The body is checked
against ``paths_sha256`` and the paths format, written to a temporary file in the same
folder, checked again and renamed into place. A failed download leaves no file and keeps a
good existing one.

``verify`` makes no request and reports each rule's file as ``ok``, ``missing``,
``mismatched`` or ``invalid``.

Only this command fetches; nothing in the sensor, the listeners, the agents loop or the
console calls it.
"""

from __future__ import annotations

import hashlib
import http.client
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import urlsplit

from agents.behaviours import (
    DEFAULT_DATA_DIR,
    DEFAULT_DIR,
    MAX_PATHS_FILE_BYTES,
    PathsFileError,
    load_file,
    parse_paths,
    paths_file_target,
    read_paths_file,
)
from agents.connectors.base import DestinationError, pin_address
from agents.connectors.http import ResponseTooLarge, UrlTransport

ALLOWED_HOSTS = frozenset({"raw.githubusercontent.com"})
TIMEOUT = 20.0
USER_AGENT = "winnie-wordlists/1"


@dataclass(frozen=True)
class Pin:
    """One rule's data file: the rule, the file name in the data folder, its URL and
    digest."""
    rule_id: str
    paths_file: str
    paths_url: str
    paths_sha256: str
    rule: object = None


def pins(directory: Optional[Path] = None) -> tuple[list[Pin], list[str]]:
    """Every ``path_set`` rule with ``paths_file`` in the rule files under ``directory``
    (default the shipped folder), and the errors of rule files that do not load."""
    root = Path(directory or DEFAULT_DIR)
    files = sorted(root.glob("*.toml")) if root.is_dir() else [root] if root.is_file() else []
    out: list[Pin] = []
    errors: list[str] = []
    for path in files:
        try:
            rules = load_file(path)
        except Exception as exc:  # noqa: BLE001 - reported per file
            errors.append(f"{path.name}: {str(exc)[:300]}")
            continue
        for rule in rules:
            if rule.kind == "path_set" and rule.paths_file:
                out.append(Pin(rule.id, rule.paths_file, rule.paths_url, rule.paths_sha256,
                               rule))
    return out, errors


def check_url(url: str) -> str:
    """The host of an allowed download URL: https, a host on ``ALLOWED_HOSTS``, port 443,
    no credentials, query or fragment."""
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise ValueError("the URL is not https")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("the URL carries credentials, a query or a fragment")
    if (parts.hostname or "") not in ALLOWED_HOSTS:
        raise ValueError(f"the host is not one of {', '.join(sorted(ALLOWED_HOSTS))}")
    if parts.port not in (None, 443):
        raise ValueError("the URL names a port other than 443")
    return parts.hostname


def download(pin: Pin, transport=None, resolver: Optional[Callable] = None) -> bytes:
    """The body at ``pin.paths_url``, checked against its digest and the paths format.
    Raises ``ValueError`` with the reason."""
    host = check_url(pin.paths_url)
    try:
        address = pin_address(host, 443) if resolver is None else \
            pin_address(host, 443, resolver=resolver)
    except DestinationError as exc:
        raise ValueError(str(exc)) from None
    transport = transport or UrlTransport()
    headers = {"User-Agent": USER_AGENT, "Accept": "text/plain"}
    try:
        status, body = transport.request("GET", pin.paths_url, headers, None, TIMEOUT, address,
                                         max_bytes=MAX_PATHS_FILE_BYTES)
    except ResponseTooLarge:
        raise ValueError(f"the response is larger than {MAX_PATHS_FILE_BYTES} bytes") from None
    except TimeoutError:
        raise ValueError(f"no complete answer within {int(TIMEOUT)} seconds") from None
    except (OSError, http.client.HTTPException) as exc:
        raise ValueError(f"the request failed ({type(exc).__name__})") from None
    if 300 <= status < 400:
        raise ValueError(f"the server answered a redirect ({status}); redirects are refused")
    if status != 200:
        raise ValueError(f"the server answered {status}")
    if len(body) > MAX_PATHS_FILE_BYTES:
        raise ValueError(f"the response is larger than {MAX_PATHS_FILE_BYTES} bytes")
    if hashlib.sha256(body).hexdigest() != pin.paths_sha256:
        raise ValueError("the download's SHA-256 differs from paths_sha256")
    try:
        parse_paths(body)
    except PathsFileError as exc:
        raise ValueError(f"the download is not a paths file: {exc.reason}") from None
    return body


def write_file(target: Path, body: bytes, sha256: str) -> None:
    """Write ``body`` to ``target`` through a temporary file in the same folder, checked
    against ``sha256`` before the rename. The file is readable by every user (mode 0644), so
    an image that copies it can read it as its runtime user. On any failure the temporary file is removed and
    ``target`` is left as it was."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".part")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(body)
            f.flush()
            os.fchmod(f.fileno(), 0o644)
            os.fsync(f.fileno())
        with open(tmp, "rb") as f:
            if hashlib.sha256(f.read(MAX_PATHS_FILE_BYTES + 1)).hexdigest() != sha256:
                raise ValueError("the written file's SHA-256 differs from paths_sha256")
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def fetch(directory: Optional[Path] = None, data_dir: Optional[Path] = None, transport=None,
          resolver: Optional[Callable] = None) -> dict:
    """Download every pinned rule data file into ``data_dir``. ``ok`` is true when every
    file was written and matched."""
    data = Path(data_dir or DEFAULT_DATA_DIR)
    found, errors = pins(directory)
    results = []
    for pin in found:
        entry = {"rule": pin.rule_id, "file": (data / pin.paths_file).as_posix(),
                 "url": pin.paths_url}
        try:
            target = paths_file_target(data, pin.paths_file)
            body = download(pin, transport, resolver)
            write_file(target, body, pin.paths_sha256)
            entry.update(state="written", bytes=len(body), paths=len(parse_paths(body)))
        except (ValueError, OSError) as exc:
            entry.update(state="failed", reason=str(exc)[:300])
        results.append(entry)
    ok = not errors and all(r["state"] == "written" for r in results)
    return {"ok": ok, "files": results, "rule_errors": errors}


def verify(directory: Optional[Path] = None, data_dir: Optional[Path] = None) -> dict:
    """Each pinned rule data file's state, with no request: ``ok`` (present, matching and
    usable), ``missing``, ``mismatched`` or ``invalid``."""
    data = Path(data_dir or DEFAULT_DATA_DIR)
    found, errors = pins(directory)
    results = []
    for pin in found:
        entry = {"rule": pin.rule_id, "file": (data / pin.paths_file).as_posix()}
        try:
            loaded = read_paths_file(pin.rule, data)
            entry.update(state="ok", paths=len(loaded.paths))
        except PathsFileError as exc:
            entry.update(state=exc.state, reason=exc.reason)
        results.append(entry)
    ok = not errors and all(r["state"] == "ok" for r in results)
    return {"ok": ok, "files": results, "rule_errors": errors}


def text(report: dict, command: str) -> str:
    """The report as plain lines, one per rule file."""
    lines = []
    for r in report["files"]:
        line = f"{r['rule']}: {r['state']}: {r['file']}"
        if "paths" in r:
            line += f" ({r['paths']} paths" + (f", {r['bytes']} bytes)" if "bytes" in r
                                                 else ")")
        if r.get("reason"):
            line += f": {r['reason']}"
        lines.append(line)
    lines += [f"rule file refused: {e}" for e in report["rule_errors"]]
    if not report["files"] and not report["rule_errors"]:
        lines.append("no rule names a paths_file")
    if command == "verify" and not report["ok"] and report["files"]:
        lines.append("run python -m agents wordlists fetch to get the missing files")
    return "\n".join(lines)
