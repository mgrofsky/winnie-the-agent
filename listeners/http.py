"""Scenario-driven fake HTTP/1.1 server: login form, Basic/Bearer/API-key capture, a
small post-login site and JSON API built from ``scenario.services.http``.

Parser caps: request line 8 KB, 50 headers, 16 KB of header bytes, body 64 KB and only
with Content-Length (chunked is refused with 411). Keep-alive is allowed and bounded by
``conn.command()``. Every request is logged. Unknown routes under ``api_prefix`` may be
answered by the budgeted model (``llm_unknown_api_routes``) through a strict schema; the
fallback is a plain 404. Other unknown paths get a canned answer for the most-probed paths
(``CANNED_404``, lure files holding only issued tokens, the stack's own 403s), then for a
plain GET the budgeted model (``llm_unknown_paths``) with its answer cached per path, then
the stack's 404 page. Nothing here makes an outbound connection.

Web deception (all optional, configured by the scenario): decoy assets (bundles, source
maps, runtime config) served with their own type and cache headers, a per-source record of
which routes an asset or the OpenAPI document showed (``listeners.http_state``), per-source
``{marker:NAME}`` values recognised when presented back, and fixed local flows for username
checks, account recovery and activation. No flow makes a credential valid or issues a
session. Each request event carries the evidence keys listed in ``docs/architecture.md``.
"""

from __future__ import annotations

import base64
import email.utils
import hashlib
import html
import json
import os
import re
import weakref
from collections import OrderedDict
from dataclasses import dataclass, field, replace
from types import SimpleNamespace
from typing import Any, Literal, Optional
from urllib.parse import parse_qs, unquote, urlsplit

from pydantic import BaseModel, ConfigDict, Field

from agents.budget import ip_key
from agents.llm import untrusted_block
from listeners.base import Conn, ConnClosed, ListenerContext, ServiceSettings, start_tcp
from listeners.ftp import AWS_CREDENTIALS_PATH, aws_profile
from listeners.http_state import http_state
from listeners.sqlfake import wire_text
from scenarios.schema import MARKER_RE
from scenarios.sites import SiteIndex, fill_site, normalise_host
from scenarios.web_assets import app_name, asset_text

MAX_REQUEST_LINE = 8192
MAX_HEADERS = 50
MAX_HEADER_BYTES = 16384
MAX_BODY = 65536
MAX_LOG_BODY = 2048
MAX_SESSIONS = 10000
COOKIE_NAME = "session_id"
MAX_PAGE_CACHE = 512        # model answers kept per listener, least recently used dropped
MAX_MODEL_PATH = 200        # longer paths never reach the model

REASONS = {200: "OK", 201: "Created", 204: "No Content", 301: "Moved Permanently", 302: "Found",
           400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
           405: "Not Allowed", 409: "Conflict", 411: "Length Required",
           413: "Request Entity Too Large", 414: "Request-URI Too Large", 422: "Unprocessable Entity",
           431: "Request Header Fields Too Large", 500: "Internal Server Error",
           501: "Not Implemented", 505: "HTTP Version Not Supported"}

USER_FIELDS = ("username", "user", "login", "email", "j_username", "userid", "user_name")
FLOW_TOKEN_FIELDS = ("token", "code", "reset_token", "activation_token", "key", "t")
# Evidence keys, in the order they are written (ahead of optional header and body fields,
# so the 32-key event cap never drops them).
EVIDENCE_KEYS = ("lure_id", "discovered_via", "discovered_age", "marker", "marker_src", "flow",
                 "flow_step", "object_id_count")
ASSET_TYPES = {"css": "text/css", "html": "text/html", "htm": "text/html", "txt": "text/plain",
               "json": "application/json", "js": "application/javascript",
               "mjs": "application/javascript", "map": "application/json",
               "svg": "image/svg+xml", "xml": "text/xml", "webmanifest": "application/manifest+json"}
# A site's HTML pages and login page load and post nothing outside their own origin.
SITE_CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' "
                  "'unsafe-inline'; img-src 'self'; form-action 'self'; base-uri 'none'; "
                  "frame-ancestors 'none'")
TEXT_TYPES = ("text/", "application/json", "application/xml", "application/voicexml+xml",
              "application/javascript")
ASSET_MTIME_BASE = 1_788_000_000    # asset Last-Modified times fall in the months after this
PASS_FIELDS = ("password", "pass", "pwd", "passwd", "j_password", "secret")

_SESSIONS: "weakref.WeakKeyDictionary[ListenerContext, OrderedDict[str, dict]]" = \
    weakref.WeakKeyDictionary()
# Per listener context: (method, path) -> (status, body, content type, rung). A 403 or 404
# is kept without a body and rendered per request as the stack's own page.
_PAGE_CACHE: "weakref.WeakKeyDictionary[ListenerContext, OrderedDict[tuple[str, str], tuple]]" = \
    weakref.WeakKeyDictionary()
# Per listener context: (scenario, {asset path: (asset, text)}, marker names, {site name:
# site HttpCfg fields}), built once per scenario instead of once per connection.
_ASSETS: "weakref.WeakKeyDictionary[ListenerContext, tuple]" = weakref.WeakKeyDictionary()

# Unknown paths that every stack here answers with its 404: no scenario runs WordPress, PHP
# info pages, Spring Boot actuators or a separate /config.json.
CANNED_404 = frozenset({
    "/favicon.ico", "/wp-login.php", "/xmlrpc.php", "/phpinfo.php", "/actuator",
    "/actuator/health", "/actuator/env", "/admin", "/login", "/config.json"})
ROBOTS_TXT = b"User-agent: *\nDisallow: /\n"
GIT_HEAD = b"ref: refs/heads/main\n"
# Honeytoken kinds written to a served /.env, one NAME=value line each.
ENV_KINDS = ("db_password", "generic_password", "sip_trunk_password", "api_key", "bearer_token")
# Environment file names the trap serves, and the folders it serves them in (the root and the
# app folders scanners try). A request path is compared exactly against ENV_PATHS.
ENV_NAMES = (".env", ".env.production", ".env.prod", ".env.local", ".env.development",
             ".env.dev", ".env.staging", ".env.backup", ".env.bak", ".env.old", ".env.save",
             ".env.example")
ENV_DIRS = ("", "/admin", "/api", "/app", "/backend", "/config", "/laravel")
ENV_PATHS = {f"{d}/{n}": n for d in ENV_DIRS for n in ENV_NAMES}
# The environment a file name describes: APP_ENV, APP_DEBUG (None: no line) and the form of
# APP_URL ("site": the scenario's own host, "staging" and "dev": that name under the
# scenario's domain, "local": the developer's machine). Unlisted names (.env and its backup
# copies) read like /.env.
ENV_HEADS = {".env.production": ("production", "false", "site"),
             ".env.prod": ("production", "false", "site"),
             ".env.staging": ("staging", "false", "staging"),
             ".env.development": ("development", "true", "dev"),
             ".env.dev": ("development", "true", "dev"),
             ".env.local": ("local", "true", "local"),
             ".env.example": ("local", "true", "local")}
ENV_PLACEHOLDER = "change-me"
# Paths that never reach the model: hidden files, secrets, archives, code and static assets.
NO_MODEL_EXT = frozenset(
    "asp aspx bak bz2 cfg cgi conf config crt css csv db dll eot env exe gif gz htaccess "
    "htpasswd ico ini jar jpeg jpg js jsp key kdbx log map mp4 old orig p12 pem pfx php pl "
    "png properties py rar rb sh sql sqlite svg swp tar tgz toml ttf txt war webp woff woff2 "
    "xml yaml yml zip 7z".split())
# Path prefixes and file names of other stacks or of secrets that never reach the model.
NO_MODEL_PREFIX = ("/wp-", "/wordpress", "/actuator", "/phpmyadmin", "/pma", "/myadmin",
                   "/mysql", "/cgi-bin", "/etc/", "/proc/", "/vendor/", "/node_modules/",
                   "/server-status", "/server-info", "/console/h2", "/solr", "/jenkins")
NO_MODEL_NAMES = frozenset(
    "authorized_keys backup backups credentials docker-compose dump id_dsa id_ecdsa "
    "id_ed25519 id_rsa known_hosts passwd secrets shadow web.config".split())
UNSAFE_BODY = re.compile(
    r"<\s*(script|iframe|object|embed|meta|link|base|form|applet|frame)\b|javascript:|"
    r"\bon[a-z]{2,20}\s*=|-----BEGIN|AKIA[A-Z2-7]{16}|\b[sr]k_(live|test)_|"
    r"(password|passwd|secret|api[_-]?key|access[_-]?key|token)[\"']?\s*[:=]\s*[\"']?"
    r"[A-Za-z0-9+/_.-]{8,}", re.I)
URL_HOST = re.compile(r"(?:[a-z][a-z0-9+.-]*:)?//([A-Za-z0-9.-]{1,253})", re.I)


# Worked examples sent with a second model request (``ListenerContext.llm_json``).
HTTP_EXAMPLES = (
    'request: GET /api/v1/orders?limit=2\n'
    'answer: {"status": 200, "content_type": "application/json", "body": '
    '"{\\"items\\": [{\\"id\\": 1001, \\"status\\": \\"shipped\\"}, {\\"id\\": 1002, '
    '\\"status\\": \\"open\\"}], \\"total\\": 2}"}\n'
    'request: DELETE /api/v1/admin/users/7\n'
    'answer: {"status": 403, "content_type": "application/json", "body": '
    '"{\\"error\\": \\"forbidden\\"}"}')


# Worked examples for unknown paths outside the API prefix.
PAGE_EXAMPLES = (
    'request: GET /status\n'
    'answer: {"status": 200, "content_type": "text/plain", "body": "OK"}\n'
    'request: GET /internal/reports\n'
    'answer: {"status": 403, "content_type": "text/html", "body": ""}')


class LlmHttpAnswer(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal[200, 201, 400, 403, 404, 409, 422, 500]
    content_type: Literal["application/json", "text/plain"]
    body: str = Field(max_length=4096)


class LlmPageAnswer(LlmHttpAnswer):
    """The model's answer for an unknown path outside the API prefix: no redirects, no
    headers, three content types."""

    status: Literal[200, 403, 404, 500]
    content_type: Literal["text/html", "application/json", "text/plain"]


@dataclass
class Request:
    method: str
    target: str
    version: str
    path: str
    query: str
    headers: list[tuple[str, str]]
    body: bytes = b""
    absolute: bool = False

    def header(self, name: str) -> Optional[str]:
        name = name.lower()
        for k, v in self.headers:
            if k.lower() == name:
                return v
        return None


def asks_close(req: Request) -> bool:
    """Whether a ``Connection`` header of the request carries the ``close`` token (any case,
    in a comma-separated list). Every ``Connection`` field counts; the header bytes are
    already bounded by the parser. An HTTP/1.0 request without the token does not ask."""
    for k, v in req.headers:
        if k.lower() == "connection" and any(t.strip().lower() == "close"
                                             for t in v.split(",")):
            return True
    return False


MAX_UPLOAD_NAME = 120      # characters of an uploaded file name kept in the event
MAX_UPLOAD_NAMES = 4       # file names kept from one request
MAX_UPLOAD_PARTS = 64      # multipart parts read for file names
MAX_PART_HEADER = 2048     # bytes of one part's header block read


def _boundary(content_type: str) -> Optional[bytes]:
    """The boundary of a ``multipart/form-data`` content type (RFC 2046: 1 to 70
    characters), or None for any other type or a malformed one."""
    head, _, params = content_type.partition(";")
    if head.strip().lower() != "multipart/form-data":
        return None
    for param in params.split(";"):
        name, sep, value = param.strip().partition("=")
        if sep and name.strip().lower() == "boundary":
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] == '"':
                value = value[1:-1]
            if 1 <= len(value) <= 70 and value.isascii() and value.isprintable():
                return value.encode("ascii")
            return None
    return None


def _disposition_filename(line: str) -> Optional[str]:
    """The ``filename`` parameter of a ``Content-Disposition`` part header, quoted or not,
    with any directory part dropped; None when absent or empty."""
    _, sep, rest = line.partition(":")
    if not sep:
        return None
    for param in rest.split(";")[1:]:
        name, eq, value = param.strip().partition("=")
        if not eq or name.strip().lower() != "filename":
            continue
        value = value.strip()
        if value.startswith('"'):
            value = value[1:].partition('"')[0]
        name = value.replace("\\", "/").rpartition("/")[2].strip()
        return name or None
    return None


def upload_files(content_type: str, body: bytes) -> tuple[list[str], int]:
    """The file names of a ``multipart/form-data`` body's file parts (at most
    ``MAX_UPLOAD_NAMES``, each cut to ``MAX_UPLOAD_NAME`` characters) and how many file parts it has. Reads at most
    ``MAX_UPLOAD_PARTS`` parts and ``MAX_PART_HEADER`` bytes of each part's headers; any
    other body gives no names."""
    boundary = _boundary(content_type or "")
    if boundary is None or not body:
        return [], 0
    names: list[str] = []
    count = 0
    parts = body.split(b"--" + boundary, MAX_UPLOAD_PARTS + 1)[1:MAX_UPLOAD_PARTS + 1]
    for part in parts:
        block = part[:MAX_PART_HEADER]
        end = block.find(b"\r\n\r\n")
        block = block[:end] if end >= 0 else block
        for raw in block.split(b"\n"):
            line = raw.strip().decode("utf-8", "replace")
            if not line.lower().startswith("content-disposition:"):
                continue
            name = _disposition_filename(line)
            if name is not None:
                count += 1
                if len(names) < MAX_UPLOAD_NAMES:
                    names.append(name[:MAX_UPLOAD_NAME])
            break
    return names, count


class HttpError(Exception):
    def __init__(self, status: int, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


@dataclass
class HttpCfg:
    server: str = "nginx"
    login_path: str = "/login"
    login_title: str = "Sign in"
    branding: str = ""
    org: str = ""
    hostname: str = "web01"
    domain: str = "example.com"
    pages: list = field(default_factory=list)
    routes: list = field(default_factory=list)
    api_prefix: Optional[str] = None
    api_key_header: str = "X-API-Key"
    openapi_path: Optional[str] = None
    openapi: Optional[dict] = None
    llm_unknown: bool = False
    llm_unknown_paths: bool = True
    assets: dict = field(default_factory=dict)          # path -> (HttpAsset, text)
    openapi_aliases: tuple = ()
    openapi_advertises: tuple = ()
    openapi_lure: str = "openapi"
    markers: frozenset = frozenset()                    # marker names used by the scenario
    accounts: frozenset = frozenset()                   # lowercased account names
    # Sites (``[[sites]]``): the index, this request's site (None: the scenario's own
    # identity), each site's cfg by name, and every site page and login path.
    sites: Optional[SiteIndex] = None
    site: Any = None
    site_cfgs: dict = field(default_factory=dict)
    site_paths: frozenset = frozenset()
    own_names: frozenset = frozenset()     # the scenario's own hostname and FQDN
    env_lines: tuple = field(default=(), repr=False)    # operator lines for env lures
    # The OS profile's web stack (``scenarios.osprofile``): IIS headers, ASP.NET handling,
    # whether Linux lure files answer, and the session cookie's name.
    powered_by: str = ""
    aspnet_version: str = ""
    default_documents: tuple = ()
    linux_lures: bool = True
    cookie_name: str = "session_id"
    # IIS behavior (error pages, request filtering, ASP.NET, IIS log keys): only on an OS
    # profile whose web server is IIS, never from a Server header alone.
    iis: bool = False


DEFAULT_PAGES = [SimpleNamespace(path="/dashboard", title="Dashboard", requires_login=True,
                                 body_html="<h1>Dashboard</h1><p>Welcome back, {{user}}.</p>"
                                           "<p>No new notifications.</p>")]


def _server(settings: ServiceSettings, svc, profile) -> str:
    """The Server header: the operator's banner, else the scenario's own server_header, else
    the OS profile's, else the scenario default (nginx)."""
    if settings.banner:
        return settings.banner
    if svc is not None and (profile is None or "server_header" in svc.model_fields_set):
        return svc.server_header or "nginx"
    return profile.http.server if profile is not None else "nginx"


def _profile_cfg(cfg: HttpCfg, svc, profile) -> None:
    if profile is None:
        return
    web = profile.http
    cfg.iis = web.style == "iis" and is_iis(cfg.server)
    if cfg.iis:
        cfg.powered_by, cfg.aspnet_version = web.powered_by, web.aspnet_version
        cfg.default_documents = web.default_documents
        cfg.cookie_name = "ASP.NET_SessionId"
    asked = svc.lure_files if svc is not None else None
    cfg.linux_lures = web.linux_lures if asked is None else asked


def build_cfg(ctx: ListenerContext, settings: ServiceSettings) -> HttpCfg:
    scen = ctx.scenario
    svc = scen.scenario.services.http if scen is not None else None
    profile = scen.os_profile if scen is not None else None
    cfg = HttpCfg()
    if scen is not None:
        ident = scen.scenario.identity
        cfg.org, cfg.hostname, cfg.domain = ident.org_name, scen.hostname, ident.domain
    if svc is not None:
        cfg.server = _server(settings, svc, profile)
        cfg.login_path = svc.login_path
        cfg.login_title = svc.login_title
        cfg.branding = svc.branding
        cfg.pages = list(svc.pages)
        cfg.routes = list(svc.routes)
        cfg.api_prefix = svc.api_prefix
        cfg.api_key_header = svc.api_key_header
        cfg.openapi_path = svc.openapi_path
        cfg.openapi = svc.openapi
        cfg.llm_unknown = svc.llm_unknown_api_routes
        cfg.llm_unknown_paths = svc.llm_unknown_paths
        cached = _ASSETS.get(ctx)
        if cached is None or cached[0] is not scen:
            app = app_name(cfg.domain)
            sites = scen.scenario.sites
            markers = set(svc.marker_names())
            per_site = {}
            for site in sites:
                markers |= site.marker_names()
                site_app = app_name(site.domain)
                per_site[site.name] = {
                    "org": site.org_name, "domain": site.domain, "hostname": site.hostname,
                    "login_title": site.login_title or svc.login_title,
                    "branding": site.branding if site.branding is not None else svc.branding,
                    "assets": {a.path: (a, asset_text(a, svc, site_app)) for a in svc.assets},
                    "site": site}
            cached = _ASSETS[ctx] = (scen, {a.path: (a, asset_text(a, svc, app))
                                            for a in svc.assets}, frozenset(markers), per_site)
        _, cfg.assets, cfg.markers, per_site = cached
        if per_site:
            cfg.sites = SiteIndex(scen.scenario.sites)
            cfg.site_paths = frozenset(
                [p.path for s in scen.scenario.sites for p in s.pages]
                + [s.login.path for s in scen.scenario.sites if s.login is not None])
        cfg.openapi_aliases = tuple(svc.openapi_aliases)
        cfg.openapi_advertises = tuple(svc.openapi_advertises)
        cfg.openapi_lure = svc.openapi_lure
    else:
        cfg.server = _server(settings, None, profile)
        cfg.pages = list(DEFAULT_PAGES)
    _profile_cfg(cfg, svc, profile)
    cfg.accounts = frozenset(u.lower() for u, _ in settings.accounts)
    cfg.env_lines = tuple(settings.env_lines)
    cfg.own_names = frozenset({cfg.hostname, f"{cfg.hostname}.{cfg.domain}"})
    if cfg.sites:
        cfg.site_cfgs = {name: replace(cfg, **fields) for name, fields in per_site.items()}
    return cfg


def request_host(req: "Request") -> Optional[str]:
    """The validated host name the request asked for: the Host header with its port and a
    trailing dot removed, lower-cased. None when absent, repeated, malformed or an IP."""
    values = [v for k, v in req.headers if k.lower() == "host"]
    if len(values) != 1:
        return None
    return normalise_host(values[0])


def cfg_for(cfg: HttpCfg, req: "Request") -> tuple[HttpCfg, Optional[str]]:
    """The cfg of the site the request's host selects, and the validated host (None when
    no site was matched by name)."""
    if not cfg.sites:
        return cfg, None
    host = request_host(req)
    site = cfg.sites.lookup(host)
    if site is None:
        site, host = cfg.sites.default, None
    if site is None:
        return cfg, None
    return cfg.site_cfgs[site.name], host


# ---- helpers ------------------------------------------------------------------------------

def server_token(server: str) -> str:
    return server.split()[0] if server.split() else "nginx"


def is_apache(server: str) -> bool:
    return server_token(server).lower().startswith("apache")


def is_iis(server: str) -> bool:
    return server_token(server).lower().startswith("microsoft-iis")


# IIS 10's own error pages (custom errors, as a remote client sees them): one template, the
# title and h2 line, and the h3 explanation per status.
IIS_ERRORS = {
    401: ("401 - Unauthorized: Access is denied due to invalid credentials.",
          "You do not have permission to view this directory or page using the credentials "
          "that you supplied."),
    403: ("403 - Forbidden: Access is denied.",
          "You do not have permission to view this directory or page using the credentials "
          "that you supplied."),
    404: ("404 - File or directory not found.",
          "The resource you are looking for might have been removed, had its name changed, or "
          "is temporarily unavailable."),
    405: ("405 - HTTP verb used to access this page is not allowed.",
          "The page you are looking for cannot be displayed because an invalid method (HTTP "
          "verb) was used to attempt access."),
    500: ("500 - Internal server error.",
          "There is a problem with the resource you are looking for, and it cannot be "
          "displayed."),
}
IIS_PAGE = (
    '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" '
    '"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">\r\n'
    '<html xmlns="http://www.w3.org/1999/xhtml">\r\n<head>\r\n'
    '<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1"/>\r\n'
    "<title>{title}</title>\r\n"
    '<style type="text/css">\r\n<!--\r\n'
    "body{{margin:0;font-size:.7em;font-family:Verdana, Arial, Helvetica, sans-serif;"
    "background:#EEEEEE;}}\r\n"
    "fieldset{{padding:0 15px 10px 15px;}} \r\n"
    "h1{{font-size:2.4em;margin:0;color:#FFF;}}\r\n"
    "h2{{font-size:1.7em;margin:0;color:#CC0000;}} \r\n"
    "h3{{font-size:1.2em;margin:10px 0 0 0;color:#000000;}} \r\n"
    "#header{{width:96%;margin:0 0 0 0;padding:6px 2% 6px 2%;font-family:\"trebuchet MS\", "
    "Verdana, sans-serif;color:#FFF;\r\nbackground-color:#555555;}}\r\n"
    "#content{{margin:0 0 0 2%;position:relative;}}\r\n"
    ".content-container{{background:#FFF;width:96%;margin-top:8px;padding:10px;"
    "position:relative;}}\r\n-->\r\n</style>\r\n</head>\r\n<body>\r\n"
    '<div id="header"><h1>Server Error</h1></div>\r\n<div id="content">\r\n'
    ' <div class="content-container"><fieldset>\r\n  <h2>{title}</h2>\r\n'
    "  <h3>{detail}</h3>\r\n </fieldset></div>\r\n</div>\r\n</body>\r\n</html>\r\n")
# http.sys answers a request it cannot parse before IIS sees it.
HTTPSYS_400 = (b'<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN""http://www.w3.org/TR/html4/'
               b'strict.dtd">\r\n<HTML><HEAD><TITLE>Bad Request</TITLE>\r\n'
               b'<META HTTP-EQUIV="Content-Type" Content="text/html; charset=us-ascii"></HEAD>'
               b"\r\n<BODY><h2>Bad Request</h2>\r\n<hr><p>HTTP Error 400. The request is badly "
               b"formed.</p>\r\n</BODY></HTML>\r\n")
IIS_REASONS = {405: "Method Not Allowed"}
# ASP.NET's page for an error under customErrors RemoteOnly, as a remote client sees it: no
# exception text, no stack.
ASPNET_REMOTE_ERROR = """<!DOCTYPE html>
<html>
    <head>
        <title>Runtime Error</title>
        <meta name="viewport" content="width=device-width" />
        <style>
         body {font-family:"Verdana";font-weight:normal;font-size: .7em;color:black;} 
         p {font-family:"Verdana";font-weight:normal;color:black;margin-top: -5px}
         b {font-family:"Verdana";font-weight:bold;color:black;margin-top: -5px}
         H1 { font-family:"Verdana";font-weight:normal;font-size:18pt;color:red }
         H2 { font-family:"Verdana";font-weight:normal;font-size:14pt;color:maroon }
         pre {font-family:"Consolas","Lucida Console",Monospace;font-size:11pt;margin:0;padding:0.5em;line-height:14pt}
         .marker {font-weight: bold; color: black;text-decoration: none;}
         .version {color: gray;}
         .error {margin-bottom: 10px;}
         .expandable { text-decoration:underline; font-weight:bold; color:navy; cursor:pointer; }
         @media screen and (max-width: 639px) {
          pre { width: 440px; overflow: auto; white-space: pre-wrap; word-wrap: break-word; }
         }
         @media screen and (max-width: 479px) {
          pre { width: 280px; }
         }
        </style>
    </head>

    <body bgcolor="white">

            <span><H1>Server Error in '/' Application.<hr width=100% size=1 color=silver></H1>

            <h2> <i>Runtime Error</i> </h2></span>

            <font face="Arial, Helvetica, Geneva, SunSans-Regular, sans-serif ">

            <b> Description: </b>An application error occurred on the server. The current custom error settings for this application prevent the details of the application error from being viewed remotely (for security reasons). It could, however, be viewed by browsers running on the local server machine.
            <br><br>

            <b>Details:</b> To enable the details of this specific error message to be viewable on remote machines, please create a &lt;customErrors&gt; tag within a &quot;web.config&quot; configuration file located in the root directory of the current web application. This &lt;customErrors&gt; tag should then have its &quot;mode&quot; attribute set to &quot;Off&quot;.<br><br>

            <table width=100% bgcolor="#ffffcc">
               <tr>
                  <td>
                      <code><pre>

&lt;!-- Web.Config Configuration File --&gt;

&lt;configuration&gt;
    &lt;system.web&gt;
        &lt;customErrors mode=&quot;Off&quot;/&gt;
    &lt;/system.web&gt;
&lt;/configuration&gt;</pre></code>

                  </td>
               </tr>
            </table>

            <br>

            <b>Notes:</b> The current error page you are seeing can be replaced by a custom error page by modifying the &quot;defaultRedirect&quot; attribute of the application&#39;s &lt;customErrors&gt; configuration tag to point to a custom error page URL.<br><br>

            <table width=100% bgcolor="#ffffcc">
               <tr>
                  <td>
                      <code><pre>

&lt;!-- Web.Config Configuration File --&gt;

&lt;configuration&gt;
    &lt;system.web&gt;
        &lt;customErrors mode=&quot;RemoteOnly&quot; defaultRedirect=&quot;mycustompage.htm&quot;/&gt;
    &lt;/system.web&gt;
&lt;/configuration&gt;</pre></code>

                  </td>
               </tr>
            </table>

            <br>

    </body>
</html>
""".replace("\n", "\r\n").encode()
# Extensions the ASP.NET handlers answer; a missing one gets ASP.NET's error page, not IIS's.
ASPNET_EXT = frozenset("aspx ashx asmx axd svc cshtml vbhtml".split())
# IIS request filtering defaults: hidden segments (404.8) and denied extensions (404.7).
IIS_HIDDEN_SEGMENTS = frozenset("web.config bin app_code app_globalresources "
                                "app_localresources app_webreferences app_data "
                                "app_browsers".split())
IIS_DENIED_EXT = frozenset(
    "asa asax ascx master skin browser sitemap config cs csproj vb vbproj webinfo licx resx "
    "resources mdb vjsproj java jsl ldb dsdb mdf ldf ad dd ldd sd cd adprototype "
    "lddprototype sdm sdmdocument mdb mmd exclude refresh compiled msgx vsdisco rules".split())


def iis_filtered(path: str) -> Optional[str]:
    """The IIS request-filtering substatus a path gets by default ("404.8" hidden segment,
    "404.7" denied extension), or None."""
    segments = [s.lower() for s in path.split("/") if s]
    if any(s in IIS_HIDDEN_SEGMENTS for s in segments):
        return "404.8"
    last = segments[-1] if segments else ""
    if "." in last and last.rsplit(".", 1)[1] in IIS_DENIED_EXT:
        return "404.7"
    return None


def aspnet_path(path: str) -> bool:
    last = path.rstrip("/").rsplit("/", 1)[-1]
    return "." in last and last.rsplit(".", 1)[1].lower() in ASPNET_EXT


APACHE_MESSAGES = {403: "You don't have permission to access this resource.",
                   404: "The requested URL was not found on this server."}


def error_page(status: int, server: str, host: str = "localhost", port: int = 80,
               iis: bool = False) -> bytes:
    """The server's own error page: IIS's behind an IIS Server header, Apache's for a 403 or
    404 behind an Apache Server header, nginx's otherwise. ``iis``: IIS's page (an OS profile
    with IIS, ``HttpCfg.iis``)."""
    if iis:
        if status == 400:
            return HTTPSYS_400
        title, detail = IIS_ERRORS.get(status, (f"{status} - {REASONS.get(status, 'Error')}.",
                                                 IIS_ERRORS[500][1]))
        return IIS_PAGE.format(title=title, detail=detail).encode()
    if is_apache(server) and status in APACHE_MESSAGES:
        reason = REASONS[status]
        return (f'<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n'
                f"<title>{status} {reason}</title>\n</head><body>\n<h1>{reason}</h1>\n"
                f"<p>{html.escape(APACHE_MESSAGES[status], quote=False)}</p>\n<hr>\n"
                f"<address>{html.escape(server)} Server at {html.escape(host)} Port {port}"
                "</address>\n</body></html>\n").encode()
    title = f"{status} {REASONS.get(status, 'Error')}"
    return (f"<html>\r\n<head><title>{title}</title></head>\r\n<body>\r\n<center><h1>{title}"
            f"</h1></center>\r\n<hr><center>{html.escape(server_token(server))}</center>\r\n"
            "</body>\r\n</html>\r\n").encode()


def iis_response(status: int, server: str, body: bytes, content_type: str,
                 headers: list[tuple[str, str]], keep_alive: bool, head: bool,
                 powered: list[tuple[str, str]]) -> bytes:
    """A response head in IIS's order: the handler's own headers (cache, type, file
    headers, Location, cookies), then Server, the ASP.NET headers and Date, then
    Content-Length. IIS sends no Connection header on a kept-alive HTTP/1.1 connection."""
    reason = IIS_REASONS.get(status, REASONS.get(status, "OK"))
    lines = [f"HTTP/1.1 {status} {reason}"]
    own = [(k, v) for k, v in headers if k.lower() == "cache-control"]
    rest = [(k, v) for k, v in headers if k.lower() != "cache-control"]
    lines += [f"{k}: {v}" for k, v in own]
    if body or status not in (204, 302, 301):
        lines.append(f"Content-Type: {content_type}")
    lines += [k + ": " + re.sub(r"[\r\n]", "", v) for k, v in rest]
    lines.append(f"Server: {server}")
    lines += [f"{k}: {v}" for k, v in powered]
    lines.append(f"Date: {email.utils.formatdate(usegmt=True)}")
    if not keep_alive:
        lines.append("Connection: close")
    lines.append(f"Content-Length: {len(body)}")
    out = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace")
    return out if head else out + body


def build_response(status: int, server: Optional[str], body: bytes = b"",
                   content_type: str = "text/html",
                   headers: Optional[list[tuple[str, str]]] = None, keep_alive: bool = True,
                   head: bool = False, chunked: bool = False) -> bytes:
    """A response head and body. Without ``server`` no Server header is sent. With
    ``chunked`` only the head is returned, announcing a chunked body (see ``chunk``)."""
    lines = [f"HTTP/1.1 {status} {REASONS.get(status, 'OK')}"]
    if server:
        lines.append(f"Server: {server}")
    lines.append(f"Date: {email.utils.formatdate(usegmt=True)}")
    if body or chunked or status not in (204, 302, 301):
        lines.append(f"Content-Type: {content_type}")
    lines.append("Transfer-Encoding: chunked" if chunked else f"Content-Length: {len(body)}")
    lines.append("Connection: keep-alive" if keep_alive else "Connection: close")
    for k, v in headers or []:
        lines.append(k + ": " + re.sub(r"[\r\n]", "", v))
    out = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace")
    return out if head or chunked else out + body


def chunk(data: bytes) -> bytes:
    """One chunk of a chunked body; empty ``data`` is the last chunk."""
    return f"{len(data):x}\r\n".encode() + data + b"\r\n"


def json_depth(text: str, limit: int) -> int:
    """The deepest bracket nesting of a JSON text, counted in one pass outside strings; the
    scan stops once it passes ``limit``."""
    depth = peak = 0
    in_str = esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > peak:
                peak = depth
                if peak > limit:
                    return peak
        elif ch in "]}":
            depth -= 1
    return peak


def parse_json(body: bytes, max_depth: int = 32) -> Any:
    """A request body parsed as JSON. Raises ValueError for invalid UTF-8, invalid JSON or
    nesting deeper than ``max_depth`` (checked before parsing)."""
    text = body.decode("utf-8")
    if json_depth(text, max_depth) > max_depth:
        raise ValueError("nesting too deep")
    try:
        return json.loads(text)
    except RecursionError:
        raise ValueError("nesting too deep") from None


def route_regex(template: str, nocase: bool = False) -> re.Pattern:
    """A route template as a pattern; ``nocase`` (IIS) matches its literal segments in any
    case, and the parameters keep the case the client sent."""
    rx, pos = "", 0
    for m in re.finditer(r"\{([A-Za-z_][A-Za-z0-9_]{0,63})\}", template):
        rx += re.escape(template[pos:m.start()]) + f"(?P<{m.group(1)}>[^/]{{1,200}})"
        pos = m.end()
    rx += re.escape(template[pos:])
    return re.compile("^" + rx + "/?$", re.IGNORECASE if nocase else 0)


def substitute(obj: Any, params: dict[str, str]) -> Any:
    if isinstance(obj, str):
        return re.sub(r"\{([A-Za-z_][A-Za-z0-9_]{0,63})\}",
                      lambda m: params.get(m.group(1), m.group(0)), obj)
    if isinstance(obj, list):
        return [substitute(x, params) for x in obj]
    if isinstance(obj, dict):
        return {k: substitute(v, params) for k, v in obj.items()}
    return obj


def json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, default=str, separators=(", ", ": ")).encode("utf-8")


def sessions(ctx: ListenerContext) -> OrderedDict:
    store = _SESSIONS.get(ctx)
    if store is None:
        store = OrderedDict()
        _SESSIONS[ctx] = store
    return store


def page_cache(ctx: ListenerContext) -> OrderedDict:
    store = _PAGE_CACHE.get(ctx)
    if store is None:
        store = OrderedDict()
        _PAGE_CACHE[ctx] = store
    return store


def model_may_answer(method: str, path: str) -> bool:
    """A plain GET of a short, printable path that names no hidden file, secret, archive,
    script or static asset."""
    if method != "GET" or len(path) > MAX_MODEL_PATH or path.lower().startswith(NO_MODEL_PREFIX):
        return False
    if not re.fullmatch(r"/[A-Za-z0-9/_.,~@+=-]*", path) or ".." in path or "//" in path:
        return False
    segments = [s for s in path.split("/") if s]
    if any(s.startswith(".") or s.endswith("~") for s in segments):
        return False
    last = segments[-1] if segments else ""
    if last.lower().split(".", 1)[0] in NO_MODEL_NAMES:
        return False
    return not ("." in last and last.rsplit(".", 1)[1].lower() in NO_MODEL_EXT)


def asset_type(asset) -> str:
    """The Content-Type a static file server sends for the asset."""
    if asset.kind == "bundle":
        return "application/javascript"
    if asset.kind == "source_map":
        return "application/json"
    ext = asset.path.rsplit("/", 1)[-1].rsplit(".", 1)
    ctype = ASSET_TYPES.get(ext[1].lower(), "application/octet-stream") if len(ext) == 2 else \
        "application/octet-stream"
    if asset.kind == "runtime_config" and ctype == "application/octet-stream":
        return "application/json"
    return ctype


def parse_cookies(value: Optional[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in (value or "").split(";")[:50]:
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


# ---- request parsing ----------------------------------------------------------------------

async def read_request(conn: Conn) -> Optional[Request]:
    req = await read_head(conn)
    if req is None or req.method == "CONNECT":
        return req
    if req.header("transfer-encoding") is not None:
        raise HttpError(411, "transfer_encoding")
    n = content_length(req)
    if n is not None:
        if n > MAX_BODY:
            raise HttpError(413, "body_too_large")
        if n:
            req.body = await conn.readexactly(n)
    return req


MAX_CHUNK_LINE = 1024      # bytes of one chunk-size or trailer line
MAX_TRAILERS = 16          # trailer lines after the last chunk


def body_framing(req: Request) -> Optional[str]:
    """"chunked" for a chunked request body, None for none. Raises HttpError(400) for any
    other transfer coding and for a request that sends both Transfer-Encoding and
    Content-Length (the two framings disagree)."""
    codings = [v for k, v in req.headers if k.lower() == "transfer-encoding"]
    if not codings:
        return None
    if len(codings) > 1 or codings[0].strip().lower() != "chunked":
        raise HttpError(400, "transfer_encoding")
    if req.header("content-length") is not None:
        raise HttpError(400, "transfer_encoding_and_length")
    return "chunked"


async def _chunk_line(conn: Conn) -> bytes:
    try:
        return await conn.readline(max_bytes=MAX_CHUNK_LINE)
    except ConnClosed as exc:
        if exc.args and exc.args[0] == "max_line_bytes":
            raise HttpError(400, "bad_chunk") from None
        raise


async def read_chunked(conn: Conn, cap: int) -> bytes:
    """A chunked request body of at most ``cap`` bytes, read through the connection (so its
    byte cap and read timeout apply). Raises HttpError(413) past ``cap`` and HttpError(400)
    for malformed chunking."""
    body = bytearray()
    while True:
        size_text = (await _chunk_line(conn)).split(b";", 1)[0].strip()
        if not re.fullmatch(rb"[0-9A-Fa-f]{1,8}", size_text):
            raise HttpError(400, "bad_chunk")
        size = int(size_text, 16)
        if size == 0:
            break
        if len(body) + size > cap:
            raise HttpError(413, "body_too_large")
        body += await conn.readexactly(size)
        if await _chunk_line(conn) != b"":
            raise HttpError(400, "bad_chunk")
    for _ in range(MAX_TRAILERS + 1):
        line = await _chunk_line(conn)
        if not line:
            return bytes(body)
    raise HttpError(400, "bad_chunk")


def content_length(req: Request) -> Optional[int]:
    """The declared body length; None when absent. Raises HttpError(400) when malformed or
    when several Content-Length headers disagree."""
    lengths = {v for k, v in req.headers if k.lower() == "content-length"}
    if len(lengths) > 1:
        raise HttpError(400, "content_length")
    if not lengths:
        return None
    cl = lengths.pop()
    if not re.fullmatch(r"\d{1,19}", cl):
        raise HttpError(400, "content_length")
    return int(cl)


async def read_head(conn: Conn) -> Optional[Request]:
    """Request line and headers (no body). Shared by the HTTP and S3 traps."""
    line = b""
    for _ in range(4):
        try:
            line = await conn.readline(max_bytes=MAX_REQUEST_LINE)
        except ConnClosed as exc:
            if exc.args and exc.args[0] == "max_line_bytes":
                raise HttpError(414, "request_line_too_long") from None
            raise
        if line:
            break
    if not line:
        return None
    try:
        text = line.decode("latin-1")
    except Exception:  # noqa: BLE001
        raise HttpError(400, "bad_request_line") from None
    parts = text.split(" ")
    if len(parts) != 3 or not re.fullmatch(r"[A-Z]{1,16}", parts[0]):
        raise HttpError(400, "bad_request_line")
    method, target, version = parts
    if not re.fullmatch(r"HTTP/1\.[01]", version):
        raise HttpError(505 if version.startswith("HTTP/") else 400, "bad_version")
    headers: list[tuple[str, str]] = []
    total = 0
    while True:
        try:
            raw = await conn.readline(max_bytes=MAX_REQUEST_LINE)
        except ConnClosed as exc:
            if exc.args and exc.args[0] == "max_line_bytes":
                raise HttpError(431, "header_too_long") from None
            raise
        if not raw:
            break
        total += len(raw)
        if len(headers) >= MAX_HEADERS or total > MAX_HEADER_BYTES:
            raise HttpError(431, "too_many_headers")
        h = raw.decode("latin-1")
        if ":" not in h or h[0] in " \t":
            raise HttpError(400, "bad_header")
        name, value = h.split(":", 1)
        if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}", name):
            raise HttpError(400, "bad_header")
        headers.append((name, value.strip()))
    req = Request(method, target, version, "/", "", headers)
    if method == "CONNECT":
        req.path = target[:200]
        return req
    try:
        if target.startswith("/"):
            split = urlsplit(target)
        elif re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", target):
            split = urlsplit(target)
            req.absolute = True
        elif target == "*" and method == "OPTIONS":
            split = urlsplit("/")
        else:
            raise HttpError(400, "bad_target")
        req.path = unquote(split.path or "/", errors="replace")
        req.query = split.query
    except ValueError:  # e.g. "//[x/": unbalanced IPv6 brackets in the authority
        raise HttpError(400, "bad_target") from None
    return req


# ---- the handler --------------------------------------------------------------------------

def source_key(conn: Conn) -> str:
    """The per-source state key: the address, IPv6 sources grouped per /64."""
    return ip_key(conn.src_ip)


class Exchange:
    """One request/response, with logging fields accumulated along the way."""

    def __init__(self, conn: Conn, cfg: HttpCfg, req: Request,
                 host: Optional[str] = None) -> None:
        self.conn = conn
        self.host = host            # the validated host, when it selected a site by name
        site = cfg.site
        # A site's own login and pages never sign anyone in: header credentials there are
        # logged as failed attempts and a session cookie is not honoured.
        self.on_site_path = site is not None and (
            any(p.path == req.path for p in site.pages)
            or (site.login is not None and site.login.path == req.path))
        self.ctx = conn.ctx
        self.cfg = cfg
        self.req = req
        self.ua = req.header("user-agent")
        self.log: dict = {}
        self.user: Optional[str] = None
        self.schemes: set[str] = set()
        self.set_cookie: Optional[str] = None
        self.close = False
        self.aspnet = False         # an ASP.NET handler produced the answer (IIS profile)
        self.state = http_state(self.ctx)
        self.key = source_key(conn)
        self.seq = self.state.next_seq(self.key)
        self.ev: dict = {}          # evidence keys (EVIDENCE_KEYS) for this request

    # ---- auth ---------------------------------------------------------------------------

    def _login(self, scheme: str, username: str, secret: str) -> bool:
        cache = self.conn.state.setdefault("http_auth", {})
        decide = not self.on_site_path
        key = (scheme, username, secret, self.cfg.site.name if self.cfg.site else None, decide)
        if key in cache:
            return cache[key]
        if len(cache) > 64:
            cache.clear()
        ok = self.conn.login(username, secret, decide=decide, client=self.ua,
                             data={"method": scheme, "path": self.req.path[:200],
                                   **self.site_fields()})
        cache[key] = ok
        return ok

    def authenticate(self) -> None:
        sid = parse_cookies(self.req.header("cookie")).get(self.cfg.cookie_name)
        if sid and not self.on_site_path:
            store = sessions(self.ctx)
            sess = store.get(sid)
            if sess is not None:
                store.move_to_end(sid)
                self.schemes.add("session")
                self.user = sess["user"]
            else:
                self.log["stale_cookie"] = True
        auth = self.req.header("authorization")
        if auth:
            scheme, _, cred = auth.partition(" ")
            scheme_l = scheme.lower()
            self.log["auth_scheme"] = scheme_l[:20]
            if scheme_l == "basic":
                try:
                    decoded = base64.b64decode(cred.strip(), validate=False).decode("utf-8", "replace")
                except Exception:  # noqa: BLE001
                    decoded = ""
                    self.log["auth_raw"] = cred[:200]
                if ":" in decoded:
                    user, _, pw = decoded.partition(":")
                else:   # a bare token: it is the secret, never a username
                    user, pw = "<basic>", decoded
                if decoded and self._login("basic", user, pw):
                    self.schemes.add("basic")
                    self.user = user
            elif scheme_l == "bearer":
                token = cred.strip()
                if token and self._login("bearer", "<bearer>", token):
                    self.schemes.add("bearer")
                    self.user = self.user or "<bearer>"
            else:
                self.log["auth_raw"] = auth[:200]
        key = self.req.header(self.cfg.api_key_header)
        if key:
            self.log["api_key_header"] = self.cfg.api_key_header
            if self._login("api_key", "<api_key>", key.strip()):
                self.schemes.add("api_key")
                self.user = self.user or "<api_key>"

    def site_fields(self) -> dict:
        """``site`` and the validated ``host`` for an event of a request on a site."""
        if self.cfg.site is None:
            return {}
        out = {"site": self.cfg.site.name}
        if self.host:
            out["host"] = self.host
        return out

    def allowed(self, required: str) -> bool:
        if required == "none":
            return True
        if required == "any":
            return bool(self.schemes)
        return required in self.schemes

    # ---- responses ----------------------------------------------------------------------

    def page_html(self, title: str, body: str, nav: bool = True) -> bytes:
        cfg = self.cfg
        org = html.escape(cfg.org or "Portal")
        links = ""
        if nav:
            links = " ".join(f'<a href="{html.escape(p.path)}">{html.escape(p.title)}</a>'
                             for p in cfg.pages if "{" not in p.path)
            links += ' <a href="/logout">Sign out</a>'
        who = f'<span class="who">{html.escape(self.user or "")}</span>' if nav and self.user else ""
        return (
            "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
            f"<title>{html.escape(title)} - {org}</title>\n"
            "<style>body{font-family:Arial,Helvetica,sans-serif;margin:0;background:#f4f6f8;color:#222}"
            "header{background:#1f3a5f;color:#fff;padding:12px 24px}header a{color:#cfe0f5;"
            "margin-right:14px;text-decoration:none}.who{float:right}main{padding:24px}"
            "table{border-collapse:collapse;background:#fff}td,th{border:1px solid #ccd;padding:6px 10px}"
            ".box{max-width:360px;margin:80px auto;background:#fff;padding:28px;border-radius:6px;"
            "box-shadow:0 1px 4px rgba(0,0,0,.15)}input{width:100%;padding:8px;margin:6px 0 14px;"
            "box-sizing:border-box}button{padding:9px 18px;background:#1f3a5f;color:#fff;border:0}"
            ".err{color:#b00020}</style>\n</head>\n<body>\n"
            + (f"<header><strong>{org}</strong> &nbsp; {links}{who}</header>\n" if nav else "")
            + f"<main>\n{body}\n</main>\n</body>\n</html>\n").encode("utf-8")

    def login_page(self, error: str = "") -> bytes:
        cfg = self.cfg
        err = f'<p class="err">{html.escape(error)}</p>' if error else ""
        brand = f"<p>{html.escape(cfg.branding)}</p>" if cfg.branding else ""
        body = (f'<div class="box"><h2>{html.escape(cfg.login_title)}</h2>{brand}{err}'
                f'<form method="post" action="{html.escape(cfg.login_path)}">'
                '<label for="username">Username</label>'
                '<input id="username" name="username" type="text" autocomplete="username">'
                '<label for="password">Password</label>'
                '<input id="password" name="password" type="password" '
                'autocomplete="current-password">'
                '<button type="submit">Sign in</button></form></div>')
        return self.page_html(cfg.login_title, body, nav=False)

    def render_page(self, page) -> bytes:
        subs = {"user": self.user or "", "org": self.cfg.org, "hostname": self.cfg.hostname,
                "domain": self.cfg.domain}
        body = re.sub(r"\{\{(user|org|hostname|domain)\}\}",
                      lambda m: html.escape(subs[m.group(1)]), page.body_html)
        return self.page_html(page.title, body)

    def first_page(self) -> str:
        for p in self.cfg.pages:
            if "{" not in p.path and p.path != self.cfg.login_path:
                return p.path
        return "/"

    def unauthorized_api(self) -> tuple[int, bytes, str, list]:
        realm = (self.cfg.org or "api").replace('"', "")
        return (401, json_bytes({"error": "unauthorized", "message": "Authentication required"}),
                "application/json", [("WWW-Authenticate", f'Basic realm="{realm}"')])

    def is_api_path(self) -> bool:
        p, path = self.cfg.api_prefix, self.req.path
        if p and self.cfg.iis:                   # IIS paths are case-insensitive
            p, path = p.lower(), path.lower()
        return bool(p) and (path == p or path.startswith(p.rstrip("/") + "/"))

    # ---- dispatch -----------------------------------------------------------------------

    async def respond(self) -> tuple[int, bytes, str, list]:
        req, cfg = self.req, self.cfg
        if req.method == "CONNECT" or (req.absolute and not self._same_host()):
            self.log.update({"signal": "http_proxy_attempt", "high_signal": True,
                             "route": "proxy"})
            self.close = True
            return 400, error_page(400, cfg.server, iis=cfg.iis), "text/html", []
        self.authenticate()
        self.recognise_marker()
        if cfg.iis:
            answer = self.iis_front()
            if answer is not None:
                return answer
        path = req.path
        method = "GET" if req.method == "HEAD" else req.method

        if cfg.site is not None:
            answer = self.site_answer(method)
            if answer is not None:
                return answer
        if path == cfg.login_path:
            self.log["route"] = "login"
            if method == "GET":
                return 200, self.login_page(), "text/html; charset=utf-8", []
            if method == "POST":
                return self.form_login()
            return 405, error_page(405, cfg.server, iis=cfg.iis), "text/html", []
        if path == "/logout":
            self.log["route"] = "logout"
            sid = parse_cookies(req.header("cookie")).get(cfg.cookie_name)
            if sid:
                sessions(self.ctx).pop(sid, None)
            return 302, b"", "text/html", [
                ("Location", cfg.login_path),
                ("Set-Cookie", f"{cfg.cookie_name}=deleted; Path=/; Max-Age=0; HttpOnly")]
        if cfg.openapi_path and (path == cfg.openapi_path or path in cfg.openapi_aliases) \
                and method == "GET":
            self.log["route"] = "openapi"
            if cfg.openapi_advertises:
                self.ev["lure_id"] = cfg.openapi_lure
                if req.method == "GET":
                    self.state.show(self.key, cfg.openapi_advertises, cfg.openapi_lure)
            return 200, json_bytes(cfg.openapi or self.generated_openapi()), "application/json", []
        for page in cfg.pages:
            if page.path == path and method == "GET":
                self.log["route"] = "page"
                if page.requires_login and not self.schemes:
                    return 302, b"", "text/html", [("Location", cfg.login_path)]
                return 200, self.render_page(page), "text/html; charset=utf-8", []
        matched_path = None
        for route in cfg.routes:
            m = route_regex(route.path, cfg.iis).match(path)
            if not m:
                continue
            if matched_path is None:
                matched_path = route
            if route.method != method:
                continue
            self.log["route"] = route.path
            params = {k: wire_text(v, 200) for k, v in m.groupdict().items()}
            self.route_evidence(route, params)
            if not self.allowed(route.auth):
                return self.unauthorized_api()
            if route.flow:
                return self.run_flow(route, params)
            return self.serve_route(route, params)
        if matched_path is not None:
            self.log["route"] = "method_not_allowed"
            self.route_evidence(matched_path, {}, count_ids=False)
            return 405, json_bytes({"error": "method not allowed"}), "application/json", []
        asset = cfg.assets.get(path)
        if asset is not None:
            return self.serve_asset(*asset)
        if path == "/":
            self.log["route"] = "root"
            target = self.first_page() if self.schemes else cfg.login_path
            return 302, b"", "text/html", [("Location", target)]
        if path in cfg.site_paths:
            # Another site's page or login: this host's own 404, never the model's.
            self.log["route"] = "not_found"
            return self.error(404)
        if path in ENV_PATHS:   # a stray environment file, also inside the API prefix
            return await self.unknown_path(method)
        if self.is_api_path():
            self.log["route"] = "api_unknown"
            if not self.schemes:
                return self.unauthorized_api()
            if cfg.llm_unknown:
                ans = await self.ask_model()
                rung = self.ctx.take_llm_rung(self.conn.task_name)
                if ans is not None:
                    self.log["llm"] = True
                    self.log["rung"] = rung or "llm"
                    return ans
                self.log["rung"] = "fallback"
            return self.error(404)
        return await self.unknown_path(method)

    # ---- IIS ----------------------------------------------------------------------------

    def iis_front(self) -> Optional[tuple[int, bytes, str, list]]:
        """What IIS settles before the application sees a request: request filtering (a
        hidden segment such as web.config or bin, or a denied extension, is a plain 404 with
        the substatus in IIS's own log), case-insensitive paths, and a default document
        named at the root answering as the root does."""
        req, cfg = self.req, self.cfg
        sub = iis_filtered(req.path)
        if sub is not None:
            self.log.update(route="request_filtering", iis_substatus=sub)
            return self.error(404)
        known = [cfg.login_path, "/logout", *(p.path for p in cfg.pages), *cfg.assets,
                 *cfg.openapi_aliases, *([cfg.openapi_path] if cfg.openapi_path else [])]
        low = req.path.lower()
        if req.path not in known:
            for k in known:
                if k.lower() == low:
                    req.path = k
                    break
        docs = {f"/{d.lower()}" for d in cfg.default_documents}
        if low in docs and req.path not in known:
            req.path = "/"
        return None

    def aspnet_error(self, status: int) -> tuple[int, bytes, str, list]:
        """ASP.NET's error page for a remote client (customErrors RemoteOnly): the generic
        Runtime Error page with the real status, and no exception or stack text."""
        self.aspnet = True
        self.log["aspnet_error"] = status
        return status, ASPNET_REMOTE_ERROR, "text/html; charset=utf-8", [
            ("Cache-Control", "private")]

    def powered_headers(self) -> list[tuple[str, str]]:
        out = []
        route = str(self.log.get("route", ""))
        app = self.aspnet or route in ("login", "logout", "page", "openapi", "root") or \
            route.startswith("/")
        if app and self.cfg.aspnet_version:
            out.append(("X-AspNet-Version", self.cfg.aspnet_version))
        if self.cfg.powered_by:
            out.append(("X-Powered-By", self.cfg.powered_by))
        return out

    # ---- unknown paths outside the API prefix --------------------------------------------

    def error(self, status: int) -> tuple[int, bytes, str, list]:
        """The stack's error page, with Apache's address line built from the Host header."""
        host, port = self.cfg.hostname, 80
        m = re.fullmatch(r"([A-Za-z0-9.-]{1,253})(?::(\d{1,5}))?", self.req.header("host") or "")
        if m:
            host = m.group(1)
            port = int(m.group(2)) if m.group(2) and 0 < int(m.group(2)) < 65536 else 80
        ctype = "text/html; charset=iso-8859-1" if is_apache(self.cfg.server) and status in \
            APACHE_MESSAGES else "text/html"
        return status, error_page(status, self.cfg.server, host, port, iis=self.cfg.iis), ctype, []

    async def unknown_path(self, method: str) -> tuple[int, bytes, str, list]:
        if self.cfg.iis and aspnet_path(self.req.path):
            self.log["route"] = "aspnet_not_found"
            return self.aspnet_error(404)
        canned = self.canned(method)
        if canned is not None:
            self.log["route"] = "canned"
            return canned
        self.log["route"] = "not_found"
        path = self.req.path
        if not (self.cfg.llm_unknown_paths and self.ctx.json_llm is not None
                and model_may_answer(method, path)):
            return self.error(404)
        self.log["route"] = "unknown_page"
        cache = page_cache(self.ctx)
        key = (method, path) if self.cfg.site is None else (self.cfg.site.name, method, path)
        hit = cache.get(key)
        if hit is None and self.ctx.is_known(self.conn.src_ip):
            # A known source gets no model call (``llm_json``) and its fallback is never
            # stored: the cache is shared, and a scanner must not set what visitors get.
            self.log["rung"] = "fallback"
            return self.error(404)
        if hit is None:
            ans = await self.ask_model(page=True)
            rung = self.ctx.take_llm_rung(self.conn.task_name) or "llm"
            hit = cache.get(key)    # an answer stored while this one was pending wins
            if hit is None:
                if ans is None:
                    hit = (404, None, None, "fallback")
                elif ans[0] in (403, 404):
                    hit = (ans[0], None, None, rung)
                else:
                    hit = (ans[0], ans[1], ans[2], rung)
                cache[key] = hit
                while len(cache) > MAX_PAGE_CACHE:
                    cache.popitem(last=False)
        else:
            cache.move_to_end(key)
            self.log["cache_hit"] = True
        status, body, ctype, rung = hit
        self.log["rung"] = rung
        if rung != "fallback":
            self.log["llm"] = True
        if body is None:
            return self.error(status)
        return status, body, ctype, []

    def canned(self, method: str) -> Optional[tuple[int, bytes, str, list]]:
        """Answers for the most-probed paths, or None. A lure file answers only when it
        holds a token this sensor issued; without one the path is the stack's 404."""
        path, apache = self.req.path, is_apache(self.cfg.server)
        if (path in CANNED_404 and not self.has_paths_under(path)) or \
                (not self.cfg.api_prefix and
                 (path.lower() if self.cfg.iis else path).startswith("/api/v1/")):
            self.log["canned"] = "not_found"
            return self.error(404)
        if path in ("/server-status", "/cgi-bin/") and apache:
            self.log["canned"] = "forbidden"
            return self.error(403)
        if path.startswith("/cgi-bin/") or path in ("/server-status", "/cgi-bin"):
            self.log["canned"] = "not_found"
            return self.error(404)
        files = {"/robots.txt": lambda: (ROBOTS_TXT, []),
                 "/.git/config": self.lure_git_config,
                 "/.git/HEAD": lambda: (GIT_HEAD, []) if self.lure_git_config()[0] else (b"", []),
                 AWS_CREDENTIALS_PATH: self.lure_aws}
        if not self.cfg.linux_lures:     # an OS profile without the Linux lure files
            files = {"/robots.txt": files["/robots.txt"]}
            if path in ENV_PATHS or path in ("/.git/config", "/.git/HEAD", AWS_CREDENTIALS_PATH):
                self.log["canned"] = "not_found"
                return self.error(404)
        env_name = ENV_PATHS.get(path)
        make = files.get(path) if env_name is None else (lambda: self.lure_env(env_name))
        if make is None:
            return None
        body, names = make()
        if not body:
            self.log["canned"] = "not_found"
            return self.error(404)
        self.log["canned"] = "file"
        if method != "GET":     # a static file answers other methods with 405
            return 405, error_page(405, self.cfg.server, iis=self.cfg.iis), "text/html", []
        if names:
            self.log.update(lure=path, lure_tokens=",".join(names)[:200])
        elif env_name is not None:      # .env.example: the lure without a token
            self.log["lure"] = path
        ctype = "text/plain" if path == "/robots.txt" else "application/octet-stream"
        return 200, body, ctype, []

    def has_paths_under(self, path: str) -> bool:
        """True when a configured page, route, login or API path lies below ``path``, so
        the site treats it as a directory and not as a missing file."""
        cfg, prefix = self.cfg, path.rstrip("/") + "/"
        known = [p.path for p in cfg.pages] + [r.path for r in cfg.routes] + \
            [cfg.login_path, cfg.api_prefix or ""] + list(cfg.assets) + \
            list(cfg.openapi_aliases)
        if cfg.site is not None:
            known += [p.path for p in cfg.site.pages] + \
                ([cfg.site.login.path] if cfg.site.login is not None else [])
        if cfg.iis:
            prefix, known = prefix.lower(), [k.lower() for k in known]
        return any(k.startswith(prefix) for k in known)

    def scenario_tokens(self, kinds) -> list:
        """The scenario's honeytokens of ``kinds`` as issued now (never a legacy value)."""
        scen = self.ctx.scenario
        if scen is None:
            return []
        return [t for t in scen.honeytokens.values() if t.kind in kinds]

    def source_pair(self) -> Optional[tuple[str, str]]:
        """The per-source key pair, only for a source marked ``plant_token``."""
        entry = self.ctx.source(self.conn.src_ip)
        if entry is None or not entry.plant_token:
            return None
        return self.ctx.source_token(self.conn.src_ip)

    def lure_env(self, name: str = ".env") -> tuple[bytes, list[str]]:
        """The environment file ``name`` (one of ``ENV_NAMES``): the scenario's issued tokens
        and the source's own key pair, a head that follows from the name, and the operator's
        lines. ``.env.example`` holds the same keys with placeholder values, no token and no
        operator line. Empty when there is no token to plant."""
        pairs, names = [], []
        for t in self.scenario_tokens(ENV_KINDS):
            pairs.append((t.name.upper(), t.value))
            names.append(t.name)
        pair = self.source_pair()
        if pair is not None:
            pairs += [("AWS_ACCESS_KEY_ID", pair[0]), ("AWS_SECRET_ACCESS_KEY", pair[1])]
            names.append("source_token")
        else:
            for t in self.scenario_tokens(("aws_access_key",))[:1]:
                pairs.append(("AWS_ACCESS_KEY_ID", t.value))
                names.append(t.name)
        if not pairs:
            return b"", []
        cfg, example = self.cfg, name == ".env.example"
        app_env, debug, url = ENV_HEADS.get(name, ("production", None, "site"))
        urls = {"site": f"https://{cfg.hostname}.{cfg.domain}",
                "staging": f"https://staging.{cfg.domain}", "dev": f"https://dev.{cfg.domain}",
                "local": "http://localhost:8000"}
        head = [f"APP_ENV={app_env}"] + ([f"APP_DEBUG={debug}"] if debug else []) + \
            [f"APP_URL={urls[url]}"]
        if example:
            lines = [f"{k}={ENV_PLACEHOLDER}" for k, _ in pairs]
            return ("\n".join(head + lines) + "\n").encode(), []
        lines = [f"{k}={v}" for k, v in pairs] + list(cfg.env_lines)
        return ("\n".join(head + lines) + "\n").encode(), names

    def lure_git_config(self) -> tuple[bytes, list[str]]:
        tokens = self.scenario_tokens(("bearer_token",)) or self.scenario_tokens(("api_key",))
        if not tokens:
            return b"", []
        t, host = tokens[0], self.cfg.hostname
        body = ("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
                "\tlogallrefupdates = true\n[remote \"origin\"]\n"
                f"\turl = https://oauth2:{t.value}@git.{self.cfg.domain}/ops/{host}.git\n"
                "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
                "[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n")
        return body.encode(), [t.name]

    def lure_aws(self) -> tuple[bytes, list[str]]:
        pair = self.source_pair()
        if pair is None:
            return b"", []
        return aws_profile("default", *pair).encode(), ["source_token"]

    def _same_host(self) -> bool:
        try:
            host = urlsplit(self.req.target).hostname or ""
        except ValueError:
            return False
        local = {self.cfg.hostname, f"{self.cfg.hostname}.{self.cfg.domain}", "localhost",
                 str(self.conn.dst_ip)} | self.cfg.own_names
        if host in local:
            return True
        return bool(self.cfg.sites) and self.cfg.sites.lookup(normalise_host(host)) is not None

    def form_login(self) -> tuple[int, bytes, str, list]:
        fields = self.body_fields()
        self.log["form_keys"] = ",".join(sorted(fields))[:200]
        lower = {k.lower(): v for k, v in fields.items()}
        user = next((lower[k] for k in USER_FIELDS if k in lower), None)
        pw = next((lower[k] for k in PASS_FIELDS if k in lower), None)
        if user is None or pw is None:
            return 200, self.login_page("Please enter your username and password."), \
                "text/html; charset=utf-8", []
        ok = self.conn.login(user, pw, client=self.ua,
                             data={"method": "form", "path": self.req.path[:200],
                                   **self.site_fields()})
        if not ok:
            return 200, self.login_page("Invalid username or password."), \
                "text/html; charset=utf-8", []
        sid = os.urandom(16).hex()
        store = sessions(self.ctx)
        store[sid] = {"user": user, "ip": self.conn.src_ip}
        while len(store) > MAX_SESSIONS:
            store.popitem(last=False)
        self.user = user
        self.log["session_created"] = True
        return 302, b"", "text/html", [
            ("Location", self.first_page()),
            ("Set-Cookie", f"{self.cfg.cookie_name}={sid}; Path=/; HttpOnly; SameSite=Lax")]

    # ---- sites ----------------------------------------------------------------------------

    def site_answer(self, method: str) -> Optional[tuple[int, bytes, str, list]]:
        """The answer of this request's site for its own login and pages, or None."""
        site, path = self.cfg.site, self.req.path
        if site.login is not None and path == site.login.path:
            return self.site_login(method)
        for page in site.pages:
            if page.path == path:
                self.log["route"] = "site_page"
                if page.lure:
                    self.ev["lure_id"] = page.lure
                if method != "GET":
                    return 405, error_page(405, self.cfg.server, iis=self.cfg.iis), "text/html", []
                ctype = page.content_type + ("; charset=utf-8" if page.content_type.startswith(
                    TEXT_TYPES) else "")
                headers = [("Content-Security-Policy", SITE_CSP)] \
                    if page.content_type == "text/html" else []
                return page.status, self.site_text(page.body, page.content_type), ctype, headers
        return None

    def site_text(self, text: str, ctype: str, error: str = "") -> bytes:
        """A site body with ``{site:FIELD}`` and this source's ``{marker:NAME}`` filled in."""
        text = fill_site(text, self.cfg.site, ctype, error)
        if self.cfg.markers and "{marker:" in text:
            text = self.fill_markers(text)
        return text.encode("utf-8")

    def site_login_page(self, error: str = "") -> bytes:
        login = self.cfg.site.login
        if login.body is not None:
            return self.site_text(login.body, "text/html", error)
        err = f'<p class="err">{html.escape(error)}</p>' if error else ""
        brand = f"<p>{html.escape(self.cfg.branding)}</p>" if self.cfg.branding else ""
        user, pw = (html.escape(n) for n in (login.fields.user_input,
                                             login.fields.password_input))
        body = (f'<div class="box"><h2>{html.escape(login.title)}</h2>{brand}{err}'
                f'<form method="post" action="{html.escape(login.path)}">'
                f'<label for="{user}">Username</label>'
                f'<input id="{user}" name="{user}" type="text" autocomplete="username">'
                f'<label for="{pw}">Password</label>'
                f'<input id="{pw}" name="{pw}" type="password" autocomplete="current-password">'
                '<button type="submit">Sign in</button></form></div>')
        return self.page_html(login.title, body, nav=False)

    def site_login(self, method: str) -> tuple[int, bytes, str, list]:
        """A site's sign-in page. A submit is logged as a failed authentication attempt and
        answered with the failure message or the configured redirect; it never signs in."""
        login = self.cfg.site.login
        self.log["route"] = "site_login"
        if login.lure:
            self.ev["lure_id"] = login.lure
        headers = [("Content-Security-Policy", SITE_CSP), ("Cache-Control", "no-store")]
        ctype = "text/html; charset=utf-8"
        if method == "GET":
            return 200, self.site_login_page(), ctype, headers
        if method != "POST":
            return 405, error_page(405, self.cfg.server, iis=self.cfg.iis), "text/html", []
        fields = self.body_fields()
        self.log["form_keys"] = ",".join(sorted(fields))[:200]
        user = fields.get(login.fields.user_input)
        pw = fields.get(login.fields.password_input)
        if user is None or pw is None:
            return 200, self.site_login_page("Please enter your username and password."), \
                ctype, headers
        self.conn.login(user, pw, decide=False, client=self.ua,
                        data={"method": "site_form", "path": self.req.path[:200],
                              **self.site_fields()})
        if login.after == "redirect":
            return 302, b"", "text/html", [("Location", login.redirect)]
        return 200, self.site_login_page(login.failure_message), ctype, headers

    def serve_route(self, route, params: dict[str, str]) -> tuple[int, bytes, str, list]:
        status, body, ctype, headers = self._serve_route(route, params)
        if status < 400 and route is self.token_route():
            body = self.plant_token(body)
        return status, body, ctype, headers

    def token_route(self):
        """The first route whose path looks like configuration or settings, if any."""
        for r in self.cfg.routes:
            low = r.path.lower()
            if "config" in low or "settings" in low:
                return r
        return None

    def plant_token(self, body: bytes) -> bytes:
        """Sources marked ``plant_token`` get their own key pair in the config JSON."""
        entry = self.ctx.source(self.conn.src_ip)
        if entry is None or not entry.plant_token:
            return body
        key_id, secret = self.ctx.source_token(self.conn.src_ip)
        pair = {"aws_access_key_id": key_id, "aws_secret_access_key": secret}
        try:
            obj = json.loads(body)
        except ValueError:
            return body
        if isinstance(obj, dict):
            obj.update(pair)
        elif isinstance(obj, list):
            obj.append(pair)
        else:
            return body
        return json_bytes(obj)

    def _serve_route(self, route, params: dict[str, str]) -> tuple[int, bytes, str, list]:
        scen = self.ctx.scenario
        if route.list_from:
            rows: list = []
            if scen is not None:
                try:
                    cols, data = scen.lookup(route.list_from)
                    rows = [dict(zip(cols, r, strict=False)) for r in data[:route.list_limit]]
                except Exception:  # noqa: BLE001 - bad scenario data -> empty list
                    rows = []
            return route.status, json_bytes(rows), "application/json", []
        if route.item_from:
            value = params.get(route.item_key) if route.item_key in params else (
                list(params.values())[-1] if params else None)
            if scen is not None and value is not None:
                try:
                    cols, data = scen.lookup(route.item_from)
                except Exception:  # noqa: BLE001
                    cols, data = [], []
                if route.item_key in cols:
                    idx = cols.index(route.item_key)
                    for r in data:
                        if str(r[idx]) == value:
                            return route.status, json_bytes(dict(zip(cols, r, strict=False))), \
                                "application/json", []
            return 404, json_bytes({"error": "not found"}), "application/json", []
        if route.json_body is not None:
            # Markers first, from the scenario's own text, so a path parameter never names one.
            body = self.fill_markers(route.json_body) if self.cfg.markers else route.json_body
            return route.status, json_bytes(substitute(body, params)), "application/json", []
        return route.status, json_bytes({"status": "ok"}), "application/json", []

    # ---- web deception ------------------------------------------------------------------

    def fill_markers(self, obj: Any) -> Any:
        """``obj`` with each ``{marker:NAME}`` in its strings replaced by this source's value."""
        if isinstance(obj, str):
            if "{marker:" not in obj:
                return obj
            return MARKER_RE.sub(lambda m: self.state.marker(self.key, m.group(1))
                                 if m.group(1) in self.cfg.markers else m.group(0), obj)
        if isinstance(obj, list):
            return [self.fill_markers(x) for x in obj]
        if isinstance(obj, dict):
            return {k: self.fill_markers(v) for k, v in obj.items()}
        return obj

    def recognise_marker(self) -> None:
        """Note a marker issued by this listener in the target, body, Authorization, API-key
        header or Cookie, and whether it was issued to another source."""
        if not self.cfg.markers:
            return
        req = self.req
        auth = req.header("authorization")
        texts = [req.target, req.body[:MAX_BODY].decode("utf-8", "replace") if req.body else None,
                 auth, req.header(self.cfg.api_key_header), req.header("cookie")]
        scheme, _, cred = (auth or "").partition(" ")
        if scheme.lower() == "basic" and cred:
            try:    # a key tried as "-u key:" arrives base64 encoded
                texts.append(base64.b64decode(cred.strip()[:4096], validate=False)
                             .decode("utf-8", "replace"))
            except Exception:  # noqa: BLE001, S110 - not Basic credentials; nothing to scan
                pass
        hit = self.state.find_marker(texts)
        if hit is not None:
            self.ev["marker"] = hit[0]
            if hit[1] != self.key:
                self.ev["marker_src"] = True

    def route_evidence(self, route, params: dict[str, str], count_ids: bool = True) -> None:
        """Lure, discovery and object-ID evidence for a matched route."""
        if route.lure:
            self.ev["lure_id"] = route.lure
        found = self.state.discovery(self.key, route.path)
        if found is not None:
            self.ev["discovered_via"], self.ev["discovered_age"] = found
        if count_ids and route.lure and route.item_from:
            value = params.get(route.item_key) if route.item_key in params else (
                list(params.values())[-1] if params else None)
            if value is not None:
                self.ev["object_id_count"] = self.state.count_id(self.key, route.path, value)

    def serve_asset(self, asset, text: str) -> tuple[int, bytes, str, list]:
        """A decoy asset with its own type, ETag, Last-Modified and cache headers, like the
        server's static file handler. A GET records the routes it advertises as shown."""
        self.log["route"] = "asset"
        self.ev["lure_id"] = asset.lure
        if self.req.method not in ("GET", "HEAD"):
            return 405, error_page(405, self.cfg.server, iis=self.cfg.iis), "text/html", []
        if self.cfg.markers and "{marker:" in text:
            text = self.fill_markers(text)
        body = text.encode("utf-8")
        if self.req.method == "GET" and asset.advertises:
            self.state.show(self.key, asset.advertises, asset.lure)
        digest = hashlib.sha256(f"{self.cfg.hostname}|{asset.path}".encode()).digest()
        mtime = ASSET_MTIME_BASE + int.from_bytes(digest[:4], "big") % 7_000_000
        # IIS's ETag is the file time (100 ns since 1601) in hex and a change number.
        etag = (f'"{(mtime + 11_644_473_600) * 10_000_000:x}:0"' if self.cfg.iis
                else f'"{mtime:x}-{len(body):x}"')
        headers = [("Last-Modified", email.utils.formatdate(mtime, usegmt=True)),
                   ("ETag", etag),
                   ("Cache-Control", "no-cache" if asset.kind == "runtime_config"
                    else "public, max-age=31536000, immutable"),
                   ("Accept-Ranges", "bytes")]
        if self.cfg.iis:     # IIS's static file handler: Last-Modified, Accept-Ranges, ETag
            headers = [headers[2], headers[0], headers[3], headers[1]]
        return 200, body, asset_type(asset), headers

    def request_fields(self) -> dict[str, str]:
        """Query and body fields (form or JSON object), keys lowercased, values capped."""
        fields: dict[str, str] = {}
        try:
            qs = parse_qs(self.req.query, keep_blank_values=True, max_num_fields=50)
            fields.update({k[:64].lower(): v[0][:256] for k, v in qs.items() if v})
        except ValueError:
            pass
        fields.update({k.lower(): v for k, v in self.body_fields().items()})
        return fields

    def body_fields(self) -> dict[str, str]:
        ctype = (self.req.header("content-type") or "").lower()
        fields: dict[str, str] = {}
        try:
            text = self.req.body.decode("utf-8", "replace")
            if "json" in ctype:
                obj = json.loads(text)
                if isinstance(obj, dict):
                    fields = {str(k)[:64]: str(v)[:256] for k, v in list(obj.items())[:50]}
            else:
                qs = parse_qs(text, keep_blank_values=True, max_num_fields=50)
                fields = {k[:64]: v[0][:256] for k, v in qs.items() if v}
        except (ValueError, RecursionError):
            fields = {}
        return fields

    def run_flow(self, route, params: dict[str, str]) -> tuple[int, bytes, str, list]:
        """The fixed local reply of a multi-step flow. Nothing is sent anywhere, no
        credential becomes valid and no session is issued."""
        flow = route.flow
        self.ev["flow"] = flow
        fields = self.request_fields()
        fields.update({k.lower(): v for k, v in params.items()})
        if flow == "username_check":
            name = next((fields[k] for k in USER_FIELDS if fields.get(k)), None)
            if name is None:
                self.ev["flow_step"] = "missing"
                return 400, json_bytes({"error": "username is required"}), "application/json", []
            exists = name.strip().lower() in self.cfg.accounts
            self.ev["flow_step"] = "exists" if exists else "unknown"
            return route.status, json_bytes({"exists": exists}), "application/json", []
        if flow == "recovery_request":
            self.ev["flow_step"] = "requested"
            return route.status, json_bytes({
                "message": "If an account exists for that address, you will receive an email "
                           "with a link to reset your password."}), "application/json", []
        what = "password reset" if flow == "recovery_reset" else "activation"
        if not any(fields.get(k) for k in FLOW_TOKEN_FIELDS):
            self.ev["flow_step"] = "missing"
            return 400, json_bytes({"error": "token is required"}), "application/json", []
        self.ev["flow_step"] = "token_rejected"
        return 400, json_bytes({"error": "invalid_token",
                                "message": f"This {what} link is invalid or has expired."}), \
            "application/json", []

    def generated_openapi(self) -> dict:
        paths: dict = {}
        for r in self.cfg.routes:
            if r.hidden:
                continue
            entry = paths.setdefault(r.path, {})
            params = [{"name": n, "in": "path", "required": True, "schema": {"type": "string"}}
                      for n in re.findall(r"\{([A-Za-z_]\w*)\}", r.path)]
            entry[r.method.lower()] = {"summary": f"{r.method} {r.path}", "parameters": params,
                                       "responses": {str(r.status): {"description": "OK"}}}
        return {"openapi": "3.0.3",
                "info": {"title": f"{self.cfg.org or 'Service'} API", "version": "1.0.0"},
                "components": {"securitySchemes": {
                    "basicAuth": {"type": "http", "scheme": "basic"},
                    "bearerAuth": {"type": "http", "scheme": "bearer"},
                    "apiKey": {"type": "apiKey", "in": "header", "name": self.cfg.api_key_header}}},
                "paths": paths}

    async def ask_model(self, page: bool = False) -> Optional[tuple[int, bytes, str, list]]:
        """The model's answer for an unknown API route, or with ``page`` for an unknown path
        outside the API prefix. A page answer is shared by every client, so the model sees
        only the method and path, and a body with markup that runs, loads or redirects, or
        anything credential-shaped, is refused."""
        cfg = self.cfg
        req = self.req
        if page:
            pages = ", ".join(p.path for p in cfg.pages)[:1000]
            system = ("You emulate the web server of a decoy web application"
                      f"{' for ' + cfg.org if cfg.org else ''} (Server: {cfg.server}). Known "
                      f"pages: {pages}. Answer the HTTP request in the untrusted block as that "
                      'server would, as JSON {"status": <one of 200,403,404,500>, '
                      '"content_type": "text/html", "application/json" or "text/plain", '
                      '"body": "<response body, at most 4096 characters>"}. Plain, small, '
                      "static content only: no scripts, forms, links to other sites, "
                      "credentials, keys or tokens. Never add explanations.")
            payload = f"{req.method if req.method != 'HEAD' else 'GET'} {req.path[:MAX_MODEL_PATH]}"
            schema, examples = LlmPageAnswer, PAGE_EXAMPLES
        else:
            known = ", ".join(f"{r.method} {r.path}" for r in cfg.routes if not r.hidden)[:2000]
            system = ("You emulate the JSON REST API of a decoy web application"
                      f"{' for ' + cfg.org if cfg.org else ''}. Known routes: {known}. Answer the "
                      "HTTP request in the untrusted block as that API would, as JSON "
                      '{"status": <one of 200,201,400,403,404,409,422,500>, "content_type": '
                      '"application/json" or "text/plain", "body": "<response body, at most 4096 '
                      'characters>"}. Use small, plausible, invented data. Never add explanations.')
            payload = (f"{req.method} {req.path[:500]}{'?' + req.query[:500] if req.query else ''}\n"
                       f"body: {req.body[:1000].decode('utf-8', 'replace')}")
            schema, examples = LlmHttpAnswer, HTTP_EXAMPLES
        user = untrusted_block("HTTP request", payload, os.urandom(8).hex())
        try:
            raw = await self.ctx.llm_json(self.conn.task_name, self.conn.src_ip, system, user,
                                          schema, examples=examples)
        except Exception:  # noqa: BLE001
            return None
        ans = validate_http_answer(raw, schema)
        if ans is None:
            return None
        if page:
            if not self.safe_page_body(ans.body):
                return None
            if ans.content_type == "text/html":
                return ans.status, ans.body.encode("utf-8"), "text/html; charset=utf-8", []
        if ans.content_type == "application/json":
            try:
                parsed = json.loads(ans.body)
            except (ValueError, RecursionError):
                return None
            if not isinstance(parsed, (dict, list)):
                return None
            return ans.status, json_bytes(parsed), "application/json", []
        return ans.status, wire_text(ans.body, 4096).encode("utf-8"), "text/plain; charset=utf-8", []

    def safe_page_body(self, body: str) -> bool:
        """The body as written and as a browser reads it: character references decoded
        (twice, for a doubly encoded one), tabs and line breaks dropped and backslashes read
        as slashes, the way a URL attribute is parsed."""
        decoded = html.unescape(html.unescape(body))
        decoded = re.sub(r"[\t\r\n\x00]", "", decoded).replace("\\", "/")
        local = {self.cfg.hostname.lower(), self.cfg.domain.lower(), "localhost"}
        for text in (body, decoded):
            if UNSAFE_BODY.search(text):
                return False
            for m in URL_HOST.finditer(text):
                host = m.group(1).lower().rstrip(".")
                if host not in local and not host.endswith("." + self.cfg.domain.lower()):
                    return False
        return True


def validate_http_answer(raw: Any, schema: type[LlmHttpAnswer] = LlmHttpAnswer
                         ) -> Optional[LlmHttpAnswer]:
    if raw is None:
        return None
    try:
        if isinstance(raw, BaseModel):
            raw = raw.model_dump()
        return schema.model_validate(raw)
    except Exception:  # noqa: BLE001
        return None


LOGGED_PATH_CHARS = 500     # logged characters (control characters escaped) per path part


def _escaped_len(ch: str) -> int:
    """How many characters ``listeners.events.clean`` writes for ``ch``."""
    code = ord(ch)
    return 4 if code < 0x20 or code == 0x7F or 0x80 <= code < 0xA0 else 2 if ch == "\\" else 1


def _fit(text: str, limit: int) -> int:
    """How many leading characters of ``text`` fit in ``limit`` logged characters, so a cut
    never falls inside an escape."""
    used = 0
    for i, ch in enumerate(text):
        used += _escaped_len(ch)
        if used > limit:
            return i
    return len(text)


def path_record(path: str) -> dict:
    """The path fields of an IIS-profile event. A path whose logged form fits is ``path``
    alone. A longer one (a dot-segment traversal) is its head in ``path`` and its end, where
    the target of the traversal is, in ``path_tail``, with ``path_len`` (the full length)
    and ``path_truncated``: two parts of a path, never one string that looks whole. Cuts
    fall between characters as logged, never inside an escape."""
    head = _fit(path, LOGGED_PATH_CHARS)
    if head == len(path):
        return {"path": path}
    tail = _fit(path[::-1], LOGGED_PATH_CHARS)
    return {"path": path[:head], "path_tail": path[max(head, len(path) - tail):],
            "path_len": len(path), "path_truncated": True}


async def handle(conn: Conn) -> None:
    settings = conn.ctx.service("http")
    cfg = build_cfg(conn.ctx, settings)
    while True:
        try:
            req = await read_request(conn)
        except ConnClosed:
            raise
        except Exception as exc:  # noqa: BLE001 - any parse failure is a plain 400
            if not isinstance(exc, HttpError):
                exc = HttpError(400, "parse_error")
            conn.emit("error", "Malformed HTTP request", data={"reason": exc.reason,
                                                               "status": exc.status})
            page = error_page(exc.status, cfg.server, iis=cfg.iis)
            if cfg.iis:
                await conn.write(iis_response(exc.status, cfg.server, page, "text/html", [],
                                              False, False, []))
            else:
                await conn.write(build_response(exc.status, cfg.server, page, keep_alive=False))
            return
        if req is None:
            return
        if not conn.command():
            return
        sent_path = req.path          # routing may rewrite req.path; the log keeps this
        req_cfg, host = cfg_for(cfg, req)
        ex = Exchange(conn, req_cfg, req, host)
        status, body, ctype, headers = await ex.respond()
        conn_hdr = (req.header("connection") or "").lower()
        keep = ("close" not in conn_hdr) if req.version == "HTTP/1.1" else ("keep-alive" in conn_hdr)
        keep = keep and not ex.close
        if ex.set_cookie:
            headers.append(("Set-Cookie", ex.set_cookie))
        if cfg.iis:
            await conn.write(iis_response(status, cfg.server, body, ctype, headers, keep,
                                          req.method == "HEAD", ex.powered_headers()))
        else:
            await conn.write(build_response(status, cfg.server, body, ctype, headers,
                                            keep_alive=keep, head=req.method == "HEAD"))
        nreq = conn.state["http_req"] = conn.state.get("http_req", 0) + 1
        # Order matters: the event keeps its first 32 keys, so the request line, route and
        # evidence come before optional headers and body fields.
        data = {"method": req.method, "path": sent_path[:500], "query": req.query[:500],
                "status": status, "host": req.header("host") or ""}
        if cfg.iis:
            data.update(path_record(sent_path))
        data.update(ex.site_fields())
        for k in ("route", "rung"):
            if k in ex.log:
                data[k] = ex.log[k]
        data["seq"], data["req"] = ex.seq, nreq
        if asks_close(req):
            data["conn_close"] = True
        for k in EVIDENCE_KEYS:
            if k in ex.ev:
                data[k] = ex.ev[k]
        data["resp_type"] = ctype if body or status not in (204, 302, 301) else ""
        data["resp_bytes"] = 0 if req.method == "HEAD" else len(body)
        if req.body and req.method in ("POST", "PUT"):
            names, files = upload_files(req.header("content-type") or "", req.body)
            if files:
                # Names never hold "/", so the list is joined with it.
                data["upload_names"], data["upload_files"] = "/".join(names), files
        token = conn.ctx.honeytoken_in(req.target, req.body[:MAX_BODY].decode("utf-8", "replace"))
        if token:
            data["honeytoken"] = token
            data["high_signal"] = True
        data.update(ex.log)
        for k in ("referer", "x-forwarded-for", "content-type", "origin"):
            v = req.header(k)
            if v:
                data[k.replace("-", "_")] = v[:200]
        if req.body:
            data["body"] = req.body[:MAX_LOG_BODY].decode("utf-8", "replace")
            data["body_bytes"] = len(req.body)
        if req.absolute:
            data["absolute_uri"] = req.target[:500]
        if ".." in req.path or "%2e%2e" in req.target.lower():
            data["path_traversal"] = True
        conn.emit("command", f"{req.method} {req.path[:200]}", client=ex.ua, username=ex.user,
                  data=data)
        if req.body:
            conn.capture("http_body", req.body[:16_384])
        if not keep:
            return


async def start(ctx: ListenerContext, settings: ServiceSettings) -> list:
    server = await start_tcp(ctx, "http", settings.port, handle)
    return [server]
