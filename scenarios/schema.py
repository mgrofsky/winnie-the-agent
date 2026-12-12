"""Strict schema for scenario packs (``scenarios/<name>/scenario.toml``).

A scenario is the single source of truth for what the sensor pretends to be: identity,
which listeners run and how they behave, fake accounts, fake data, HTTP surface and
honeytokens.

Scenario files are human-authored. The tuner never edits them; its fenced changes live
in an overlay (``decoy/overlay.json``, see ``Overlay``) merged on top at load time.

Any string value may contain ``{{...}}`` templates (``{{ht:<name>}}`` honeytokens,
``{{password:<label>}}``, ``{{org.name}}`` and the rest, see ``scenarios.bait``). The loader
expands them from the sensor seed before validating, so every check below applies to the
expanded values. Fields marked ``credential`` (account passwords, columns with
``secret = true``) hold bait that differs per sensor; bundled packs fill them with templates.
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Literal, NamedTuple, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

# ---- shared fences (also used by the tuner) ----------------------------------------------
# Apply these with re.fullmatch (or pydantic ``pattern``, whose engine anchors '$' at the
# true end of input). With re.match/re.search, '$' also accepts a trailing newline.

USERNAME_RE = r"^[a-z_][a-z0-9_-]{0,31}$"
SIP_EXTENSION_RE = r"^[0-9]{2,6}$"
HOSTNAME_RE = r"^[a-z][a-z0-9-]{0,62}$"
DOMAIN_RE = r"^[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+$"  # length capped by max_length
LURE_PATH_RE = r"^/(?:[A-Za-z0-9._-]{1,64}/){0,12}[A-Za-z0-9._-]{1,64}$"
SAFE_TEXT_RE = r"^[A-Za-z0-9 .,:;()&'/_+#@=*!?%-]*$"
PASSWORD_MAX = 64
SCENARIO_NAME_RE = r"^[a-z][a-z0-9_]{1,40}$"
IDENT_RE = r"^[A-Za-z_][A-Za-z0-9_]{0,63}$"
HTTP_PATH_RE = r"^/[A-Za-z0-9._~/{}-]{0,200}$"
HTTP_ASSET_PATH_RE = r"^/[A-Za-z0-9._~/-]{1,200}$"
LURE_ID_RE = r"^[a-z0-9][a-z0-9_.-]{0,63}$"
# A per-source marker in an HTTP asset body or route json_body: ``{marker:NAME}``. Single
# braces, so the load-time ``{{...}}`` expansion leaves it alone; the listener fills it in for
# each source.
MARKER_RE = re.compile(r"\{marker:([a-z][a-z0-9_]{0,31})\}")
MAX_MARKER_NAMES = 16


def valid_password(value: str) -> bool:
    """Printable ASCII, <= 64 chars, no newline, no leading/trailing space."""
    if len(value) > PASSWORD_MAX:
        return False
    if value != value.strip():
        return False
    return all(0x20 <= ord(c) <= 0x7E for c in value)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=False)


# ---- identity -----------------------------------------------------------------------------

class FakeUser(Strict):
    name: str = Field(pattern=USERNAME_RE)
    uid: int = Field(ge=0, le=65535)
    gecos: str = Field(default="", max_length=64, pattern=SAFE_TEXT_RE)
    home: str = Field(pattern=LURE_PATH_RE)
    shell: str = Field(default="/bin/bash", pattern=LURE_PATH_RE)


GpuModel = Literal["rtx3060", "rtx3090", "rtx4090", "t4", "a10g", "a100", "l4", "h100"]


class GpuSpec(NamedTuple):
    pci_class: str        # lspci class: a display card or a compute card
    pci_name: str         # lspci device text after the class
    product: str          # nvidia-smi "Product Name"
    brand: str
    architecture: str
    memory_mib: int
    power_cap_w: int


GPU_SPECS: dict[str, GpuSpec] = {
    "rtx3060": GpuSpec("VGA compatible controller", "NVIDIA Corporation GA106 [GeForce RTX 3060] (rev a1)",
                       "NVIDIA GeForce RTX 3060", "GeForce", "Ampere", 12288, 170),
    "rtx3090": GpuSpec("VGA compatible controller", "NVIDIA Corporation GA102 [GeForce RTX 3090] (rev a1)",
                       "NVIDIA GeForce RTX 3090", "GeForce", "Ampere", 24576, 350),
    "rtx4090": GpuSpec("VGA compatible controller", "NVIDIA Corporation AD102 [GeForce RTX 4090] (rev a1)",
                       "NVIDIA GeForce RTX 4090", "GeForce", "Ada Lovelace", 24564, 450),
    "t4": GpuSpec("3D controller", "NVIDIA Corporation TU104GL [Tesla T4] (rev a1)",
                  "Tesla T4", "NVIDIA", "Turing", 15360, 70),
    "a10g": GpuSpec("3D controller", "NVIDIA Corporation GA102GL [A10G] (rev a1)",
                    "NVIDIA A10G", "NVIDIA", "Ampere", 23028, 300),
    "a100": GpuSpec("3D controller", "NVIDIA Corporation GA100 [A100 PCIe 40GB] (rev a1)",
                    "NVIDIA A100-PCIE-40GB", "NVIDIA", "Ampere", 40960, 250),
    "l4": GpuSpec("3D controller", "NVIDIA Corporation AD104GL [L4] (rev a1)",
                  "NVIDIA L4", "NVIDIA", "Ada Lovelace", 23034, 72),
    "h100": GpuSpec("3D controller", "NVIDIA Corporation GH100 [H100 PCIe] (rev a1)",
                    "NVIDIA H100 PCIe", "NVIDIA", "Hopper", 81559, 350),
}
CPU_MODEL_RE = r"^[A-Za-z0-9 .,()@_/+-]+$"


class Hardware(Strict):
    """What the deterministic shell reports (``agents.shell``): ``nproc``, ``free``, ``df``,
    ``/proc``, ``lscpu``, ``lspci`` and ``nvidia-smi`` all agree with these values. The
    default is a small cloud VM with no GPU."""

    cpu_model: str = Field(default="Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz",
                           min_length=4, max_length=64, pattern=CPU_MODEL_RE)
    cpus: int = Field(default=2, ge=1, le=64)
    memory_mb: int = Field(default=4096, ge=512, le=1_048_576)
    disk_gb: int = Field(default=40, ge=8, le=65_536)
    gpu: Optional[GpuModel] = None
    gpu_count: int = Field(default=1, ge=1, le=8)


# Cloud VM shapes a scenario without an ``[identity.hardware]`` table is given, one per
# sensor by its seed (``LoadedScenario.hardware``), so two sensors do not report the same
# machine. CPU models are ones whose family, model and stepping ``agents.shell`` reports
# correctly (Cascade Lake Xeon, Zen 3 EPYC).
HARDWARE_PRESETS: tuple[Hardware, ...] = (
    Hardware(),
    Hardware(cpus=4, memory_mb=16384, disk_gb=80),
    Hardware(cpu_model="Intel(R) Xeon(R) Platinum 8275CL CPU @ 3.00GHz", cpus=2,
             memory_mb=8192, disk_gb=50),
    Hardware(cpu_model="Intel(R) Xeon(R) Platinum 8275CL CPU @ 3.00GHz", cpus=8,
             memory_mb=32768, disk_gb=160),
    Hardware(cpu_model="AMD EPYC 7R13 Processor", cpus=2, memory_mb=4096, disk_gb=60),
    Hardware(cpu_model="AMD EPYC 7R13 Processor", cpus=4, memory_mb=8192, disk_gb=100),
)


class Identity(Strict):
    org_name: str = Field(min_length=2, max_length=80, pattern=SAFE_TEXT_RE)
    hostname: str = Field(pattern=HOSTNAME_RE)
    domain: str = Field(min_length=4, max_length=253, pattern=DOMAIN_RE)
    internal_ips: list[str] = Field(min_length=1, max_length=8)
    # A shipped OS profile (``scenarios/os/<name>.toml``); see ``scenarios.osprofile``. With
    # it, os_pretty_name and kernel default to the profile's and every trap takes its
    # platform defaults from it.
    os: Optional[str] = Field(default=None, pattern=r"^[a-z][a-z0-9.-]{1,40}$")
    os_pretty_name: Optional[str] = Field(default=None, max_length=64, pattern=SAFE_TEXT_RE)
    kernel: Optional[str] = Field(default=None, max_length=160,
                                  pattern=r"^[A-Za-z0-9 .#:+_()/~\[\]-]+$")
    timezone: str = Field(default="UTC", pattern=r"^[A-Za-z_]+(/[A-Za-z_]+)?$")
    users: list[FakeUser] = Field(default_factory=list, max_length=16)
    lures: list[str] = Field(default_factory=list, max_length=25)
    hardware: Hardware = Field(default_factory=Hardware)

    @field_validator("internal_ips")
    @classmethod
    def _private_ips(cls, v: list[str]) -> list[str]:
        for ip in v:
            if not ipaddress.ip_address(ip).is_private:
                raise ValueError(f"internal IP must be private: {ip}")
        return v

    @field_validator("lures")
    @classmethod
    def _lures(cls, v: list[str]) -> list[str]:
        for p in v:
            if not re.fullmatch(LURE_PATH_RE, p):
                raise ValueError(f"bad lure path: {p!r}")
        return v

    @model_validator(mode="after")
    def _os(self) -> "Identity":
        """Without ``os`` the scenario names its OS itself; with it, the profile fills in
        what the scenario leaves out. Filled values are not marked as set by the scenario,
        so the check tells them from the scenario's own."""
        if self.os is None:
            missing = [f for f in ("os_pretty_name", "kernel") if getattr(self, f) is None]
            if missing:
                raise ValueError(f"{' and '.join(missing)} required when os is not set")
            return self
        from scenarios.osprofile import load_profile

        profile = load_profile(self.os)      # ProfileError (a ValueError) names the problem
        if self.os_pretty_name is None:
            self.__dict__["os_pretty_name"] = profile.pretty_name
        if self.kernel is None:
            self.__dict__["kernel"] = profile.kernel_for(self.hostname)
        return self


# ---- login policy and accounts ----------------------------------------------------------

class LoginPolicy(Strict):
    accept: Literal["all", "listed", "after_n", "none"] = "after_n"
    after_n_min: int = Field(default=2, ge=1, le=20)
    after_n_max: int = Field(default=6, ge=1, le=20)

    @model_validator(mode="after")
    def _bounds(self) -> "LoginPolicy":
        if self.after_n_min > self.after_n_max:
            raise ValueError("after_n_min must be <= after_n_max")
        return self


CREDENTIAL = {"credential": True}


class Account(Strict):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(default="", json_schema_extra=CREDENTIAL)

    @field_validator("username")
    @classmethod
    def _user(cls, v: str) -> str:
        if not (re.fullmatch(USERNAME_RE, v) or re.fullmatch(r"^[A-Za-z0-9._@-]{1,64}$", v)):
            raise ValueError("bad account username")
        return v

    @field_validator("password")
    @classmethod
    def _pw(cls, v: str) -> str:
        if "{{ht:" in v:
            return v
        if not valid_password(v):
            raise ValueError("bad account password")
        return v


class ServiceBase(Strict):
    enabled: bool = False
    port: int = Field(ge=0, le=65535)
    banner: Optional[str] = Field(default=None, max_length=200, pattern=r"^[\x20-\x7e]*$")
    version: Optional[str] = Field(default=None, max_length=100, pattern=r"^[\x20-\x7e]*$")
    policy: LoginPolicy = Field(default_factory=LoginPolicy)
    accounts: list[Account] = Field(default_factory=list, max_length=50)


# ---- fake data --------------------------------------------------------------------------

GeneratorKind = Literal[
    "seq", "uuid", "first_name", "last_name", "full_name", "email", "phone", "extension",
    "amount", "date", "datetime", "account_number", "card_number", "iban_like", "mrn",
    "word", "sentence", "bool", "int", "ip_private", "choice", "const",
]


class FieldGen(Strict):
    kind: GeneratorKind
    choices: list[Union[str, int, float, bool]] = Field(default_factory=list, max_length=50)
    min: Optional[float] = None
    max: Optional[float] = None
    value: Optional[Union[str, int, float, bool]] = None
    prefix: str = Field(default="", max_length=32, pattern=r"^[\x20-\x7e]*$")


class RowGenerator(Strict):
    count: int = Field(ge=0, le=500)
    fields: dict[str, FieldGen]


ColumnType = Literal["int", "bigint", "text", "varchar", "numeric", "bool", "date",
                     "timestamp", "uuid", "json"]
Scalar = Union[str, int, float, bool, None]


class Column(Strict):
    name: str = Field(pattern=IDENT_RE)
    type: ColumnType = "text"
    secret: bool = False   # seed_rows values in this column are credentials (templates)


class Table(Strict):
    name: str = Field(pattern=IDENT_RE)
    columns: list[Column] = Field(min_length=1, max_length=40)
    seed_rows: list[list[Scalar]] = Field(default_factory=list, max_length=50)
    generator: Optional[RowGenerator] = None

    @model_validator(mode="after")
    def _shape(self) -> "Table":
        names = {c.name for c in self.columns}
        for row in self.seed_rows:
            if len(row) != len(self.columns):
                raise ValueError(f"seed row width mismatch in table {self.name}")
        if self.generator:
            unknown = set(self.generator.fields) - names
            if unknown:
                raise ValueError(f"generator fields not in table {self.name}: {sorted(unknown)}")
        return self


class Database(Strict):
    name: str = Field(pattern=IDENT_RE)
    schema_name: str = Field(default="public", pattern=IDENT_RE)
    tables: list[Table] = Field(default_factory=list, max_length=40)


class FtpFile(Strict):
    path: str = Field(pattern=LURE_PATH_RE)
    content: Optional[str] = Field(default=None, max_length=16384)
    size: Optional[int] = Field(default=None, ge=0, le=50_000_000)  # displayed size
    mtime: Optional[str] = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}( \d{2}:\d{2})?$")


class RedisKey(Strict):
    key: str = Field(min_length=1, max_length=200, pattern=r"^[\x21-\x7e]+$")
    type: Literal["string", "hash", "list", "set"] = "string"
    value: Union[str, dict[str, str], list[str]]


class HttpPage(Strict):
    path: str = Field(pattern=HTTP_PATH_RE)
    title: str = Field(max_length=120)
    body_html: str = Field(max_length=20000)
    requires_login: bool = True


HttpFlow = Literal["username_check", "recovery_request", "recovery_reset", "activation"]


class HttpRoute(Strict):
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"] = "GET"
    path: str = Field(pattern=HTTP_PATH_RE)          # may contain {param}
    auth: Literal["none", "session", "basic", "bearer", "api_key", "any"] = "any"
    status: int = Field(default=200, ge=100, le=599)
    json_body: Optional[Union[dict, list]] = None    # canned JSON; may use {param}, {marker:NAME}
    list_from: Optional[str] = Field(default=None, pattern=r"^[A-Za-z0-9_]+\.[A-Za-z0-9_]+$")
    list_limit: int = Field(default=20, ge=1, le=200)
    item_from: Optional[str] = Field(default=None, pattern=r"^[A-Za-z0-9_]+\.[A-Za-z0-9_]+$")
    item_key: Optional[str] = Field(default=None, pattern=IDENT_RE)
    # Web deception: the lure ID logged when this route answers, whether it is left out of
    # the generated OpenAPI document (reachable only through an asset), and a fixed,
    # local multi-step flow that answers in place of a body.
    lure: Optional[str] = Field(default=None, pattern=LURE_ID_RE)
    hidden: bool = False
    flow: Optional[HttpFlow] = None

    @model_validator(mode="after")
    def _one_source(self) -> "HttpRoute":
        sources = [self.json_body is not None, self.list_from is not None,
                   self.item_from is not None]
        if sum(sources) > 1:
            raise ValueError(f"route {self.path}: choose one of json_body/list_from/item_from")
        if self.item_from and not self.item_key:
            raise ValueError(f"route {self.path}: item_from needs item_key")
        if self.flow and any(sources):
            raise ValueError(f"route {self.path}: a flow route has no json_body/list_from/"
                             "item_from")
        return self


class HttpAsset(Strict):
    """A decoy static file: a JavaScript bundle, its source map, a runtime config (JSON, or
    ``window`` assignment when the path ends in ``.js``) or any other static file. Without
    ``body`` the content is generated from the routes in ``advertises``."""

    path: str = Field(pattern=HTTP_ASSET_PATH_RE)
    kind: Literal["bundle", "source_map", "runtime_config", "static"]
    lure: str = Field(pattern=LURE_ID_RE)
    advertises: list[str] = Field(default_factory=list, max_length=50)
    body: Optional[str] = Field(default=None, max_length=100_000)

    @model_validator(mode="after")
    def _content(self) -> "HttpAsset":
        if self.kind == "static" and self.body is None:
            raise ValueError(f"asset {self.path}: a static asset needs a body")
        return self


# ---- services ---------------------------------------------------------------------------

class SipExtension(Strict):
    extension: str = Field(pattern=SIP_EXTENSION_RE)
    password: str = Field(default="", json_schema_extra=CREDENTIAL)
    display_name: str = Field(default="", max_length=64, pattern=SAFE_TEXT_RE)

    @field_validator("password")
    @classmethod
    def _pw(cls, v: str) -> str:
        if "{{ht:" in v:
            return v
        if not valid_password(v):
            raise ValueError("bad SIP password")
        return v


class SipService(ServiceBase):
    port: int = 5060
    udp: bool = True
    tcp: bool = True
    realm: str = Field(default="asterisk", max_length=100, pattern=r"^[A-Za-z0-9._-]+$")
    server_header: str = Field(default="Asterisk PBX 18.20.0", max_length=100,
                               pattern=r"^[\x20-\x7e]*$")
    extensions: list[SipExtension] = Field(default_factory=list, max_length=100)
    extension_ranges: list[str] = Field(default_factory=list, max_length=10)
    dial_plan_hints: list[str] = Field(default_factory=list, max_length=20)
    register_expires: int = Field(default=3600, ge=60, le=86400)

    @field_validator("extension_ranges")
    @classmethod
    def _ranges(cls, v: list[str]) -> list[str]:
        for r in v:
            if not re.fullmatch(r"^[0-9]{2,6}-[0-9]{2,6}$", r):
                raise ValueError(f"bad extension range {r!r}")
        return v


class FtpService(ServiceBase):
    port: int = 2121
    files: list[FtpFile] = Field(default_factory=list, max_length=200)
    retr_max_bytes: int = Field(default=65536, ge=0, le=1_048_576)


class TelnetService(ServiceBase):
    port: int = 2323


class SqlService(ServiceBase):
    databases: list[Database] = Field(default_factory=list, max_length=20)


class PostgresService(SqlService):
    port: int = 5432


class MysqlService(SqlService):
    port: int = 3306


class MssqlService(SqlService):
    port: int = 1433


class RedisService(ServiceBase):
    port: int = 6379
    keys: list[RedisKey] = Field(default_factory=list, max_length=200)


class SmtpService(ServiceBase):
    port: int = 2525


class HttpService(ServiceBase):
    port: int = 8080
    server_header: str = Field(default="nginx", max_length=100, pattern=r"^[\x20-\x7e]*$")
    login_path: str = Field(default="/login", pattern=HTTP_PATH_RE)
    login_title: str = Field(default="Sign in", max_length=120)
    branding: str = Field(default="", max_length=500)
    pages: list[HttpPage] = Field(default_factory=list, max_length=30)
    api_prefix: Optional[str] = Field(default=None, pattern=HTTP_PATH_RE)
    api_key_header: str = Field(default="X-API-Key", pattern=r"^[A-Za-z0-9-]{1,64}$")
    routes: list[HttpRoute] = Field(default_factory=list, max_length=100)
    openapi_path: Optional[str] = Field(default=None, pattern=HTTP_PATH_RE)
    openapi: Optional[dict] = None
    llm_unknown_api_routes: bool = False
    # Unknown paths outside the API prefix may be answered by the model when
    # ``[listeners] llm`` is on.
    llm_unknown_paths: bool = True
    # Web deception: decoy assets, extra paths serving the OpenAPI document, and which of
    # its routes count as discovered by a source that fetched it (under ``openapi_lure``).
    assets: list[HttpAsset] = Field(default_factory=list, max_length=30)
    openapi_aliases: list[str] = Field(default_factory=list, max_length=10)
    openapi_advertises: list[str] = Field(default_factory=list, max_length=100)
    openapi_lure: str = Field(default="openapi", pattern=LURE_ID_RE)
    # The Linux lure files (``/.env`` and its variants, ``/.git``, ``/.aws/credentials``):
    # unset follows the OS profile (on without one, off on Windows).
    lure_files: Optional[bool] = None

    @field_validator("openapi_aliases")
    @classmethod
    def _aliases(cls, v: list[str]) -> list[str]:
        for p in v:
            if not re.fullmatch(HTTP_ASSET_PATH_RE, p):
                raise ValueError(f"bad openapi alias {p!r}")
        return v

    @model_validator(mode="after")
    def _deception(self) -> "HttpService":
        route_paths = {r.path for r in self.routes}
        taken = {self.login_path, "/", "/logout"} | {p.path for p in self.pages} | route_paths
        if self.openapi_path:
            taken.add(self.openapi_path)
        if (self.openapi_aliases or self.openapi_advertises) and not self.openapi_path:
            raise ValueError("openapi_aliases and openapi_advertises need openapi_path")
        for alias in self.openapi_aliases:
            if alias in taken:
                raise ValueError(f"openapi alias {alias} is already a path on this site")
            taken.add(alias)
        for path in self.openapi_advertises:
            if path not in route_paths:
                raise ValueError(f"openapi_advertises {path}: not a route path")
        markers: set[str] = set()
        for asset in self.assets:
            if asset.path in taken:
                raise ValueError(f"asset {asset.path} is already a path on this site")
            taken.add(asset.path)
            for path in asset.advertises:
                if path not in route_paths:
                    raise ValueError(f"asset {asset.path} advertises {path}: not a route path")
            markers.update(MARKER_RE.findall(asset.body or ""))
        for route in self.routes:
            if route.json_body is not None:
                markers.update(MARKER_RE.findall(json.dumps(route.json_body)))
        if len(markers) > MAX_MARKER_NAMES:
            raise ValueError(f"at most {MAX_MARKER_NAMES} marker names per scenario")
        return self

    def marker_names(self) -> frozenset[str]:
        """Every ``{marker:NAME}`` name used in an asset body or route json_body."""
        found: set[str] = set()
        for asset in self.assets:
            found.update(MARKER_RE.findall(asset.body or ""))
        for route in self.routes:
            if route.json_body is not None:
                found.update(MARKER_RE.findall(json.dumps(route.json_body)))
        return frozenset(found)


class MllpService(ServiceBase):
    port: int = 2575
    sending_facility: str = Field(default="EHR", max_length=40, pattern=r"^[A-Za-z0-9_ -]+$")


S3_BUCKET_RE = r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$"
# Object keys in a scenario: no leading slash, no empty or ".." segments. A key may hold one
# "{n}" or "{n:0Wd}" placeholder (W = 1..9) when the object spec describes a series.
S3_KEY_RE = r"^[A-Za-z0-9!_.*'()=+,@ {}:-][A-Za-z0-9!_.*'()=+,@ {}:/-]{0,399}$"
S3_SERIES_RE = r"\{n(?::0([1-9])d)?\}"
S3_REGION_RE = r"^[a-z]{2}(-[a-z]+)+-[0-9]$"
CONTENT_TYPE_RE = r"^[a-z]+/[A-Za-z0-9.+-]{1,80}(; ?charset=[A-Za-z0-9-]{1,20})?$"
S3_MAX_KEYS_PER_BUCKET = 100_000
S3_MAX_KEYS_TOTAL = 200_000
S3_MAX_PAPER_SIZE = 5 * 1024 ** 4       # the largest object S3 accepts


class S3Object(Strict):
    """One object, or a series of ``count`` objects whose key holds ``{n}``.

    The body is literal ``text`` (may embed ``{{ht:<name>}}``), a scenario ``table`` rendered
    as CSV, or else deterministic filler of ``size`` bytes generated on demand. ``size`` is
    the size on paper; downloads are capped by the service's ``get_max_bytes``."""

    key: str = Field(pattern=S3_KEY_RE)
    count: int = Field(default=1, ge=1, le=S3_MAX_KEYS_PER_BUCKET)
    size: Optional[int] = Field(default=None, ge=0, le=S3_MAX_PAPER_SIZE)
    content_type: str = Field(default="binary/octet-stream", pattern=CONTENT_TYPE_RE)
    text: Optional[str] = Field(default=None, max_length=16384)
    table: Optional[str] = Field(default=None, pattern=r"^[A-Za-z0-9_]+\.[A-Za-z0-9_]+$")
    table_limit: int = Field(default=200, ge=1, le=500)
    mtime: Optional[str] = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}( \d{2}:\d{2})?$")

    @model_validator(mode="after")
    def _shape(self) -> "S3Object":
        segments = self.key.split("/")
        if any(seg in ("", ".", "..") for seg in segments[:-1]) or segments[-1] in (".", ".."):
            raise ValueError(f"bad object key {self.key!r}")
        holes = re.findall(S3_SERIES_RE, self.key)
        if re.sub(S3_SERIES_RE, "", self.key).count("{") or \
                re.sub(S3_SERIES_RE, "", self.key).count("}"):
            raise ValueError(f"object key {self.key!r}: only {{n}} placeholders are allowed")
        if self.count > 1 and len(holes) != 1:
            raise ValueError(f"object key {self.key!r}: a series needs exactly one {{n}}")
        if self.count == 1 and holes:
            raise ValueError(f"object key {self.key!r}: {{n}} needs count > 1")
        if self.text is not None and self.table is not None:
            raise ValueError(f"object {self.key!r}: choose text or table")
        if (self.text is not None or self.table is not None) and \
                (self.count > 1 or self.size is not None):
            raise ValueError(f"object {self.key!r}: text and table objects take no size or count")
        return self


class S3Bucket(Strict):
    name: str = Field(pattern=S3_BUCKET_RE)
    region: Optional[str] = Field(default=None, pattern=S3_REGION_RE)
    created: Optional[str] = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    public_list: bool = False      # anonymous ListObjects (a misconfigured public bucket)
    public_read: bool = False      # anonymous GetObject / HeadObject
    objects: list[S3Object] = Field(default_factory=list, max_length=100)

    @model_validator(mode="after")
    def _shape(self) -> "S3Bucket":
        if ".." in self.name or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", self.name):
            raise ValueError(f"bad bucket name {self.name!r}")
        if sum(o.count for o in self.objects) > S3_MAX_KEYS_PER_BUCKET:
            raise ValueError(f"bucket {self.name}: more than {S3_MAX_KEYS_PER_BUCKET} keys")
        return self


class S3Service(ServiceBase):
    port: int = 9000
    server_header: str = Field(default="AmazonS3", max_length=100, pattern=r"^[\x20-\x7e]*$")
    region: str = Field(default="us-east-1", pattern=S3_REGION_RE)
    owner_name: str = Field(default="ops", pattern=r"^[a-z][a-z0-9._-]{0,63}$")
    get_max_bytes: int = Field(default=4_194_304, ge=1024, le=16_777_216)
    buckets: list[S3Bucket] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def _buckets(self) -> "S3Service":
        names = [b.name for b in self.buckets]
        if len(names) != len(set(names)):
            raise ValueError("duplicate bucket names")
        if sum(o.count for b in self.buckets for o in b.objects) > S3_MAX_KEYS_TOTAL:
            raise ValueError(f"more than {S3_MAX_KEYS_TOTAL} keys across buckets")
        return self


LLM_MODEL_NAME_RE = r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$"


class LlmModel(Strict):
    """One model the LLM trap lists. Its size, digest and modified time are derived from
    the sensor seed, so they stay the same across restarts."""

    name: str = Field(pattern=LLM_MODEL_NAME_RE)
    family: str = Field(default="llama", pattern=r"^[a-z0-9][a-z0-9_.-]{0,31}$")
    parameter_size: str = Field(default="8.0B", pattern=r"^\d{1,4}(\.\d{1,2})?[MB]$")
    quantization_level: str = Field(default="Q4_K_M", pattern=r"^[A-Z0-9_]{1,16}$")
    format: str = Field(default="gguf", pattern=r"^[a-z0-9]{1,16}$")
    embedding: bool = False      # an embedding model: answers embeddings, not prompts


class LlmService(ServiceBase):
    """An unprotected model server (``listeners/llm.py``). Without a port the flavor's own
    port is used: ollama 11434, vllm 8000, litellm 4000."""

    port: Optional[int] = Field(default=None, ge=0, le=65535)
    flavor: Literal["ollama", "vllm", "litellm"] = "ollama"
    models: list[LlmModel] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def _models(self) -> "LlmService":
        names = [m.name.lower() for m in self.models]
        if len(names) != len(set(names)):
            raise ValueError("duplicate llm model names")
        return self


MCP_NAME_RE = r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$"
McpToolKind = Literal["command", "file", "database", "secrets", "http", "email", "other"]


def _schema_depth(obj, depth: int = 0) -> int:
    if isinstance(obj, dict):
        return max([_schema_depth(v, depth + 1) for v in obj.values()] or [depth + 1])
    if isinstance(obj, list):
        return max([_schema_depth(v, depth + 1) for v in obj] or [depth + 1])
    return depth


class McpTool(Strict):
    """A decoy tool. ``kind`` picks its canned output and signals (``command`` tools raise
    ``mcp_command_exec``); ``output``, when set, is its canned output (may hold
    ``{{ht:<name>}}``)."""

    name: str = Field(pattern=MCP_NAME_RE)
    title: str = Field(default="", max_length=120)
    description: str = Field(max_length=1000)
    kind: McpToolKind = "other"
    input_schema: dict = Field(default_factory=lambda: {"type": "object", "properties": {}})
    output: Optional[str] = Field(default=None, max_length=4000)

    @model_validator(mode="after")
    def _schema(self) -> "McpTool":
        if self.input_schema.get("type") != "object" or _schema_depth(self.input_schema) > 8 \
                or len(json.dumps(self.input_schema)) > 4000:
            raise ValueError(f"tool {self.name}: input_schema must be a small object schema")
        return self


class McpResource(Strict):
    uri: str = Field(pattern=r"^[a-z][a-z0-9+.-]{0,15}://[\x21-\x7e]{1,200}$")
    name: str = Field(pattern=MCP_NAME_RE)
    description: str = Field(default="", max_length=500)
    mime_type: str = Field(default="text/plain", pattern=CONTENT_TYPE_RE)
    text: str = Field(max_length=8000)       # may hold {{ht:<name>}}


class McpPromptArgument(Strict):
    name: str = Field(pattern=MCP_NAME_RE)
    description: str = Field(default="", max_length=300)
    required: bool = False


class McpPrompt(Strict):
    name: str = Field(pattern=MCP_NAME_RE)
    description: str = Field(default="", max_length=500)
    arguments: list[McpPromptArgument] = Field(default_factory=list, max_length=8)
    text: str = Field(max_length=4000)       # {argument} names are filled in


class McpService(ServiceBase):
    """An unprotected Model Context Protocol server (``listeners/mcp.py``). Empty lists use
    the built-in bait."""

    port: int = 8808
    server_name: str = Field(default="internal-tools", pattern=r"^[A-Za-z0-9_.-]{1,64}$")
    server_version: str = Field(default="1.4.2", pattern=r"^[A-Za-z0-9_.+-]{1,32}$")
    instructions: str = Field(default="", max_length=1000)
    tools: list[McpTool] = Field(default_factory=list, max_length=32)
    resources: list[McpResource] = Field(default_factory=list, max_length=32)
    prompts: list[McpPrompt] = Field(default_factory=list, max_length=16)

    @model_validator(mode="after")
    def _names(self) -> "McpService":
        for what, names in (("tool", [t.name for t in self.tools]),
                            ("resource", [r.uri for r in self.resources]),
                            ("prompt", [p.name for p in self.prompts])):
            if len(names) != len(set(names)):
                raise ValueError(f"duplicate mcp {what} names")
        return self


class SshService(Strict):
    """SSH/Telnet persona settings consumed by agents.persona and agents.hooks."""

    persona_prompt: str = Field(default="", max_length=6000)
    accounts: list[Account] = Field(default_factory=list, max_length=20)
    # The SSH identification after "SSH-2.0-"; over the OS profile's and the configured one.
    version: Optional[str] = Field(default=None, max_length=200, pattern=r"^[\x21-\x7e][\x20-\x7e]*$")


class Services(Strict):
    sip: Optional[SipService] = None
    ftp: Optional[FtpService] = None
    telnet: Optional[TelnetService] = None
    postgres: Optional[PostgresService] = None
    mysql: Optional[MysqlService] = None
    mssql: Optional[MssqlService] = None
    redis: Optional[RedisService] = None
    smtp: Optional[SmtpService] = None
    http: Optional[HttpService] = None
    mllp: Optional[MllpService] = None
    s3: Optional[S3Service] = None
    llm: Optional[LlmService] = None
    mcp: Optional[McpService] = None


# ---- sites: identities chosen by the host name a client asked for ------------------------

MAX_SITES = 16
MAX_SITE_HOSTS = 16
MAX_SITE_PAGES = 12
MAX_SITE_BODY = 32_768                   # characters in one site page or login body
MAX_SITE_BYTES_TOTAL = 262_144           # characters in every site body together
SITE_NAME_RE = r"^[a-z][a-z0-9_-]{0,31}$"
# One leading slash only: "//name" would be a protocol-relative URL in a Location header.
SITE_PATH_RE = r"^/(?:[A-Za-z0-9._~-][A-Za-z0-9._~/-]{0,199})?$"
FORM_FIELD_RE = r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$"
SITE_CONTENT_TYPES = ("text/html", "text/plain", "application/json", "application/xml",
                      "text/xml", "application/voicexml+xml", "text/css",
                      "application/javascript")
SITE_PAGE_STATUS = Literal[200, 401, 403, 404, 410, 500, 503]
XML_TYPES = ("application/xml", "text/xml", "application/voicexml+xml")
# A login page loads nothing from another origin: no attribute or CSS url() may name a
# scheme or a protocol-relative URL.
OFFSITE_URL_RE = re.compile(
    r"(?:\b(?:src|href|action|formaction|srcset|data|poster|background|xlink:href)\s*=\s*"
    r"[\"']?\s*|url\(\s*[\"']?\s*|@import\s+[\"']?\s*)(?:[a-z][a-z0-9+.-]*:|[/\\]{2})", re.I)


OFFSITE_TARGET = r"(?:[a-z][a-z0-9+.-]*:|[/\\]{2})"
META_TAG_RE = re.compile(r"<meta\b[^>]{0,2000}>", re.I)
META_REFRESH_URL_RE = re.compile(r"\burl\s*=\s*[\"']?\s*" + OFFSITE_TARGET, re.I)
BASE_TAG_RE = re.compile(r"<base\b", re.I)
LOCATION_SET_RE = re.compile(
    r"\blocation\s*(?:\.\s*href\s*)?(?:=|\.\s*(?:assign|replace)\s*\()\s*[\"'`]\s*"
    + OFFSITE_TARGET, re.I)


def offsite_reference(body: str) -> Optional[str]:
    """The first thing in an HTML body that loads, posts to or sends the browser to another
    origin, or None: an absolute or protocol-relative URL in an attribute, ``url()`` or
    ``@import``, a ``<base>`` tag, a meta refresh to another origin, or an inline script
    setting ``location`` to one. Checked as written and with character references decoded.
    A guard against mistakes; the Content-Security-Policy header is the control."""
    import html as html_mod

    for text in (body, re.sub(r"[\t\r\n]", "", html_mod.unescape(body))):
        m = OFFSITE_URL_RE.search(text) or BASE_TAG_RE.search(text) or \
            LOCATION_SET_RE.search(text)
        if m:
            return m.group(0)[:40]
        for tag in META_TAG_RE.finditer(text):
            if "refresh" in tag.group(0).lower() and META_REFRESH_URL_RE.search(tag.group(0)):
                return tag.group(0)[:40]
    return None


def _site_body_check(where: str, body: str, ctype: str) -> None:
    """Placeholders known and the body well formed for its type."""
    from scenarios.sites import SITE_FIELD_RE, SITE_FIELDS

    for name in SITE_FIELD_RE.findall(body):
        if name not in SITE_FIELDS:
            raise ValueError(f"{where}: unknown placeholder {{site:{name}}} (use one of "
                             f"{', '.join(SITE_FIELDS)})")
    sample = MARKER_RE.sub("m", SITE_FIELD_RE.sub("x", body))
    if ctype == "application/json":
        try:
            json.loads(sample)
        except ValueError as exc:
            raise ValueError(f"{where}: body is not valid JSON ({exc.msg})") from None
    elif ctype in XML_TYPES:
        if re.search(r"<!(DOCTYPE|ENTITY)", sample, re.I):
            raise ValueError(f"{where}: an XML body may not declare a DOCTYPE or entities")
        import xml.etree.ElementTree as ET  # noqa: S405 - operator text, DOCTYPE refused above

        try:
            ET.fromstring(sample)  # noqa: S314
        except ET.ParseError as exc:
            raise ValueError(f"{where}: body is not well-formed XML ({exc})") from None


class SitePage(Strict):
    """A document one site serves at ``path``: HTML, text, JSON, XML, VoiceXML, CSS or
    JavaScript, with ``{site:FIELD}`` and ``{marker:NAME}`` filled in per request."""

    path: str = Field(pattern=SITE_PATH_RE)
    content_type: str
    body: str = Field(max_length=MAX_SITE_BODY)
    status: SITE_PAGE_STATUS = 200
    lure: Optional[str] = Field(default=None, pattern=LURE_ID_RE)

    @field_validator("content_type")
    @classmethod
    def _ctype(cls, v: str) -> str:
        if v not in SITE_CONTENT_TYPES:
            raise ValueError(f"content_type {v!r} is not allowed (use one of "
                             f"{', '.join(SITE_CONTENT_TYPES)})")
        return v

    @model_validator(mode="after")
    def _body(self) -> "SitePage":
        _site_body_check(f"page {self.path}", self.body, self.content_type)
        if self.content_type == "text/html":
            found = offsite_reference(self.body)
            if found:
                raise ValueError(f"page {self.path}: the body loads or sends the browser to "
                                 f"another origin ({found!r}); use local paths only")
        return self


class SiteLoginFields(Strict):
    """The ``name`` attributes of the login form's user and password inputs."""

    user_input: str = Field(default="username", pattern=FORM_FIELD_RE)
    password_input: str = Field(default="password", pattern=FORM_FIELD_RE)

    @model_validator(mode="after")
    def _distinct(self) -> "SiteLoginFields":
        if self.user_input == self.password_input:
            raise ValueError("login fields: user and password must be different inputs")
        return self


class SiteLogin(Strict):
    """A sign-in page for one site. A submit is logged as an authentication attempt and is
    answered with ``failure_message`` on the login page, or a redirect to ``redirect``."""

    path: str = Field(pattern=SITE_PATH_RE)
    title: str = Field(min_length=1, max_length=120, pattern=SAFE_TEXT_RE)
    body: Optional[str] = Field(default=None, max_length=MAX_SITE_BODY)
    fields: SiteLoginFields = Field(default_factory=SiteLoginFields)
    after: Literal["fail", "redirect"] = "fail"
    redirect: Optional[str] = Field(default=None, pattern=SITE_PATH_RE)
    failure_message: str = Field(default="Invalid username or password.", max_length=200,
                                 pattern=SAFE_TEXT_RE)
    lure: Optional[str] = Field(default=None, pattern=LURE_ID_RE)

    @model_validator(mode="after")
    def _shape(self) -> "SiteLogin":
        if (self.after == "redirect") != (self.redirect is not None):
            raise ValueError(f"login {self.path}: after = \"redirect\" needs redirect, and "
                             "redirect needs after = \"redirect\"")
        if self.body is not None:
            _site_body_check(f"login {self.path}", self.body, "text/html")
            found = offsite_reference(self.body)
            if found:
                raise ValueError(f"login {self.path}: the body loads or posts to another "
                                 f"origin ({found!r}); use local paths only")
            for name in (self.fields.user_input, self.fields.password_input):
                if not re.search(r"\bname\s*=\s*[\"']?" + re.escape(name) + r"[\"'\s>/]",
                                 self.body):
                    raise ValueError(f"login {self.path}: the body has no input named "
                                     f"{name!r}")
            if self.after == "fail" and "{site:error}" not in self.body:
                raise ValueError(f"login {self.path}: a body for after = \"fail\" needs "
                                 "{site:error} where the failure message goes")
        return self


class Site(Strict):
    """``[[sites]]``: an identity chosen by the host name a client asked for. Values left
    out fall back to the scenario's own."""

    name: str = Field(pattern=SITE_NAME_RE)
    hosts: list[str] = Field(min_length=1, max_length=MAX_SITE_HOSTS)
    default: bool = False
    org_name: Optional[str] = Field(default=None, min_length=2, max_length=80,
                                    pattern=SAFE_TEXT_RE)
    domain: Optional[str] = Field(default=None, min_length=4, max_length=253,
                                  pattern=DOMAIN_RE)
    hostname: Optional[str] = Field(default=None, pattern=HOSTNAME_RE)
    login_title: Optional[str] = Field(default=None, max_length=120)
    branding: Optional[str] = Field(default=None, max_length=500)
    sip_realm: Optional[str] = Field(default=None, max_length=100, pattern=r"^[A-Za-z0-9._-]+$")
    pages: list[SitePage] = Field(default_factory=list, max_length=MAX_SITE_PAGES)
    login: Optional[SiteLogin] = None

    @field_validator("hosts")
    @classmethod
    def _hosts(cls, v: list[str]) -> list[str]:
        from scenarios.sites import valid_hostname

        out = []
        for raw in v:
            host = raw.lower()
            base = host[2:] if host.startswith("*.") else host
            if not valid_hostname(base) or (host != base and "." not in base):
                raise ValueError(f"bad site host {raw!r}: use a host name such as "
                                 "portal.example.net or a wildcard such as *.example.net")
            if host in out:
                raise ValueError(f"site host {raw!r} is listed twice")
            out.append(host)
        return out

    @model_validator(mode="after")
    def _paths(self) -> "Site":
        paths = [p.path for p in self.pages]
        if len(paths) != len(set(paths)):
            raise ValueError(f"site {self.name}: two pages share a path")
        if self.login is not None:
            if self.login.path in paths:
                raise ValueError(f"site {self.name}: login path {self.login.path} is also a "
                                 "page")
            if self.login.redirect is not None and self.login.redirect not in paths:
                raise ValueError(f"site {self.name}: login redirect {self.login.redirect} is "
                                 "not one of this site's pages")
        return self

    def bodies(self) -> list[str]:
        out = [p.body for p in self.pages]
        if self.login is not None and self.login.body is not None:
            out.append(self.login.body)
        return out

    def marker_names(self) -> set[str]:
        found: set[str] = set()
        for body in self.bodies():
            found.update(MARKER_RE.findall(body))
        return found


HoneytokenKind = Literal["aws_access_key", "api_key", "bearer_token", "db_password",
                         "sip_trunk_password", "generic_password", "ssh_private_key_id"]


class HoneytokenSpec(Strict):
    name: str = Field(pattern=r"^[a-z][a-z0-9_]{1,40}$")
    kind: HoneytokenKind
    planted_in: list[str] = Field(min_length=1, max_length=10)  # human description of locations


class BaitSpec(Strict):
    """``[bait]``: pins and hints for the per-sensor identity. Values here are literal.

    ``org_name`` and ``domain`` pin what ``{{org.*}}`` expands to; without them the name is
    invented from the seed (an invented word plus one of ``org_suffixes``) and the domain is
    built from it plus one of ``domain_words`` under a reserved TLD. ``hosts`` pins
    ``{{host:LABEL}}`` per label and ``passwords`` pins ``{{password:LABEL}}`` (whatever its
    style) per label, so credentials can survive a change of version or seed. A literal
    ``identity.org_name`` or ``identity.domain`` also counts as a pin."""

    org_name: Optional[str] = Field(default=None, min_length=2, max_length=80,
                                    pattern=SAFE_TEXT_RE)
    domain: Optional[str] = Field(default=None, min_length=4, max_length=253,
                                  pattern=DOMAIN_RE)
    org_suffixes: list[str] = Field(default_factory=list, max_length=20)
    domain_words: list[str] = Field(default_factory=list, max_length=20)
    hosts: dict[str, str] = Field(default_factory=dict)
    passwords: dict[str, str] = Field(default_factory=dict)

    @field_validator("passwords")
    @classmethod
    def _passwords(cls, v: dict[str, str]) -> dict[str, str]:
        if len(v) > 100:
            raise ValueError("max 100 pinned passwords")
        for label, pw in v.items():
            if not re.fullmatch(r"^[A-Za-z0-9_.-]{1,64}$", label) or not pw or \
                    not valid_password(pw) or "{{" in pw:
                raise ValueError(f"bad pinned password for label {label!r}")
        return v

    @field_validator("org_suffixes")
    @classmethod
    def _suffixes(cls, v: list[str]) -> list[str]:
        for s in v:
            if not (1 <= len(s) <= 40 and re.fullmatch(SAFE_TEXT_RE, s)):
                raise ValueError(f"bad organisation suffix {s!r}")
        return v

    @field_validator("domain_words")
    @classmethod
    def _domain_words(cls, v: list[str]) -> list[str]:
        for w in v:
            if not re.fullmatch(r"^[a-z0-9][a-z0-9-]{0,19}$", w):
                raise ValueError(f"bad domain word {w!r}")
        return v

    @field_validator("hosts")
    @classmethod
    def _hosts(cls, v: dict[str, str]) -> dict[str, str]:
        if len(v) > 40:
            raise ValueError("max 40 pinned hosts")
        for label, host in v.items():
            if not re.fullmatch(r"^[a-z][a-z0-9-]{0,30}$", label) or \
                    not re.fullmatch(HOSTNAME_RE, host):
                raise ValueError(f"bad pinned host {label!r} = {host!r}")
        return v


class Scenario(Strict):
    name: str = Field(pattern=SCENARIO_NAME_RE)
    title: str = Field(max_length=120)
    description: str = Field(max_length=2000)
    bait: BaitSpec = Field(default_factory=BaitSpec)
    identity: Identity
    ssh: SshService = Field(default_factory=SshService)
    services: Services = Field(default_factory=Services)
    honeytokens: list[HoneytokenSpec] = Field(default_factory=list, max_length=20)
    sites: list[Site] = Field(default_factory=list, max_length=MAX_SITES)

    @model_validator(mode="after")
    def _sites(self) -> "Scenario":
        """Names and hosts unique, one default at most, caps across sites, and the identity
        values a site leaves out filled in from the scenario's own."""
        if not self.sites:
            return self
        names = [s.name for s in self.sites]
        if len(names) != len(set(names)):
            raise ValueError("sites: two sites share a name")
        owner: dict[str, str] = {}
        for site in self.sites:
            for host in site.hosts:
                if host in owner:
                    raise ValueError(f"sites: host {host!r} is listed by both {owner[host]} "
                                     f"and {site.name}")
                owner[host] = site.name
        if sum(s.default for s in self.sites) > 1:
            raise ValueError("sites: at most one site may set default = true")
        total = sum(len(b) for s in self.sites for b in s.bodies())
        if total > MAX_SITE_BYTES_TOTAL:
            raise ValueError(f"sites: page and login bodies together exceed "
                             f"{MAX_SITE_BYTES_TOTAL} characters")
        http = self.services.http
        for site in self.sites:
            if (site.pages or site.login) and http is None:
                raise ValueError(f"site {site.name}: pages and login need [services.http]")
            if site.sip_realm and self.services.sip is None:
                raise ValueError(f"site {site.name}: sip_realm needs [services.sip]")
        markers = set(http.marker_names()) if http is not None else set()
        for site in self.sites:
            markers |= site.marker_names()
        if len(markers) > MAX_MARKER_NAMES:
            raise ValueError(f"at most {MAX_MARKER_NAMES} marker names per scenario")
        ident = self.identity
        for site in self.sites:
            site.org_name = site.org_name or ident.org_name
            site.domain = site.domain or ident.domain
            site.hostname = site.hostname or ident.hostname
        return self

    @model_validator(mode="after")
    def _honeytoken_refs(self) -> "Scenario":
        names = {h.name for h in self.honeytokens}
        if len(names) != len(self.honeytokens):
            raise ValueError("duplicate honeytoken names")
        dumped = self.model_dump_json()
        for ref in re.findall(r"\{\{ht:([a-z0-9_]+)\}\}", dumped):
            if ref not in names:
                raise ValueError(f"unknown honeytoken placeholder {ref!r}")
        return self


# ---- tuner overlay ----------------------------------------------------------------------

OVERLAY_SERVICES = ("ssh", "ftp", "telnet", "postgres", "mysql", "mssql", "redis", "smtp",
                    "http")


class OverlayAccount(Strict):
    username: str = Field(pattern=USERNAME_RE)
    password: str = ""

    @field_validator("password")
    @classmethod
    def _pw(cls, v: str) -> str:
        if not valid_password(v):
            raise ValueError("bad overlay password")
        return v


class OverlaySipExtension(Strict):
    extension: str = Field(pattern=SIP_EXTENSION_RE)
    password: str = ""

    @field_validator("password")
    @classmethod
    def _pw(cls, v: str) -> str:
        if not valid_password(v):
            raise ValueError("bad overlay SIP password")
        return v


class OverlayPolicy(Strict):
    after_n_min: int = Field(ge=1, le=20)
    after_n_max: int = Field(ge=1, le=20)

    @model_validator(mode="after")
    def _bounds(self) -> "OverlayPolicy":
        if self.after_n_min > self.after_n_max:
            raise ValueError("after_n_min must be <= after_n_max")
        return self


class Overlay(Strict):
    """Tuner-owned fenced fields layered on top of the active scenario. No free text."""

    hostname: Optional[str] = Field(default=None, pattern=HOSTNAME_RE)
    lures: list[str] = Field(default_factory=list, max_length=25)
    accounts: dict[str, list[OverlayAccount]] = Field(default_factory=dict)
    sip_extensions: list[OverlaySipExtension] = Field(default_factory=list, max_length=20)
    policies: dict[str, OverlayPolicy] = Field(default_factory=dict)

    @field_validator("lures")
    @classmethod
    def _lures(cls, v: list[str]) -> list[str]:
        for p in v:
            if not re.fullmatch(LURE_PATH_RE, p):
                raise ValueError(f"bad lure path: {p!r}")
        return v

    @field_validator("accounts")
    @classmethod
    def _accounts(cls, v: dict) -> dict:
        for svc, accts in v.items():
            if svc not in OVERLAY_SERVICES:
                raise ValueError(f"overlay accounts not allowed for {svc!r}")
            if len(accts) > 20:
                raise ValueError("max 20 overlay accounts per service")
        return v

    @field_validator("policies")
    @classmethod
    def _policies(cls, v: dict) -> dict:
        for svc in v:
            if svc not in OVERLAY_SERVICES + ("sip",):
                raise ValueError(f"overlay policy not allowed for {svc!r}")
        return v


# ---- credential fields --------------------------------------------------------------------

def _models_in(annotation) -> list[type[BaseModel]]:
    from typing import get_args

    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return [annotation]
    out: list[type[BaseModel]] = []
    for arg in get_args(annotation):
        out += _models_in(arg)
    return out


def iter_credentials(raw, model: type[BaseModel] = None, path: str = ""):
    """Yield (path, value) for every credential in a parsed, unexpanded scenario document:
    fields marked ``credential`` in the schema and seed-row cells of ``secret`` columns."""
    model = model or Scenario
    if not isinstance(raw, dict):
        return
    for name, info in model.model_fields.items():
        if name not in raw:
            continue
        value, sub = raw[name], f"{path}.{name}" if path else name
        extra = info.json_schema_extra if isinstance(info.json_schema_extra, dict) else {}
        if extra.get("credential"):
            yield sub, value
            continue
        if model is Table and name == "seed_rows":
            secret = [i for i, c in enumerate(raw.get("columns") or [])
                      if isinstance(c, dict) and c.get("secret")]
            for r, row in enumerate(value if isinstance(value, list) else []):
                for i in secret:
                    if isinstance(row, list) and i < len(row):
                        yield f"{sub}[{r}][{i}]", row[i]
            continue
        for child in _models_in(info.annotation):
            items = value if isinstance(value, list) else [value]
            for i, item in enumerate(items):
                yield from iter_credentials(item, child,
                                            f"{sub}[{i}]" if isinstance(value, list) else sub)
