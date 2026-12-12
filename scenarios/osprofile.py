"""Operating system profiles: what each trap and the SSH persona show about the platform.

A scenario names one in ``[identity] os``. The profile is data (``scenarios/os/<name>.toml``)
validated here with the same bounded patterns as the scenario schema; every trap takes its
platform defaults from it and a value the scenario sets itself still wins.

    list_profiles() -> list[str]
    load_profile(name) -> OsProfile          raises ProfileError for an unknown or bad file
    OsProfile.path(posix) -> str             a scenario path as this system writes it
    OsProfile.kernel_for(hostname) -> str    ``uname -a`` (Linux) or the ``ver`` line
    conflicts(scenario, profile) -> list[str]   values the scenario sets that disagree

A scenario without ``os`` has no profile, and every trap behaves as it did before profiles
existed (``tests/test_os_baseline.py``).
"""

from __future__ import annotations

import functools
import re
import tomllib
from pathlib import Path
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

OS_DIR = Path(__file__).resolve().parent / "os"
OS_NAME_RE = r"^[a-z][a-z0-9.-]{1,40}$"
PRINTABLE = r"^[\x20-\x7e]*$"
LINE = r"^[\x20-\x7e]{1,200}$"
WIN_PATH_RE = r"^[A-Z]:\\(?:[A-Za-z0-9 ._()$-]{1,64}\\){0,12}[A-Za-z0-9 ._()$-]{0,64}$"
POSIX_PATH_RE = r"^/(?:[A-Za-z0-9._-]{1,64}/){0,12}[A-Za-z0-9._-]{0,64}$"
TEXT_MAX = 6000
MAX_PROFILE_BYTES = 64 * 1024


class ProfileError(ValueError):
    """An unknown profile name or a profile file that fails validation."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SshPart(_Strict):
    # Sent after "SSH-2.0-"; ``shell`` picks the deterministic shell the persona falls back on.
    version: str = Field(pattern=r"^[A-Za-z0-9_.+-]{1,60}( [A-Za-z0-9_.+~-]{1,60})?$")
    shell: Literal["bash", "cmd", "powershell"] = "bash"
    # Replaces the ``[llm] system_prompt`` (which describes a Linux host) when set.
    system_prompt: str = Field(default="", max_length=TEXT_MAX)
    # Added to the persona text after the host facts.
    persona: str = Field(default="", max_length=TEXT_MAX)


class HttpPart(_Strict):
    server: str = Field(pattern=LINE)
    style: Literal["nginx", "apache", "iis"] = "nginx"
    powered_by: str = Field(default="", max_length=100, pattern=PRINTABLE)
    aspnet_version: str = Field(default="", max_length=40, pattern=PRINTABLE)
    default_documents: tuple[str, ...] = Field(default=(), max_length=12)
    # Linux lure files (``.env``, ``.git``) answer only on a profile that keeps them.
    linux_lures: bool = True

    @model_validator(mode="after")
    def _docs(self) -> "HttpPart":
        for doc in self.default_documents:
            if not re.fullmatch(r"^[A-Za-z0-9._-]{1,64}$", doc):
                raise ValueError(f"bad default document {doc!r}")
        return self


class FtpPart(_Strict):
    banner: str = Field(pattern=LINE)
    syst: str = Field(default="UNIX Type: L8", pattern=LINE)
    listing: Literal["unix", "dos"] = "unix"


class SmtpPart(_Strict):
    # ``{fqdn}`` is the host's name, ``{date}`` the time in RFC 5322 form.
    banner: str = Field(pattern=LINE)
    style: Literal["postfix", "exchange"] = "postfix"


class SqlPart(_Strict):
    version: str = Field(pattern=r"^[\x20-\x7e]{1,100}$")


class MysqlPart(SqlPart):
    compile_os: str = Field(default="Linux", pattern=r"^[A-Za-z0-9_]{1,20}$")
    comment: str = Field(default="", max_length=80, pattern=PRINTABLE)
    datadir: str = Field(default="/var/lib/mysql/", max_length=200, pattern=PRINTABLE)
    basedir: str = Field(default="/usr/", max_length=200, pattern=PRINTABLE)
    plugin_dir: str = Field(default="/usr/lib/mysql/plugin/", max_length=200, pattern=PRINTABLE)
    secure_file_priv: str = Field(default="/var/lib/mysql-files/", max_length=200,
                                  pattern=PRINTABLE)
    lower_case_table_names: int = Field(default=0, ge=0, le=2)


class PostgresPart(SqlPart):
    # ``{version}`` is the server version; empty keeps the Linux build line.
    full_version: str = Field(default="", max_length=200, pattern=PRINTABLE)
    data_directory: str = Field(default="", max_length=200, pattern=PRINTABLE)
    lc_collate: str = Field(default="C.UTF-8", max_length=60, pattern=PRINTABLE)


class MssqlPart(SqlPart):
    # ``{version}`` is the build number and ``{os}`` the system's pretty name.
    full_version: str = Field(max_length=400, pattern=r"^[\x20-\x7e\t\n]*$")
    edition: str = Field(default="Standard Edition (64-bit)", max_length=80, pattern=PRINTABLE)
    update_level: str = Field(default="CU22", max_length=20, pattern=PRINTABLE)


class RedisPart(_Strict):
    version: str = Field(pattern=r"^[0-9][0-9A-Za-z.+-]{0,30}$")
    os: str = Field(pattern=LINE)
    multiplexing_api: str = Field(default="epoll", pattern=r"^[A-Za-z_]{1,20}$")
    gcc_version: str = Field(default="11.4.0", pattern=r"^[0-9.]{1,20}$")
    executable: str = Field(default="/usr/bin/redis-server", max_length=200, pattern=PRINTABLE)
    config_file: str = Field(default="/etc/redis/redis.conf", max_length=200, pattern=PRINTABLE)
    dir: str = Field(default="/var/lib/redis", max_length=200, pattern=PRINTABLE)


class SipPart(_Strict):
    """The SIP trap's ``Server`` header and digest realm; empty keeps the trap's own."""
    server: str = Field(default="", max_length=100, pattern=r"^[\x20-\x7e]*$")
    realm: str = Field(default="", max_length=100, pattern=r"^[A-Za-z0-9._-]*$")


class OsProfile(_Strict):
    name: str = Field(pattern=OS_NAME_RE)
    family: Literal["linux", "windows"]
    pretty_name: str = Field(min_length=2, max_length=64,
                             pattern=r"^[A-Za-z0-9 .,:;()&'/_+#@=*!?%-]*$")
    # Linux: the ``uname -a`` line, ``{hostname}`` filled in. Windows: the ``ver`` line.
    kernel: str = Field(max_length=160, pattern=r"^[A-Za-z0-9 .#:+_()/~\[\]{}-]+$")
    version: str = Field(default="", max_length=40, pattern=r"^[0-9A-Za-z._-]*$")
    build: str = Field(default="", max_length=20, pattern=r"^[0-9.]*$")
    edition: str = Field(default="", max_length=60, pattern=PRINTABLE)
    home_root: str = Field(default="/home", max_length=60)
    admin_user: str = Field(default="root", pattern=r"^[A-Za-z_][A-Za-z0-9_-]{0,31}$")
    admin_home: str = Field(default="/root", max_length=80)
    system_root: str = Field(default="", max_length=60)
    ssh: SshPart
    telnet_banner: str = Field(default="", max_length=200, pattern=PRINTABLE)
    http: HttpPart
    ftp: FtpPart
    smtp: SmtpPart
    mysql: MysqlPart
    postgres: PostgresPart
    mssql: MssqlPart
    redis: RedisPart
    sip: SipPart = Field(default_factory=SipPart)
    # Strings that belong to the other family: no response may contain one, and a value the
    # scenario sets that contains one is reported by the check. Matched case-insensitively.
    deny: tuple[str, ...] = Field(default=(), max_length=64)

    @model_validator(mode="after")
    def _shape(self) -> "OsProfile":
        path_re = WIN_PATH_RE if self.family == "windows" else POSIX_PATH_RE
        for what in ("home_root", "admin_home") + (("system_root",) if self.system_root else ()):
            if not re.fullmatch(path_re, getattr(self, what)):
                raise ValueError(f"{what}: not a {self.family} path")
        for word in self.deny:
            if not re.fullmatch(r"^[\x20-\x7e]{2,40}$", word):
                raise ValueError(f"bad deny entry {word!r}")
        if self.family == "windows" and self.ssh.shell == "bash":
            raise ValueError("a windows profile uses the cmd or powershell shell")
        if self.family == "linux" and self.ssh.shell != "bash":
            raise ValueError("a linux profile uses the bash shell")
        # Empty values fall back to Linux strings, so these have no fallback on Windows.
        required = {"mssql.full_version": self.mssql.full_version}
        if self.family == "windows":
            required.update({"version": self.version, "build": self.build,
                             "postgres.full_version": self.postgres.full_version})
        for what, value in required.items():
            if not value.strip():
                raise ValueError(f"{what} must be set on a {self.family} profile")
        return self

    @property
    def windows(self) -> bool:
        return self.family == "windows"

    def kernel_for(self, hostname: str) -> str:
        return self.kernel.replace("{hostname}", hostname)

    def path(self, posix: str) -> str:
        """A scenario path (always written POSIX style) as this system shows it. On Windows
        ``/home/<name>`` is ``C:\\Users\\<name>``, ``/root`` the administrator's profile and
        any other ``/a/b`` is ``C:\\a\\b``."""
        if not self.windows:
            return posix
        parts = [p for p in posix.split("/") if p]
        if parts[:1] == ["home"] and len(parts) > 1:
            return "\\".join([self.home_root] + parts[1:])
        if parts[:1] == ["root"]:
            return "\\".join([self.admin_home] + parts[1:])
        return "C:\\" + "\\".join(parts)

    def home(self, user: str) -> str:
        if user == self.admin_user or user == "root":
            return self.admin_home
        sep = "\\" if self.windows else "/"
        return f"{self.home_root}{sep}{user}"

    def denied(self, text: str) -> Optional[str]:
        """The first deny entry ``text`` contains, or None."""
        low = text.lower()
        for word in self.deny:
            if word.lower() in low:
                return word
        return None


def list_profiles(os_dir: Optional[Path] = None) -> list[str]:
    return sorted(p.stem for p in Path(os_dir or OS_DIR).glob("*.toml"))


@functools.lru_cache(maxsize=16)
def _load(name: str, os_dir: str) -> OsProfile:
    if not re.fullmatch(OS_NAME_RE, name or ""):
        raise ProfileError(f"bad os profile name {name!r}")
    path = Path(os_dir) / f"{name}.toml"
    if not path.is_file():
        raise ProfileError(f"unknown os profile {name!r} (shipped: "
                           f"{', '.join(list_profiles(Path(os_dir)))})")
    raw = path.read_bytes()
    if len(raw) > MAX_PROFILE_BYTES:
        raise ProfileError(f"os profile {name!r} is larger than {MAX_PROFILE_BYTES} bytes")
    try:
        data = tomllib.loads(raw.decode("utf-8"))
        profile = OsProfile.model_validate(data)
    except (tomllib.TOMLDecodeError, UnicodeDecodeError, ValidationError) as exc:
        raise ProfileError(f"os profile {name!r} is not valid: {exc}") from None
    if profile.name != name:
        raise ProfileError(f"os profile file {name!r} names itself {profile.name!r}")
    return profile


def load_profile(name: str, os_dir: Optional[Path] = None) -> OsProfile:
    return _load(name, str(os_dir or OS_DIR))


# ---- the check: values a scenario sets that contradict its profile ------------------------

_LINUX_LURE_PREFIXES = ("/etc/", "/var/", "/usr/", "/proc/", "/opt/", "/srv/", "/bin/",
                        "/sbin/", "/lib/", "/tmp/", "/run/", "/dev/", "/sys/",  # noqa: S108 - compared as text, never opened
                        "/snap/")


def _explicit(model, field: str) -> bool:
    return model is not None and field in model.model_fields_set


def conflicts(scenario, profile: OsProfile) -> list[str]:
    """Values the scenario sets itself that disagree with ``profile``: a deny-listed string
    in an identity value, a banner, a version or a server header; on Windows a
    non-Windows kernel or a Linux system path as a lure or home."""
    out: list[str] = []
    ident = scenario.identity

    def check(where: str, value: Optional[str]) -> None:
        if not value:
            return
        word = profile.denied(value)
        if word is not None:
            out.append(f"{where} {value[:80]!r} contains {word!r}, which does not belong "
                       f"to os {profile.name!r}")

    for field in ("os_pretty_name", "kernel"):
        if _explicit(ident, field):
            check(f"identity.{field}", getattr(ident, field))
    if profile.windows:
        if _explicit(ident, "kernel") and "windows" not in ident.kernel.lower():
            out.append(f"identity.kernel {ident.kernel[:80]!r} is not a Windows version "
                       f"line, but os is {profile.name!r}")
        if _explicit(ident, "os_pretty_name") and "windows" not in ident.os_pretty_name.lower():
            out.append(f"identity.os_pretty_name {ident.os_pretty_name!r} is not Windows, "
                       f"but os is {profile.name!r}")
        for lure in ident.lures:
            if lure.startswith(_LINUX_LURE_PREFIXES):
                out.append(f"identity.lures {lure!r} is a Linux system path, but os is "
                           f"{profile.name!r}")
        for user in ident.users:
            if user.home.startswith(_LINUX_LURE_PREFIXES) or user.home == "/":
                out.append(f"identity.users {user.name}: home {user.home!r} is a Linux "
                           f"system path, but os is {profile.name!r}")
    else:
        if _explicit(ident, "kernel") and not ident.kernel.startswith("Linux "):
            out.append(f"identity.kernel {ident.kernel[:80]!r} is not a Linux uname line, "
                       f"but os is {profile.name!r}")
    services = scenario.services
    for name in type(services).model_fields:
        svc = getattr(services, name)
        if svc is None:
            continue
        for field in ("banner", "version", "server_header"):
            if _explicit(svc, field):
                check(f"services.{name}.{field}", getattr(svc, field))
    ssh_version = scenario.ssh.version or ""
    if ssh_version:
        check("ssh.version", ssh_version)
    if profile.windows and "OpenSSH_" in ssh_version and "for_Windows" not in ssh_version:
        out.append(f"ssh.version {ssh_version[:80]!r} is not OpenSSH for Windows, "
                   f"but os is {profile.name!r}")
    for site in scenario.sites:
        check(f"site {site.name}", getattr(site, "server_header", None))
    return out
