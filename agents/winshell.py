"""Deterministic cmd.exe (or PowerShell) answers for a host on a Windows OS profile.

The counterpart of ``agents.shell`` for a scenario whose ``[identity] os`` names a Windows
profile (``scenarios.osprofile``). It answers the lines whose output is fixed by the host
profile (``ver``, ``hostname``, ``whoami``, ``systeminfo``, ``ipconfig``, ``set``, ``dir``
and ``type`` inside the directories it knows, ``cd``, ``echo``) and gives cmd.exe's own error
for a Unix-only program; every other line returns None and goes to the model. Nothing is
executed: answers are text built from the scenario and the sensor seed.

The interface follows ``agents.shell`` so ``agents.hooks`` and the Telnet trap can take
either: ``host_for``, ``answer``, ``reply``, ``persona_facts``, ``not_found``, ``prompt``
and ``opener``. Output uses ``\\n`` line endings; callers convert for the terminal.
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import random
import re
from dataclasses import dataclass, field
from typing import Optional

from agents import shell
from agents.shell import FIXED, SESSION, Answer, Session

MAX_LINE = 4096
NOT_RECOGNIZED = ("'{word}' is not recognized as an internal or external command,\n"
                  "operable program or batch file.\n")
PS_NOT_RECOGNIZED = (
    "{word} : The term '{word}' is not recognized as the name of a cmdlet, function, script "
    "file, or operable program. Check the spelling of the name, or if a path was included, "
    "verify that the path is correct and try again.\nAt line:1 char:1\n+ {word}\n+ {caret}\n"
    "    + CategoryInfo          : ObjectNotFound: ({word}:String) [], "
    "CommandNotFoundException\n    + FullyQualifiedErrorId : CommandNotFoundException\n \n")
NO_PATH = "The system cannot find the path specified.\n"
NO_FILE = "The system cannot find the file specified.\n"
DENIED = "Access is denied.\n"
# Programs found only on Unix-like systems. cmd.exe answers each with its not-recognized
# error. curl, tar, ssh, scp, ping, netstat, hostname and whoami exist on Windows Server
# 2022 and are left out.
UNIX_ONLY = frozenset("""
ls cat uname id pwd grep egrep fgrep sudo su apt apt-get dpkg yum dnf rpm snap ps top htop
chmod chown chgrp wget ifconfig ip nproc free df du rm cp mv touch which head tail awk sed
busybox crontab systemctl service journalctl history export ln man nano vi vim less bash sh
zsh lsb_release lscpu lspci lsblk nvidia-smi w last lastlog useradd userdel passwd mount
umount kill killall pkill nc ncat uptime dmesg env printenv locate updatedb file stat
""".split())
# Of those, the names PowerShell has as aliases or programs of its own.
PS_ALIASES = frozenset("ls cat pwd ps rm cp mv man kill wget curl echo history mount".split())
_META = re.compile(r"[|&<>^%!()\"]")
_WIN_PATH = re.compile(r"^(?:[A-Za-z]:)?[\\/]?[A-Za-z0-9 ._()$\\/-]{0,240}$")
BASE_DIRS = ("PerfLogs", "Program Files", "Program Files (x86)", "ProgramData", "Users",
             "Windows", "inetpub")
PROFILE_DIRS = ("3D Objects", "Contacts", "Desktop", "Documents", "Downloads", "Favorites",
                "Links", "Music", "Pictures", "Saved Games", "Searches", "Videos")
WWWROOT_FILES = (("iisstart.htm", 703), ("iisstart.png", 99710))


@dataclass(frozen=True)
class WinHost:
    hostname: str = "web01"
    domain: str = "example.com"
    org: str = ""
    pretty_name: str = "Microsoft Windows Server 2022 Standard"
    ver: str = "Microsoft Windows [Version 10.0.20348.2849]"
    version: str = "10.0.20348"
    build: str = "20348.2849"
    timezone: str = "UTC"
    internal_ips: tuple = ("10.0.0.5",)
    users: tuple = ()                     # (name, profile folder)
    lures: tuple = ()                     # Windows paths of the bait files
    hardware: object = None
    seed: str = "winnie"
    admin_user: str = "Administrator"
    admin_home: str = "C:\\Users\\Administrator"
    kind: str = "cmd"                     # "cmd" or "powershell"
    files: dict = field(default_factory=dict, compare=False, hash=False)

    @property
    def kernel(self) -> str:
        """What the reply cache keys the host by (``agents.hooks._turn_key``)."""
        return self.ver

    @property
    def computer(self) -> str:
        return self.hostname.upper()[:15]

    def rng(self, *purpose: str) -> random.Random:
        digest = hashlib.sha256("|".join(("winhost", self.seed, self.hostname) + purpose)
                                .encode()).digest()
        return random.Random(int.from_bytes(digest[:8], "big"))  # noqa: S311 - seeded so decoy content is stable per sensor

    def home(self, user: str) -> str:
        user = _user(user)
        if user.lower() in (self.admin_user.lower(), "root"):
            return self.admin_home
        for name, folder in self.users:
            if name.lower() == user.lower():
                return folder
        return f"C:\\Users\\{user}"


def host_for(scenario, seed: Optional[str] = None) -> WinHost:
    """The Windows host a loaded scenario on a Windows profile describes."""
    prof = scenario.os_profile
    ident = scenario.scenario.identity
    users = tuple((u.name, prof.path(u.home)) for u in ident.users)
    return WinHost(
        hostname=scenario.hostname, domain=ident.domain, org=ident.org_name,
        pretty_name=ident.os_pretty_name, ver=ident.kernel, version=prof.version,
        build=prof.build, timezone=ident.timezone, internal_ips=tuple(ident.internal_ips),
        users=users, lures=tuple(scenario.lure_paths()), hardware=scenario.hardware,
        seed=seed or scenario.seed or "winnie", admin_user=prof.admin_user,
        admin_home=prof.admin_home, kind="powershell" if prof.ssh.shell == "powershell" else "cmd")


def is_windows(host) -> bool:
    return isinstance(host, WinHost)


# ---- prompt and opener -----------------------------------------------------------------------

def prompt(user: Optional[str], host: WinHost, cwd: Optional[str] = None) -> str:
    """OpenSSH for Windows starts cmd.exe with ``user@COMPUTER $P$G`` as its prompt;
    PowerShell shows ``PS <path>> ``."""
    user = _user(user)
    where = cwd or host.home(user)
    if host.kind == "powershell":
        return f"PS {where}> "
    return f"{user.lower()}@{host.computer} {where}>"


def opener(user: Optional[str], host: WinHost) -> str:
    """What an interactive session shows before its first prompt."""
    if host.kind == "powershell":
        return ("Windows PowerShell\nCopyright (C) Microsoft Corporation. All rights reserved."
                "\n\nInstall the latest PowerShell for new features and improvements! "
                "https://aka.ms/PSWindows\n\n")
    return f"{host.ver}\n(c) Microsoft Corporation. All rights reserved.\n\n"


_PROMPT = re.compile(r"^(?:PS |[^\s@<>|]{1,64}@[^\s<>|]{1,64} )?([A-Za-z]:\\[^<>|\"*?\r\n]{0,256})> ?$")


def prompt_directory(line: str) -> Optional[str]:
    """The working directory a cmd.exe or PowerShell prompt shows, or None."""
    m = _PROMPT.match(line.strip(" ")) if len(line) <= 300 else None
    if m is None:
        return None
    path = m.group(1).rstrip("\\") or m.group(1)
    return path if len(path) > 2 else path + "\\"


def is_prompt(line: str) -> bool:
    return prompt_directory(line) is not None


# ---- facts ---------------------------------------------------------------------------------------

def persona_facts(host: WinHost) -> str:
    return ("\n- No other user is signed in; query user lists only this session"
            "\n- tasklist shows the usual Windows Server services (svchost.exe, lsass.exe, "
            "services.exe, w3wp.exe for IIS, sshd.exe) and nothing else long-running")


def not_found(host: WinHost, interactive: bool, word: str) -> str:
    if host.kind == "powershell":
        return PS_NOT_RECOGNIZED.format(word=word, caret="~" * max(1, len(word))).splitlines()[0]
    return NOT_RECOGNIZED.format(word=word).replace("\n", " ").strip()


MAX_USER = 20       # a Windows account name is at most 20 characters


def _user(user: Optional[str]) -> str:
    """A login name as a prompt or a path may show it: letters, digits and ``._-`` only (no
    control characters or escapes), at most ``MAX_USER`` characters."""
    return "".join(c for c in (user or "Administrator") if c.isalnum() or c in "._-")[:MAX_USER] \
        or "Administrator"


safe_user = _user


def _join(base: str, rel: str) -> str:
    rel = rel.replace("/", "\\").strip()
    if re.match(r"^[A-Za-z]:\\", rel):
        path = rel
    elif re.match(r"^[A-Za-z]:$", rel):
        path = rel + "\\"
    elif rel.startswith("\\"):
        path = base[:2] + rel
    else:
        path = base.rstrip("\\") + "\\" + rel
    parts: list[str] = []
    drive, rest = path[:2].upper(), path[2:]
    for part in rest.split("\\"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return drive + "\\" + "\\".join(parts)


class _Tree:
    """The directories this module lists in full and the files in them."""

    def __init__(self, host: WinHost, user: str) -> None:
        self.dirs: dict[str, dict[str, Optional[int]]] = {}   # lower path -> {name: size}
        self.names: dict[str, str] = {}                      # lower path -> shown path
        r = host.rng("tree")
        self.add_dir("C:\\")
        for d in BASE_DIRS:
            self.add_dir(f"C:\\{d}")
        homes = [(host.admin_user, host.admin_home), *host.users]
        if user.lower() not in {n.lower() for n, _ in homes}:
            homes.append((user, host.home(user)))
        self.add_dir("C:\\Users\\Public")
        for _, folder in homes:
            self.add_dir(folder)
            for d in PROFILE_DIRS:
                self.add_dir(f"{folder}\\{d}")
        self.add_dir("C:\\inetpub\\wwwroot")
        self.add_dir("C:\\inetpub\\logs")
        for name, size in WWWROOT_FILES:
            self.add_file(f"C:\\inetpub\\wwwroot\\{name}", size)
        for lure in host.lures:
            self.add_file(lure, 400 + r.randrange(6000))
        # Only these are listed in full; any other directory goes to the model.
        self.complete = {k for k in self.dirs if not k.startswith(
            ("c:\\windows", "c:\\program files", "c:\\programdata", "c:\\perflogs"))}

    def add_dir(self, path: str) -> None:
        key = path.lower().rstrip("\\") or "c:"
        if key in self.dirs:
            return
        self.dirs[key] = {}
        self.names[key] = path.rstrip("\\") if len(path) > 3 else path[:2] + "\\"
        parent, _, name = path.rstrip("\\").rpartition("\\")
        if parent and name:
            self.add_dir(parent if len(parent) > 2 else parent + "\\")
            self.dirs[(parent.lower() if len(parent) > 2 else parent.lower())][name] = None

    def add_file(self, path: str, size: int) -> None:
        parent, _, name = path.rpartition("\\")
        if not name:
            return
        self.add_dir(parent if len(parent) > 2 else parent + "\\")
        self.dirs[parent.lower() if len(parent) > 2 else parent.lower()][name] = size

    def key(self, path: str) -> str:
        return path.lower().rstrip("\\") or path.lower()

    def is_dir(self, path: str) -> bool:
        return self.key(path) in self.dirs

    def file_size(self, path: str) -> Optional[int]:
        parent, _, name = path.rpartition("\\")
        entries = self.dirs.get(self.key(parent if len(parent) > 2 else parent + "\\"), {})
        for n, size in entries.items():
            if n.lower() == name.lower() and size is not None:
                return size
        return None

    def parent_complete(self, path: str) -> bool:
        parent = path.rpartition("\\")[0]
        return self.key(parent if len(parent) > 2 else parent + "\\") in self.complete


def _stamp(host: WinHost, *purpose: str) -> str:
    base = datetime.datetime(2026, 9, 1, 8, 0)
    when = base + datetime.timedelta(minutes=host.rng("mtime", *purpose).randrange(120_000))
    return when.strftime("%m/%d/%Y  %I:%M %p")


def _dir(host: WinHost, tree: _Tree, path: str) -> str:
    key = tree.key(path)
    shown = tree.names[key]
    entries = tree.dirs[key]
    lines = [" Volume in drive C has no label.",
             f" Volume Serial Number is {_serial(host)}", "", f" Directory of {shown}", ""]
    files = dirs = total = 0
    if len(shown) > 3:
        for dot in (".", ".."):
            lines.append(f"{_stamp(host, shown, dot)}    <DIR>          {dot}")
            dirs += 1
    for name in sorted(entries, key=str.lower):
        size = entries[name]
        if size is None:
            lines.append(f"{_stamp(host, shown, name)}    <DIR>          {name}")
            dirs += 1
        else:
            lines.append(f"{_stamp(host, shown, name)}  {size:>16,} {name}")
            files += 1
            total += size
    disk = (host.hardware.disk_gb if host.hardware is not None else 60) * 1024 ** 3
    free = int(disk * (0.42 + host.rng("free").random() * 0.3))
    lines.append(f"{files:>16} File(s) {total:>14,} bytes")
    lines.append(f"{dirs:>16} Dir(s) {free:>15,} bytes free")
    return "\n".join(lines) + "\n"


def _serial(host: WinHost) -> str:
    v = host.rng("serial").getrandbits(32)
    return f"{v >> 16:04X}-{v & 0xFFFF:04X}"


def _systeminfo(host: WinHost) -> str:
    hw = host.hardware
    r = host.rng("systeminfo")
    mem = hw.memory_mb if hw is not None else 4096
    install = datetime.datetime(2025, 3, 1) + datetime.timedelta(minutes=r.randrange(400_000))
    boot = datetime.datetime(2026, 11, 20) + datetime.timedelta(minutes=r.randrange(20_000))
    cpu = hw.cpu_model if hw is not None else "Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz"
    rows = [
        ("Host Name", host.computer), ("OS Name", host.pretty_name),
        ("OS Version", f"{host.version} N/A Build {host.version.rsplit('.', 1)[-1]}"),
        ("OS Manufacturer", "Microsoft Corporation"),
        ("OS Configuration", "Member Server"), ("OS Build Type", "Multiprocessor Free"),
        ("Registered Owner", "Windows User"), ("Registered Organization", host.org[:60]),
        ("Product ID", f"00454-{r.randrange(10000, 99999)}-{r.randrange(10000, 99999)}-AA"
                       f"{r.randrange(100, 999)}"),
        ("Original Install Date", _long_time(install)),
        ("System Boot Time", _long_time(boot)),
        ("System Manufacturer", "Amazon EC2"), ("System Model", "m5.large"),
        ("System Type", "x64-based PC"),
        ("Processor(s)", f"{1} Processor(s) Installed."),
        ("", f"[01]: Intel64 Family 6 Model 85 Stepping 7 GenuineIntel ~2500 Mhz"
             if "Intel" in cpu else "[01]: AMD64 Family 25 Model 1 Stepping 1 AuthenticAMD "
                                    "~2650 Mhz"),
        ("BIOS Version", "Amazon EC2 1.0, 10/16/2017"),
        ("Windows Directory", "C:\\Windows"), ("System Directory", "C:\\Windows\\system32"),
        ("Boot Device", "\\Device\\HarddiskVolume1"),
        ("System Locale", "en-us;English (United States)"),
        ("Input Locale", "en-us;English (United States)"),
        ("Time Zone", _tz_line(host.timezone)),
        ("Total Physical Memory", f"{mem:,} MB"),
        ("Available Physical Memory", f"{int(mem * 0.46):,} MB"),
        ("Virtual Memory: Max Size", f"{mem + 1280:,} MB"),
        ("Virtual Memory: Available", f"{int(mem * 0.55):,} MB"),
        ("Virtual Memory: In Use", f"{int(mem * 0.45) + 1280 - int(mem * 0.1):,} MB"),
        ("Page File Location(s)", "C:\\pagefile.sys"),
        ("Domain", host.domain), ("Logon Server", f"\\\\{host.computer}"),
        ("Hotfix(s)", "3 Hotfix(s) Installed."), ("", "[01]: KB5044020"),
        ("", "[02]: KB5012170"), ("", "[03]: KB5046540"),
        ("Network Card(s)", "1 NIC(s) Installed."),
        ("", "[01]: Amazon Elastic Network Adapter"),
        ("", "      Connection Name: Ethernet"), ("", "      DHCP Enabled:    Yes"),
        ("", "      IP address(es)"), ("", f"      [01]: {host.internal_ips[0]}"),
        ("Hyper-V Requirements", "A hypervisor has been detected. Features required for "
                                 "Hyper-V will not be displayed."),
    ]
    out = [""]
    for label, value in rows:
        out.append(f"{(label + ':') if label else '':<27}{value}")
    return "\n".join(out) + "\n"


def _long_time(when: datetime.datetime) -> str:
    hour = when.hour % 12 or 12
    return (f"{when.month}/{when.day}/{when.year}, {hour}:{when.minute:02d}:{when.second:02d} "
            f"{'AM' if when.hour < 12 else 'PM'}")


def _tz_line(tz: str) -> str:
    names = {"UTC": "(UTC) Coordinated Universal Time",
             "America/New_York": "(UTC-05:00) Eastern Time (US & Canada)",
             "America/Chicago": "(UTC-06:00) Central Time (US & Canada)",
             "America/Denver": "(UTC-07:00) Mountain Time (US & Canada)",
             "America/Los_Angeles": "(UTC-08:00) Pacific Time (US & Canada)",
             "Europe/London": "(UTC+00:00) Dublin, Edinburgh, Lisbon, London"}
    return names.get(tz, "(UTC) Coordinated Universal Time")


def _ipconfig(host: WinHost) -> str:
    ip = host.internal_ips[0]
    net = ipaddress.ip_network(f"{ip}/24", strict=False)
    gateway = str(next(net.hosts()))
    r = host.rng("ipv6")
    ll = ":".join(f"{r.getrandbits(16):x}" for _ in range(4))
    return ("\nWindows IP Configuration\n\n\nEthernet adapter Ethernet:\n\n"
            f"   Connection-specific DNS Suffix  . : {host.domain}\n"
            f"   Link-local IPv6 Address . . . . . : fe80::{ll}%6\n"
            f"   IPv4 Address. . . . . . . . . . . : {ip}\n"
            "   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n"
            f"   Default Gateway . . . . . . . . . : {gateway}\n")


def _set(host: WinHost, user: str) -> str:
    home = host.home(user)
    return "\n".join([
        "ALLUSERSPROFILE=C:\\ProgramData", f"APPDATA={home}\\AppData\\Roaming",
        "CommonProgramFiles=C:\\Program Files\\Common Files",
        f"COMPUTERNAME={host.computer}", "ComSpec=C:\\Windows\\system32\\cmd.exe",
        "DriverData=C:\\Windows\\System32\\Drivers\\DriverData", "HOMEDRIVE=C:",
        f"HOMEPATH={home[2:]}", f"LOCALAPPDATA={home}\\AppData\\Local",
        f"LOGONSERVER=\\\\{host.computer}",
        f"NUMBER_OF_PROCESSORS={host.hardware.cpus if host.hardware is not None else 2}",
        "OS=Windows_NT",
        "Path=C:\\Windows\\system32;C:\\Windows;C:\\Windows\\System32\\Wbem;"
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\;C:\\Windows\\System32\\OpenSSH\\;"
        f"{home}\\AppData\\Local\\Microsoft\\WindowsApps",
        "PATHEXT=.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC",
        "PROCESSOR_ARCHITECTURE=AMD64", "ProgramData=C:\\ProgramData",
        "ProgramFiles=C:\\Program Files", "ProgramFiles(x86)=C:\\Program Files (x86)",
        "PROMPT=$P$G", "PUBLIC=C:\\Users\\Public", "SystemDrive=C:", "SystemRoot=C:\\Windows",
        f"TEMP={home}\\AppData\\Local\\Temp", f"TMP={home}\\AppData\\Local\\Temp",
        f"USERDOMAIN={host.computer}", f"USERNAME={user}", f"USERPROFILE={home}",
        "windir=C:\\Windows"]) + "\n"


# ---- the answer -----------------------------------------------------------------------------------

def _words(line: str) -> list[str]:
    return line.split()


MAX_OUTPUT = 8191          # cmd.exe's own line limit; no local answer is longer
_VAR = re.compile(r"%([A-Za-z0-9_()#$.-]{1,64})%")
_CHAIN = re.compile(r"[&<>^]")
BUILTINS = frozenset("echo set cd chdir dir type more cls ver whoami ipconfig hostname "
                     "systeminfo find findstr".split())


def _env(host: WinHost, user: str) -> dict[str, tuple[str, str]]:
    """The shell's own environment (the ``set`` listing), by lower-case name: (name, value).
    Never the sensor's real environment."""
    out = {}
    for row in _set(host, user).splitlines():
        name, _, value = row.partition("=")
        out[name.lower()] = (name, value)
    return out


def _expand(line: str, env: dict[str, tuple[str, str]]) -> str:
    """``%NAME%`` replaced as cmd.exe does from ``env``; an unknown name stays literal."""
    def one(m: re.Match) -> str:
        found = env.get(m.group(1).lower())
        return found[1] if found is not None else m.group(0)
    return _VAR.sub(one, line)[:MAX_OUTPUT]


HELP = {
    "ver": "Displays the Windows version.\n\nVER\n",
    "echo": ("Displays messages, or turns command-echoing on or off.\n\n  ECHO [ON | OFF]\n"
             "  ECHO [message]\n\nType ECHO without parameters to display the current echo "
             "setting.\n"),
    "set": ("Displays, sets, or removes cmd.exe environment variables.\n\nSET [variable=["
            "string]]\n\n  variable  Specifies the environment-variable name.\n  string    "
            "Specifies a series of characters to assign to the variable.\n\nType SET without "
            "parameters to display the current environment variables.\n"),
    "cd": ("Displays the name of or changes the current directory.\n\nCHDIR [/D] [drive:]"
           "[path]\nCHDIR [..]\nCD [/D] [drive:][path]\nCD [..]\n\n  ..   Specifies that you "
           "want to change to the parent directory.\n"),
    "dir": ("Displays a list of files and subdirectories in a directory.\n\nDIR [drive:][path]"
            "[filename] [/A[[:]attributes]] [/B] [/C] [/D] [/L] [/N]\n  [/O[[:]sortorder]] [/P] "
            "[/Q] [/R] [/S] [/T[[:]timefield]] [/W] [/X] [/4]\n"),
    "type": "Displays the contents of a text file or files.\n\nTYPE [drive:][path]filename\n",
    "more": ("Displays output one screen at a time.\n\nMORE [/E [/C] [/P] [/S] [/Tn] [+n]] < "
             "[drive:][path]filename\ncommand-name | MORE [/E [/C] [/P] [/S] [/Tn] [+n]]\n"),
    "cls": "Clears the screen.\n\nCLS\n",
    "hostname": "Prints the name of the current host.\n\nhostname\n",
    "whoami": ("\nWHOAMI [/UPN | /FQDN | /LOGONID]\n\nWHOAMI { [/USER] [/GROUPS] [/CLAIMS] "
               "[/PRIV] } [/FO format] [/NH]\n\nWHOAMI /ALL [/FO format] [/NH]\n\nDescription:\n"
               "    This utility can be used to get user name and group information\n    along "
               "with the respective security identifiers (SID), claims,\n    privileges, logon "
               "identifier (logon ID) for the current user\n    on the local system.\n"),
    "ipconfig": ("\nUSAGE:\n    ipconfig [/allcompartments] [/? | /all |\n"
                 "                                 /renew [adapter] | /release [adapter] |\n"
                 "                                 /flushdns | /displaydns | /registerdns ]\n"),
    "systeminfo": ("\nSYSTEMINFO [/S system [/U username [/P [password]]]] [/FO format] [/NH]"
                   "\n\nDescription:\n    This tool displays operating system configuration "
                   "information for\n    a local or remote machine, including service pack "
                   "levels.\n"),
    "find": ("Searches for a text string in a file or files.\n\nFIND [/V] [/C] [/N] [/I] "
             "[/OFF[LINE]] \"string\" [[drive:][path]filename[ ...]]\n"),
    "findstr": ("Searches for strings in files.\n\nFINDSTR [/B] [/E] [/L] [/R] [/S] [/I] [/X] "
                "[/V] [/N] [/M] [/O] [/P] [/F:file]\n        [/C:string] [/G:file] [/D:dir list] "
                "[/A:color attributes] [/OFF[LINE]]\n        strings [[drive:][path]filename[ ...]]"
                "\n"),
}
HELP["chdir"] = HELP["cd"]

_GROUPS = (
    ("Everyone", "Well-known group", "S-1-1-0"),
    ("BUILTIN\\Administrators", "Alias", "S-1-5-32-544"),
    ("BUILTIN\\Users", "Alias", "S-1-5-32-545"),
    ("NT AUTHORITY\\NETWORK", "Well-known group", "S-1-5-2"),
    ("NT AUTHORITY\\Authenticated Users", "Well-known group", "S-1-5-11"),
    ("NT AUTHORITY\\This Organization", "Well-known group", "S-1-5-15"),
    ("NT AUTHORITY\\Local account", "Well-known group", "S-1-5-113"),
    ("LOCAL", "Well-known group", "S-1-2-0"),
    ("NT AUTHORITY\\NTLM Authentication", "Well-known group", "S-1-5-64-10"),
)
_ADMIN_PRIVS = (
    ("SeIncreaseQuotaPrivilege", "Adjust memory quotas for a process", "Disabled"),
    ("SeSecurityPrivilege", "Manage auditing and security log", "Disabled"),
    ("SeTakeOwnershipPrivilege", "Take ownership of files or other objects", "Disabled"),
    ("SeBackupPrivilege", "Back up files and directories", "Disabled"),
    ("SeRestorePrivilege", "Restore files and directories", "Disabled"),
    ("SeShutdownPrivilege", "Shut down the system", "Disabled"),
    ("SeDebugPrivilege", "Debug programs", "Disabled"),
    ("SeChangeNotifyPrivilege", "Bypass traverse checking", "Enabled"),
    ("SeImpersonatePrivilege", "Impersonate a client after authentication", "Enabled"),
    ("SeCreateGlobalPrivilege", "Create global objects", "Enabled"),
)
_USER_PRIVS = (
    ("SeChangeNotifyPrivilege", "Bypass traverse checking", "Enabled"),
    ("SeIncreaseWorkingSetPrivilege", "Increase a process working set", "Disabled"),
)


def _is_admin(user: str) -> bool:
    return user.lower() in ("administrator", "admin")


def _sid(host: WinHost, user: str) -> str:
    r = host.rng("sid")
    machine = "-".join(str(r.randrange(10 ** 9, 4 * 10 ** 9)) for _ in range(3))
    rid = 500 if _is_admin(user) else 1000 + int(hashlib.sha256(user.lower().encode())
                                                 .hexdigest()[:4], 16) % 100
    return f"S-1-5-21-{machine}-{rid}"


def _whoami(host: WinHost, user: str, part: str) -> str:
    name = f"{host.computer.lower()}\\{user.lower()}"
    admin = _is_admin(user)
    sections = []
    if part in ("/all", "/user"):
        sid = _sid(host, user)
        width = max(len(name), 26)
        sections.append("\nUSER INFORMATION\n----------------\n\n"
                        f"{'User Name':<{width}} SID\n{'=' * width} {'=' * len(sid)}\n"
                        f"{name:<{width}} {sid}\n")
    if part in ("/all", "/groups"):
        rows = [g for g in _GROUPS if admin or "Administrators" not in g[0]]
        label = ("Mandatory Label\\High Mandatory Level", "Label", "S-1-16-12288") if admin \
            else ("Mandatory Label\\Medium Mandatory Level", "Label", "S-1-16-8192")
        lines = ["\nGROUP INFORMATION\n-----------------\n",
                 f"{'Group Name':<36} {'Type':<16} {'SID':<12} Attributes",
                 f"{'=' * 36} {'=' * 16} {'=' * 12} {'=' * 50}"]
        for g, kind, sid in rows:
            attrs = "Mandatory group, Enabled by default, Enabled group"
            if g.endswith("Administrators"):
                attrs += ", Group owner"
            lines.append(f"{g:<36} {kind:<16} {sid:<12} {attrs}")
        lines.append(f"{label[0]:<36} {label[1]:<16} {label[2]:<12}")
        sections.append("\n".join(lines) + "\n")
    if part in ("/all", "/priv"):
        lines = ["\nPRIVILEGES INFORMATION\n----------------------\n",
                 f"{'Privilege Name':<29} {'Description':<41} State",
                 f"{'=' * 29} {'=' * 41} {'=' * 8}"]
        for priv, desc, state in (_ADMIN_PRIVS if admin else _USER_PRIVS):
            lines.append(f"{priv:<29} {desc:<41} {state}")
        sections.append("\n".join(lines) + "\n")
    return "".join(sections)


def _ipconfig_all(host: WinHost) -> str:
    ip = host.internal_ips[0]
    net = ipaddress.ip_network(f"{ip}/24", strict=False)
    gateway = str(next(net.hosts()))
    dns = str(net.network_address + 2)
    r = host.rng("ipv6")
    ll = ":".join(f"{r.getrandbits(16):x}" for _ in range(4))
    m = host.rng("mac")
    mac = "-".join(f"{b:02X}" for b in [0x0A] + [m.getrandbits(8) for _ in range(5)])
    lease = datetime.datetime(2026, 12, 1, 3, 12, 44)
    def when(t: datetime.datetime) -> str:
        hour = t.hour % 12 or 12
        return (f"{t.strftime('%A, %B')} {t.day}, {t.year} {hour}:{t.minute:02d}:"
                f"{t.second:02d} {'AM' if t.hour < 12 else 'PM'}")
    return ("\nWindows IP Configuration\n\n"
            f"   Host Name . . . . . . . . . . . . : {host.computer}\n"
            "   Primary Dns Suffix  . . . . . . . : \n"
            "   Node Type . . . . . . . . . . . . : Hybrid\n"
            "   IP Routing Enabled. . . . . . . . : No\n"
            "   WINS Proxy Enabled. . . . . . . . : No\n"
            f"   DNS Suffix Search List. . . . . . : {host.domain}\n\n"
            "Ethernet adapter Ethernet:\n\n"
            f"   Connection-specific DNS Suffix  . : {host.domain}\n"
            "   Description . . . . . . . . . . . : Amazon Elastic Network Adapter\n"
            f"   Physical Address. . . . . . . . . : {mac}\n"
            "   DHCP Enabled. . . . . . . . . . . : Yes\n"
            "   Autoconfiguration Enabled . . . . : Yes\n"
            f"   Link-local IPv6 Address . . . . . : fe80::{ll}%6(Preferred)\n"
            f"   IPv4 Address. . . . . . . . . . . : {ip}(Preferred)\n"
            "   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n"
            f"   Lease Obtained. . . . . . . . . . : {when(lease)}\n"
            f"   Lease Expires . . . . . . . . . . : {when(lease + datetime.timedelta(days=365))}\n"
            f"   Default Gateway . . . . . . . . . : {gateway}\n"
            f"   DHCP Server . . . . . . . . . . . : {gateway}\n"
            f"   DNS Servers . . . . . . . . . . . : {dns}\n"
            "   NetBIOS over Tcpip. . . . . . . . : Enabled\n")


_FILTER_TOKEN = re.compile(r'/[A-Za-z]+:"[^"]*"|/[A-Za-z]+:[^\s"]+|/[A-Za-z]+|"[^"]*"|[^\s"]+')


def _filter(command: str) -> Optional[tuple[list[str], bool, bool]]:
    """``find``/``findstr`` after a pipe: (strings, ignore case, invert), or None when the
    form is not one this shell answers. ``find`` takes one quoted string; ``findstr`` takes
    space-separated words or ``/C:`` strings. Switches: ``/I``, ``/V``, ``/C:``."""
    text = command.strip()
    if text.count('"') % 2:
        return None
    tokens = _FILTER_TOKEN.findall(text)
    if not tokens or _FILTER_TOKEN.sub("", text).strip():
        return None
    tool, args = tokens[0].lower(), tokens[1:]
    if tool not in ("find", "findstr"):
        return None
    ignore = invert = False
    literal: list[str] = []
    words: list[str] = []
    for tok in args:
        if tok.startswith("/"):
            flag, _, value = tok[1:].partition(":")
            flag = flag.upper()
            if flag == "I" and not value:
                ignore = True
            elif flag == "V" and not value:
                invert = True
            elif flag == "C" and value and tool == "findstr":
                literal.append(value.strip('"'))
            else:
                return None
        else:
            words.append(tok)
    if tool == "find":
        if len(words) != 1 or not words[0].startswith('"'):
            return None
        return [words[0][1:-1]], ignore, invert
    if literal and not words:
        return literal, ignore, invert
    found = [w for tok in words for w in tok.strip('"').split()]
    return (found, ignore, invert) if found and not literal else None


def _piped(host: WinHost, line: str, **kw) -> Optional[Answer]:
    """``command | find "x"`` or ``command | findstr x``: the local answer to ``command``
    with only the lines that match."""
    left, _, right = line.partition("|")
    want = _filter(right)
    if want is None or not left.strip():
        return None
    first = answer(host, left.strip(), **kw)
    if first is None:
        return None
    strings, ignore, invert = want
    norm = (lambda t: t.lower()) if ignore else (lambda t: t)
    keys = [norm(x) for x in strings]
    kept = [row for row in first.output.splitlines()
            if any(k in norm(row) for k in keys) != invert]
    return Answer(("\n".join(kept) + "\n" if kept else "") + "\n", 0 if kept else 1,
                  first.scope)


def answer(host: WinHost, line: str, *, user: str = "Administrator", interactive: bool = True,
           cwd: Optional[str] = None, now: Optional[float] = None,
           src_ip: Optional[str] = None, session: Optional[Session] = None) -> Optional[Answer]:
    """The deterministic answer to one input line, or None when it needs the model.
    ``session.cwd`` (a Windows path) is the directory earlier lines moved to."""
    line = line.strip()
    if not line or len(line) > MAX_LINE or not line.isprintable():
        return None
    user = _user(user)
    if host.kind != "powershell":
        if "%" in line:
            line = _expand(line, _env(host, user))
        if line.count("|") == 1 and not _CHAIN.search(line):
            got = _piped(host, line, user=user, interactive=interactive, cwd=cwd,
                         session=session)
            return _bounded(got)
    words = _words(line)
    word = words[0].lower()
    if word.endswith(".exe"):
        word = word[:-4]
    rest = line[len(words[0]):].strip()
    here = (session.cwd if session is not None and session.cwd else None) or cwd \
        or host.home(user)
    ps = host.kind == "powershell"
    if word in UNIX_ONLY and not (ps and word in PS_ALIASES):
        shown = shell.clean_word(words[0])
        text = PS_NOT_RECOGNIZED.format(word=shown, caret="~" * max(1, len(shown))) if ps \
            else NOT_RECOGNIZED.format(word=shown) + "\n"
        return Answer(text, 1, FIXED)
    if not ps and word in BUILTINS:
        got = _builtin(host, word, rest, user)
        if got is not None:
            return _bounded(got)
    if _META.search(line):
        return None
    tail = "" if ps else "\n"
    if word == "hostname" and not rest:
        return Answer(f"{host.computer}\n{tail}", 0, FIXED)
    if word == "whoami" and not rest:
        return Answer(f"{host.computer.lower()}\\{user.lower()}\n{tail}", 0, FIXED)
    if word == "systeminfo" and not rest:
        return Answer(_systeminfo(host) + tail, 0, FIXED)
    if word == "ipconfig" and not rest:
        return Answer(_ipconfig(host) + tail, 0, FIXED)
    if ps:
        return None
    if word == "ver" and not rest:
        return Answer(f"\n{host.ver}\n\n", 0, FIXED)
    if word == "set" and not rest:
        return Answer(_set(host, user) + "\n", 0, FIXED)
    if word == "cls" and not rest:
        return Answer("", 0, FIXED)
    if word == "echo" and not rest:
        return Answer("ECHO is on.\n\n", 0, FIXED)
    tree = _Tree(host, user)
    if word in ("cd", "chdir"):
        if not rest:
            return Answer(f"{here}\n\n", 0, SESSION)
        target = rest[3:].strip() if rest.lower().startswith("/d ") else rest
        if not _WIN_PATH.match(target):
            return None
        path = _join(here, target)
        if tree.is_dir(path):
            if session is not None:
                session.cwd = tree.names[tree.key(path)]
                session.version += 1
            return Answer("\n" if interactive else "", 0, SESSION)
        if tree.parent_complete(path):
            return Answer(NO_PATH + "\n", 1, SESSION)
        return None
    if word == "dir":
        flags = [w for w in words[1:] if w.startswith("/")]
        args = [w for w in words[1:] if not w.startswith("/")]
        if flags or len(args) > 1:
            return None
        path = _join(here, args[0]) if args else here
        if not _WIN_PATH.match(args[0] if args else here):
            return None
        if tree.key(path) in tree.complete:
            return Answer(_dir(host, tree, path) + "\n", 0, SESSION)
        if tree.is_dir(path):
            return None                  # a folder this shell lists but cannot open
        if tree.file_size(path) is None and tree.parent_complete(path):
            parent = path.rpartition("\\")[0]
            shown = tree.names.get(tree.key(parent if len(parent) > 2 else parent + "\\"), here)
            return Answer(" Volume in drive C has no label.\n"
                          f" Volume Serial Number is {_serial(host)}\n\n"
                          f" Directory of {shown}\n\nFile Not Found\n\n", 1, SESSION)
        return None
    if word in ("type", "more") and rest and _WIN_PATH.match(rest):
        path = _join(here, rest)
        if tree.is_dir(path):
            return Answer(DENIED + "\n", 1, SESSION)
        if tree.file_size(path) is None and tree.parent_complete(path):
            return Answer(NO_FILE + "\n", 1, SESSION)
        return None                      # a lure or an unknown file: the model's
    return None


def _bounded(ans: Optional[Answer]) -> Optional[Answer]:
    if ans is None or len(ans.output) <= MAX_OUTPUT:
        return ans
    return Answer(ans.output[:MAX_OUTPUT].rstrip("\n") + "\n\n", ans.status, ans.scope)


def _builtin(host: WinHost, word: str, rest: str, user: str) -> Optional[Answer]:
    """cmd.exe builtins and this shell's own commands in the forms that need no model:
    ``/?``, ``echo`` of literal text (quotes kept, as cmd.exe prints them), ``whoami``
    switches, ``ipconfig /all`` and ``set <prefix>``. None for any other form."""
    arg = rest.strip()
    if arg == "/?" and word in HELP:
        return Answer(HELP[word] + "\n", 0, FIXED)
    if word == "echo" and arg and not _CHAIN.search(arg):
        return Answer(f"{arg}\n\n", 0, FIXED)
    if word == "whoami" and arg:
        part = arg.lower()
        if part in ("/all", "/user", "/groups", "/priv"):
            return Answer(_whoami(host, user, part) + "\n", 0, FIXED)
        if " " not in arg and arg.startswith("/"):
            return Answer(f"ERROR: Invalid argument/option - '{arg[:40]}'.\n"
                          'Type "WHOAMI /?" for usage.\n\n', 1, FIXED)
        return None
    if word == "ipconfig" and arg.lower() == "/all":
        return Answer(_ipconfig_all(host) + "\n", 0, FIXED)
    if word == "set" and arg and "=" not in arg and " " not in arg and not _CHAIN.search(arg):
        rows = [r for r in _set(host, user).splitlines()
                if r.split("=", 1)[0].lower().startswith(arg.lower())]
        if not rows:
            return Answer(f"Environment variable {arg[:64]} not defined\n\n", 1, FIXED)
        return Answer("\n".join(rows) + "\n\n", 0, FIXED)
    return None


# Windows programs the fallback knows exist but cannot answer without the model.
KNOWN = frozenset("""
net netsh tasklist taskkill sc schtasks reg wmic powershell pwsh certutil bitsadmin icacls
netstat ping tracert nslookup curl tar ssh scp query qwinsta quser mkdir md rmdir rd del
erase copy xcopy robocopy move ren rename attrib findstr find where start cmd title color
date time vol label tree fsutil diskpart bcdedit wevtutil gpresult klist arp route
""".split())


def reply(host: WinHost, text: str, *, user: str = "Administrator", interactive: bool = True,
          cwd: Optional[str] = None, now: Optional[float] = None,
          src_ip: Optional[str] = None, session: Optional[Session] = None) -> str:
    """The canned reply when no model answers: the deterministic answer, else a short
    plausible one (``Access is denied.`` for a program that needs rights, cmd.exe's
    not-recognized error for anything it does not know)."""
    ans = answer(host, text, user=user, interactive=interactive, cwd=cwd, src_ip=src_ip,
                 session=session)
    if ans is not None:
        return ans.output
    word = shell.clean_word(text)
    low = word.lower().removesuffix(".exe")
    ps = host.kind == "powershell"
    if low in ("type", "more", "dir", "cd", "chdir"):
        return DENIED + ("" if ps else "\n")
    if not ps and low == "set" and "=" in text:
        return "\n"                       # setting a variable prints nothing
    if not ps and low in BUILTINS:
        return "The syntax of the command is incorrect.\n\n"
    if low in KNOWN or (ps and (low in PS_ALIASES or "-" in low)):
        return DENIED + ("" if ps else "\n")
    if ps:
        return PS_NOT_RECOGNIZED.format(word=word, caret="~" * max(1, len(word)))
    return NOT_RECOGNIZED.format(word=word) + "\n"
