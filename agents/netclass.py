"""What kind of network a source address is on, decided offline from data files.

One class per global source address, from a short fixed set (``triage.NETCLASS_CLASSES``):
cloud provider, hosting / data centre, VPN or proxy, Tor exit, content network (CDN),
residential ISP, mobile carrier, business, education / research, government, research
scanner, or unknown. Each answer carries the named provider when known, how it was decided
(``basis``), which file and entry (``source``) and a confidence.

Nothing here makes a network call: no web lookup, no DNS, no third-party API. It reads:

1. **Range files** the operator puts on disk (``[netclass] ranges``, a directory or one
   file): a cloud's own published range list, the Tor exit list, or a plain list of
   networks with a class. Winnie never downloads them. Formats, each detected from the
   content:
   - AWS ``ip-ranges.json`` (``prefixes[].ip_prefix``, ``ipv6_prefixes[].ipv6_prefix``);
     a prefix listed for the ``CLOUDFRONT`` service is a content network, any other cloud.
   - Google Cloud ``cloud.json`` (``prefixes[].ipv4Prefix`` / ``ipv6Prefix``).
   - Microsoft Azure Service Tags (``values[]`` with ``name = "AzureCloud"``,
     ``properties.addressPrefixes``).
   - Oracle Cloud ``public_ip_ranges.json`` (``regions[].cidrs[].cidr``).
   - The Tor Project's exit list, either format: ``exit-addresses`` (``ExitAddress <ip>``
     lines) or the bulk exit list (one address per line, in a file named
     ``torbulkexitlist*``).
   - A plain list: one address or network per line, ``#`` comments. The class comes from a
     ``# class: <class>`` comment, or else from the file name's first word
     (``scanner-censys.txt``, ``tor.txt``); ``# provider:`` and ``# confidence:``
     comments are optional (default medium).
2. **A database type field**, when a MaxMind-format file the operator already has carries
   one (``[netclass] type_db``, and the ``[geoip]`` files' own records): MaxMind GeoIP2
   Anonymous IP (``is_tor_exit_node``, ``is_anonymous_vpn``, ``is_public_proxy``,
   ``is_residential_proxy``, ``is_hosting_provider``), GeoIP2 Enterprise
   (``traits.user_type``, ``traits.connection_type``), GeoIP2 Connection Type
   (``connection_type``), GeoIP2 ISP (``mobile_country_code``), DB-IP IP to ISP
   (``traits.user_type``, ``traits.connection_type``), and IPinfo's ``type`` and privacy
   fields (``is_tor``, ``is_vpn``, ``is_proxy``, ``is_relay``, ``is_hosting``).
3. **The AS number file** (``detections/networks/*.toml`` ``[[networks]]``): AS numbers
   of clouds, hosting companies, CDNs, research scanners, VPN operators and large access
   and mobile carriers, each with the public page that states who runs it. The AS number
   comes from the ``[geoip]`` network database.
4. **Words in the AS owner's name** (``[[names]]`` in the same files), whole words only,
   low confidence: ``hosting``, ``datacenter``, ``vps``, ``university``, ...

Precedence: the most specific source wins, in the order above. Within the range files the
longest prefix wins, and between equal prefixes the first file by name. A global address
none of them places is ``unknown`` (basis ``none``). A non-global address gets no class.

Files are bounded (size, entries, line length), validated, and a file that does not load is
left out whole and logged; the rest still work. A changed, added or removed file is picked
up without a restart (checked at most every ``recheck_seconds``). The classifier never
raises into a caller.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import json
import logging
import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from agents import REPO_ROOT
from agents.triage import (
    NETCLASS_CLASSES,
    NETCLASS_PROVIDER_MAX,
    NETCLASS_SOURCE_MAX,
    NetClass,
    clean_text,
)

log = logging.getLogger("agents.netclass")

SECTION = "netclass"
DEFAULT_DIR = REPO_ROOT / "detections" / "networks"
MAX_DATA_FILE_BYTES = 1 << 20          # an AS / names file
MAX_RANGE_FILE_BYTES = 32 << 20        # a published range list (Azure's is a few MB)
MAX_RANGE_FILES = 64
MAX_RANGES = 300_000                   # across all range files
MAX_ASNS = 5_000
MAX_NAMES = 200
MAX_LINE = 200
# A range wider than these would class too much of the internet at once; it is refused.
MIN_RANGE_PREFIX = {4: 8, 6: 16}
RECHECK_SECONDS = 60.0
DAY_PATTERN = r"^\d{4}-\d{2}-\d{2}$"
KEYWORD_PATTERN = r"^[a-z0-9]+( [a-z0-9]+){0,3}$"

Confidence = Literal["low", "medium", "high"]
Known = Literal["cloud", "hosting", "vpn", "tor", "cdn", "isp", "mobile", "business",
                "education", "government", "scanner"]
_WORD = re.compile(r"[a-z0-9]+")


class ConfigError(ValueError):
    """``[netclass]`` is malformed. Messages never include configured values."""


# ---- the shipped data files ------------------------------------------------------------------

class _Classed(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_by_name=True, validate_by_alias=True)


def _https_sources(v: list[str]) -> list[str]:
    for url in v:
        if not url.startswith("https://") or len(url) > 300 or any(
                c.isspace() or ord(c) < 32 for c in url):
            raise ValueError(f"source must be an https URL: {url[:60]!r}")
    return v


class AsnEntry(_Classed):
    """One AS number, the class of its network and who runs it, with the page that says so."""
    asn: int = Field(ge=1, le=2 ** 32 - 1)
    klass: Known = Field(alias="class")
    provider: str = Field(min_length=1, max_length=NETCLASS_PROVIDER_MAX,
                          pattern=r"^[A-Za-z0-9][A-Za-z0-9 ()&.,'/+-]*$")
    confidence: Confidence
    sources: list[str] = Field(min_length=1, max_length=5)
    checked: str = Field(pattern=DAY_PATTERN)
    notes: str = Field(default="", max_length=600)

    @field_validator("sources")
    @classmethod
    def _sources(cls, v: list[str]) -> list[str]:
        return _https_sources(v)


class NameEntry(_Classed):
    """A word (or a few) that, found whole in an AS owner's name, suggests a class."""
    keyword: str = Field(pattern=KEYWORD_PATTERN, max_length=40)
    klass: Known = Field(alias="class")
    confidence: Confidence = "low"


class NetworkFile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    networks: list[AsnEntry] = Field(default_factory=list, max_length=MAX_ASNS)
    names: list[NameEntry] = Field(default_factory=list, max_length=MAX_NAMES)


def load_data_file(path: Path) -> NetworkFile:
    if path.stat().st_size > MAX_DATA_FILE_BYTES:
        raise ValueError("file too large")
    with open(path, "rb") as f:
        return NetworkFile.model_validate(tomllib.load(f))


# ---- range files -----------------------------------------------------------------------------

@dataclass(frozen=True)
class _Hit:
    klass: str
    provider: str
    source: str
    confidence: str
    basis: str


class RangeIndex:
    """Networks to a hit, longest prefix first. A lookup costs one dictionary probe per
    distinct prefix length present (at most 33 for IPv4, 129 for IPv6)."""

    def __init__(self) -> None:
        self._by_len: dict[int, dict[int, dict[int, _Hit]]] = {4: {}, 6: {}}
        self._lens: dict[int, list[int]] = {4: [], 6: []}
        self.count = 0

    def add(self, net: ipaddress.IPv4Network | ipaddress.IPv6Network, hit: _Hit) -> bool:
        """Add ``net``; an equal network already present keeps its first hit."""
        table = self._by_len[net.version].setdefault(net.prefixlen, {})
        key = int(net.network_address)
        if key in table:
            return False
        table[key] = hit
        self.count += 1
        return True

    def freeze(self) -> None:
        for v in (4, 6):
            self._lens[v] = sorted(self._by_len[v], reverse=True)

    def find(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> Optional[tuple[int, _Hit]]:
        bits = 32 if ip.version == 4 else 128
        value = int(ip)
        tables = self._by_len[ip.version]
        for plen in self._lens[ip.version]:
            key = (value >> (bits - plen)) << (bits - plen) if plen else 0
            hit = tables[plen].get(key)
            if hit is not None:
                return plen, hit
        return None


def _network(text: object) -> Optional[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """A global network from a published list, or None for a malformed, too wide or
    non-global one."""
    if not isinstance(text, str) or not 2 <= len(text) <= 64:
        return None
    try:
        net = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return None
    if net.prefixlen < MIN_RANGE_PREFIX[net.version]:
        return None
    addr = net.network_address
    if net.version == 6 and addr.ipv4_mapped is not None:
        return None
    return net if _is_global(addr) else None


def _is_global(addr) -> bool:
    """Whether a range file's network is one a source can come from (a test seam)."""
    return addr.is_global


class RangeFileError(ValueError):
    """A range file that does not parse; the file is left out whole."""


def _items(value: object, what: str) -> list:
    if not isinstance(value, list):
        raise RangeFileError(f"{what} is not a list")
    return value


def _aws(doc: dict) -> Iterable[tuple[str, str, str]]:
    """(network, class, provider) rows of AWS ip-ranges.json."""
    services: dict[str, set] = {}
    for key, field in (("prefixes", "ip_prefix"), ("ipv6_prefixes", "ipv6_prefix")):
        for row in _items(doc.get(key, []), key):
            if isinstance(row, dict) and isinstance(row.get(field), str):
                services.setdefault(row[field], set()).add(str(row.get("service", ""))[:40])
    for net, names in services.items():
        if "CLOUDFRONT" in names:
            yield net, "cdn", "Amazon CloudFront"
        else:
            yield net, "cloud", "Amazon Web Services"


def _gcp(doc: dict) -> Iterable[tuple[str, str, str]]:
    for row in _items(doc.get("prefixes"), "prefixes"):
        if isinstance(row, dict):
            net = row.get("ipv4Prefix") or row.get("ipv6Prefix")
            if isinstance(net, str):
                yield net, "cloud", "Google Cloud"


def _azure(doc: dict) -> Iterable[tuple[str, str, str]]:
    rows = [v for v in _items(doc.get("values"), "values")
            if isinstance(v, dict) and v.get("name") == "AzureCloud"]
    if not rows:
        raise RangeFileError("no AzureCloud entry")
    for row in rows:
        props = row.get("properties")
        if not isinstance(props, dict):
            raise RangeFileError("AzureCloud has no properties")
        for net in _items(props.get("addressPrefixes"), "addressPrefixes"):
            yield net, "cloud", "Microsoft Azure"


def _oracle(doc: dict) -> Iterable[tuple[str, str, str]]:
    for region in _items(doc.get("regions"), "regions"):
        if isinstance(region, dict):
            for row in _items(region.get("cidrs", []), "cidrs"):
                if isinstance(row, dict):
                    yield row.get("cidr"), "cloud", "Oracle Cloud"


def _json_format(doc: object) -> tuple[str, Callable[[dict], Iterable], str]:
    """(format name, parser, default confidence) of a published JSON range list."""
    if not isinstance(doc, dict):
        raise RangeFileError("not a JSON object")
    prefixes = doc.get("prefixes")
    sample = prefixes[0] if isinstance(prefixes, list) and prefixes else {}
    if "syncToken" in doc and isinstance(sample, dict) and "ip_prefix" in sample:
        return "AWS ip-ranges", _aws, "high"
    if isinstance(sample, dict) and ("ipv4Prefix" in sample or "ipv6Prefix" in sample):
        return "Google Cloud", _gcp, "high"
    if "values" in doc and "changeNumber" in doc:
        return "Azure Service Tags", _azure, "high"
    if "regions" in doc and "last_updated_timestamp" in doc:
        return "Oracle Cloud", _oracle, "high"
    raise RangeFileError("not a known range list format")


def _directives(lines: list[str]) -> dict[str, str]:
    """``# key: value`` comments of a plain list (class, provider, confidence)."""
    out: dict[str, str] = {}
    for line in lines:
        text = line.strip()
        if not text.startswith("#"):
            continue
        key, sep, value = text.lstrip("#").partition(":")
        key = key.strip().lower()
        if sep and key in ("class", "provider", "confidence") and key not in out:
            out[key] = value.strip()
    return out


def _class_from_name(name: str) -> Optional[str]:
    if name.lower().startswith("torbulkexitlist"):
        return "tor"
    first = re.split(r"[-_.\s]", name.lower(), maxsplit=1)[0]
    return first if first in NETCLASS_CLASSES and first != "unknown" else None


def parse_range_file(path: Path) -> tuple[str, list[tuple[ipaddress._BaseNetwork, _Hit]]]:
    """(format name, [(network, hit)]) of one range file. Raises RangeFileError (or
    OSError) for a file that does not parse; skips single malformed or non-global lines of
    a plain list, never a structured file's."""
    size = path.stat().st_size
    if size > MAX_RANGE_FILE_BYTES:
        raise RangeFileError("file too large")
    raw = path.read_bytes()[:MAX_RANGE_FILE_BYTES + 1]
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise RangeFileError("not UTF-8 text") from exc
    name = clean_text(path.name, 60)
    out: list[tuple[ipaddress._BaseNetwork, _Hit]] = []
    if path.suffix.lower() == ".json" or text.lstrip()[:1] in ("{", "["):
        try:
            doc = json.loads(text)
        except (ValueError, RecursionError) as exc:
            raise RangeFileError("not valid JSON") from exc
        fmt, parser, confidence = _json_format(doc)
        try:
            rows = list(parser(doc))
        except RecursionError as exc:
            raise RangeFileError("too deeply nested") from exc
        for value, klass, provider in rows:
            net = _network(value)
            if net is None:
                if isinstance(value, str) and _private_or_wide(value):
                    continue
                raise RangeFileError(f"not a network: {str(value)[:60]!r}")
            out.append((net, _Hit(klass, provider, _source(name, str(net)), confidence,
                                  "range")))
        return fmt, out
    lines = text.splitlines()
    if any(len(line) > MAX_LINE for line in lines):
        raise RangeFileError(f"a line is longer than {MAX_LINE} characters")
    if any(line.startswith("ExitNode ") for line in lines[:50]):
        for line in lines:
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "ExitAddress":
                net = _network(parts[1])
                if net is not None and net.num_addresses == 1:
                    out.append((net, _Hit("tor", "Tor", _source(name, str(net.network_address)),
                                          "high", "range")))
        return "Tor exit-addresses", out
    said = _directives(lines[:200])
    klass = said.get("class", "").lower() or _class_from_name(path.name)
    if klass not in NETCLASS_CLASSES or klass == "unknown":
        raise RangeFileError("no class: add a '# class: <class>' line or start the file "
                             "name with a class")
    confidence = said.get("confidence", "").lower() or \
        ("high" if klass == "tor" else "medium")
    if confidence not in ("low", "medium", "high"):
        raise RangeFileError("confidence must be low, medium or high")
    provider = clean_text(said.get("provider", ""), NETCLASS_PROVIDER_MAX) or \
        ("Tor" if klass == "tor" else "")
    for line in lines:
        value = line.split("#", 1)[0].strip()
        if not value:
            continue
        net = _network(value.split()[0])
        if net is not None:
            out.append((net, _Hit(klass, provider, _source(name, str(net)), confidence,
                                  "range")))
    return ("Tor bulk exit list" if path.name.lower().startswith("torbulkexitlist")
            else "plain list"), out


def _private_or_wide(value: str) -> bool:
    """A well-formed network that is only skipped: non-global or wider than the bound."""
    try:
        ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return False
    return True


def _source(name: str, entry: str) -> str:
    return f"{name} {entry}"[:NETCLASS_SOURCE_MAX]


# ---- database type fields --------------------------------------------------------------------

_USER_TYPE = {"hosting": ("hosting", "medium"), "content_delivery_network": ("cdn", "medium"),
              "consumer_privacy_network": ("vpn", "medium"),
              "residential": ("isp", "medium"), "cellular": ("mobile", "medium"),
              "business": ("business", "medium"), "college": ("education", "medium"),
              "school": ("education", "medium"), "library": ("education", "low"),
              "government": ("government", "medium"), "military": ("government", "medium")}
_CONNECTION_TYPE = {"cellular": ("mobile", "medium"), "cable/dsl": ("isp", "low"),
                    "dialup": ("isp", "low"), "corporate": ("business", "low")}
_IPINFO_TYPE = {"isp": ("isp", "low"), "hosting": ("hosting", "medium"),
                "business": ("business", "low"), "education": ("education", "medium"),
                "government": ("government", "medium")}
# Boolean flags, strongest first: (field, class).
# MaxMind Anonymous IP (keys present only when true) and IPinfo's privacy fields.
_FLAGS = (("is_tor_exit_node", "tor"), ("is_tor", "tor"), ("is_anonymous_vpn", "vpn"),
          ("is_vpn", "vpn"), ("is_public_proxy", "vpn"), ("is_proxy", "vpn"),
          ("is_residential_proxy", "vpn"), ("is_relay", "vpn"),
          ("is_hosting_provider", "hosting"), ("is_hosting", "hosting"))


def _flag(value: object) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


def type_field(rec: object) -> Optional[tuple[str, str, str]]:
    """(class, field name, confidence) from one database record's type fields, or None."""
    if not isinstance(rec, dict):
        return None
    traits = rec.get("traits") if isinstance(rec.get("traits"), dict) else {}
    for node in (rec, traits):
        for field, klass in _FLAGS:
            if _flag(node.get(field)):
                return klass, field, "medium"
    user_type = traits.get("user_type", rec.get("user_type"))
    if isinstance(user_type, str) and user_type.strip().lower() in _USER_TYPE:
        klass, conf = _USER_TYPE[user_type.strip().lower()]
        return klass, f"user_type={user_type.strip().lower()}"[:40], conf
    kind = rec.get("type")
    if isinstance(kind, str) and kind.strip().lower() in _IPINFO_TYPE:
        klass, conf = _IPINFO_TYPE[kind.strip().lower()]
        return klass, f"type={kind.strip().lower()}", conf
    conn = traits.get("connection_type", rec.get("connection_type"))
    if isinstance(conn, str) and conn.strip().lower() in _CONNECTION_TYPE:
        klass, conf = _CONNECTION_TYPE[conn.strip().lower()]
        return klass, f"connection_type={conn.strip().lower()}", conf
    mcc = traits.get("mobile_country_code", rec.get("mobile_country_code"))
    if isinstance(mcc, (str, int)) and not isinstance(mcc, bool) and str(mcc).strip():
        return "mobile", "mobile_country_code", "low"
    return None


# ---- settings --------------------------------------------------------------------------------

def _on(value) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def flag_value(raw: Optional[str]) -> bool:
    """``[netclass] enabled`` or ``names`` as this module reads it: absent is on, an empty
    value or any word other than ``1 true yes on`` is off."""
    return _on("true" if raw is None else raw)


@dataclass(frozen=True)
class NetSettings:
    enabled: bool = True
    path: Optional[Path] = None        # AS / names files; None means the shipped ones
    ranges: Optional[str] = None       # operator range files (absolute)
    type_db: Optional[str] = None      # a MaxMind-format file with type fields (absolute)
    names: bool = True

    @classmethod
    def from_config(cls, config, repo_root: Path = REPO_ROOT) -> "NetSettings":
        """Read ``[netclass]``; a missing section means on with the shipped files only.
        Raises ConfigError."""
        if config is None or not config.has_section(SECTION):
            return cls()
        local = config[SECTION]
        raw = local.get("path", "").strip()
        path = (Path(raw) if Path(raw).is_absolute() else repo_root / raw) if raw else None
        out = {}
        for key in ("ranges", "type_db"):
            value = local.get(key, "").strip() or None
            if value is not None and not os.path.isabs(value):
                raise ConfigError(f"[netclass] {key} must be an absolute path")
            out[key] = value
        return cls(enabled=flag_value(local.get("enabled")), path=path,
                   names=flag_value(local.get("names")), **out)


# ---- the classifier --------------------------------------------------------------------------

def _stat(path: Path) -> Optional[tuple]:
    try:
        st = path.stat()
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def _files(root: Optional[Path], pattern: str, cap: int) -> list[Path]:
    if root is None:
        return []
    if root.is_file():
        return [root]
    if root.is_dir():
        found = sorted(p for p in root.glob(pattern) if p.is_file() and not p.name.startswith("."))
        return found[:cap]
    return []


@dataclass
class _Loaded:
    asns: dict
    names: list
    ranges: RangeIndex
    errors: list
    files: dict          # name -> what loaded from it


def load(settings: NetSettings) -> _Loaded:
    """Every data and range file the settings name. Never raises: a file that does not
    load is named in ``errors`` and left out."""
    asns: dict[int, tuple[AsnEntry, str]] = {}
    names: list[tuple[NameEntry, str]] = []
    errors: list[str] = []
    files: dict[str, str] = {}
    for path in _files(settings.path or DEFAULT_DIR, "*.toml", 64):
        try:
            data = load_data_file(path)
        except (OSError, ValueError, tomllib.TOMLDecodeError, ValidationError,
                RecursionError) as exc:
            errors.append(f"{path.name}: {str(exc)[:300]}")
            continue
        added = 0
        for entry in data.networks:
            if entry.asn in asns:
                errors.append(f"{path.name}: repeated AS{entry.asn}")
                continue
            if len(asns) >= MAX_ASNS:
                errors.append(f"{path.name}: more than {MAX_ASNS} AS numbers")
                break
            asns[entry.asn] = (entry, clean_text(path.name, 60))
            added += 1
        for entry in data.names[:max(0, MAX_NAMES - len(names))]:
            names.append((entry, clean_text(path.name, 60)))
        files[path.name] = f"{added} AS numbers, {len(data.names)} names"
    ranges = RangeIndex()
    root = Path(settings.ranges) if settings.ranges else None
    for path in _files(root, "*", MAX_RANGE_FILES):
        try:
            fmt, rows = parse_range_file(path)
        except (OSError, RangeFileError) as exc:
            errors.append(f"{clean_text(path.name, 60)}: {str(exc)[:200]}")
            continue
        added = 0
        for net, hit in rows:
            if ranges.count >= MAX_RANGES:
                errors.append(f"{clean_text(path.name, 60)}: more than {MAX_RANGES} ranges "
                              "in all; the rest are left out")
                break
            added += ranges.add(net, hit)
        files[clean_text(path.name, 60)] = f"{fmt}, {added} ranges"
    ranges.freeze()
    return _Loaded(asns, names, ranges, errors, files)


def _signature(settings: NetSettings) -> tuple:
    paths = _files(settings.path or DEFAULT_DIR, "*.toml", 64)
    root = Path(settings.ranges) if settings.ranges else None
    paths += _files(root, "*", MAX_RANGE_FILES)
    return tuple((str(p), _stat(p)) for p in paths)


def _words(text: str) -> list[str]:
    return _WORD.findall(text.lower())


class NetClassifier:
    """``classify(ip, asn, as_org, records) -> NetClass | None``. Thread-safety comes from
    the caller (``GeoLookup`` holds its lock); never raises."""

    def __init__(self, settings: Optional[NetSettings] = None, *,
                 recheck_seconds: float = RECHECK_SECONDS,
                 clock: Optional[Callable[[], float]] = None, log_status: bool = True) -> None:
        import time

        self.settings = settings or NetSettings()
        self._recheck = recheck_seconds
        self._clock = clock or time.monotonic
        self._checked = float("-inf")
        self._sig: tuple = ()
        self._data = _Loaded({}, [], RangeIndex(), [], {})
        if self.settings.enabled:
            self.refresh(force=True)
        if log_status:
            log.info("network class: %s", self.status)
        for err in self._data.errors:
            log.error("network class file refused: %s", err)

    @property
    def enabled(self) -> bool:
        return self.settings.enabled

    @property
    def errors(self) -> list[str]:
        return list(self._data.errors)

    @property
    def status(self) -> str:
        if not self.settings.enabled:
            return "off: [netclass] enabled is off"
        parts = [f"{name} ({what})" for name, what in self._data.files.items()]
        return "on: " + ("; ".join(parts) if parts else "no data files")

    def refresh(self, force: bool = False) -> bool:
        """Reload when a file changed, was added or was removed. Returns whether it did."""
        if not self.settings.enabled:
            return False
        now = self._clock()
        if not force and now - self._checked < self._recheck:
            return False
        self._checked = now
        try:
            sig = _signature(self.settings)
            if sig == self._sig and not force:
                return False
            data = load(self.settings)
        except Exception:  # noqa: BLE001 - keep what is loaded
            log.warning("network class: reload failed", exc_info=True)
            return False
        if self._sig and sig != self._sig:
            log.info("network class: files reloaded")
            for err in data.errors:
                log.error("network class file refused: %s", err)
        self._sig, self._data = sig, data
        return True

    def classify(self, ip, asn: Optional[int] = None, as_org: str = "",
                 records: Iterable[tuple[str, object]] = ()) -> Optional[NetClass]:
        """The class of global address ``ip`` (an ``ipaddress`` address), from the range
        files, then the type fields of ``records`` (``(file name, database record)``), then
        the AS number, then words in ``as_org``; ``unknown`` when none applies. None when
        the classifier is off, or when there was nothing to decide with (no AS number, no
        database record and no range file). Never raises."""
        if not self.settings.enabled:
            return None
        try:
            return self._classify(ip, asn, as_org, records)
        except Exception:  # noqa: BLE001 - never raise into a caller
            log.debug("network class failed", exc_info=True)
            return None

    def _classify(self, ip, asn, as_org, records) -> Optional[NetClass]:
        found = self._data.ranges.find(ip)
        if found is not None:
            hit = found[1]
            return NetClass(klass=hit.klass, provider=hit.provider, basis="range",
                            source=hit.source, confidence=hit.confidence)
        for name, rec in records:
            got = type_field(rec)
            if got is not None:
                klass, field, conf = got
                return NetClass(klass=klass, basis="type_db", confidence=conf,
                                source=_source(clean_text(name, 60), field))
        if isinstance(asn, int) and asn in self._data.asns:
            entry, fname = self._data.asns[asn]
            return NetClass(klass=entry.klass, provider=entry.provider, basis="asn",
                            source=_source(fname, f"AS{asn}"), confidence=entry.confidence)
        if self.settings.names and as_org:
            words = _words(as_org)
            joined = " " + " ".join(words) + " "
            for entry, fname in self._data.names:
                if f" {entry.keyword} " in joined:
                    return NetClass(klass=entry.klass, basis="name",
                                    provider=clean_text(as_org, NETCLASS_PROVIDER_MAX),
                                    source=_source(fname, f"keyword {entry.keyword}"),
                                    confidence=entry.confidence)
        if asn is None and not records and not self._data.ranges.count:
            return None     # nothing was there to decide with
        return NetClass(klass="unknown", basis="none", confidence="low")


def from_config(config, **kwargs) -> NetClassifier:
    """The classifier ``[netclass]`` describes. A malformed section is logged and leaves
    it on with the shipped files only."""
    try:
        settings = NetSettings.from_config(config)
    except ConfigError as exc:
        log.warning("network class: %s; using the shipped files only", exc)
        settings = NetSettings()
    return NetClassifier(settings, **kwargs)


# ---- check command ---------------------------------------------------------------------------

def check(settings: NetSettings) -> dict:
    """What ``python -m agents netclass --validate`` reports: each file and what loaded
    from it, and the errors. Reads only."""
    data = load(dataclasses.replace(settings, enabled=True))
    by_class: dict[str, int] = {}
    for entry, _ in data.asns.values():
        by_class[entry.klass] = by_class.get(entry.klass, 0) + 1
    return {"files": data.files, "asns": len(data.asns), "asns_by_class": by_class,
            "names": len(data.names), "ranges": data.ranges.count, "errors": data.errors}

