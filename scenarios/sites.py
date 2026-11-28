"""Per-hostname sites: pick a scenario's ``[[sites]]`` entry from the name a client asked for.

    normalise_host(value) -> Optional[str]    a request's host name, validated, or None
    SiteIndex(sites)                           built once per scenario
    SiteIndex.match(host) -> Optional[Site]    the site for a host, or the default site
    fill_site(text, site, ctype, error) -> str ``{site:FIELD}`` replaced, escaped for ctype

Matching rules: names compare in lower case with one trailing dot and any port removed. An
exact host beats a wildcard; among wildcards the longest suffix wins. ``*.example.net``
matches any name below ``example.net`` (one label or more) and not ``example.net`` itself.
An absent, malformed, oversized or IP-literal host, or one no site lists, gets the site
marked ``default = true``, or None (the scenario's own identity) when there is none.
"""

from __future__ import annotations

import html
import json
import re
from typing import Iterable, Optional

MAX_HOST_INPUT = 300        # longer Host values are malformed and never parsed
HOST_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
HOST_PORT_RE = re.compile(r"([A-Za-z0-9.-]{1,254})(?::(\d{1,5}))?")
# ``{site:FIELD}`` in a site page or login body, filled in per request. Single braces, so
# the load-time ``{{...}}`` expansion leaves it alone.
SITE_FIELD_RE = re.compile(r"\{site:([a-z_]{1,32})\}")
# ``error`` is the login failure message on a site's login page, and empty elsewhere.
SITE_FIELDS = ("name", "org_name", "domain", "hostname", "fqdn", "error")
HTML_TYPES = ("text/html", "application/xml", "text/xml", "application/voicexml+xml")
JSON_TYPES = ("application/json", "application/javascript")


def valid_hostname(name: str) -> bool:
    """A lower-case DNS name of 1 to 253 characters whose last label is not all digits."""
    if not name or len(name) > 253:
        return False
    labels = name.split(".")
    if not all(HOST_LABEL_RE.fullmatch(label) for label in labels):
        return False
    return not labels[-1].isdigit()


def normalise_host(value: Optional[str]) -> Optional[str]:
    """The host name in a Host header (or a SIP URI's host part): port and one trailing dot
    removed, lower-cased and validated. None for anything else, including IP literals."""
    if not value or len(value) > MAX_HOST_INPUT:
        return None
    m = HOST_PORT_RE.fullmatch(value.strip())
    if m is None:
        return None
    host = m.group(1).lower()
    if host.endswith("."):
        host = host[:-1]
    return host if valid_hostname(host) else None


class SiteIndex:
    """Host-to-site lookup: a dict for exact names, a suffix walk for wildcards."""

    def __init__(self, sites: Iterable) -> None:
        self.sites = list(sites)
        self.exact: dict[str, object] = {}
        self.wild: dict[str, object] = {}
        self.default = None
        for site in self.sites:
            for pattern in site.hosts:
                if pattern.startswith("*."):
                    self.wild[pattern[2:]] = site
                else:
                    self.exact[pattern] = site
            if site.default:
                self.default = site

    def __bool__(self) -> bool:
        return bool(self.sites)

    def lookup(self, host: Optional[str]):
        """The site that lists ``host`` (already normalised), or None."""
        if not host:
            return None
        site = self.exact.get(host)
        if site is not None:
            return site
        rest = host
        while "." in rest:      # the longest suffix is tried first
            rest = rest.split(".", 1)[1]
            site = self.wild.get(rest)
            if site is not None:
                return site
        return None

    def match(self, host: Optional[str]):
        """The site for a normalised host, else the default site, else None."""
        return self.lookup(host) or self.default


def site_value(site, field: str) -> str:
    if field == "fqdn":
        return f"{site.hostname}.{site.domain}"
    return str(getattr(site, field, "") or "")


def fill_site(text: str, site, ctype: str, error: str = "") -> str:
    """``text`` with each ``{site:FIELD}`` replaced by the site's value, escaped for the
    content type: HTML and XML entities, or a JSON string's escapes."""
    if "{site:" not in text:
        return text
    base = ctype.split(";", 1)[0].strip()

    def one(m: re.Match) -> str:
        if m.group(1) not in SITE_FIELDS:
            return m.group(0)
        value = error if m.group(1) == "error" else site_value(site, m.group(1))
        if base in HTML_TYPES:
            return html.escape(value)
        if base in JSON_TYPES:
            return json.dumps(value)[1:-1]
        return value

    return SITE_FIELD_RE.sub(one, text)
