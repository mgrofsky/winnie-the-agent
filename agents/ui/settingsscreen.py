"""The console's Settings screen: what ``GET /api/settings`` shows. Reads only.

The Configuration part lists every section and key of ``config.ini`` as the console read it
at start, grouped by section:

- Values are read raw (no interpolation). A key written under ``[DEFAULT]`` is listed once,
  there, and not again under every section that inherits it.
- A value is shown only for a (section, key) pair on ``SHOWN``. Every other key shows
  whether it is set and never its value. On top of the list, ``value_shown`` refuses every
  key of ``[user_accounts]``, every ``[connector.*]`` key but ``enabled`` and any key whose
  name holds one of ``SECRET_WORDS``, so a pair added to ``SHOWN`` by mistake stays hidden.
  A key that appears in the template later stays hidden until it is put on ``SHOWN``.
- ``[known_sources]`` is listed by entry name with a count of addresses and ranges, as
  ``python -m agents known`` prints it; a malformed section is named with the reason, which
  never holds a configured value.
- A file that cannot be read gives a fixed reason (the parser's own text can quote a line).
  Environment variables are never read here.
"""

from __future__ import annotations

import configparser
import re
from typing import Optional

from agents import knownsources

MAX_SECTIONS = 100           # sections listed
MAX_KEYS = 300               # keys listed per section
NAME_CAP = 64                # characters of a section or key name shown
VALUE_CAP = 300              # characters of a value shown
NO_DEFAULT = "\x00no-default-section"   # every section, [DEFAULT] too, as written

# Words that mark a key as holding a secret or naming where one is: never shown.
SECRET_WORDS = ("secret", "token", "password", "key", "credential", "header", "url",
                "endpoint")
HIDDEN_SECTIONS = frozenset({"user_accounts"})
CONNECTOR_PREFIX = "connector."
KNOWN = knownsources.SECTION

# The (section, key) pairs whose values the screen shows. Paths, addresses (bind addresses
# too), host names, model endpoints, profiles and prompts are left off.
SHOWN: dict[str, frozenset[str]] = {
    "honeypot": frozenset({"sensor_name"}),
    "ssh": frozenset({"port", "server_version_string", "login_timeout",
                      "idle_timeout", "session_timeout"}),
    "llm": frozenset({"llm_provider", "model_name", "azure_deployment", "azure_api_version",
                      "aws_region", "temperature", "local_shell_replies",
                      "local_reply_delay_ms", "persona_retries", "learned_replies",
                      "learned_min_sessions", "learned_max_entries"}),
    "budget": frozenset({"max_line_bytes", "max_commands_per_session",
                         "max_model_commands_per_session", "max_concurrent_sessions",
                         "max_concurrent_sessions_per_ip", "reply_cache_entries",
                         "reply_cache_max_age"}),
    "scenario": frozenset({"active"}),
    "listeners": frozenset({
        "sip_port", "mssql_enabled", "llm_enabled", "llm_flavor", "llm_port",
        "llm_version", "mcp_enabled", "mcp_port", "pre_login_timeout", "read_timeout",
        "session_timeout", "min_progress_bytes", "progress_window", "max_line_bytes",
        "max_conn_bytes", "max_connections", "max_connections_per_ip",
        "max_connections_per_service", "max_connections_per_ip_per_service",
        "rate_per_ip_per_minute", "udp_responses_per_ip_per_minute",
        "udp_responses_per_second", "udp_requests_per_second", "sip_udp_slack_bytes",
        "low_value_events_per_second", "unverified_events_per_second",
        "max_commands_per_connection", "quarantine_max_file_bytes", "quarantine_per_ip_bytes",
        "quarantine_total_bytes", "ftp_pasv_ports", "ftp_pasv_accept_timeout",
        "ftp_pasv_per_ip", "postgres_auth", "llm", "model", "llm_max_inflight", "llm_timeout",
        "llm_attempts", "llm_deadline", "telnet_persona"}),
    "agents": frozenset({"provider", "model", "aws_region", "max_llm_calls_per_run",
                         "max_analyst_calls_per_day", "analysis_reuse", "analysis_reuse_days",
                         "analysis_reuse_max_uses", "analysis_reuse_max_entries",
                         "max_tuner_changes_per_run", "max_records_per_run",
                         "record_retention_days", "blocklist_expiry_days",
                         "blocklist_access_expiry_days", "log_readers"}),
    "indicators": frozenset({"enabled"}),
    "behaviours": frozenset({"enabled"}),
    "respond": frozenset({"enabled", "queue_enforce", "approval_ttl_hours", "lookback_hours",
                          "blocklist_format", "blocklist_ttl_days", "track_before_enforce",
                          "reject_suppress_hours", "expired_suppress_hours",
                          "include_narrative", "proxy_threshold", "proxy_min_records",
                          "notify_max_per_playbook", "notify_reserved_share",
                          "notify_default_cap", "suppressed_notice_minutes", "snapshot_keep",
                          "snapshot_keep_days", "retention_days", "size_alarm_mb"}),
    "ui": frozenset({"port", "actions", "operator", "activity_entries", "map_home",
                     "map_label"}),
    "sightings": frozenset({"max_bytes", "max_entries", "stale_hours"}),
    "feeds": frozenset({"enabled", "fetch", "max_bytes", "max_entries", "max_feeds",
                        "timeout_seconds", "rule_max_bytes", "taxii_max_pages",
                        "taxii_max_objects"}),
    "rules": frozenset({
        "enabled", "max_lines_per_run", "max_bytes_per_run", "max_stored", "max_file_bytes",
        "max_yaml_depth", "max_yaml_nodes", "max_rules_per_source", "max_rules",
        "max_rule_values", "max_rule_patterns", "max_pattern_length",
        "max_matcher_cost_per_source", "max_matcher_cost", "max_pattern_size_per_source",
        "max_pattern_size", "load_time_s", "event_time_ms", "retry_time_ms", "max_pending",
        "max_field_chars", "max_run_seconds", "correlation_max_sources",
        "correlation_max_events", "correlation_max_timespan", "stage_lock_wait_s",
        "follow_interval_s", "follow_max_idle_s", "loop_max_matches_per_turn",
        "loop_max_actions_per_turn", "loop_action_ttl_hours", "loop_failure_alarm",
        "yara_max_file_bytes", "yara_max_rules_per_source", "yara_max_rules",
        "yara_compile_time_s", "yara_max_scan_bytes", "yara_scan_timeout_s",
        "yara_max_files_per_run", "yara_file_budget_s", "yara_max_matches_per_pattern",
        "yara_scan_events", "yara_max_event_chars", "yara_event_timeout_s",
        "yara_text_budget_s", "yara_source_timeouts", "yara_file_wait_s", "yara_file_retries",
        "stix_max_file_bytes", "stix_max_json_depth", "stix_max_objects",
        "stix_max_indicators_per_source", "stix_max_indicators", "stix_compile_time_s",
        "stix_max_pattern_length", "stix_max_pattern_depth", "stix_max_pattern_nodes",
        "stix_max_set_size", "stix_max_repeats", "stix_max_regex_length",
        "stix_max_regex_size_per_source", "stix_max_regex_size", "stix_max_sources",
        "stix_max_events", "stix_max_window_s", "stix_budget_s", "stix_max_field_chars",
        "stix_feed_store", "stix_feed_horizon_s", "stix_feed_min_rewrite_s"}),
    "suricata": frozenset({"enabled", "show_titles", "max_lines_per_run", "max_bytes_per_run",
                           "max_run_seconds", "max_rows_per_run", "max_line_bytes",
                           "max_json_depth", "max_age_hours", "stale_hours", "slack_s",
                           "record_wait_s", "repeat_window_s", "max_signatures_per_source",
                           "max_pending", "max_index_sources"}),
    "actor": frozenset({"enabled", "model", "max_calls_per_run", "max_sources"}),
    "geoip": frozenset({"attribution"}),
    "netclass": frozenset({"enabled", "names"}),
    "engage": frozenset({"enabled"}),
    "rdns": frozenset({"enabled", "timeout_seconds", "max_lookups_per_run", "cache_hours",
                       "cache_entries"}),
    "stix": frozenset({"enabled", "identity_name", "tlp", "hashes", "lookback_days",
                       "address_lifetime_days", "hash_lifetime_days", "keep_days",
                       "max_objects", "max_bytes"}),
}

# Where a section is described: a page under docs/ and an anchor, fixed here.
DOCS: dict[str, str] = {
    "honeypot": "configuration.md", "ssh": "configuration.md", "llm": "configuration.md",
    "user_accounts": "configuration.md", "budget": "configuration.md",
    "scenario": "configuration.md", "listeners": "configuration.md",
    "agents": "configuration.md", "respond": "configuration.md",
    KNOWN: "configuration.md#known-sources", "rules": "configuration.md",
    "actor": "actor-assessment.md", "engage": "engage.md",
    "suricata": "configuration.md", "connector.otx": "configuration.md",
    "connector.s3_events": "configuration.md",
}
_DOC_RE = re.compile(r"[a-z]+(?:-[a-z]+)*\.md(?:#[a-z0-9-]+)?")
# Where the docs are read: the project's public repository.
DOCS_BASE = "https://github.com/mgrofsky/winnie-the-agent/blob/main/docs/"

# What a file the loader refused gives, by the error type it named. Never the parser's own
# text, which can quote the line it stopped at.
_PROBLEMS = {
    "DuplicateSectionError": "a section is named twice",
    "DuplicateOptionError": "a key is named twice in one section",
    "MissingSectionHeaderError": "the file does not start with a [section] line",
    "ParsingError": "a line is neither a [section], a key = value nor a comment",
    "UnicodeDecodeError": "the file is not UTF-8 text",
}


def value_shown(section: str, key: str) -> bool:
    """True when the value of ``key`` in ``section`` may be shown: the pair is on
    ``SHOWN`` and no rule for secrets refuses it."""
    if section in HIDDEN_SECTIONS or section == KNOWN:
        return False
    if section.startswith(CONNECTOR_PREFIX):
        return key == "enabled"
    if any(word in key for word in SECRET_WORDS):
        return False
    return key in SHOWN.get(section, frozenset())


def _name(text: str) -> str:
    return "".join(c if c.isprintable() else "?" for c in text[:NAME_CAP])


def _value(text: str) -> str:
    return text.strip()[:VALUE_CAP]


def from_running(cp: configparser.ConfigParser) -> configparser.ConfigParser:
    """The console's own parsed ``config.ini`` as the screen lists it: raw values, and
    ``[DEFAULT]`` as a section of its own, its keys left out of the sections that inherit
    them (a key a section sets to the same value as ``[DEFAULT]`` is listed there only)."""
    out = configparser.ConfigParser(interpolation=None, default_section=NO_DEFAULT)
    defaults = cp.defaults()
    if defaults:
        out[cp.default_section] = {k: v or "" for k, v in defaults.items()}
    for section in cp.sections():
        out.add_section(section)
        for key in cp[section]:
            raw = cp.get(section, key, raw=True)
            if key in defaults and raw == defaults[key]:
                continue
            out.set(section, key, raw if raw is not None else "")
    return out


def file_state(cp: configparser.ConfigParser, error: Optional[str]) -> tuple[str, str]:
    """``(state, problem)`` for how the console read ``config.ini``, from the error the
    loader reported: ``read``, ``empty`` (no file or nothing in it), ``missing`` (a file
    named with ``--config`` that does not exist) or ``unreadable``. ``problem`` is fixed
    text with the parser's error type, never a path or a line of the file."""
    if error:
        if error.startswith("config not found"):
            return "missing", ""
        kind = error.rpartition(":")[2].strip()
        kind = kind if re.fullmatch(r"[A-Za-z]{1,40}", kind) else "error"
        return "unreadable", _PROBLEMS.get(kind, "the file cannot be read") + f" ({kind})"
    if not cp.sections() and not cp.defaults():
        return "empty", ""
    return "read", ""


def mark_overrides(configuration: dict, rows: list) -> dict:
    """``configuration`` with each key a feature switch overrides now marked with its
    effective value and origin (``override``); a key or section ``config.ini`` lacks is
    added, marked. ``rows`` are the Feature switches part's rows. The start copy is not
    changed."""
    marked = [r for r in rows if r.get("origin") == "settings.toml"]
    if not marked:
        return configuration
    out = dict(configuration)
    sections = [dict(s, keys=[dict(k) for k in s.get("keys", [])])
                for s in configuration.get("sections", [])]
    by_name = {s["name"]: s for s in sections}
    for row in marked:
        item = by_name.get(row["section"])
        if item is None:
            item = {"name": row["section"], "doc": None, "doc_url": None, "problem": None,
                    "keys": [], "added": True}
            sections.append(item)
            by_name[row["section"]] = item
        key = next((k for k in item["keys"] if k.get("key") == row["key"]), None)
        if key is None:
            key = {"key": row["key"], "set": False}
            item["keys"].append(key)
        key["override"] = {"effective": row["effective"], "origin": row["origin"]}
    out["sections"] = sections
    return out


def _known(cp: configparser.ConfigParser) -> dict:
    out = knownsources.config_summary(cp)
    return {"entries": out["entries"],
            "error": out["error"][:VALUE_CAP] if out["error"] else None}


def configuration(cp: Optional[configparser.ConfigParser], state: str = "read",
                  problem: str = "", problems: Optional[dict[str, str]] = None) -> dict:
    """The Configuration part of ``GET /api/settings``. ``cp`` comes from ``from_running``
    and ``state`` and ``problem`` from ``file_state``; ``problems`` maps a section to why
    the console could not use it, in text that names no value."""
    out: dict = {"file": state, "error": problem or None, "sections": [],
                 "known_sources": {"entries": [], "error": None}, "cut": False}
    if cp is None:
        return out
    problems = problems or {}
    names = cp.sections()
    if len(names) > MAX_SECTIONS:
        names, out["cut"] = names[:MAX_SECTIONS], True
    for section in names:
        keys = list(cp[section])
        if len(keys) > MAX_KEYS:
            keys, out["cut"] = keys[:MAX_KEYS], True
        listed = section != KNOWN
        doc = DOCS.get(section) or ("configuration.md" if section.startswith(CONNECTOR_PREFIX)
                                    else None)
        doc = doc if doc and _DOC_RE.fullmatch(doc) else None
        item: dict = {"name": _name(section), "doc": doc,
                      "doc_url": DOCS_BASE + doc if doc else None,
                      "problem": str(problems[section])[:VALUE_CAP]
                      if section in problems else None,
                      "keys": []}
        for key in keys if listed else ():
            raw = cp.get(section, key, raw=True) or ""
            row: dict = {"key": _name(key), "set": bool(raw.strip())}
            if value_shown(section, key):
                row["value"] = _value(raw)
            item["keys"].append(row)
        if not listed:
            item["count"] = len(keys)
        out["sections"].append(item)
    out["known_sources"] = _known(cp)
    return out
