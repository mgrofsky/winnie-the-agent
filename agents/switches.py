"""Feature switches: a short, fixed list of ``config.ini`` keys the operator turns on or off
from the console's Settings screen, kept in ``<state dir>/settings.toml`` and applied on top
of ``config.ini`` by every ``python -m agents`` command (``agents.__main__._configuration``).

A key is on the list (``SWITCHES``) only when the code under it does local matching,
labelling or display. Nothing that makes a request to another host, needs a credential, by
itself turns on model calls, enforces a response, guards the console, or names an account, a
path or a limit is ever switched here, whatever the file says (``NOT_SWITCHABLE``).

The file holds ``[section]`` tables with listed keys only, each a TOML boolean (or one of the
words ``ACCEPTED``). A key not in the file means "as ``config.ini`` says".

- ``read`` reads the file (no link followed, at most ``MAX_BYTES``) into an ``Override``:
  ``none`` (no file), ``loaded``, ``unreadable`` (there but cannot be read) or ``refused``
  (read, content refused: not UTF-8, not TOML, the parser's own ``ValueError``, too large,
  a top-level value that is not a table). An unreadable or refused file sets nothing.
- In a loaded file a section or key not on the list, or a value the key's parser refuses,
  is left out (``ignored``, named without its value); the other keys apply.
- ``apply`` writes the loaded values into a parser as ``"true"`` or ``"false"``, adding a
  section ``config.ini`` lacks, which reads as ``config.ini`` holding that key alone.
- ``render`` writes the file the console saves.

The SSH server and the listeners never read this file.
"""

from __future__ import annotations

import configparser
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from agents import operatorfile, statefile

log = logging.getLogger("agents.switches")

FILE_NAME = "settings.toml"
MAX_BYTES = 4096
NAME_SHOWN = re.compile(r"[A-Za-z0-9_.-]{1,40}")
MAX_IGNORED = 20
TRUE_WORDS = ("true", "yes", "on", "1")
FALSE_WORDS = ("false", "no", "off", "0")
# The words every switched key's own parser reads as on or off.
ACCEPTED = TRUE_WORDS + FALSE_WORDS

PIPELINE = "the next pipeline run (run-all, triage, respond, digest, actors, rules match)"
CONSOLE_RESTART = "this console after a restart"
LOOP_RESTART = "the match loop (match --follow) after a restart"


@dataclass(frozen=True)
class Switch:
    """One switched key: its ``[section] key``, the words its parser accepts, the label and
    one-line effect the Settings screen shows, the sentence a confirmation adds when the
    change turns it on (``on_note``) or off (``off_note``), its default, and which
    processes pick a change up (``readers``)."""
    section: str
    key: str
    label: str
    effect: str
    default: bool
    readers: tuple[str, ...]
    on_note: str = ""
    off_note: str = ""
    accepted: tuple[str, ...] = ACCEPTED

    @property
    def id(self) -> str:
        return f"{self.section}.{self.key}"

    @property
    def name(self) -> str:
        return f"[{self.section}] {self.key}"


SWITCHES: tuple[Switch, ...] = (
    Switch("indicators", "enabled", "Indicators",
           "Label new records by the shipped and operator indicators.", True,
           (PIPELINE, CONSOLE_RESTART),
           on_note="Indicator matches can trigger playbooks that use "
                   "indicator_confidence_at_least."),
    Switch("behaviours", "enabled", "Behaviour rules",
           "Match new records against the shipped and operator behaviour rules.", True,
           (PIPELINE, CONSOLE_RESTART),
           on_note="Behaviour matches can trigger playbooks that use behaviours_any, and a "
                   "rule of a narrative kind can ask the analyst model about a campaign "
                   "within the existing call caps."),
    Switch("netclass", "enabled", "Network class",
           "Label each source's network (cloud, hosting, VPN, ISP, ...) from local data "
           "files.", True, (PIPELINE, CONSOLE_RESTART)),
    Switch("netclass", "names", "Network owner names",
           "Use the owner-name words of the network class data as well as the AS numbers.",
           True, (PIPELINE, CONSOLE_RESTART)),
    Switch("actor", "enabled", "Actor assessment",
           "Assess each source in run-all and show the assessments in the console.", True,
           (PIPELINE, CONSOLE_RESTART),
           on_note="The actor stage asks the analyst model about a source only when [actor] "
                   "model is on in config.ini."),
    Switch("rules", "yara_scan_events", "YARA over event text",
           "Scan event text with the YARA rules of the rule sources that are on, while rule "
           "matching runs.", True, (PIPELINE, LOOP_RESTART),
           on_note="YARA matches on event text can trigger playbooks with rule conditions."),
    Switch("rules", "stix_feed_store", "STIX indicators in the feed store",
           "Match the simple indicators of STIX sources through the local feed store rather "
           "than in the match stage.", True, (PIPELINE, LOOP_RESTART),
           off_note="The STIX sources' simple indicators are matched in the match stage as "
                    "rule matches, which can trigger playbooks with rule conditions."),
    Switch("suricata", "show_titles", "Suricata rule titles",
           "Show Suricata alert titles rather than the rule id.", True,
           (PIPELINE, CONSOLE_RESTART, LOOP_RESTART),
           on_note="Suricata rule titles are shown in the console and the digest and are "
                   "included in the evidence of queued approvals and their notifications."),
)

BY_ID: dict[str, Switch] = {s.id: s for s in SWITCHES}

# What is never switched here, and why: for the docs and their test.
NOT_SWITCHABLE: tuple[tuple[str, str], ...] = (
    ("[rules] enabled", "triage reads only to the match cursor while it is on, and the "
     "standalone triage command runs no match stage, so turning it on here could leave "
     "triage waiting"),
    ("[connector.*], [feeds] enabled and fetch, [rdns]", "each makes requests to another "
     "host"),
    ("[actor] model, [agents], [llm], [listeners] llm", "each turns on model calls by itself"),
    ("[respond]", "response enforcement"),
    ("[ui]", "the console's own security"),
    ("[user_accounts], paths, limits", "accounts, file locations and bounds"),
    ("[ssh], [listeners], [honeypot], [budget]", "the traps read config.ini themselves and "
     "never read the override"),
)


class Refused(ValueError):
    """The file's content is refused; ``problem`` says why in words that hold no value."""

    def __init__(self, problem: str) -> None:
        super().__init__(problem)
        self.problem = problem


@dataclass(frozen=True)
class Override:
    """The override file as read. ``status``: ``none``, ``loaded``, ``unreadable``
    (``reason``) or ``refused`` (``problem``). ``values`` maps a switch id to on or off;
    ``ignored`` names what a loaded file holds that is left out. ``sha256`` is of the bytes
    read."""
    status: str = "none"
    values: dict = field(default_factory=dict)
    ignored: tuple = ()
    problem: str = ""
    reason: str = ""
    sha256: Optional[str] = None

    @property
    def in_force(self) -> dict:
        """The values a run applies: none unless the file loaded."""
        return dict(self.values) if self.status == "loaded" else {}


def path(state_dir: Path) -> Path:
    return Path(state_dir) / FILE_NAME


def _shown(name: object, word: str) -> str:
    return name if isinstance(name, str) and NAME_SHOWN.fullmatch(name) else f"({word})"


def value_of(value: object, switch: Switch) -> Optional[bool]:
    """``value`` as the key's parser reads it: a TOML boolean, or one of its accepted
    words; None when refused (a number, an empty string, any other word or type)."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        word = value.strip().lower()
        if word in switch.accepted and word:
            return word in TRUE_WORDS
    return None


def parse(text: str) -> tuple[dict, tuple]:
    """``(values, ignored)`` for a file's text. Raises ``Refused``."""
    doc, problems = operatorfile.parse(text, MAX_BYTES)
    if doc is None:
        raise Refused(problems[0] if problems else "not valid TOML")
    values: dict = {}
    ignored: list = []
    for section, table in doc.items():
        if not isinstance(table, dict):
            raise Refused("the file holds a value outside a [section] table")
        for key, raw in table.items():
            switch = BY_ID.get(f"{section}.{key}") if isinstance(key, str) else None
            name = f"[{_shown(section, 'section')}] {_shown(key, 'key')}"
            if switch is None:
                ignored.append(f"{name}: not a feature switch")
            elif value_of(raw, switch) is None:
                ignored.append(f"{name}: a value its parser refuses")
            else:
                values[switch.id] = value_of(raw, switch)
        if not table:
            ignored.append(f"[{_shown(section, 'section')}]: an empty table")
    if len(ignored) > MAX_IGNORED:
        ignored = ignored[:MAX_IGNORED] + [f"and {len(ignored) - MAX_IGNORED} more"]
    return values, tuple(ignored)


def problems(text: str) -> list:
    """Why the console must not store ``text``: empty when it loads with nothing left out."""
    try:
        _values, ignored = parse(text)
    except Refused as exc:
        return [exc.problem]
    return list(ignored)


def read(state_dir: Path) -> Override:
    """The override file in ``state_dir``. Never raises."""
    try:
        found = statefile.read(path(state_dir), MAX_BYTES)
    except statefile.Unreadable as exc:
        return Override("unreadable", reason=str(exc)[:60])
    if found is None:
        return Override()
    if found.over:
        return Override("refused", problem=f"the file is larger than {MAX_BYTES} bytes",
                        sha256=found.sha256)
    if found.text is None:
        return Override("refused", problem="the file is not UTF-8 text", sha256=found.sha256)
    try:
        values, ignored = parse(found.text)
    except Refused as exc:
        return Override("refused", problem=exc.problem, sha256=found.sha256)
    return Override("loaded", values=values, ignored=ignored, sha256=found.sha256)


def config_value(cp: configparser.ConfigParser, switch: Switch) -> Optional[str]:
    """The key's raw value in ``cp`` (``[DEFAULT]`` included, as the module reads it), or
    None when the section or the key is absent."""
    if not cp.has_section(switch.section):
        return None
    return cp.get(switch.section, switch.key, raw=True, fallback=None)


def config_on(raw: Optional[str], switch: Switch) -> Optional[bool]:
    """What a ``config.ini`` value means: the default when absent or empty, on or off, or
    None for a value the key's parser refuses. A parser that never refuses (indicators,
    behaviours, network class) reads any other word as off."""
    word = (raw or "").strip().lower()
    if not word:
        return switch.default
    if word in TRUE_WORDS:
        return True
    if word in FALSE_WORDS:
        return False
    if switch.section in ("indicators", "behaviours", "netclass"):
        return False
    return None


def apply(cp: configparser.ConfigParser, override: Override) -> list:
    """Write the override's values into ``cp``. Returns the names set."""
    names = []
    for sid, on in override.in_force.items():
        switch = BY_ID[sid]
        if not cp.has_section(switch.section):
            cp.add_section(switch.section)
        cp.set(switch.section, switch.key, "true" if on else "false")
        names.append(switch.name)
    return names


def report(override: Override) -> Optional[str]:
    """One line for the run's log and summary, or None when there is nothing to say (no
    file, or a file that loaded with nothing left out). Never a value from the file."""
    where = f"{FILE_NAME} in the state folder"
    if override.status == "unreadable":
        return f"{where} cannot be read ({override.reason}); config.ini alone decides this run"
    if override.status == "refused":
        return f"{where} is refused ({override.problem}); config.ini alone decides this run"
    if override.status == "loaded" and override.ignored:
        return f"{where}: left out, config.ini decides them: " + "; ".join(override.ignored)
    return None


def render(values: dict) -> str:
    """The file the console writes for ``values`` (switch id -> on or off), in the order of
    ``SWITCHES``; an empty text for no values."""
    by_section: dict[str, list] = {}
    for switch in SWITCHES:
        if switch.id in values:
            by_section.setdefault(switch.section, []).append(
                f"{switch.key} = {'true' if values[switch.id] else 'false'}")
    if not by_section:
        return ""
    lines = ["# Feature switches set from the console's Settings screen. A key not listed "
             "here is as", "# config.ini says.", ""]
    for section, keys in by_section.items():
        lines += [f"[{section}]", *keys, ""]
    return "\n".join(lines)
