"""Feature switches: a short, fixed list of ``config.ini`` keys the operator turns on or off
from the console's Settings screen, kept in ``<state dir>/settings.toml`` and applied on top
of ``config.ini`` by every ``python -m agents`` command (``agents.__main__._configuration``).

A key is on the list (``SWITCHES``) when the code under it does local matching, labelling or
display, plus two keys that decide what goes out within what ``config.ini`` already turns on:
``[actor] enabled`` (the actor stage, which asks the analyst model only while ``[actor]
model`` is on in ``config.ini``) and ``[suricata] show_titles`` (Suricata rule titles in what
is stored, shown and sent). Nothing that makes a request to another host, needs a credential,
turns on model calls by itself, enforces a response, guards the console, or names an account,
a path or a limit is ever switched here, whatever the file says (``NOT_SWITCHABLE``). Each
switch's ``on_note`` or ``off_note`` says what turning it on or off starts, adds or sends;
``context`` adds a line read from ``config.ini`` as it is now.

The file holds ``[section]`` tables with listed keys only, each a TOML boolean (or one of the
words ``ACCEPTED``). A key not in the file means "as ``config.ini`` says".

- ``read`` reads the file (no link followed, at most ``MAX_BYTES``) into an ``Override``:
  ``none`` (no file), ``loaded``, ``unreadable`` (there but cannot be read) or ``refused``
  (read, content refused: not UTF-8, not TOML, the parser's own ``ValueError``, too large,
  a top-level value that is not a table). An unreadable or refused file sets nothing.
- In a loaded file a section or key not on the list, or a value the key's parser refuses,
  is left out (``ignored``, named without its value); the other keys apply.
- ``apply`` writes the loaded values into a parser as ``"true"`` or ``"false"``, adding a
  section ``config.ini`` lacks, which reads as ``config.ini`` holding that key alone. A
  switch whose value would make another key read differently is not applied and is
  reported (``held``): a section ``config.ini`` lacks while it has ``[DEFAULT]`` keys, or
  another key of the section that refers to the switched one.
- ``resolve`` reads each switch the way its feature does (``Switch.reads``, the module's own
  parser) for the loader, the run's report and the console alike.
- ``render`` writes the file the console saves.

The SSH server and the listeners never read this file.
"""

from __future__ import annotations

import configparser
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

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
ACTOR_MORE = ("With [actor] model on, the actor stage can ask the analyst model about sources "
              "this marked as research or scanners, within its call cap.")


def _indicators(raw: Optional[str]) -> Optional[bool]:
    from agents import indicators
    return indicators.enabled_value(raw)


def _behaviours(raw: Optional[str]) -> Optional[bool]:
    from agents import behaviours
    return behaviours.enabled_value(raw)


def _netclass(raw: Optional[str]) -> Optional[bool]:
    from agents import netclass
    return netclass.flag_value(raw)


def _engage(raw: Optional[str]) -> Optional[bool]:
    from agents import engage
    return engage.flag_value(raw)


def _rules(name: str) -> Callable[[Optional[str]], Optional[bool]]:
    def read(raw: Optional[str]) -> Optional[bool]:
        from agents import rulematch
        try:
            return rulematch.flag_value(raw, name)
        except rulematch.ConfigError:
            return None
    return read


def _actor(raw: Optional[str]) -> Optional[bool]:
    from agents import actor
    try:
        return actor.enabled_value(raw)
    except actor.ConfigError:
        return None


def _suricata_titles(raw: Optional[str]) -> Optional[bool]:
    from agents import suricata
    try:
        return suricata.flag_value(raw, "show_titles")
    except suricata.ConfigError:
        return None


def _actor_model(cp: configparser.ConfigParser) -> str:
    """Whether ``[actor] model`` is on in ``cp``, read by the actor module, and so which case
    of the ``[actor] enabled`` switch applies."""
    from agents import actor
    try:
        on = actor.model_value(_get(cp, "actor", "model"))
    except actor.ConfigError:
        return ("[actor] model in config.ini is a value its parser refuses, so the actor stage "
                "stops with an error and asks the analyst model nothing.")
    if on:
        return ("[actor] model is on in config.ini now: with this switch on, the actor stage "
                "asks the analyst model about sources, within [actor] max_calls_per_run.")
    return ("[actor] model is off in config.ini now: with this switch on, the actor stage "
            "writes assessments from its rules alone and asks the analyst model nothing.")


@dataclass(frozen=True)
class Switch:
    """One switched key: its ``[section] key``, the words its parser accepts, the label and
    one-line effect the Settings screen shows, the sentence a confirmation adds when the
    change turns it on (``on_note``) or off (``off_note``), its default, which processes
    pick a change up (``readers``), and ``reads``: the feature's own parser for a
    ``config.ini`` value (None when absent), giving on, off or None when it refuses the
    value. ``empty_is_default``: an empty value means the default, not a value. ``context``:
    a line the row and the confirmation add, read from ``config.ini`` as it is now."""
    section: str
    key: str
    label: str
    effect: str
    default: bool
    readers: tuple[str, ...]
    reads: Callable[[Optional[str]], Optional[bool]]
    on_note: str = ""
    off_note: str = ""
    accepted: tuple[str, ...] = ACCEPTED
    empty_is_default: bool = False
    context: Optional[Callable[[configparser.ConfigParser], str]] = None

    @property
    def id(self) -> str:
        return f"{self.section}.{self.key}"

    @property
    def name(self) -> str:
        return f"[{self.section}] {self.key}"


SWITCHES: tuple[Switch, ...] = (
    Switch("indicators", "enabled", "Indicators",
           "Label new records by the shipped and operator indicators.", True,
           (PIPELINE, CONSOLE_RESTART), _indicators,
           on_note="Indicator matches can trigger playbooks that use "
                   "indicator_confidence_at_least, which can notify through the connectors "
                   "config.ini turns on, and with [actor] model on the actor stage includes "
                   "them in what it sends the analyst model.",
           off_note=ACTOR_MORE),
    Switch("behaviours", "enabled", "Behaviour rules",
           "Match new records against the shipped and operator behaviour rules.", True,
           (PIPELINE, CONSOLE_RESTART), _behaviours,
           on_note="Behaviour matches can trigger playbooks that use behaviours_any, which "
                   "can notify through the connectors config.ini turns on (agentic_recon "
                   "ships on); a rule of a narrative kind can ask the analyst model about a "
                   "campaign within the existing call caps; and with [actor] model on the "
                   "actor stage includes the matches in what it sends the analyst model."),
    Switch("netclass", "enabled", "Network class",
           "Label each source's network (cloud, hosting, VPN, ISP, ...) from local data "
           "files.", True, (PIPELINE, CONSOLE_RESTART), _netclass,
           on_note="With [actor] model on, the actor stage includes each source's network "
                   "class in what it sends the analyst model.",
           off_note=ACTOR_MORE),
    Switch("netclass", "names", "Network owner names",
           "Use the owner-name words of the network class data as well as the AS numbers.",
           True, (PIPELINE, CONSOLE_RESTART), _netclass,
           on_note="With [actor] model on, the actor stage includes the network owner's name "
                   "in what it sends the analyst model.",
           off_note=ACTOR_MORE),
    Switch("engage", "enabled", "MITRE Engage labels",
           "Label each record with the MITRE Engage activities the sensor carried out, from "
           "local data files.", True, (PIPELINE, CONSOLE_RESTART), _engage,
           on_note="The console shows an Engage group on each record and in the Records "
                   "filter, and the digest adds one line of Engage coverage. Nothing is "
                   "sent anywhere.",
           off_note="The console and new digests show no Engage activities; python -m "
                    "agents engage still reports them."),
    Switch("rules", "yara_scan_events", "YARA over event text",
           "Scan event text with the YARA rules of the rule sources that are on, while rule "
           "matching runs.", True, (PIPELINE, LOOP_RESTART), _rules("yara_scan_events"),
           on_note="YARA matches on event text can trigger playbooks with rule conditions, "
                   "which can notify through the connectors config.ini turns on, and with "
                   "[actor] model on the actor stage includes their titles in what it sends "
                   "the analyst model.",
           empty_is_default=True),
    Switch("rules", "stix_feed_store", "STIX indicators in the feed store",
           "Match the simple indicators of STIX sources through the local feed store rather "
           "than in the match stage.", True, (PIPELINE, LOOP_RESTART),
           _rules("stix_feed_store"),
           on_note="The STIX sources' simple indicators come back as feed matches, which, "
                   "with [actor] model on, can make the actor stage ask the analyst model "
                   "about a source.",
           off_note="The STIX sources' simple indicators are matched in the match stage as "
                    "rule matches, which can trigger playbooks with rule conditions that can "
                    "notify through the connectors config.ini turns on, and with [actor] "
                    "model on the actor stage includes their titles in what it sends the "
                    "analyst model.",
           empty_is_default=True),
    Switch("actor", "enabled", "Actor assessment",
           "Assess each source of the kept records in every pipeline run and write one file "
           "per source to reports/actors/.", True, (PIPELINE, CONSOLE_RESTART), _actor,
           on_note="The actor stage runs in each pipeline run (run-all after triage, and the "
                   "actors command) and writes reports/actors/. While [actor] model is on in "
                   "config.ini it sends evidence rows about sources to the analyst model, "
                   "within [actor] max_calls_per_run: among them indicator, behaviour, feed "
                   "and rule matches with their titles, OTX pulse and MalwareBazaar rows, "
                   "network labels and location (docs/actor-assessment.md lists every row "
                   "and what is never sent).",
           off_note="The actor stage writes no assessment and makes no model call; the "
                    "console shows no assessment after a restart. Files already in "
                    "reports/actors/ stay on disk.",
           context=_actor_model),
    Switch("suricata", "show_titles", "Suricata rule titles",
           "Store and show Suricata rule titles in place of rule ids, while [suricata] is "
           "on.", True, (PIPELINE, CONSOLE_RESTART, LOOP_RESTART), _suricata_titles,
           on_note="Suricata alerts matched from now on are stored with their rule titles, "
                   "and the titles appear in the console, the digest, the triage records in "
                   "reports/, the evidence of queued approvals and their audit records, and "
                   "the actor stage's evidence rows, which go to the analyst model while "
                   "[actor] model is on. Matches stored while this was off keep their rule "
                   "ids. A rule set's licence may restrict passing its titles on.",
           off_note="Rule ids replace Suricata rule titles in matches stored from now on, and "
                    "in the console, new digests, approval evidence and the actor stage's "
                    "evidence rows. Files written while titles were on keep them: digests in "
                    "reports/daily/ (the console shows them as written), triage records in "
                    "reports/ and approval audit records in reports/response/; actor "
                    "assessment files keep them until the actor stage runs again.",
           empty_is_default=True),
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
    ("[ssh], [listeners], [honeypot], [budget], [ack_probe]", "the traps read config.ini "
     "themselves and never read the override"),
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
    # Set by a run (``agents.__main__._configuration``): why a listed switch was not applied.
    held: tuple = ()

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
    """The key's value in ``cp`` as the feature's module reads it (``[DEFAULT]`` included),
    or None when the section or the key is absent. Each module reads a section it does not
    find as absent, ``[DEFAULT]`` or not."""
    return _get(cp, switch.section, switch.key)


def _get(cp: configparser.ConfigParser, section: str, key: str) -> Optional[str]:
    if not cp.has_section(section):
        return None
    try:
        return cp.get(section, key, fallback=None)
    except configparser.Error:
        return cp.get(section, key, raw=True, fallback=None)


def module_value(cp: configparser.ConfigParser, switch: Switch) -> Optional[bool]:
    """What the feature's own parser makes of ``cp``: on, off, or None when it refuses the
    value."""
    return switch.reads(config_value(cp, switch))


def held(cp: configparser.ConfigParser, switch: Switch) -> str:
    """Why an override of ``switch`` cannot be applied to ``cp`` without another key reading
    differently, or "" when it can. A section ``config.ini`` lacks would take on every
    ``[DEFAULT]`` key once added; another key of the section that refers to the switched one
    (``%(key)s``) would change with it."""
    if not cp.has_section(switch.section):
        if cp.defaults():
            return (f"config.ini has no [{switch.section}] section and holds [DEFAULT] keys "
                    "an added section would take on; the section must exist in config.ini "
                    "for this switch to apply")
        return ""
    ref = re.compile(r"%\(\s*" + re.escape(switch.key) + r"\s*\)", re.IGNORECASE)
    for key, raw in cp.items(switch.section, raw=True):
        if key != switch.key and isinstance(raw, str) and ref.search(raw):
            return (f"another key of [{switch.section}] in config.ini refers to "
                    f"{switch.key}; the switch applies only when no other key refers to it")
    return ""


@dataclass(frozen=True)
class Reading:
    """One switch as a run would read it: ``config`` is what the feature makes of
    ``config.ini`` (None: refused), ``config_origin`` is ``config.ini`` or ``default``,
    ``held`` why an override is not applied (""), ``override`` the value in force from the
    file, ``effective`` and ``origin`` (``settings.toml``, ``config.ini`` or ``default``)
    what the run uses. ``context`` is the switch's ``context`` line for ``config.ini``
    ("" without one)."""
    switch: Switch
    raw: Optional[str]
    config: Optional[bool]
    config_origin: str
    held: str
    override: Optional[bool]
    effective: Optional[bool]
    origin: str
    context: str = ""


def resolve(cp: configparser.ConfigParser, values: dict) -> list:
    """Each switch, in the order of ``SWITCHES``, for ``config.ini`` as ``cp`` holds it and
    the override ``values`` (switch id -> on or off). The one place the loader, the run's
    report and the console decide what is applied."""
    out = []
    for s in SWITCHES:
        raw = config_value(cp, s)
        blank = raw is None or (s.empty_is_default and not raw.strip())
        reason = held(cp, s)
        listed = values.get(s.id)
        config = s.reads(raw)
        config_origin = "default" if blank else "config.ini"
        if listed is not None and not reason:
            effective, origin = listed, FILE_NAME
        else:
            effective, origin = config, config_origin
        out.append(Reading(s, raw, config, config_origin, reason, listed, effective, origin,
                           s.context(cp) if s.context else ""))
    return out


def apply(cp: configparser.ConfigParser, override: Override) -> tuple[list, list]:
    """Write the override's values into ``cp`` as ``"true"`` or ``"false"``. Returns (the
    names set, a line for each switch not applied and why). Only the switched key reads
    differently afterwards."""
    names, kept = [], []
    for r in resolve(cp, override.in_force):
        if r.override is None:
            continue
        if r.held:
            kept.append(f"{r.switch.name}: {r.held}")
            continue
        if not cp.has_section(r.switch.section):
            cp.add_section(r.switch.section)
        cp.set(r.switch.section, r.switch.key, "true" if r.override else "false")
        names.append(r.switch.name)
    return names, kept


def report(override: Override) -> Optional[str]:
    """One line for the run's log and summary, or None when there is nothing to say (no
    file, or a file that loaded and applied whole). Never a value from the file."""
    where = f"{FILE_NAME} in the state folder"
    if override.status == "unreadable":
        return f"{where} cannot be read ({override.reason}); config.ini alone decides this run"
    if override.status == "refused":
        return f"{where} is refused ({override.problem}); config.ini alone decides this run"
    parts = []
    if override.status == "loaded" and override.ignored:
        parts.append("left out, config.ini decides them: " + "; ".join(override.ignored))
    if override.held:
        parts.append("not applied, config.ini decides them: " + "; ".join(override.held))
    return f"{where}: " + ". ".join(parts) if parts else None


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
