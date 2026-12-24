"""CLI: python -m agents {triage,respond,digest,tune,detect,ship,run-all,queue,approve,reject,unblock,
enforce,playbooks,ui,stix,learned,analyses,behaviours,netclass,wordlists,feeds,bazaar,otx,
rules,ack-probe,engage}.

Directories:
- ``--data-dir``: the front-ends' data directory (log, sensor seed). Only read here, except
  by ``learned --forget`` and ``learned --clear``, which change the learned-reply store.
- ``--reports-dir``: triage records, digests, tuner records, honeytoken registry.
- ``--state-dir``: cursor, chain evidence ledger, tuner snapshots and state, analyst call counter
  (default ``<reports-dir>/state``).
- ``--overlay``: the tuner-owned overlay file.

``ship`` sends the event log to S3 when ``[connector.s3_events]`` is enabled, the tracked
export when ``[connector.tracked_export]`` is, fetches sightings when
``[connector.sightings]`` is, and looks up interesting sources in Shodan InternetDB when
``[connector.internetdb]`` is, and fetches the threat feeds that are due when ``[feeds]`` is;
``run-all`` runs it as its last step. With
``[connector.internetdb] mode = delivered`` ``run-all`` writes the wanted list, and
``[connector.internetdb_exchange]`` moves it and the answers through the object store
(``kind = s3``) or, with ``kind = lookup``, asks InternetDB itself in the process that runs
it (on AWS the exporter, never the agents container).
With ``[connector.otx]`` enabled ``run-all`` writes the OTX candidates file and the
process with ``submit = true`` (on AWS the exporter) adds them to the day's OTX pulse.

``wordlists fetch`` downloads the rule data files that ``path_set`` rules pin
(``paths_file``, ``paths_url``, ``paths_sha256``) into ``[behaviours] data_path``
(default ``detections/data``); ``wordlists verify`` checks them without a request.

``feeds fetch [--force] [<id>]`` fetches the enabled threat feeds that are due (``--force``:
all of them, or the one named) into the feed store; ``feeds status`` shows each feed's
state; ``feeds test <id>`` fetches and parses one feed without saving it (``agents.feeds``).

``bazaar lookup [--force] [<sha256>]`` asks MalwareBazaar about the captured uploads' hashes
that are due (``--force``: also those that are not; or the one named) and ``bazaar status``
shows the answers kept (``agents.bazaar``, ``[connector.malwarebazaar]``). ``ship`` and
``run-all`` run the lookup when it is enabled.

``otx lookup [--force]`` asks AlienVault OTX which pulses name the OTX candidates that are
due (``--force``: also those that are not); ``otx lookup --test <address>`` makes one
lookup and prints which of the fields read were in the answer; ``otx status`` shows the
answers kept, the day's lookups and the last run (``agents.otxlookup``, ``[connector.otx]
lookup``). ``ship`` and ``run-all`` run the lookup after the submission when it is on; the
actor stage shows the answers.

``rules match`` matches the new event log lines against the Sigma rules of the rule sources
that are on, scans the captured files in the quarantine with their YARA rules
(``agents.yaramatch``), and stores the matches; ``rules status`` shows each source's rules
loaded, left out and not applicable, its matches in the last day, the files scanned and the
cursor lag (``agents.rulematch``, ``[rules]``, off by default). ``run-all`` runs the match before triage when it is enabled,
and triage puts the stored matches on each record.

``ack-probe`` reads the log and counts the acknowledge probe's events per trap: connections
judged typed, sent or unknown, replies that carried the note, reactions (strict, loose,
stale) and sessions that closed with no reaction (``agents.ackprobe``). It reads only.

``engage`` reports the MITRE Engage activities the sensor carried out over the triage records
(``--day`` for one day, ``--json`` for JSON): records per activity, approach and goal, the
ATT&CK techniques each activity paired, the activities carried out sensor-wide and those no
feature carries out (``agents.engage``). It reads only.

``enforce <address>`` moves one tracked blocklist entry to enforced (``[respond]
track_before_enforce``).

``ui`` serves the operator console on loopback (``[ui]``; ``--bind``, ``--port``,
``--actions``, ``--by``, ``--external-host``). It reads the same directories, takes no run
lock and never calls a model. The sign-in token comes from ``WINNIE_UI_TOKEN`` or is
generated at start.

``learned`` shows and edits the persona's learned replies (``agents.learned``, the file
beside the budget state file): ``--stats`` (entries, and commands per reply step from the
event log), ``--list``, ``--candidates`` (commands that reach the model most often and are
not served), ``--forget <id>`` and ``--clear``. It prints plain text with attacker text
escaped, takes no run lock and never calls a model.

``stix`` writes the STIX 2.1 bundle (``[stix]``, off by default) to a local file;
``run-all`` does too when it is enabled. Nothing is sent anywhere (agents/stix.py).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from configparser import ConfigParser, Error as ConfigParserError
from pathlib import Path
from typing import Optional

from agents import REPO_ROOT, runtime
from agents.llm import DEFAULT_ANALYST_MODEL, BudgetedJsonLLM, DailyCallCounter, build_json_llm

log = logging.getLogger("agents")


def _load_config(path: Optional[str]) -> tuple[ConfigParser, Path, Optional[str]]:
    """Returns (config, base dir, error). A config that cannot be parsed is reported."""
    cp = ConfigParser()
    target = Path(path) if path else REPO_ROOT / "SSH" / "config.ini"
    if path and not target.exists():
        return cp, target.resolve().parent, f"config not found: {path}"
    if target.exists():
        try:
            # read_file, not read(): read() silently skips a file it cannot open (a directory,
            # no permission), which would look like an empty config.
            with open(target) as handle:
                cp.read_file(handle, source=str(target))
        except (ConfigParserError, UnicodeDecodeError, OSError) as exc:
            return ConfigParser(), target.resolve().parent, \
                f"config not readable: {type(exc).__name__}"
    return cp, target.resolve().parent, None


def _configuration(path: Optional[str], state: Path):
    """The configuration every command runs on: ``config.ini`` (``_load_config``) with the
    feature switches of ``<state>/settings.toml`` applied (``agents.switches``). Returns
    (config, base dir, error, the override as read, ``config.ini`` alone). ``state`` comes
    from the command line only, so nothing in either file moves it. A file that cannot be
    read or whose content is refused leaves ``config.ini`` alone in force, said once."""
    import copy
    import dataclasses

    from agents import switches

    cp, base, error = _load_config(path)
    override = switches.read(state)
    ini = copy.deepcopy(cp) if override.in_force else cp
    _set, kept = switches.apply(cp, override)
    if kept:
        override = dataclasses.replace(override, held=tuple(kept))
    note = switches.report(override)
    if note:
        log.warning("%s", note)
    return cp, base, error, override, ini


def _resolve(base: Path, value: str) -> Path:
    p = Path(value)
    return p if p.is_absolute() else base / p


def _llm(args, cp: ConfigParser, state_dir: Path, max_calls: int):
    if args.no_llm:
        return None
    agents_cfg = cp["agents"] if "agents" in cp else {}
    inner = build_json_llm(cp, args.model)
    if inner is None:
        log.warning("running without a model (SSH sessions and campaigns get deterministic "
                    "records)")
        return None
    daily = DailyCallCounter(state_dir / "analyst_calls.json",
                             int(agents_cfg.get("max_analyst_calls_per_day", 500)))
    return BudgetedJsonLLM(inner, max_calls, daily)


def _scenario(cp: ConfigParser, data_dir: Path, overlay: Path):
    if "scenario" not in cp or not cp["scenario"].get("active", "").strip():
        return None
    from scenarios.loader import load_scenario

    seed = runtime.sensor_seed(cp, data_dir, create=False)
    if seed is None:
        log.warning("no sensor seed in %s yet (the front-ends create it); honeytokens and "
                    "scenario data are unavailable this run", data_dir)
        return None
    return load_scenario(cp["scenario"]["active"].strip(), seed, overlay)


UI_TOKEN_ENV = "WINNIE_UI_TOKEN"  # noqa: S105 - the variable's name, not a value


def _ui(args, cp: ConfigParser, base: Path, *, data_dir: Path, reports: Path, state: Path,
        detections: Path, overlay: Path, source_state: Path, log_path: Optional[str],
        cfg_error: Optional[str] = None,
        ini_cp: Optional[ConfigParser] = None) -> dict:
    """Serve the operator console until interrupted. The token is never read from the
    config file: ``WINNIE_UI_TOKEN`` or a fresh one (``serve`` logs the sign-in link).
    ``cp`` is the configuration with the feature switches applied at start; ``ini_cp`` is
    ``config.ini`` alone, which the Settings screen lists."""
    ini_cp = cp if ini_cp is None else ini_cp
    from agents import knownsources
    from agents.budget import BudgetConfig
    from agents.respond import RespondSettings
    from agents.ui.activity import DEFAULT_MAX_ENTRIES, MAX_ENTRIES, MIN_ENTRIES
    from agents import indicators as indicators_mod
    from agents.triage import clean_text
    from agents.ui.api import MAP_LABEL_MAX, Api, ApiLimits, ApiPaths, parse_map_home
    from agents.ui.server import UiSettings, serve

    ui_cfg = cp["ui"] if "ui" in cp else {}
    agents_cfg = cp["agents"] if "agents" in cp else {}
    operator = (args.by or str(ui_cfg.get("operator", ""))).strip()[:64]
    try:
        settings = UiSettings(
            bind=args.bind or str(ui_cfg.get("bind", "127.0.0.1")).strip() or "127.0.0.1",
            port=args.port if args.port is not None else int(ui_cfg.get("port", 8480)),
            actions=args.actions or str(ui_cfg.get("actions", "false")).strip().lower()
            in ("1", "true", "yes", "on"),
            operator=operator,
            allow_non_loopback=args.allow_non_loopback,
            token=os.environ.get(UI_TOKEN_ENV, ""),
            # Validated by build_server; an empty --external-host turns the config value off.
            external_host=args.external_host if args.external_host is not None
            else str(ui_cfg.get("external_host", "")).strip())
        analyst_cap = int(agents_cfg.get("max_analyst_calls_per_day", 500))
        activity_entries = min(MAX_ENTRIES, max(MIN_ENTRIES, int(ui_cfg.get(
            "activity_entries", DEFAULT_MAX_ENTRIES))))
    except ValueError:
        return {"error": "[ui] port or activity_entries, or [agents] "
                         "max_analyst_calls_per_day, is not a number"}
    try:
        map_home = parse_map_home(ui_cfg.get("map_home", ""))
    except ValueError as exc:
        return {"error": str(exc)}
    map_label = clean_text(str(ui_cfg.get("map_label", "")), MAP_LABEL_MAX).strip()
    # Why the console could not use a section, for the Settings screen; fixed text, or a
    # message that names no configured value.
    problems: dict[str, str] = {}
    defaults_used = "a value is not valid, so it uses the defaults (see the console log)"
    # The known sources the console hides and refuses to act on: [known_sources] and the
    # console's own file, re-read when the file changes. A malformed file leaves the
    # config.ini entries in force; the Settings screen shows the problem.
    known = knownsources.for_console(cp, state)
    try:
        respond_settings = RespondSettings.from_config(cp["respond"] if "respond" in cp
                                                       else {})
    except ValueError as exc:
        log.warning("%s; the console uses the [respond] defaults", str(exc)[:200])
        respond_settings = RespondSettings()
        problems["respond"] = defaults_used
    budget_state, token_cap = data_dir / "budget_state.json", None
    try:
        budget = BudgetConfig.from_config(cp, str(base), str(data_dir))
        budget_state = Path(budget.state_file) if budget.state_file else budget_state
        token_cap = budget.max_tokens_per_day
    except ValueError:
        pass
    from agents.ship import sensor_label
    from agents.sightings import ConfigError as SightingsConfigError
    from agents.sightings import SightingsSettings

    from agents.enrich import from_config as geo_from_config
    from agents.internetdb import reader_from_config as internetdb_reader

    geo = geo_from_config(cp)
    if geo.attribution:
        import dataclasses

        settings = dataclasses.replace(settings, attribution=geo.attribution)
    try:
        sightings = SightingsSettings.from_config(cp)
    except SightingsConfigError as exc:
        log.warning("%s; the console uses the [sightings] defaults", str(exc)[:200])
        sightings = SightingsSettings()
        problems["sightings"] = defaults_used
    from agents import feeds

    feed_settings, feed_error = None, ""
    try:
        feed_settings = feeds.FeedsSettings.from_config(cp, state, detections)
    except feeds.ConfigError as exc:
        feed_error = str(exc)[:200]
        log.warning("%s; the console's Feeds screen is read-only", feed_error)
        problems["feeds"] = feed_error      # names the key and its limits, never a value
    from agents import suricata

    try:
        suricata_settings = suricata.SuricataSettings.from_config(cp)
        suricata_titles: Optional[bool] = suricata_settings.show_titles
        suricata_on = suricata_settings.enabled
    except Exception:  # noqa: BLE001 - an unreadable [suricata] hides every rule title
        suricata_titles, suricata_on = None, False
        problems["suricata"] = "a value is not valid, so it hides every rule title"
    try:
        from agents import rulematch

        rules_on = rulematch.RulesSettings.from_config(cp, state, detections).enabled
    except Exception:  # noqa: BLE001 - an unreadable [rules] counts as rule matching off
        rules_on = False
        problems["rules"] = "a value is not valid, so it counts rule matching as off"
    from agents.ui import settingsscreen

    file_state, file_problem = settingsscreen.file_state(ini_cp, cfg_error)
    configuration = settingsscreen.configuration(settingsscreen.from_running(ini_cp),
                                                 file_state, file_problem, problems)
    from agents import switches

    # Each switched key as this console runs on it; the Settings screen reads config.ini as
    # it is now, the way every command loads it, for its rows and for each save.
    switch_running = {s.id: switches.module_value(cp, s) for s in switches.SWITCHES}

    def switch_config() -> Optional[ConfigParser]:
        fresh, _base, error = _load_config(args.config)
        return None if error else fresh
    from agents.actor import enabled as actor_enabled
    from agents import engage

    engage_data, engage_why = engage.from_config(cp)
    if engage_data is None and not engage_why.startswith("off"):
        log.warning("console: no Engage labels: %s", engage_why)

    # The indicators: [indicators] and the operator's file in the state folder, re-read when
    # the file changes.
    live_indicators = indicators_mod.for_console(cp, state)
    # The behaviour rules likewise: [behaviours] and the operator's behaviours.toml.
    from agents import behaviours as behaviours_mod

    live_behaviours = behaviours_mod.for_console(cp, state)

    def shipped_rules():
        # The configured shipped rules, listed even when their section is off; the console
        # adds the operator's indicators and behaviour rules after them.
        from agents.behaviours import load_rules, paths_from_config

        def on(section: str) -> bool:
            value = cp[section].get("enabled", "true") if section in cp else "true"
            return str(value).strip().lower() in ("1", "true", "yes", "on")

        rules_dir, data_dir = paths_from_config(cp)
        return (live_indicators.listing(), load_rules(rules_dir, data_dir),
                {"indicators": on("indicators"), "behaviours": on("behaviours")})

    api = Api(ApiPaths(reports=reports, state=state, data=data_dir, detections=detections,
                       overlay=overlay, source_state=source_state,
                       log=Path(log_path) if log_path else None, budget_state=budget_state),
              settings=respond_settings,
              limits=ApiLimits(analyst_calls_per_day=analyst_cap,
                               frontend_tokens_per_day=token_cap,
                               activity_entries=activity_entries),
              # Decisions use what approve / reject / unblock use, re-read per decision so
              # a bad [respond] refuses them rather than acting on the defaults above.
              operator=operator,
              # The known sources too: the union as it is on disk at each decision.
              respond_settings=lambda: runtime.respond_settings(cp, state),
              connectors=lambda: runtime.respond_connectors(cp, state),
              sensor=sensor_label(cp), sightings=sightings, geo=geo,
              shodan=internetdb_reader(cp, state), indicators=live_indicators,
              behaviours=live_behaviours,
              map_home=map_home, map_label=map_label, rule_kinds=_rule_kinds(cp),
              feed_settings=feed_settings, feed_settings_error=feed_error,
              suricata_show_titles=suricata_titles, suricata_on=suricata_on,
              rules_on=rules_on, shipped_rules=shipped_rules,
              actor_enabled=actor_enabled(cp),
              # _run has refused a malformed [known_sources] before the console starts.
              known_sources=known,
              # The Settings screen reads [known_sources] as config.ini holds it now, to
              # show a name added there later as a clash.
              known_config=None if cfg_error else knownsources.config_reader(
                  args.config or REPO_ROOT / "SSH" / "config.ini"),
              known_published=knownsources.published_path(cp, base, args.overlay)
              is not None,
              actions=settings.actions, configuration=configuration,
              switch_config=switch_config, switch_running=switch_running,
              engage=engage_data)
    try:
        serve(settings, api)
    except (ValueError, OSError) as exc:
        # build_server refuses a non-loopback bind, a bad port, a bad external name or a
        # short token; the message names only settings, never the token.
        reason = getattr(exc, "strerror", None) or type(exc).__name__
        msg = str(exc)[:300] if isinstance(exc, ValueError) else \
            f"cannot listen on {settings.bind}:{settings.port} ({reason})"
        log.error("%s", msg)
        return {"error": msg}
    return {"status": "stopped"}


def _learned(args, cp: ConfigParser, base: Path, data_dir: Path, log_path: Optional[str]) -> dict:
    """``learned``: one action on the learned-reply store. Returns a summary with the plain
    text to print under ``text``."""
    from agents import learned
    from agents.budget import BudgetConfig
    from agents.hooks import learned_settings

    try:
        enabled, min_sessions, max_entries = learned_settings(cp)
        state_file = BudgetConfig.from_config(cp, str(base), str(data_dir)).state_file
    except ValueError as exc:
        return {"error": str(exc)[:200]}
    path = learned.path_beside(state_file)
    if path is None:
        return {"error": "[budget] state_file is empty: learned replies are kept in memory"}
    store = learned.LearnedStore(path, max_entries, min_sessions)
    if args.forget is not None:
        if not learned.valid_id(args.forget):
            return {"error": "an entry id is 16 lowercase hex characters"}
        removed = store.forget(args.forget)
        if removed is None:
            return {"error": f"cannot write {path}"}
        return {"text": f"{args.forget}: {'forgotten' if removed else 'not found'}",
                "forgotten": removed}
    if args.clear:
        count = store.clear()
        if count is None:
            return {"error": f"cannot write {path}"}
        return {"text": f"cleared {count} entries", "cleared": count}
    if args.list:
        text, summary = learned.list_text(store)
    elif args.candidates:
        text, summary = learned.candidates_text(store)
    else:
        text, summary = learned.stats_text(store, log_path)
    if store.read_error is not None:
        return {"error": f"cannot read {path}: {store.read_error[:100]}"}
    if not enabled:
        text = "[llm] learned_replies is off: the store is not used.\n" + text
    return {"text": text, **summary}


def _analyses(args, cp: ConfigParser, state: Path) -> dict:
    """``analyses``: one action on the stored triage analyses. Returns a summary with the
    plain text to print under ``text``."""
    from agents import analyses

    try:
        reuse = analyses.settings(cp)
    except ValueError as exc:
        return {"error": str(exc)[:200]}
    path = analyses.path_in(state)
    store = analyses.AnalysisStore(path, reuse.days, reuse.max_uses, reuse.max_entries)
    if args.forget is not None:
        if not analyses.valid_short(args.forget):
            return {"error": "an analysis id is 16 lowercase hex characters"}
        removed = store.forget(args.forget)
        if removed is None:
            return {"error": f"cannot write {path}"}
        return {"text": f"{args.forget}: {'forgotten' if removed else 'not found'}",
                "forgotten": bool(removed)}
    if args.clear:
        count = store.clear()
        if count is None:
            return {"error": f"cannot write {path}"}
        return {"text": f"cleared {count} entries", "cleared": count}
    if args.list:
        text, summary = analyses.list_text(store)
    else:
        text, summary = analyses.stats_text(store)
    if store.read_error is not None:
        text = f"cannot read {path} ({store.read_error[:100]}): triage starts it empty\n" + text
        summary["read_error"] = store.read_error[:100]
    if not reuse.enabled:
        text = "[agents] analysis_reuse is off: the store is not used.\n" + text
    return {"text": text, **summary}


def _rule_kinds(cp: ConfigParser) -> dict[str, str]:
    """Each behaviour rule's kind by id: the configured rules, or the shipped ones when
    ``[behaviours]`` is off, as the console reads them. Empty when they do not load."""
    try:
        from agents.behaviours import from_config, load_rules

        return (from_config(cp) or load_rules()).kinds()
    except Exception:  # noqa: BLE001 - a digest label only
        return {}


def _behaviours(cp: ConfigParser, log_path: Optional[str], sample: int = 5,
                use_rdns: bool = False, validate: bool = False,
                rules_path: Optional[str] = None, state: Optional[Path] = None) -> dict:
    """``behaviours``: the configured behaviour rules and indicators evaluated over the log,
    read only (no model, no records, and nothing written to the state directory), with each
    record's identity counted per class; known sources (``[known_sources]``) are left out. Reverse DNS stays off unless ``use_rdns`` (its
    cache is then kept in memory). The report, as JSON, is printed under ``text``. Rules
    inactive until their data file is in place are listed under ``inactive_rules``; they
    are not an error. With ``validate`` and no log, only the rule files are checked: a
    refused file is an error. ``rules_path`` (``--rules``), a folder of rule files or one
    file, is read in place of ``[behaviours] path`` and the operator's rules, so one log can
    be checked against copies of a rule with other thresholds. Without it, the operator's
    rules in ``state``'s ``behaviours.toml`` follow the shipped ones, as in triage. The
    operator's choices in ``state``'s ``rule_choices.toml`` (the console's Rules screen)
    turn rules and indicators on or off as in triage; rules read with ``--rules`` are taken
    as written."""
    from agents import rulechoices
    from agents.behaviours import load_all as load_rules_all
    from agents.behaviours import load_rules, paths_from_config
    from agents.indicators import load_all as load_indicators
    from agents.rdns import from_config as rdns_from_config
    from agents.triage import behaviour_report

    rules_dir, data_dir = paths_from_config(cp)
    if rules_path is not None:
        rules_dir = Path(rules_path)
        if not (rules_dir.is_dir() or rules_dir.is_file()):
            return {"error": f"no rule folder or file at {rules_path}"}
    if validate and not (log_path and Path(log_path).is_file()):
        rules = load_rules(rules_dir, data_dir)
        report = {"rules_loaded": len(rules.rules), "rule_errors": rules.errors,
                  "inactive_rules": rules.inactive}
        out = {"text": json.dumps(report, indent=2), **report}
        if rules.errors:
            out["error"] = f"{len(rules.errors)} behaviour rule file(s) or rules refused"
        return out
    if not log_path or not Path(log_path).is_file():
        return {"error": f"no log file at {log_path}"}
    choices, choices_error = rulechoices.load_or_default(state)
    if rules_path is not None:
        rules = load_rules(rules_dir, data_dir)
    else:
        rules = rulechoices.apply_behaviours(load_rules_all(cp, state), choices)
    if rules is None:
        return {"error": "[behaviours] enabled is off"}
    indicators = rulechoices.apply_indicators(load_indicators(cp, state), choices)
    rdns = rdns_from_config(cp, None, force=True) if use_rdns else None
    from agents import knownsources

    # _run has refused malformed known sources before this command runs.
    report = behaviour_report(log_path, rules, indicators=indicators, rdns=rdns, sample=sample,
                              known=knownsources.union(cp, state))
    report["rule_errors"] = rules.errors
    report["inactive_rules"] = rules.inactive
    report["indicator_errors"] = indicators.errors if indicators is not None else []
    report["rules_off_by_choice"] = sorted(
        [f"behaviour {r}" for r, on in choices.behaviours.items()
         if not on and rules_path is None]
        + [f"indicator {r}" for r, on in choices.indicators.items() if not on])
    if choices_error:
        report["rule_choices_error"] = choices_error
    out = {"text": json.dumps(report, indent=2), **{k: v for k, v in report.items()
                                                     if k not in ("rules", "indicators",
                                                                  "identity")}}
    if validate and rules.errors:
        out["error"] = f"{len(rules.errors)} behaviour rule file(s) or rules refused"
    return out


def _ack_probe(log_path: Optional[str]) -> dict:
    """``ack-probe``: the acknowledge probe's events in the log counted per trap
    (``agents.ackprobe.report``), read only. The report, as JSON, is printed under
    ``text``."""
    from agents import ackprobe, normevent
    from agents.sessions import iter_records

    if not log_path or not Path(log_path).is_file():
        return {"error": f"no log file at {log_path}"}
    report = ackprobe.report(normevent.normalize(rec)
                             for _start, _end, rec in iter_records(log_path) if rec)
    return {"text": json.dumps(report, indent=2), **report}


def _engage(cp: ConfigParser, reports: Path, known, day: Optional[str],
            as_json: bool) -> dict:
    """``engage``: the MITRE Engage coverage over the triage records in ``reports`` (records
    of known sources left out), or one day's with ``--day``. Read only. The report is printed
    under ``text``, as plain text or with ``--json`` as JSON."""
    import datetime

    from agents import engage
    from agents.triage import _day_of, load_records

    if day is not None:
        try:
            if len(day) != 10:
                raise ValueError
            datetime.date.fromisoformat(day)
        except ValueError:
            return {"error": "--day must be YYYY-MM-DD"}
    try:
        data = engage.load()
    except engage.DataError as exc:
        return {"error": str(exc)[:200]}
    records = [r for r in load_records(reports, known)
               if day is None or _day_of(r) == day]
    report = engage.coverage(records, data)
    report["enabled"] = engage.enabled(cp)
    if day is not None:
        report["day"] = day
    shown = json.dumps(report, indent=2) if as_json else engage.text(report, day)
    return {"text": shown, **report}


def _wordlists(cp: ConfigParser, action: Optional[str], transport=None,
               resolver=None) -> dict:
    """``wordlists fetch`` downloads each rule data file the behaviour rules pin into the
    data folder; ``wordlists verify`` checks them with no request. Any file not written
    (fetch) or not present and matching (verify) is an error."""
    from agents import wordlists
    from agents.behaviours import paths_from_config

    if action not in ("fetch", "verify"):
        return {"error": "wordlists takes fetch or verify"}
    rules_dir, data_dir = paths_from_config(cp)
    if action == "fetch":
        report = wordlists.fetch(rules_dir, data_dir, transport=transport, resolver=resolver)
    else:
        report = wordlists.verify(rules_dir, data_dir)
    out = {"text": wordlists.text(report, action), **report}
    if not report["ok"]:
        out["error"] = "not every rule data file is present and matching" \
            if action == "verify" else "not every rule data file was fetched"
    return out


def _feeds(cp: ConfigParser, args, state: Path, detections: Path, transport=None,
           resolver=None) -> dict:
    """``feeds fetch|status|test``: see ``agents.feeds.command``."""
    from agents import feeds

    try:
        settings = feeds.FeedsSettings.from_config(cp, state, detections)
    except feeds.ConfigError as exc:
        return {"error": str(exc)[:200]}
    return feeds.command(settings, args.target, args.item, state, force=args.force,
                         dry_run=args.dry_run, transport=transport, resolver=resolver)


def _bazaar(cp: ConfigParser, args, state: Path, base, networks, transport=None,
            resolver=None) -> dict:
    """``bazaar lookup|status``: see ``agents.bazaar.command``. ``networks`` is a callable
    giving the networks whose uploads are never looked up; it may raise ValueError."""
    from agents import bazaar, otx

    try:
        settings = bazaar.BazaarSettings.from_config(cp)
    except bazaar.ConfigError as exc:
        return {"error": f"[{bazaar.SECTION}]: {str(exc)[:200]}"}
    excluded: list = []
    if args.target == "lookup" and settings.enabled:
        try:
            excluded = networks() + otx.own_networks(cp)
        except ValueError as exc:
            return {"error": f"[respond]: {str(exc)[:160]}; nothing looked up"}
    return bazaar.command(settings, args.target, args.item, state,
                          otx.quarantine_dir(cp, base, args.data_dir), otx.max_file_bytes(cp),
                          excluded, force=args.force, dry_run=args.dry_run,
                          transport=transport, resolver=resolver)


def _otx_lookup(cp: ConfigParser, args, state: Path, reports: Path, networks, known,
                transport=None, resolver=None) -> dict:
    """``otx lookup|status``: see ``agents.otxlookup.command``. ``networks`` is a callable
    giving ``[respond] never_act_on``; it may raise ValueError. ``networks`` and the
    blocklist file come from ``[respond]`` only for a lookup."""
    from agents import otx, otxlookup
    from agents.respond import tracked_target

    try:
        settings = otx.OtxSettings.from_config(cp)
    except otx.ConfigError as exc:
        return {"error": f"[{otx.SECTION}]: {str(exc)[:200]}"}
    excluded: list = []
    candidates = None
    if args.target == "lookup" and settings.enabled and settings.lookup == "on":
        try:
            excluded = networks() + otx.own_networks(cp)
            blocklist_file = runtime.respond_settings(cp, state).blocklist_file
        except ValueError as exc:
            return {"error": f"[respond]: {str(exc)[:160]}; nothing looked up"}
        candidates = otx.candidates_path(settings,
                                         tracked_target(reports, blocklist_file).parent)
    return otxlookup.command(settings, args.target, state, candidates, excluded, known=known,
                             test=args.test, force=args.force, dry_run=args.dry_run,
                             transport=transport, resolver=resolver)


def _analyses_store(cp: ConfigParser, state: Path, llm):
    """The stored-analyses store for a triage run, or None (reuse off, no model, or a bad
    setting, which is logged)."""
    if llm is None:
        return None
    from agents import analyses

    try:
        reuse = analyses.settings(cp)
    except ValueError as exc:
        log.warning("%s; stored analyses are not used this run", str(exc)[:200])
        return None
    if not reuse.enabled:
        return None
    return analyses.AnalysisStore(analyses.path_in(state), reuse.days, reuse.max_uses,
                                  reuse.max_entries)


def _actors_on(cp: ConfigParser) -> bool:
    """Whether run-all runs the actor stage: ``[actor] enabled`` (on by default). A section
    that does not read runs the stage, which then reports the error."""
    from agents import actor

    try:
        return actor.ActorSettings.from_config(cp).enabled
    except actor.ConfigError:
        return True


def _actor_view(cp: ConfigParser, reports: Path, source: Optional[str], as_json: bool,
                state: Path, detections: Path) -> dict:
    """``actors --source <addr>``: one stored assessment, read only, with rule titles
    hidden as ``[feeds]`` and ``[suricata]`` say now."""
    from agents import actor, ruletitles

    try:
        settings = actor.ActorSettings.from_config(cp)
    except actor.ConfigError as exc:
        return {"error": str(exc)[:200]}
    return actor.command(reports, source, as_json, settings,
                         ruletitles.from_config(cp, state, detections))


def _netclass(cp: ConfigParser, validate: bool = False) -> dict:
    """``netclass``: the network-class data and range files ``[netclass]`` names, what
    loaded from each, and the files or entries refused. Reads only; with ``--validate`` a
    refused file is an error."""
    from agents.netclass import ConfigError, NetSettings, check

    try:
        settings = NetSettings.from_config(cp)
    except ConfigError as exc:
        return {"error": str(exc)}
    out = check(settings)
    if validate and out["errors"]:
        out["error"] = f"{len(out['errors'])} file(s) or entries refused"
    return out


def _known(cp: ConfigParser, state: Path, target: Optional[str],
           address: Optional[str]) -> dict:
    """``known``: the known sources (``[known_sources]`` and the console's entries) with
    their network counts; ``known check <address>``: the entry that holds an address, or
    that none does. Reads only."""
    from agents import knownsources

    try:
        known = knownsources.union(cp, state)
    except knownsources.ConfigError as exc:
        return {"error": str(exc)}
    if target is None:
        entries = known.summary()
        lines = [f"{e['name']}: {e['networks']} address(es) or range(s)" for e in entries]
        return {"entries": entries,
                "text": "\n".join(lines) if lines else "no known sources ([known_sources] "
                                                        "and the console list are empty)"}
    if target != "check":
        return {"error": "known takes no argument, or check <address>"}
    text = (address or "").strip()
    if not text or len(text) > knownsources.MAX_ADDRESS_CHARS:
        return {"error": "known check: give one IPv4 or IPv6 address"}
    import ipaddress

    try:
        ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return {"error": "known check: not an IPv4 or IPv6 address"}
    name = known.entry_for(text)
    return {"address": text, "entry": name,
            "text": f"{text}: known source '{name}'" if name
            else f"{text}: not a known source"}


# Commands whose work reads sources: a malformed [known_sources] stops them, as a bad
# [respond] never_act_on does, rather than judge, act on or share a known source.
_KNOWN_REQUIRED = ("triage", "respond", "digest", "tune", "detect", "ship", "run-all",
                   "queue", "approve", "reject", "unblock", "enforce", "ui", "stix",
                   "behaviours", "bazaar", "otx", "rules", "match", "actors", "engage")
# Pipeline commands: each publishes the console's known sources for the traps
# (``knownsources.publish_console``) once it has read them, unless ``_publishes_known``
# finds the run reads only.
_PUBLISHES_KNOWN = ("run-all", "triage", "respond", "digest", "tune", "detect", "ship",
                    "stix", "rules", "actors")


def _publishes_known(args) -> bool:
    """Whether this run publishes (or withdraws) the console's known sources: a pipeline
    stage that writes. A dry run, ``rules status``, ``actors --source`` or ``--json`` (a
    stored assessment) and ``tune --history`` only read, and write nothing beside the
    overlay. A process that reads the published file (``WINNIE_KNOWN_PUBLISHED``) never
    publishes."""
    from agents import knownsources

    if args.dry_run or args.command not in _PUBLISHES_KNOWN \
            or knownsources.published_reader() is not None:
        return False
    if args.command == "rules":
        return args.target == "match"
    if args.command == "actors":
        return args.source is None and not args.json
    if args.command == "tune":
        return not args.history
    return True


def _match_loop(cp, *, state: Path, reports: Path, data_dir, log_path, source_state,
                rules_settings, respond_settings, respond_enabled: bool) -> dict:
    """``match --follow``: run the match loop until SIGTERM or SIGINT. See
    ``agents.matchloop``."""
    from agents import matchloop, rulematch
    from agents.source_state import source_state_path

    try:
        settings = rules_settings()
        loop_settings = matchloop.LoopSettings.from_config(cp)
    except rulematch.ConfigError as exc:
        return {"error": str(exc)[:200]}
    if not settings.enabled:
        return {"error": "[rules] enabled is off; the match loop has nothing to do"}
    if not log_path:
        return {"error": "no event log: pass --log or set [honeypot] log_file"}
    try:
        rs = respond_settings()
    except ValueError as exc:
        # Without a valid never_act_on list no address is safe to act on.
        return {"error": f"[respond]: {str(exc)[:160]}"}
    try:
        seed = runtime.sensor_seed(cp, data_dir, create=False)
    except Exception as exc:  # noqa: BLE001 - without a seed no token is planted
        log.warning("match loop: no sensor seed (%s); plant_token steps wait for the hourly "
                    "run", type(exc).__name__)
        seed = None
    from agents import knownsources

    loop = matchloop.MatchLoop(settings, loop_settings, state, log_path,
                               source_state_file=source_state_path(source_state),
                               reports_dir=reports, respond_settings=rs,
                               respond_enabled=respond_enabled, seed=seed,
                               known_now=lambda: (knownsources.union(cp, state),
                                                  respond_settings()))
    log.info("match loop started: every %g s at most, idle up to %g s",
             loop_settings.follow_interval_s, loop_settings.follow_max_idle_s)
    try:
        return loop.run()
    except matchloop.LoopRunning as exc:
        log.error("%s", exc)
        return {"error": str(exc)}
    except OSError as exc:
        return {"error": f"cannot use the state directory {state} "
                         f"({exc.strerror or type(exc).__name__})"}


def _decide_bulk(args, ids: list, state: Path, reports: Path, detections: Path, settings,
                 connectors, sensor, titles=None) -> dict:
    """``approve`` / ``reject`` with several ids, ``--all`` (and its filters) or
    ``--dry-run``: each item through the single-item call, one after another."""
    from agents.respond import (BulkError, approve, bulk_decide, bulk_text, new_batch,
                                reject, select_pending)

    verb = args.command
    filtered = any(v is not None for v in (args.playbook, args.action, args.source))
    if args.all and ids:
        return {"error": "give approval ids or --all, not both"}
    if filtered and not args.all:
        return {"error": "--playbook, --action and --source select with --all"}
    if args.all and verb == "approve" and not filtered:
        return {"error": "approve --all needs at least one of --playbook, --action or --source"}
    if not args.all and not ids:
        return {"error": f"{verb}: give one or more approval ids, or --all"}
    if args.all:
        try:
            ids = select_pending(state, playbook=args.playbook, action=args.action,
                                 source=args.source)
        except ValueError:
            return {"error": "--source must be an address or IPv6 /64"}
    if verb == "approve":
        conns = connectors()
        sensor_name = sensor()
    batch = new_batch(len(dict.fromkeys(ids)), "cli")

    def run(aid: str) -> dict:
        if verb == "approve":
            return approve(aid, state, reports, detections, connectors=conns, by=args.by,
                           blocklist_file=settings.blocklist_file,
                           blocklist_format=settings.blocklist_format,
                           blocklist_ttl_days=settings.blocklist_ttl_days,
                           expired_suppress_hours=settings.expired_suppress_hours,
                           never_act_on=settings.never_act_on,
                           track_before_enforce=settings.track_before_enforce,
                           sensor=sensor_name, batch=batch, titles=titles)
        return reject(aid, state, by=args.by, suppress_hours=settings.reject_suppress_hours,
                      reports_dir=reports, batch=batch, titles=titles)

    try:
        out = bulk_decide(verb, ids, state, run, dry_run=args.dry_run)
    except BulkError as exc:
        return {"error": str(exc)}
    out["text"] = bulk_text(verb, out, dry_run=args.dry_run)
    if not args.dry_run:
        out["batch"] = batch["id"]
    if out["failed"] and not args.dry_run:
        out["error"] = f"{out['failed']} of {out['total']} items were not " + \
            ("approved" if verb == "approve" else "rejected")
    return out


def _run(argv=None, rotation: Optional[dict] = None) -> dict:
    """Parse args and run the requested agents. Returns a summary dict (also used by tests).
    ``rotation``, when given, is filled with what ``log_rotation_status`` needs."""
    parser = argparse.ArgumentParser(prog="python -m agents", description=__doc__)
    parser.add_argument("command", choices=["triage", "respond", "digest", "tune", "detect",
                                            "ship", "run-all", "queue", "approve", "reject", "unblock",
                                            "enforce", "playbooks", "ui", "stix", "learned",
                                            "analyses", "behaviours", "netclass",
                                            "wordlists", "feeds", "bazaar", "otx", "rules",
                                            "match", "known", "actors", "ack-probe",
                                            "engage"])
    parser.add_argument("target", nargs="?", help="approval id for approve / reject; address "
                                                  "or network for unblock; address for "
                                                  "enforce; fetch or verify for wordlists; "
                                                  "fetch, status or test for feeds; lookup "
                                                  "or status for bazaar and otx; match or "
                                                  "status for rules; check for known")
    parser.add_argument("item", nargs="?", help="feeds fetch / test: the feed id; bazaar "
                                                "lookup: one SHA-256; approve / reject: "
                                                "another approval id; known check: an "
                                                "address")
    parser.add_argument("more", nargs="*", help="approve / reject: more approval ids")
    parser.add_argument("--force", action="store_true",
                        help="feeds fetch: fetch even when a feed is not due; bazaar lookup, "
                             "otx lookup: look up even what is not due")
    parser.add_argument("--test", default=None, metavar="ADDRESS",
                        help="otx lookup: look up this one address (or SHA-256) and print "
                             "which fields the answer held; nothing is stored")
    parser.add_argument("--log", help="honeypot JSON-lines log (default: [honeypot] log_file)")
    parser.add_argument("--config", help="path to SSH/config.ini (read only)")
    parser.add_argument("--dry-run", action="store_true", help="print what would change, write nothing")
    parser.add_argument("--data-dir", default=None, help="front-end data dir (read only)")
    parser.add_argument("--reports-dir", default=None, help="default: <repo>/reports")
    parser.add_argument("--state-dir", default=None, help="default: <reports-dir>/state")
    parser.add_argument("--detections-dir", default=None, help="default: <repo>/detections")
    parser.add_argument("--overlay", default=None, help="default: [scenario] overlay or "
                                                        "<repo>/decoy/overlay.json")
    parser.add_argument("--model", default=None, help=f"analyst model (default {DEFAULT_ANALYST_MODEL})")
    parser.add_argument("--no-llm", action="store_true", help="never call a model")
    parser.add_argument("--git-commit", action="store_true",
                        help="tune: also commit the overlay (only when run from a checkout)")
    parser.add_argument("--history", action="store_true", help="tune: list overlay snapshots")
    parser.add_argument("--rollback", type=int, metavar="N",
                        help="tune: restore the overlay as it was before snapshot N")
    parser.add_argument("--max-llm-calls", type=int, default=None)
    parser.add_argument("--max-changes", type=int, default=None)
    parser.add_argument("--day", default=None, help="digest day YYYY-MM-DD (default today, "
                                                    "UTC); engage: only records of this day")
    parser.add_argument("--by", default=None,
                        help="approve/reject/unblock/enforce: who decided (default: OS user); ui: the "
                             "operator label (default [ui] operator)")
    parser.add_argument("--bind", default=None, help="ui: address (default [ui] bind, 127.0.0.1)")
    parser.add_argument("--port", type=int, default=None, help="ui: port (default [ui] port, 8480)")
    parser.add_argument("--actions", action="store_true",
                        help="ui: allow approve/reject/unblock even when [ui] actions is off")
    parser.add_argument("--allow-non-loopback", action="store_true",
                        help="ui: allow a non-loopback bind (only inside a container whose port "
                             "is published on loopback)")
    parser.add_argument("--external-host", default=None, metavar="NAME",
                        help="ui: also accept this HTTPS name, served by a reverse proxy on the "
                             "same host (default [ui] external_host, none)")
    parser.add_argument("--list", action="store_true",
                        help="playbooks: list them; learned, analyses: list the entries")
    parser.add_argument("--stats", action="store_true",
                        help="learned: entry counts and commands per reply step; analyses: "
                             "entry counts and model calls saved")
    parser.add_argument("--candidates", action="store_true",
                        help="learned: commands that reach the model most and are not served")
    parser.add_argument("--forget", default=None, metavar="ID",
                        help="learned, analyses: drop one entry")
    parser.add_argument("--clear", action="store_true", help="learned, analyses: drop every entry")
    parser.add_argument("--validate", action="store_true",
                        help="playbooks, netclass, behaviours: validate all files")
    parser.add_argument("--sample", type=int, default=5, metavar="N",
                        help="behaviours: record ids listed per identity class (default 5)")
    parser.add_argument("--rules", default=None, metavar="PATH",
                        help="behaviours: read the rules from this folder or file instead "
                             "of [behaviours] path")
    parser.add_argument("--rdns", action="store_true",
                        help="behaviours: look up reverse DNS of sources (off otherwise, "
                             "whatever [rdns] says)")
    parser.add_argument("--follow", action="store_true",
                        help="match (or rules match): keep running, matching new log lines "
                             "as they arrive and applying rule-triggered local steps")
    parser.add_argument("--all", action="store_true",
                        help="queue: include decided/expired items; approve / reject: every "
                             "pending item that matches the filters")
    parser.add_argument("--playbook", default=None, metavar="NAME",
                        help="approve / reject --all: only items from this playbook")
    parser.add_argument("--action", default=None, metavar="NAME",
                        help="approve / reject --all: only items with this action")
    parser.add_argument("--source", default=None, metavar="ADDRESS",
                        help="approve / reject --all: only items for this source; actors: "
                             "print this source's assessment")
    parser.add_argument("--json", action="store_true",
                        help="actors --source: print the assessment as JSON; engage: print "
                             "the report as JSON")
    parser.add_argument("--source-state", default=None, help="per-source state file "
                        "(default $WINNIE_SOURCE_STATE or <repo>/decoy/source_state.json)")
    # Intermixed: a flag between or before the positionals ("feeds fetch --force <id>")
    # still leaves every positional its value.
    args = parser.parse_intermixed_args(argv)
    # The second positional and --force belong to feeds and bazaar only, and further
    # positionals and the queue filters to approve and reject; any other command refuses
    # them as an unrecognized argument, as it always has.
    decide = args.command in ("approve", "reject")
    filters = [f"--{name} {value}" for name, value in (
        ("playbook", args.playbook), ("action", args.action), ("source", args.source))
        if value is not None and not (name == "source" and args.command == "actors")]
    stray = ([args.item] if args.item is not None and args.command not in ("feeds", "bazaar",
                                                                          "known")
             and not decide else []) + \
        (["--force"] if args.force and args.command not in ("feeds", "bazaar", "otx")
         else []) + \
        (list(args.more) if not decide else []) + (filters if not decide else [])
    if args.json and args.command not in ("actors", "engage"):
        stray.append("--json")
    if args.test is not None and args.command != "otx":
        stray.append("--test")
    if stray:
        parser.error("unrecognized arguments: " + " ".join(stray))
    if args.command == "rules" and args.target == "match" and args.follow:
        args.command, args.target = "match", None
    if args.follow and (args.command != "match" or args.dry_run):
        parser.error("--follow belongs to match (or rules match), without --dry-run")
    if args.command == "match" and args.target is not None:
        parser.error(f"unrecognized arguments: {args.target}")
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    # The state folder comes from the command line alone, before any configuration is read.
    reports = Path(args.reports_dir) if args.reports_dir else REPO_ROOT / "reports"
    state = Path(args.state_dir) if args.state_dir else reports / "state"
    cp, base, cfg_error, override, ini_cp = _configuration(args.config, state)
    results: dict = {}
    if cfg_error:
        results["config_error"] = cfg_error
        log.error("%s; continuing with defaults", cfg_error)
    from agents import switches

    override_note = switches.report(override)
    if override_note:
        results["settings_override"] = override_note
    agents_cfg = cp["agents"] if "agents" in cp else {}
    data_dir = runtime.data_dir(cp, base, args.data_dir)
    detections = Path(args.detections_dir) if args.detections_dir else REPO_ROOT / "detections"
    overlay = runtime.overlay_path(cp, base, args.overlay)
    from agents import knownsources

    # A process either keeps the console's known sources file or reads the published one;
    # a reader never runs the console, the one writer of that file.
    conflict = knownsources.reader_conflict(state) or (
        knownsources.READER_NO_CONSOLE if args.command == "ui"
        and knownsources.published_reader() is not None else None)
    if conflict:
        results[args.command] = {"error": conflict}
        log.error("%s", conflict)
        return results
    if args.command == "known":
        results["known"] = _known(cp, state, args.target, args.item)
        return results

    # Every known source, [known_sources] and the console's entries, read fresh by each
    # run. A malformed section stops every command that reads sources; a malformed
    # console file stops them too, except the console, which shows the problem and can
    # replace the file.
    try:
        known = knownsources.union(cp, state)
    except knownsources.ConfigError as exc:
        known = knownsources.NONE
        section_bad = knownsources.parts(cp, state).config_error is not None
        if args.command in _KNOWN_REQUIRED and (section_bad or args.command != "ui"):
            if _publishes_known(args) and not isinstance(exc, knownsources.ReadError):
                # A union that cannot be built withdraws what was published; a file that
                # could not be read this time leaves it as it is.
                withdrawn = knownsources.withdraw_console(cp, state, base, args.overlay)
                if withdrawn is not None:
                    results["known_sources_published"] = withdrawn
                if withdrawn is not None and "error" in withdrawn:
                    log.error("known sources not withdrawn for the traps: %s",
                              withdrawn["error"])
            results[args.command] = {"error": str(exc)}
            log.error("%s", exc)
            return results
    if _publishes_known(args):
        published = knownsources.publish_console(cp, state, base, args.overlay)
        if published is not None:
            results["known_sources_published"] = published
        if published is not None and "error" in published:
            log.error("known sources not published for the traps: %s", published["error"])
    config_path = Path(args.config) if args.config else REPO_ROOT / "SSH" / "config.ini"
    log_path = args.log or (str(_resolve(base, cp["honeypot"].get("log_file", "ssh_log.log")))
                            if "honeypot" in cp else None)
    max_calls = args.max_llm_calls if args.max_llm_calls is not None else \
        int(agents_cfg.get("max_llm_calls_per_run", 20))
    max_changes = args.max_changes if args.max_changes is not None else \
        int(agents_cfg.get("max_tuner_changes_per_run", 3))

    respond_cfg = cp["respond"] if "respond" in cp else {}
    if rotation is not None:
        from agents.rotation import local_readers, parse_reader_list, required_readers

        try:       # an unreadable setting counts as enabled: the export then has to confirm
            export_on = cp.getboolean("connector.s3_events", "enabled", fallback=False)
        except ValueError:
            export_on = True
        rotation.update(log_path=log_path, state=state, readers=required_readers(
            parse_reader_list(agents_cfg.get("log_readers", "")), export_on),
            local=local_readers(export_on), config_error=cfg_error)

    def _settings():
        return runtime.respond_settings(cp, state)

    def _connectors():
        return runtime.respond_connectors(cp, state)

    if args.command == "ui":
        # Before anything that takes the run lock or builds a model: the console reads, and
        # its decisions take only the queue lock, as the approve / reject / unblock CLI does.
        from agents.source_state import source_state_path

        results["ui"] = _ui(args, cp, base, data_dir=data_dir, reports=reports, state=state,
                            detections=detections, overlay=overlay,
                            source_state=source_state_path(args.source_state),
                            log_path=log_path, cfg_error=cfg_error, ini_cp=ini_cp)
        return results
    if args.command == "learned":
        results["learned"] = _learned(args, cp, base, data_dir, log_path)
        return results
    if args.command == "analyses":
        results["analyses"] = _analyses(args, cp, state)
        return results
    if args.command == "behaviours":
        results["behaviours"] = _behaviours(cp, log_path, sample=args.sample,
                                            use_rdns=args.rdns, validate=args.validate,
                                            rules_path=args.rules, state=state)
        return results
    if args.command == "wordlists":
        results["wordlists"] = _wordlists(cp, args.target)
        return results
    if args.command == "ack-probe":
        results["ack-probe"] = _ack_probe(log_path)
        return results
    if args.command == "engage":
        results["engage"] = _engage(cp, reports, known, args.day, args.json)
        return results
    if args.command == "feeds":
        results["feeds"] = _feeds(cp, args, state, detections)
        return results
    if args.command == "bazaar":
        results["bazaar"] = _bazaar(cp, args, state, base, lambda: _settings().networks())
        return results
    if args.command == "otx":
        results["otx"] = _otx_lookup(cp, args, state, reports, lambda: _settings().networks(),
                                     known)
        return results
    if args.command == "netclass":
        results["netclass"] = _netclass(cp, validate=args.validate)
        return results
    if args.command == "actors" and (args.source is not None or args.json):
        results["actors"] = _actor_view(cp, reports, args.source, args.json, state, detections)
        return results

    def _rules_settings():
        from agents import otx, rulematch

        return rulematch.RulesSettings.from_config(
            cp, state, detections, quarantine_dir=otx.quarantine_dir(cp, base, args.data_dir))
    if args.command == "playbooks":
        from agents.playbooks import load_playbooks, tier_of

        pbs, errors = load_playbooks()
        results["playbooks"] = [{"name": pb.name, "enabled": pb.enabled,
                                 "steps": [f"{st.action} ({tier_of(st)})" for st in pb.steps]}
                                for pb in pbs]
        results["errors"] = errors
        if args.validate and errors:
            results["playbooks_error"] = {"error": f"{len(errors)} invalid playbook(s)"}
        return results
    def _sensor() -> str:
        from agents.ship import sensor_label

        return sensor_label(cp)

    if args.command in ("queue", "approve", "reject", "unblock", "enforce"):
        try:
            settings = _settings()
        except ValueError as exc:
            results[args.command] = {"error": str(exc)[:200]}
            return results
    if args.command == "queue":
        from agents import ruletitles
        from agents.respond import list_queue

        titles = ruletitles.from_config(cp, state, detections)
        results["queue"] = [ruletitles.hide_approval(a, titles) for a in list_queue(
            state, include_closed=args.all,
            expired_suppress_hours=settings.expired_suppress_hours)]
        return results
    if args.command in ("approve", "reject"):
        from agents import ruletitles
        from agents.respond import ApprovalError, approve, reject

        titles = ruletitles.from_config(cp, state, detections)
        ids = [i for i in [args.target, args.item, *args.more] if i is not None]
        if len(ids) > 1 or args.all or args.dry_run or filters:
            results["approvals"] = _decide_bulk(args, ids, state, reports, detections,
                                                settings, _connectors, _sensor, titles)
            return results
        try:
            if args.command == "approve":
                results["approval"] = approve(
                    args.target or "", state, reports, detections, connectors=_connectors(),
                    by=args.by, blocklist_file=settings.blocklist_file,
                    blocklist_format=settings.blocklist_format,
                    blocklist_ttl_days=settings.blocklist_ttl_days,
                    expired_suppress_hours=settings.expired_suppress_hours,
                    never_act_on=settings.never_act_on,
                    track_before_enforce=settings.track_before_enforce, sensor=_sensor(),
                    titles=titles)
            else:
                results["approval"] = reject(args.target or "", state, by=args.by,
                                             suppress_hours=settings.reject_suppress_hours,
                                             reports_dir=reports, titles=titles)
        except ApprovalError as exc:
            results["approval"] = {"error": str(exc)}
        return results
    if args.command == "unblock":
        from agents.respond import unblock

        try:
            results["unblock"] = unblock(args.target or "", state, reports,
                                         blocklist_file=settings.blocklist_file,
                                         blocklist_format=settings.blocklist_format,
                                         ttl_days=settings.blocklist_ttl_days, by=args.by,
                                         track_before_enforce=settings.track_before_enforce,
                                         sensor=_sensor())
        except ValueError as exc:
            results["unblock"] = {"error": f"not an address or network: {str(exc)[:100]}"}
        return results
    if args.command == "enforce":
        from agents.respond import EnforceError, enforce

        try:
            results["enforce"] = enforce(
                args.target or "", state, reports, connectors=_connectors(), by=args.by,
                blocklist_file=settings.blocklist_file,
                blocklist_format=settings.blocklist_format,
                ttl_days=settings.blocklist_ttl_days, never_act_on=settings.never_act_on,
                track_before_enforce=settings.track_before_enforce, sensor=_sensor())
        except EnforceError as exc:
            results["enforce"] = {"error": str(exc)[:200]}
        return results

    def _ship_stage(always: bool) -> None:
        """Event export. ``always``: report a disabled export instead of skipping it."""
        from agents import ship

        try:
            settings = ship.ShipSettings.from_config(cp)
        except ship.ConfigError as exc:
            results["ship"] = {"error": f"[{ship.SECTION}]: {exc}"}
            log.error("%s", results["ship"]["error"])
            return
        if not settings.enabled:
            if always:
                results["ship"] = {"status": "disabled"}
            return
        try:
            res = ship.run_ship(settings, log_path, state,
                                seed=runtime.sensor_seed(cp, data_dir, create=False),
                                sensor=ship.sensor_label(cp), dry_run=args.dry_run,
                                known=known)
        except Exception as exc:  # noqa: BLE001 - the export never stops the other stages
            res = {"error": f"{type(exc).__name__}: {str(exc)[:200]}"}
            log.error("ship failed: %s", res["error"])
        if args.dry_run:
            print(json.dumps(res, indent=2, default=str))
        results["ship"] = res

    def _exchange_stage() -> None:
        """Tracked export out, sightings in. Each is off unless its connector is enabled; a
        failure is recorded and never stops the other stages."""
        from agents import sightings, tracked
        from agents.respond import tracked_target

        try:
            exp = tracked.ExportSettings.from_config(cp)
            if exp.enabled:
                try:
                    blocklist_file = _settings().blocklist_file
                except ValueError:
                    blocklist_file = None
                results["tracked_export"] = tracked.run_export(
                    exp, tracked_target(reports, blocklist_file), state, dry_run=args.dry_run,
                    known=known)
        except tracked.ConfigError as exc:
            results["tracked_export"] = {"error": f"[{tracked.SECTION}]: {exc}"}
            log.error("%s", results["tracked_export"]["error"])
        except Exception as exc:  # noqa: BLE001 - the export never stops the other stages
            results["tracked_export"] = {"error": f"{type(exc).__name__}: {str(exc)[:200]}"}
            log.error("tracked export failed: %s", results["tracked_export"]["error"])
        try:
            fetch = sightings.FetchSettings.from_config(cp)
            if fetch.enabled:
                results["sightings_fetch"] = sightings.run_fetch(
                    fetch, sightings.SightingsSettings.from_config(cp), state,
                    dry_run=args.dry_run)
        except sightings.ConfigError as exc:
            results["sightings_fetch"] = {"error": f"[{sightings.SECTION}]: {exc}"}
            log.error("%s", results["sightings_fetch"]["error"])
        except Exception as exc:  # noqa: BLE001 - the fetch never stops the other stages
            results["sightings_fetch"] = {"error": f"{type(exc).__name__}: {str(exc)[:200]}"}
            log.error("sightings fetch failed: %s", results["sightings_fetch"]["error"])
        _internetdb_stage()
        _otx_stage()
        _feeds_stage()
        _bazaar_stage()

    def _bazaar_stage() -> None:
        """MalwareBazaar lookups of the captured uploads' hashes. Off unless
        ``[connector.malwarebazaar]`` is enabled; a failure never stops a run."""
        from agents import bazaar, otx

        try:
            settings = bazaar.BazaarSettings.from_config(cp)
            # With lookup off this process only reads the answers another one writes.
            if not settings.enabled or not settings.lookup:
                return
            try:
                networks = _settings().networks() + otx.own_networks(cp)
            except ValueError as exc:
                results["bazaar"] = {"error": f"[respond]: {str(exc)[:160]}; no lookups"}
                log.error("bazaar: %s", results["bazaar"]["error"])
                return
            results["bazaar"] = bazaar.run(settings, state,
                                           otx.quarantine_dir(cp, base, args.data_dir),
                                           otx.max_file_bytes(cp), networks,
                                           dry_run=args.dry_run)
        except bazaar.ConfigError as exc:
            results["bazaar"] = {"error": f"[{bazaar.SECTION}]: {exc}"}
            log.error("%s", results["bazaar"]["error"])
        except Exception as exc:  # noqa: BLE001 - the type only; a lookup never stops a run
            results["bazaar"] = {"error": f"MalwareBazaar lookup failed ({type(exc).__name__})"}
            log.error("%s", results["bazaar"]["error"])

    def _feeds_stage() -> None:
        """Threat feeds that are due. Off unless ``[feeds] enabled``; a failure is recorded
        and never stops the other stages."""
        from agents import feeds

        try:
            settings = feeds.FeedsSettings.from_config(cp, state, detections)
            # With [feeds] fetch off this process only matches; another one fetches.
            if settings.enabled and settings.fetch:
                results["feeds"] = feeds.run_fetch(settings, state, dry_run=args.dry_run)
        except feeds.ConfigError as exc:
            message = str(exc)[:200]
            results["feeds"] = {"error": message}
            log.error("%s", message)
        except Exception as exc:  # noqa: BLE001 - the type only; the fetch never stops a run
            message = f"feed fetch failed ({type(exc).__name__})"
            results["feeds"] = {"error": message}
            log.error("%s", message)

    def _otx_stage() -> None:
        """Indicators to AlienVault OTX. Off unless ``[connector.otx]`` is enabled. run-all
        writes the candidates (it has the records); the submission runs where ``submit`` is
        on (on AWS the exporter only). A failure never stops a run."""
        from agents import otx
        from agents.respond import tracked_target
        from agents.triage import load_records

        try:
            settings = otx.OtxSettings.from_config(cp)
            if not settings.enabled:
                return
            out: dict = {}
            results["otx"] = out
            try:
                networks = _settings().networks() + otx.own_networks(cp)
                blocklist_file = _settings().blocklist_file
            except ValueError as exc:
                # Without a valid never_act_on list no address is safe to send.
                out["error"] = f"[respond]: {str(exc)[:160]}; nothing submitted"
                log.error("otx: %s", out["error"])
                return
            path = otx.candidates_path(settings, tracked_target(reports, blocklist_file).parent)
            if args.command == "run-all":
                out["candidates"] = otx.write_candidates(
                    settings, load_records(reports, known), networks, path,
                    uploads_dir=otx.quarantine_dir(cp, base, args.data_dir),
                    cap=otx.max_file_bytes(cp), dry_run=args.dry_run)
                if "error" in out["candidates"]:
                    out["error"] = out["candidates"]["error"]
            if settings.submit:
                out["submit"] = otx.run_submit(settings, path, state, networks,
                                               cli_dry_run=args.dry_run)
                if "error" in out["submit"] and "error" not in out:
                    out["error"] = out["submit"]["error"]
            if settings.lookup == "on":
                _otx_lookup_stage(settings, path, networks)
        except otx.ConfigError as exc:
            results["otx"] = {"error": f"[{otx.SECTION}]: {exc}"}
            log.error("%s", results["otx"]["error"])
        except Exception as exc:  # noqa: BLE001 - the submission never stops the other stages
            results["otx"] = {"error": f"{type(exc).__name__}: {str(exc)[:200]}"}
            log.error("otx failed: %s", results["otx"]["error"])

    def _otx_lookup_stage(settings, candidates, networks: list) -> None:
        """OTX pulse lookups of the candidates, after the submission. Shown in the actor
        assessment only; a failure never stops a run."""
        from agents import otxlookup

        try:
            results["otx_lookup"] = otxlookup.run(settings, state, candidates, networks,
                                                  known=known, dry_run=args.dry_run)
        except Exception as exc:  # noqa: BLE001 - the type only; a lookup never stops a run
            results["otx_lookup"] = {"error": f"OTX lookup failed ({type(exc).__name__})"}
            log.error("%s", results["otx_lookup"]["error"])

    def _internetdb_stage() -> None:
        """What Shodan InternetDB knows about interesting sources, into a local file. Off
        unless ``[connector.internetdb]`` is enabled; a failure never stops a run."""
        from agents import internetdb
        from agents.triage import load_records

        try:
            settings = internetdb.InternetDbSettings.from_config(cp)
            if not settings.enabled:
                return
            try:
                networks = _settings().networks()
            except ValueError as exc:
                # Without a valid never_act_on list no address is safe to send.
                results["internetdb"] = {"error": f"[respond]: {str(exc)[:160]}; no lookups"}
                log.error("internetdb: %s", results["internetdb"]["error"])
                return
            if settings.delivered:
                results["internetdb"] = _internetdb_delivered(settings, networks)
                return
            results["internetdb"] = internetdb.run_lookup(
                settings, load_records(reports, known), networks, state, dry_run=args.dry_run)
        except internetdb.ConfigError as exc:
            results["internetdb"] = {"error": f"[{internetdb.SECTION}]: {exc}"}
            log.error("%s", results["internetdb"]["error"])
        except Exception as exc:  # noqa: BLE001 - the lookup never stops the other stages
            results["internetdb"] = {"error": f"{type(exc).__name__}: {str(exc)[:200]}"}
            log.error("internetdb lookup failed: %s", results["internetdb"]["error"])

    def _internetdb_delivered(settings, networks) -> dict:
        """Delivered mode: run-all writes the wanted list (it has the records); the exchange,
        where enabled, puts it and gets the answers. Nothing here asks InternetDB."""
        from agents import internetdb_delivered as dl
        from agents.respond import tracked_target
        from agents.triage import load_records

        out: dict = {"mode": "delivered"}
        wanted = dl.wanted_path(settings, tracked_target(reports, _settings().blocklist_file)
                                .parent)
        if args.command == "run-all":
            out["wanted"] = dl.write_wanted(settings, load_records(reports, known), networks,
                                            wanted,
                                            dry_run=args.dry_run)
        try:
            exchange = dl.ExchangeSettings.from_config(cp)
        except dl.ConfigError as exc:
            out["exchange"] = {"error": f"[{dl.SECTION}]: {exc}"}
            log.error("%s", out["exchange"]["error"])
            return out
        if exchange.enabled and exchange.kind == "lookup":
            # This process asks InternetDB itself: on AWS the exporter, never the agents.
            from agents.internetdb_lookup_exchange import run_lookup_exchange

            out["exchange"] = run_lookup_exchange(exchange, settings, wanted,
                                                  settings.answers_path(state), state,
                                                  networks, dry_run=args.dry_run)
        elif exchange.enabled:
            out["exchange"] = dl.run_exchange(exchange, settings, wanted,
                                              settings.answers_path(state), state, networks,
                                              dry_run=args.dry_run)
        return out

    def _stix_stage(always: bool) -> None:
        """STIX 2.1 bundle into a local file. Off unless ``[stix]`` is enabled; nothing is
        sent. ``always``: report a disabled export instead of skipping it. A failure never
        stops the other stages."""
        from agents import otx, stix
        from agents.triage import load_records

        try:
            settings = stix.StixSettings.from_config(cp)
            if not settings.enabled:
                if always:
                    results["stix"] = {"status": "disabled"}
                return
            try:
                respond_settings = _settings()
                networks = respond_settings.networks() + otx.own_networks(cp)
            except ValueError as exc:
                # Without a valid never_act_on list no address is safe to write.
                failed = {"error": f"[respond]: {str(exc)[:160]}; nothing written"}
                results["stix"] = failed
                log.error("stix: %s", failed["error"])
                return
            results["stix"] = stix.run_export(
                settings, load_records(reports, known), reports, state, networks,
                uploads_dir=otx.quarantine_dir(cp, base, args.data_dir),
                upload_cap=otx.max_file_bytes(cp),
                ttl_days=respond_settings.blocklist_ttl_days, dry_run=args.dry_run)
        except stix.ConfigError as exc:
            failed = {"error": f"[{stix.SECTION}]: {exc}"}
            results["stix"] = failed
            log.error("%s", failed["error"])
        except Exception as exc:  # noqa: BLE001 - the export never stops the other stages
            failed = {"error": f"{type(exc).__name__}: {str(exc)[:200]}"}
            results["stix"] = failed
            log.error("stix export failed: %s", failed["error"])

    def locked(fn) -> dict:
        """One writing run at a time: a second one exits with an error instead of
        interleaving read-modify-write updates of records, cursors and state."""
        import contextlib

        from agents.respond import RunLocked, run_lock

        with contextlib.ExitStack() as stack:
            try:
                stack.enter_context(run_lock(state))
            except RunLocked as exc:
                log.error("%s", exc)
                results["run_lock"] = {"error": str(exc)}
                return results
            except OSError as exc:
                # e.g. the default state directory on a read-only root filesystem
                msg = (f"cannot create or write the state directory {state} "
                       f"({exc.strerror or type(exc).__name__}); pass --state-dir with a "
                       "writable directory")
                log.error("%s", msg)
                results["run_lock"] = {"error": msg}
                return results
            return fn()

    if args.command == "stix":
        def _stix() -> dict:
            _stix_stage(always=True)
            return results

        return _stix() if args.dry_run else locked(_stix)

    if args.command == "rules":
        from agents import rulematch

        try:
            rule_settings = _rules_settings()
        except rulematch.ConfigError as exc:
            results["rules"] = {"error": str(exc)[:200]}
            return results

        def _rules() -> dict:
            results["rules"] = rulematch.command(rule_settings, args.target, state, log_path,
                                                 dry_run=args.dry_run)
            return results

        if args.target == "match" and not args.dry_run:
            return locked(_rules)
        return _rules()

    if args.command == "match" and not args.follow:
        # ``match`` alone is ``rules match``.
        from agents import rulematch

        try:
            rule_settings = _rules_settings()
        except rulematch.ConfigError as exc:
            results["match"] = {"error": str(exc)[:200]}
            return results

        def _match_once() -> dict:
            results["match"] = rulematch.command(rule_settings, "match", state, log_path,
                                                 dry_run=args.dry_run)
            return results

        return _match_once() if args.dry_run else locked(_match_once)

    if args.command == "match":
        # The loop never takes the run lock (run-all holds it for an hour's work); it shares
        # only the stage lock, and never builds a model client.
        results["match"] = _match_loop(cp, state=state, reports=reports, data_dir=data_dir,
                                       log_path=log_path, source_state=args.source_state,
                                       rules_settings=_rules_settings,
                                       respond_settings=_settings,
                                       respond_enabled=str(respond_cfg.get(
                                           "enabled", "true")).lower() in
                                       ("1", "true", "yes", "on"))
        return results

    if args.command == "tune" and (args.history or args.rollback is not None):
        from agents.tuner import history, rollback

        if args.history:
            results["history"] = history(state / "tuner")
            return results

        def _rollback() -> dict:
            results["rollback"] = rollback(overlay, state / "tuner", args.rollback)
            return results

        return locked(_rollback)

    def _stages() -> dict:
        llm = _llm(args, cp, state, max_calls)  # one cap shared by every stage of this run
        scenario = None
        try:
            scenario = _scenario(cp, data_dir, overlay)
            if scenario is not None and not args.dry_run:
                from agents.respond import honeytokens_lock
                from scenarios.loader import write_honeytokens

                with honeytokens_lock(reports):     # the match loop may plant a token now
                    write_honeytokens(scenario, reports / "honeytokens.json")
        except Exception as exc:  # noqa: BLE001 - the other stages still run
            results["scenario_error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
            log.error("scenario load failed: %s", results["scenario_error"])

        def stage(name: str, fn) -> None:
            try:
                results[name] = fn()
            except Exception as exc:  # noqa: BLE001 - one failing agent must not stop the others
                results[name] = {"error": f"{type(exc).__name__}: {str(exc)[:200]}"}
                log.error("%s failed: %s", name, results[name]["error"])

        geo_cache: list = []

        def _geo():
            # The [geoip] lookup, opened once for triage and the digest; off when unset.
            if not geo_cache:
                from agents.enrich import from_config as geo_from_config

                geo_cache.append(geo_from_config(cp))
            return geo_cache[0]

        def _shodan():
            # The exporter's local InternetDB file, read only; None when the feature is off.
            from agents.internetdb import reader_from_config

            return reader_from_config(cp, state)

        def _feed_matcher():
            # The local feed store, read only; None when [feeds] is off, its store does not
            # exist yet, or a setting is bad. No match may name a [respond] never_act_on
            # network or the sensor's own address ([listeners] ftp_pasv_address), the same
            # networks OTX and STIX leave out; without a valid never_act_on list no lookup runs.
            # Never raises: a problem here turns feed matches off, never triage.
            from agents import feeds, otx

            try:
                settings = feeds.FeedsSettings.from_config(cp, state, detections)
                if not settings.enabled:
                    return None
                exclude = _settings().networks() + otx.own_networks(cp)
                return feeds.matcher(settings, exclude)
            except ValueError as exc:
                log.warning("%s; feed matches are off this run", str(exc)[:200])
            except Exception as exc:  # noqa: BLE001 - the type only; triage still runs
                log.warning("feed matches are off this run (%s)", type(exc).__name__)
            return None

        def _bazaar_reader():
            # The local MalwareBazaar answer file, read only; None when the lookup is off.
            from agents.bazaar import reader_from_config

            return reader_from_config(cp, state)

        def _titles():
            # Which rule sources' titles are hidden ([feeds] and [suricata] show_titles).
            from agents import ruletitles

            return ruletitles.from_config(cp, state, detections)

        def _rule_reader():
            # The local rule match store, read only; None when [rules] is off or a setting
            # is bad. Never raises: a problem here leaves rule matches off records, never
            # stops triage.
            from agents import rulematch

            try:
                settings = _rules_settings()
                if settings.enabled:
                    return rulematch.MatchReader(rulematch.store_path(state), alert_slack_s=(
                        settings.suricata.slack_s if settings.suricata is not None
                        else rulematch.DEFAULT_ALERT_SLACK), titles=settings.titles())
            except Exception as exc:  # noqa: BLE001 - the type only; triage still runs
                log.warning("rule matches are off this run (%s)", type(exc).__name__)
            return None

        def _triage_bound() -> Optional[int]:
            # How far triage may read: up to where rule matching has finished, so no record
            # is written before its matches are stored. None (read to the end) when [rules]
            # is off or a setting is bad, on a dry run, and when this run's match stage
            # failed: a broken stage must never stop triage, so its records may then miss
            # matches, and the warning says so.
            from agents import rulematch

            if args.dry_run:
                return None
            try:
                settings = _rules_settings()
            except Exception:  # noqa: BLE001 - _rule_reader reports a bad setting
                return None
            if not settings.enabled:
                return None
            stage_out = results.get("rules")
            if isinstance(stage_out, dict) and "error" in stage_out:
                log.warning("rule matching failed this run; triage is not held for it, so "
                            "records written now may lack rule matches")
                return None
            if isinstance(stage_out, dict) and stage_out.get("status") == "busy":
                # The match loop held the stage past the wait. It stores matches before it
                # moves the cursor, so the cursor is still a valid hold: triage waits there
                # while the loop is healthy. A stopped, stale or failing loop must not stall
                # triage, so then it reads on.
                from agents.matchloop import read_heartbeat

                hb = read_heartbeat(state)
                if hb is None or hb.get("stale") or hb.get("failure_alarm") or \
                        hb.get("state") in ("stopped", "unreadable"):
                    log.warning("rule matching was skipped this run (the stage was busy) and "
                                "no healthy match loop is running; triage is not held for "
                                "it, so records written now may lack rule matches")
                    return None
            return rulematch.triage_bound(state, log_path, settings.max_pending)

        if args.command == "run-all":
            def _rules_stage() -> None:
                """Sigma rule matching of the new log lines, before triage reads the
                matches. Off unless ``[rules] enabled``; a failure never stops a run."""
                from agents import rulematch

                try:
                    settings = _rules_settings()
                    if settings.enabled and args.dry_run:
                        results["rules"] = rulematch.run(settings, state, log_path,
                                                         dry_run=True)
                    elif settings.enabled:
                        # The match loop takes the same lock for each turn: wait for its
                        # turn to finish, a bounded time, then leave matching to it.
                        with rulematch.stage_lock(state, settings.stage_lock_wait_s):
                            results["rules"] = rulematch.run(settings, state, log_path)
                except rulematch.StageBusy:
                    busy = (f"another process held the match stage for "
                            f"{settings.stage_lock_wait_s:g} s; matching skipped this run")
                    results["rules"] = {"status": "busy", "note": busy}
                    log.warning("rules: %s", busy)
                except rulematch.ConfigError as exc:
                    failed = {"error": str(exc)[:200]}
                    results["rules"] = failed
                    log.error("%s", failed["error"])
                except Exception as exc:  # noqa: BLE001 - the type only; messages may quote a rule
                    failed = {"error": f"rule matching failed ({type(exc).__name__})"}
                    results["rules"] = failed
                    log.error("%s", failed["error"])

            _rules_stage()

        if args.command in ("triage", "run-all"):
            log_state, log_error = runtime.event_log_state(log_path)
            if log_state == "missing":
                # A new sensor: nothing has been logged yet.
                results["triage"] = {"status": "no_log",
                                     "note": f"no event log yet at {log_path}"}
                log.info("no event log yet at %s; nothing to triage", log_path)
            elif log_error:
                results["triage"] = {"error": log_error}
                log.error("%s", log_error)
            else:
                from agents.behaviours import load_all as load_rules_all
                from agents.indicators import load_all as load_indicators
                from agents.rdns import from_config as rdns_from_config
                from agents.triage import run_triage

                from agents.triage import MAX_RECORDS_PER_RUN, RECORD_RETENTION_DAYS

                from agents import rulechoices

                def _triage():
                    # The operator's Rules screen choices over the shipped defaults.
                    choices, _ = rulechoices.load_or_default(state)
                    return run_triage(
                        log_path, reports, llm, max_llm_calls=max_calls, dry_run=args.dry_run,
                        state_dir=state,
                        max_records_per_run=int(agents_cfg.get("max_records_per_run",
                                                               MAX_RECORDS_PER_RUN)),
                        retention_days=float(agents_cfg.get("record_retention_days",
                                                            RECORD_RETENTION_DAYS)),
                        geo=_geo(), shodan=_shodan(),
                        # The shipped indicators and the operator's, read fresh each run.
                        indicators=rulechoices.apply_indicators(load_indicators(cp, state),
                                                                choices),
                        # The shipped behaviour rules and the operator's, read fresh.
                        rules=rulechoices.apply_behaviours(load_rules_all(cp, state), choices),
                        analyses_store=_analyses_store(cp, state, llm),
                        rdns=rdns_from_config(cp, state), feeds=_feed_matcher(),
                        bazaar=_bazaar_reader(), rule_matches=_rule_reader(),
                        end_offset=_triage_bound(), known=known)

                stage("triage", _triage)
        if args.command == "actors" or (args.command == "run-all" and _actors_on(cp)):
            def _actors():
                from agents import actor

                from agents.otxlookup import reader_from_config

                settings = actor.ActorSettings.from_config(cp)
                return actor.run_actors(reports, settings, llm if settings.model else None,
                                        titles=_titles(), dry_run=args.dry_run, known=known,
                                        otx=reader_from_config(cp, state))

            stage("actors", _actors)
        if args.command in ("respond", "run-all") and \
                str(respond_cfg.get("enabled", "true")).lower() in ("1", "true", "yes", "on"):
            from agents.respond import run_respond
            from agents.source_state import source_state_path

            def _respond():
                seed = runtime.sensor_seed(cp, data_dir, create=False)
                res = run_respond(
                    reports, state, detections, source_state_path(args.source_state),
                    connectors=None if args.dry_run else _connectors(),
                    scenario_name=scenario.scenario.name if scenario is not None else None,
                    seed=seed, dry_run=args.dry_run, settings=_settings(), sensor=_sensor(),
                    titles=_titles(), known=known)
                if args.dry_run:
                    print(json.dumps(res, indent=2, default=str))
                return {"runs": len(res["runs"]), "skipped": len(res["skipped"]),
                        "playbook_errors": res["playbook_errors"],
                        "source_state_snapshot": res["source_state_snapshot"],
                        "proxy_suspected": res["proxy_suspected"],
                        "suppressed_notices": res["suppressed_notices"],
                        "suppressed_pending": res["suppressed_pending"],
                        "retention": res["retention"], "size_alarm": res["size_alarm"]}

            stage("respond", _respond)
        if args.command in ("digest", "run-all"):
            from agents.triage import digest

            def _digest():
                from agents import engage

                labels, why = engage.from_config(cp)
                if labels is None and not why.startswith("off"):
                    log.warning("digest: no Engage line: %s", why)
                text = digest(reports, day=args.day, dry_run=args.dry_run, geo=_geo(),
                              kinds=_rule_kinds(cp), titles=_titles(), known=known,
                              engage=labels)
                if args.dry_run or args.command == "digest":
                    print(text)
                return "printed" if args.dry_run else "written"

            stage("digest", _digest)
        if args.command in ("tune", "run-all"):
            from agents.tuner import tune

            def _tune():
                res = tune(overlay, reports, state_dir=state / "tuner", llm=llm, dry_run=args.dry_run,
                           max_changes=max_changes, scenario=scenario, config_path=config_path,
                           git_commit=args.git_commit, known=known)
                if args.dry_run:
                    print(res.diff or "(no changes)")
                return {"changes": [c.describe() for c in res.changes], "rejected": res.rejected,
                        "snapshot": res.snapshot, "commit": res.commit, "errors": res.errors}

            stage("tune", _tune)
        if args.command == "run-all":
            _stix_stage(always=False)
        if args.command in ("detect", "run-all"):
            from agents.detect import run_detect

            stage("detect", lambda: run_detect(
                reports, detections, llm, dry_run=args.dry_run,
                expiry_days=agents_cfg.get("blocklist_expiry_days", 14),
                access_expiry_days=agents_cfg.get("blocklist_access_expiry_days", 30),
                known=known))
        if args.command == "run-all":
            _ship_stage(always=False)
            _exchange_stage()

        return results

    if args.command == "ship":
        def _ship() -> dict:
            _ship_stage(always=True)
            _exchange_stage()
            return results

        return _ship() if args.dry_run else locked(_ship)
    if not args.dry_run:
        return locked(_stages)
    return _stages()


def run(argv=None) -> dict:
    """Run one command; triage, ship and run-all also say whether the event log may be
    rotated now (``log_rotation``) and log a warning line when it may not."""
    args_list = list(sys.argv[1:] if argv is None else argv)
    context: dict = {}
    results = _run(args_list, context)
    # triage, ship and run-all are the commands whose results carry these keys.
    if ("triage" in results or "ship" in results) and "--dry-run" not in args_list \
            and "run_lock" not in results and context:
        status = log_rotation_status(results, **context)
        results["log_rotation"] = status
        if not status["safe"]:
            log.warning("event log not safe to rotate yet: %s", "; ".join(status["pending"]))
    return results


def log_rotation_status(results: dict, *, log_path, state, readers, local=None,
                        config_error=None) -> dict:
    """Whether rotating the event log now loses nothing: every required reader (triage, the
    export when enabled, and any reader listed in ``[agents] log_readers``) has confirmed
    the log's current generation up to its current end. The keys ``safe`` and ``pending``
    are the contract; ``scope``, ``log`` and ``readers`` carry the evidence (see
    ``agents.rotation``). A configuration error never yields ``safe``."""
    from agents.rotation import rotation_status

    return rotation_status(results, log_path, state, readers, local, config_error)


def main(argv=None) -> int:
    results = run(argv)
    for name in ("learned", "analyses", "behaviours", "wordlists", "feeds", "bazaar", "otx",
                 "rules", "approvals", "known", "actors", "ack-probe", "engage"):
        item = results.get(name)
        if isinstance(item, dict) and "text" in item:
            print(item.pop("text"))
    print(json.dumps(results, indent=2, default=str), file=sys.stderr)
    failed = any(isinstance(v, dict) and "error" in v for v in results.values())
    return 2 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
