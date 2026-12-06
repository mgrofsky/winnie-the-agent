"""Which rule sources' titles are shown (``show_titles``).

A rule source (a catalog entry, the operator's choice in ``<state dir>/feeds.toml``, a
custom source) and the built-in ``suricata`` source (``[suricata] show_titles``) may hide
their rules' titles. A hidden title is replaced by the rule id and the author is left empty.

The switch is applied twice, so stored data stays plain (one title field, as before) and the
switch also covers what was written before it was turned off:

- where a match is made and stored (the match stage, the Suricata reader, the store reader
  triage and the match loop use), so a hidden title is never written outside
  ``<state dir>/rules/``;
- where a record or a queued approval is read to be shown or sent (the console, the
  digest, the approval evidence), so records already written follow the switch.

When the catalog or the operator file is refused, which sources hide their titles is not
known, and every title is hidden.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from typing import Iterable, Optional

SURICATA_SOURCE = "suricata"


@dataclass(frozen=True)
class TitlePolicy:
    hidden: frozenset = frozenset()
    every: bool = False

    def hides(self, source_id: object) -> bool:
        """Whether a match of ``source_id`` shows its rule id in place of its title. An
        incomplete match has no source and keeps its fixed title."""
        return bool(source_id) and (self.every or source_id in self.hidden)

    @property
    def active(self) -> bool:
        return self.every or bool(self.hidden)


SHOWN = TitlePolicy()


def policy(feeds_settings=None, suricata_show_titles: bool = True) -> TitlePolicy:
    """The policy from ``[feeds]`` (``agents.feeds.FeedsSettings`` or None) and
    ``[suricata] show_titles``. Never raises."""
    from agents import feeds

    hidden = feeds.titles_hidden(feeds_settings)
    if hidden is None:
        return TitlePolicy(every=True)
    if not suricata_show_titles:
        hidden = hidden | {SURICATA_SOURCE}
    return TitlePolicy(frozenset(hidden))


def from_config(config, state_dir, detections_dir) -> TitlePolicy:
    """The policy from a config file's ``[feeds]`` and ``[suricata]``. A ``[feeds]`` or
    ``[suricata]`` section that does not read hides every title. Never raises."""
    from agents import feeds, suricata

    try:
        fs = feeds.FeedsSettings.from_config(config, state_dir, detections_dir)
        show = suricata.SuricataSettings.from_config(config).show_titles
    except Exception:  # noqa: BLE001 - a bad setting hides every title, never raises
        return TitlePolicy(every=True)
    return policy(fs, show)


def hide_match(m, p: TitlePolicy):
    """A ``sigmamatch.RuleMatch`` as the policy shows it."""
    if not p.hides(m.source_id) or (m.title == m.rule_id and not m.author):
        return m
    return dataclasses.replace(m, title=m.rule_id, author="")


def hide_dict(d: dict, p: TitlePolicy) -> dict:
    """A match as a dict (``source_id``, ``rule_id``, ``title``, ``author``) as the policy
    shows it; one without a rule id is left as it is."""
    if not isinstance(d, dict) or not p.hides(d.get("source_id")) or not d.get("rule_id"):
        return d
    out = dict(d, title=d["rule_id"])
    if "author" in out:
        out["author"] = ""
    return out


def hide_approval(a, p: Optional[TitlePolicy]):
    """An approval (``evidence.rule_matches``, as ``respond`` queues it) as the policy
    shows it; the same object when nothing changes."""
    if p is None or not p.active or not isinstance(a, dict):
        return a
    ev = a.get("evidence")
    matches = ev.get("rule_matches") if isinstance(ev, dict) else None
    if not isinstance(matches, list):
        return a
    shown = [hide_dict(m, p) for m in matches]
    if all(s is m for s, m in zip(shown, matches)):
        return a
    return dict(a, evidence=dict(ev, rule_matches=shown))


def hide_infos(infos: Iterable, p: TitlePolicy) -> list:
    """``triage.RuleMatchInfo`` items as the policy shows them."""
    return [i.model_copy(update={"title": i.rule_id, "author": ""})
            if p.hides(i.source_id) and i.rule_id else i for i in infos]


def hide_record(record, p: Optional[TitlePolicy]):
    """A ``triage.TriageRecord`` with its rule matches, and its files' rule matches, as the
    policy shows them; the same object when nothing changes."""
    if p is None or not p.active:
        return record
    update: dict = {}
    if any(p.hides(m.source_id) for m in record.rule_matches):
        update["rule_matches"] = hide_infos(record.rule_matches, p)
    if any(p.hides(m.source_id) for f in record.files for m in f.rule_matches):
        update["files"] = [f.model_copy(update={"rule_matches": hide_infos(f.rule_matches, p)})
                           if f.rule_matches else f for f in record.files]
    return record.model_copy(update=update) if update else record
