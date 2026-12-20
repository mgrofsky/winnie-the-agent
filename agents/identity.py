"""One plain "what is this" answer per record, derived from its behaviour and indicator
matches at read time (nothing is stored, so every record has one, old or new).

The first class that applies wins, in this order:

1. ``chain``: a ``service_chain`` behaviour ("Multi-stage chain", plus the framework when an
   indicator naming one also matched: "Multi-stage chain, ARTEX-like").
2. ``agent``: the visitor followed the acknowledge probe's note (``agents.ackprobe``, a
   ``strict`` or ``loose`` reaction): "AI agent, followed the planted note".
3. ``replay``: the visitor sent the acknowledge command with a number that is not its own
   (a ``stale`` reaction): "Replayed script".
4. ``probe``: a ``single_probe`` behaviour ("Single-GET prober").
5. ``behaviour``: any other behaviour rule (its label up to the first colon, for example
   "Agentic reconnaissance"). A ``client_mix`` match, a hint about the address, gives
   this class only when no ``framework`` or ``tool`` indicator matched the record.
6. ``framework``: an indicator of class ``framework`` ("ARTEX-like").
7. ``tool``: an indicator of class ``tool`` with a tool name ("sqlmap", "Go SSH library").
8. ``research``: an indicator of class ``research`` ("Censys research scanner"), or else a
   source address in a research scanner's published network (network class ``scanner``,
   ``agents.netclass``: the operator's AS numbers or range list), named by its provider.
9. ``unidentified``: none of these.

Within a class the strongest match decides: highest confidence, then highest count, then
id. A ``tool`` indicator without a tool name (a reconnaissance path) stays in the findings
and gives no identity.

A behaviour match of an operator rule counts only when the shipped rules and the
indicators give ``unidentified``; then the same order applies to the operator matches.
"""

from __future__ import annotations

from typing import Iterable, Mapping, Optional

from agents.indicators import CONFIDENCE_RANK

CLASSES = ("chain", "agent", "replay", "probe", "behaviour", "framework", "tool", "research",
           "unidentified")
AGENT_LABEL = "AI agent, followed the planted note"
REPLAY_LABEL = "Replayed script"
LABEL_MAX = 60
UNIDENTIFIED = {"class": "unidentified", "label": "Unidentified"}


def _strongest(items: list):
    return min(items, key=lambda m: (-CONFIDENCE_RANK.get(m.confidence, 0), -m.count, m.id))


def _kind(b, kinds: Optional[Mapping[str, str]]) -> str:
    """A behaviour match's rule kind: as stored, else a chain when it lists stages, else
    the loaded rule's kind, else empty."""
    if getattr(b, "kind", None):
        return b.kind
    if getattr(b, "stages", None):
        return "service_chain"
    return (kinds or {}).get(b.id, "")


def _cls(m) -> str:
    cls = getattr(m, "cls", None)
    return cls if isinstance(cls, str) else ("framework" if m.framework else "tool")


def _short(label: str) -> str:
    """A rule label shortened for one line: the part before the first colon, capitalised."""
    head = label.split(":", 1)[0].strip() or label.strip()
    head = head[:LABEL_MAX].rstrip()
    return head[:1].upper() + head[1:] if head else "Behaviour"


def _clip(text: str) -> str:
    return text[:LABEL_MAX]


def identity(behaviours: Iterable, indicator_matches: Iterable,
             kinds: Optional[Mapping[str, str]] = None, netclass=None, ack=None) -> dict:
    """``{"class": ..., "label": ...}`` for a record's ``behaviours`` and
    ``indicator_matches``, its source's network class (``netclass``, a
    ``triage.NetClass`` or None) and what the acknowledge probe saw (``ack``, a
    ``triage.AckProbeInfo`` or None). ``kinds`` maps rule ids to kinds for matches written
    before matches carried their kind. Never raises on well-formed matches.

    The shipped behaviour matches decide first, exactly as with no operator rule; the
    operator's behaviour matches (``origin`` "operator") decide, by the same order of
    classes, only when the shipped ones give no identity."""
    shipped: list = []
    operator: list = []
    for b in behaviours:
        (operator if getattr(b, "origin", None) == "operator" else shipped).append(b)
    matches = list(indicator_matches)
    found = _identity(shipped, matches, kinds, netclass, ack)
    if found["class"] == "unidentified" and operator:
        return _identity(operator, matches, kinds, netclass, ack)
    return found


def _identity(behaviours: list, matches: list, kinds: Optional[Mapping[str, str]],
              netclass, ack=None) -> dict:
    frameworks = [m for m in matches if _cls(m) == "framework" and m.framework]
    by_kind: dict[str, list] = {}
    for b in behaviours:
        by_kind.setdefault(_kind(b, kinds), []).append(b)
    if by_kind.get("service_chain"):
        label = "Multi-stage chain"
        if frameworks:
            label += f", {_strongest(frameworks).framework}-like"
        return {"class": "chain", "label": _clip(label)}
    meaning = getattr(ack, "meaning", None)
    if meaning == "ai_agent":
        return {"class": "agent", "label": AGENT_LABEL}
    if meaning == "replayed_script":
        return {"class": "replay", "label": REPLAY_LABEL}
    if by_kind.get("single_probe"):
        return {"class": "probe", "label": "Single-GET prober"}
    other = [b for k, group in by_kind.items()
             if k not in ("service_chain", "single_probe", "client_mix") for b in group]
    if other:
        return {"class": "behaviour", "label": _short(_strongest(other).label)}
    if frameworks:
        return {"class": "framework", "label": _clip(f"{_strongest(frameworks).framework}-like")}
    tools = [m for m in matches if _cls(m) == "tool" and getattr(m, "tool", "")]
    if tools:
        return {"class": "tool", "label": _clip(_strongest(tools).tool)}
    # A client mix is a hint about the address, so a named framework or tool on the record
    # itself comes first.
    if by_kind.get("client_mix"):
        return {"class": "behaviour",
                "label": _short(_strongest(by_kind["client_mix"]).label)}
    research = [m for m in matches if _cls(m) == "research"]
    if research:
        name = getattr(_strongest(research), "tool", "") or "Internet-measurement"
        return {"class": "research", "label": _clip(f"{name} research scanner")}
    if getattr(netclass, "klass", None) == "scanner":
        name = getattr(netclass, "provider", "") or "Internet-measurement"
        return {"class": "research", "label": _clip(f"{name} research scanner")}
    return dict(UNIDENTIFIED)


def of_record(record, kinds: Optional[Mapping[str, str]] = None) -> dict:
    """The identity of a ``TriageRecord``."""
    geo = getattr(record, "src_geo", None)
    return identity(record.behaviours, record.indicator_matches, kinds,
                    getattr(geo, "netclass", None), getattr(record, "ack_probe", None))
