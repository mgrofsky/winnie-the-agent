"""One plain identity per record: the order of strength, each class, old records."""

import pytest

from agents.behaviours import BehaviourMatch, ChainStage
from agents.identity import CLASSES, identity, of_record
from agents.indicators import IndicatorMatch


def b(id="r-1", kind=None, label="agentic reconnaissance: walked ids", confidence="medium",
      count=1, stages=()):
    return BehaviourMatch(id=id, kind=kind, label=label, confidence=confidence, count=count,
                          stages=list(stages))


def m(id="i-1", cls=None, framework="", tool="", confidence="low", count=1, label="x"):
    data = {"id": id, "framework": framework, "tool": tool, "label": label,
            "confidence": confidence, "count": count}
    if cls:
        data["class"] = cls
    return IndicatorMatch.model_validate(data)


STAGE = ChainStage(name="sweep", first="2026-11-01T12:00:00+00:00",
                   last="2026-11-01T12:01:00+00:00", count=3, services=["ssh"])
ARTEX = m("artex", framework="ARTEX", confidence="medium")
SQLMAP = m("sqlmap", tool="sqlmap")
CENSYS = m("censys", cls="research", tool="Censys")


@pytest.mark.parametrize("behaviours,matches,expected", [
    ([b(kind="service_chain")], [], ("chain", "Multi-stage chain")),
    ([b(kind="service_chain")], [ARTEX, SQLMAP], ("chain", "Multi-stage chain, ARTEX-like")),
    ([b(kind="single_probe"), b(kind="object_enumeration")], [ARTEX],
     ("probe", "Single-GET prober")),
    ([b(kind="object_enumeration")], [ARTEX, SQLMAP], ("behaviour", "Agentic reconnaissance")),
    ([], [ARTEX, SQLMAP, CENSYS], ("framework", "ARTEX-like")),
    ([], [SQLMAP, CENSYS], ("tool", "sqlmap")),
    ([], [CENSYS], ("research", "Censys research scanner")),
    ([], [], ("unidentified", "Unidentified")),
])
def test_the_first_class_that_applies_wins(behaviours, matches, expected):
    got = identity(behaviours, matches)
    assert (got["class"], got["label"]) == expected


def test_the_strongest_match_in_a_class_decides():
    weak = m("a-weak", tool="Weak", confidence="low", count=9)
    strong = m("b-strong", tool="Strong", confidence="medium", count=1)
    assert identity([], [weak, strong])["label"] == "Strong"
    more = m("c-more", tool="More", confidence="low", count=10)
    assert identity([], [weak, more])["label"] == "More"
    fw = [m("x-1", framework="Low", confidence="low"),
          m("y-1", framework="High", confidence="high")]
    assert identity([b(kind="service_chain")], fw)["label"] == "Multi-stage chain, High-like"


def test_a_tool_match_without_a_tool_name_gives_no_identity():
    path = m("recon-env-js", label="Runtime configuration fetch (reconnaissance path)")
    assert identity([], [path])["class"] == "unidentified"
    assert identity([], [path, CENSYS])["class"] == "research"


def test_records_written_before_kinds_and_classes_still_get_one():
    old_chain = b(id="cross-service-chain", stages=[STAGE])        # no kind, has stages
    assert identity([old_chain], [])["class"] == "chain"
    old_probe = b(id="single-get-probes", label="probe shape: single GETs")
    assert identity([old_probe], [], {"single-get-probes": "single_probe"})["class"] == "probe"
    assert identity([old_probe], [])["class"] == "behaviour"         # without the rule files
    old_fw = IndicatorMatch.model_validate({"id": "artex", "framework": "ARTEX", "label": "x",
                                            "confidence": "low", "count": 1})
    assert identity([], [old_fw]) == {"class": "framework", "label": "ARTEX-like"}


def test_labels_are_short_and_classes_are_fixed():
    long = b(kind="marker_reuse", label="x" * 120)
    assert len(identity([long], [])["label"]) <= 60
    nolabel = b(kind="marker_reuse", label=":tail")
    assert identity([nolabel], [])["label"] == ":tail"
    assert CLASSES == ("chain", "agent", "replay", "probe", "behaviour", "framework", "tool",
                       "research", "unidentified")


def test_of_record_reads_a_record():
    from types import SimpleNamespace
    r = SimpleNamespace(behaviours=[], indicator_matches=[SQLMAP])
    assert of_record(r)["label"] == "sqlmap"


def test_matches_from_triage_carry_their_kind():
    from agents.behaviours import load_rules
    from agents.sessions import HttpRequest
    import datetime
    t0 = datetime.datetime(2026, 11, 1, tzinfo=datetime.timezone.utc)
    reqs = [HttpRequest(ts=t0 + datetime.timedelta(seconds=i), conn=f"c{i}", method="GET",
                        path="/", req=1, conn_close=True, dst_port=p, host="web01")
            for i, p in enumerate((80, 8080, 8443))]
    found = load_rules().evaluate(reqs)
    assert any(x.kind == "single_probe" for x in found)
