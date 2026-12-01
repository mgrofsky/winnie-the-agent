"""The ``paired_loads`` behaviour rule: distinct URLs each fetched twice in quick
succession by one campaign."""

import datetime
import shutil

import pytest
from pydantic import ValidationError

from agent_fakes import T0, trap_event, write_log
from agents.behaviours import DEFAULT_DIR, RuleFile, RuleSet, load_rules
from agents.sessions import HttpRequest
from agents.triage import load_records, run_triage

RULE_ID = "paired-page-loads"
FINAL = T0 + datetime.timedelta(hours=5)
MS = datetime.timedelta(milliseconds=1)


def shipped_rule():
    return next(r for r in load_rules().rules if r.id == RULE_ID)


def ruleset(**kw):
    base = {"id": "pairs", "kind": "paired_loads", "label": "paired loads",
            "confidence": "low", "within_ms": 1000, "min_urls": 5, "window_seconds": 600}
    return RuleSet(RuleFile.model_validate({"rules": [{**base, **kw}]}).rules)


def get(at_ms, path, status=200, method="GET", host="web01", query="", seq=None):
    return HttpRequest(ts=T0 + at_ms * MS, conn=f"c{at_ms}", method=method, path=path,
                       query=query, status=status, host=host, dst_port=80, seq=seq)


def paired(n, gap_ms=300, spacing_ms=5000, first_status=200, second_status=200):
    """``n`` pages, each fetched twice ``gap_ms`` apart, pages ``spacing_ms`` apart."""
    out = []
    for i in range(n):
        at = i * spacing_ms
        out += [get(at, f"/page{i}", first_status, seq=2 * i),
                get(at + gap_ms, f"/page{i}", second_status, seq=2 * i + 1)]
    return out


def test_shipped_rule_is_off_and_cites_the_pinned_source():
    r = shipped_rule()
    assert (r.kind, r.enabled, r.confidence, r.within_ms, r.min_urls, r.window_seconds) == \
        ("paired_loads", False, "low", 1000, 5, 600)
    assert r.sources == ["https://github.com/vxcontrol/pentagi/blob/"
                         "cffed9485aa1cca70762cd08a57ac62a80406258/backend/pkg/tools/browser.go"]
    assert "pentagi" not in (r.label + r.description).lower()
    assert all(b.id != RULE_ID for b in load_rules().evaluate(paired(10)))


@pytest.mark.parametrize("bad", [{"within_ms": 0}, {"within_ms": 10_001}, {"min_urls": 1},
                                 {"min_urls": 1001}, {"window_seconds": 0},
                                 {"window_seconds": 3601}, {"extra": 1}])
def test_rule_bounds_are_enforced_at_load(bad):
    with pytest.raises(ValidationError):
        ruleset(**bad)


def test_five_paired_urls_match_and_four_do_not():
    (b,) = ruleset().evaluate(paired(5))
    assert (b.id, b.kind, b.count, b.first_seq, b.last_seq) == ("pairs", "paired_loads", 5, 0, 9)
    assert ruleset().evaluate(paired(4)) == []


def test_the_pair_gap_is_bounded_in_milliseconds():
    assert ruleset().evaluate(paired(5, gap_ms=1000))[0].count == 5
    assert ruleset().evaluate(paired(5, gap_ms=1001)) == []


def test_pairs_outside_the_window_do_not_count():
    assert ruleset().evaluate(paired(5, spacing_ms=150_000))[0].count == 5      # 600 s
    assert ruleset().evaluate(paired(5, spacing_ms=150_100)) == []


def test_a_retry_after_an_error_is_not_a_pair():
    assert ruleset().evaluate(paired(10, first_status=503)) == []
    assert ruleset().evaluate(paired(10, first_status=404, second_status=404)) == []
    assert ruleset().evaluate(paired(10, second_status=None)) == []
    # Redirects are answers too.
    assert ruleset().evaluate(paired(5, first_status=302, second_status=302))[0].count == 5


def test_a_url_is_host_port_path_and_query_and_only_gets_count():
    hosts = [get(i * 10, "/", host=f"h{i}.example") for i in range(10)]
    queries = [get(i * 10, "/search", query=f"q={i}") for i in range(10)]
    head_then_get = [r for i in range(10) for r in (get(i * 1000, f"/p{i}", method="HEAD"),
                                                     get(i * 1000 + 100, f"/p{i}"))]
    posts = [r for i in range(10) for r in (get(i * 1000, f"/p{i}", method="POST"),
                                             get(i * 1000 + 100, f"/p{i}", method="POST"))]
    for reqs in (hosts, queries, head_then_get, posts):
        assert ruleset().evaluate(reqs) == []
    # The host name compares without case or port suffix, as the other rules compare it.
    mixed = [r for i in range(5) for r in (get(i * 1000, f"/p{i}", host="Web01:80"),
                                            get(i * 1000 + 100, f"/p{i}", host="web01"))]
    assert ruleset().evaluate(mixed)[0].count == 5


def test_noise_shapes_stay_quiet():
    # Tens of thousands of requests to one path, all answered 200: one URL.
    flood = [get(i, "/api/login") for i in range(20_000)]
    assert ruleset().evaluate(flood) == []
    # An ordinary page load: the page and its assets, each once.
    page = [get(i * 20, p) for i, p in enumerate(
        ["/", "/static/app.css", "/static/app.js", "/favicon.ico", "/img/logo.png",
         "/api/me", "/api/menu"])]
    assert ruleset().evaluate(page) == []
    # A scanner walking a wordlist once, answered 404.
    walk = [get(i * 5, f"/w{i}", status=404) for i in range(3000)]
    assert ruleset().evaluate(walk) == []


def _http(ip, at_ms, path, status=200, task=None):
    return trap_event("http", "command", ip, task or f"http-{ip}-{at_ms}", at_ms / 60_000,
                      dst_port=80, client="Mozilla/5.0",
                      data={"method": "GET", "path": path, "query": "", "status": status,
                            "host": "web01"})


def _enabled_rules(tmp_path):
    d = tmp_path / "rules"
    d.mkdir()
    shutil.copy(DEFAULT_DIR / "pages.toml", d / "pages.toml")
    text = (d / "pages.toml").read_text().replace("enabled = false", "enabled = true")
    (d / "pages.toml").write_text(text)
    return load_rules(d)


def test_through_triage_only_when_enabled(tmp_path):
    ip = "203.0.113.80"
    recs = [e for i in range(6) for e in (_http(ip, i * 4000, f"/doc{i}"),
                                          _http(ip, i * 4000 + 250, f"/doc{i}"))]
    recs += [_http("198.51.100.30", i, "/api/login") for i in range(20_000)]
    recs += [trap_event("sip", "register", "198.51.100.31", f"sip-{i}", minutes=i / 600,
                        dst_port=5060, client="friendly-scanner", data={"user": "100"})
             for i in range(3000)]
    log = write_log(tmp_path / "log.jsonl", recs)
    run_triage(log, tmp_path / "on", None, now=FINAL, rules=_enabled_rules(tmp_path))
    got = {r.src_ip: [b.count for b in r.behaviours if b.id == RULE_ID]
           for r in load_records(tmp_path / "on")}
    assert got == {ip: [6], "198.51.100.30": [], "198.51.100.31": []}
    run_triage(log, tmp_path / "off", None, now=FINAL, rules=load_rules())
    assert all(b.id != RULE_ID for r in load_records(tmp_path / "off") for b in r.behaviours)
