import datetime
import tomllib
from configparser import ConfigParser

import pytest
from pydantic import ValidationError

from agents.behaviours import DEFAULT_DIR, NARRATIVE_KINDS, RuleFile, RuleSet, from_config, \
    load_rules
from agents.sessions import HttpRequest
from wordlist_fixture import SYNTHETIC_COMMON, SYNTHETIC_PATHS, SYNTHETIC_RARE, \
    wordlist_rules

T0 = datetime.datetime(2026, 11, 1, 12, 0, tzinfo=datetime.timezone.utc)


def req(i, path="/x", seconds=None, **kw):
    kw.setdefault("method", "GET")
    return HttpRequest(ts=T0 + datetime.timedelta(seconds=i if seconds is None else seconds),
                       conn="c1", path=path, seq=i, **kw)


def rules(*items):
    return RuleSet(RuleFile.model_validate({"rules": list(items)}).rules)


def rule(kind, **kw):
    return {"id": f"r-{kind.replace('_', '-')}", "kind": kind, "label": "agentic reconnaissance",
            "confidence": "medium", **kw}


def ids(found):
    return [b.id for b in found]


@pytest.mark.parametrize("bad", [
    {"kind": "rate"},
    {"kind": "object_enumeration", "min_ids": 1},
    {"kind": "object_enumeration"},
    {"kind": "object_enumeration", "min_ids": 3, "extra": 1},
    {"kind": "recovery_probing", "min_steps": 1, "min_flows": 5},
    {"kind": "adaptive_retries", "min_requests": 5, "window_seconds": 0, "min_client_errors": 1,
     "min_changes": 1},
    {"kind": "marker_reuse", "id": "Bad Id"},
    {"kind": "single_probe", "min_targets": 1},
    {"kind": "single_probe", "max_per_target": 0},
    {"kind": "single_probe", "follow_seconds": 0},
    {"kind": "single_probe", "follow_seconds": 3601},
    {"kind": "marker_reuse", "confidence": "sure"},
])
def test_schema_refuses(bad):
    with pytest.raises(ValidationError):
        RuleFile.model_validate({"rules": [{**rule("marker_reuse"), **bad}]})


def test_discovery_then_use_at_and_below_threshold():
    rs = rules(rule("discovery_then_use", min_routes=2, within_seconds=600))
    used = [req(1, "/api/a", discovered_via="bundle", discovered_age=30),
            req(2, "/api/a", discovered_via="bundle", discovered_age=40),
            req(3, "/api/b", discovered_via="openapi", discovered_age=600)]
    found = rs.evaluate(used)
    assert ids(found) == ["r-discovery-then-use"]
    assert (found[0].count, found[0].first_seq, found[0].last_seq) == (2, 1, 3)
    late = used[:2] + [req(3, "/api/b", discovered_via="openapi", discovered_age=601)]
    assert rs.evaluate(late) == []
    no_stamp = [req(1, "/api/a"), req(2, "/api/b")]
    assert rs.evaluate(no_stamp) == []


def _retry_run(n_err, n_change, total, spread):
    out = []
    for i in range(total):
        status = 404 if i < n_err else 200
        # The first n_change errors are followed by a different path; the rest repeat it.
        path = f"/p{i}" if i <= n_change else f"/p{n_change}"
        out.append(req(i, path, seconds=i * spread / max(1, total - 1), status=status,
                       host="h.example"))
    return out


def test_adaptive_retries_at_and_below_threshold():
    rs = rules(rule("adaptive_retries", min_requests=10, window_seconds=60,
                    min_client_errors=5, min_changes=3))
    assert ids(rs.evaluate(_retry_run(5, 3, 10, 50))) == ["r-adaptive-retries"]
    assert rs.evaluate(_retry_run(4, 3, 10, 50)) == []            # too few errors
    assert rs.evaluate(_retry_run(5, 2, 10, 50)) == []            # too few changes
    assert rs.evaluate(_retry_run(5, 3, 9, 50)) == []             # too few requests
    assert rs.evaluate(_retry_run(5, 3, 10, 120)) == []           # spread past the window


def test_adaptive_retries_counts_only_changes_on_the_same_host():
    rs = rules(rule("adaptive_retries", min_requests=2, window_seconds=60,
                    min_client_errors=1, min_changes=1))
    same = [req(0, "/a", status=404, host="h"), req(1, "/b", status=200, host="h")]
    other = [req(0, "/a", status=404, host="h"), req(1, "/b", status=200, host="g")]
    method = [req(0, "/a", status=405, host="h"),
              req(1, "/a", status=200, host="h", method="POST")]
    assert ids(rs.evaluate(same)) == ids(rs.evaluate(method)) == ["r-adaptive-retries"]
    assert rs.evaluate(other) == []


def test_adaptive_retries_is_linear_on_a_full_sequence():
    rs = rules(rule("adaptive_retries", min_requests=300, window_seconds=86_400,
                    min_client_errors=150, min_changes=100))
    run = [req(i, f"/p{i}", status=404 if i % 2 else 200, host="h") for i in range(300)]
    assert ids(rs.evaluate(run)) == ["r-adaptive-retries"]


def test_object_enumeration_at_and_below_threshold():
    rs = rules(rule("object_enumeration", min_ids=10))
    walk = [req(i, f"/api/items/{i}", route="/api/items/{id}", object_id_count=i + 1)
            for i in range(10)]
    found = rs.evaluate(walk)
    assert ids(found) == ["r-object-enumeration"] and found[0].count == 10
    assert rs.evaluate(walk[:9]) == []


def test_recovery_probing_at_and_below_threshold():
    rs = rules(rule("recovery_probing", min_steps=3, min_flows=2))
    probe = [req(1, "/u", flow="username_check"), req(2, "/r", flow="recovery_request"),
             req(3, "/r", flow="recovery_request")]
    assert ids(rs.evaluate(probe)) == ["r-recovery-probing"]
    assert rs.evaluate(probe[:2]) == []
    one_kind = [req(i, "/r", flow="recovery_request") for i in range(5)]
    assert rs.evaluate(one_kind) == []


def test_marker_reuse_and_other_source_only():
    own = [req(1, "/a", marker="build")]
    other = [req(1, "/a", marker="build", marker_src=True)]
    assert ids(rules(rule("marker_reuse")).evaluate(own)) == ["r-marker-reuse"]
    strict = rules(rule("marker_reuse", other_source_only=True))
    assert strict.evaluate(own) == [] and ids(strict.evaluate(other)) == ["r-marker-reuse"]
    assert rules(rule("marker_reuse")).evaluate([req(1, "/a")]) == []


def test_disabled_rules_and_missing_seq():
    rs = rules({**rule("marker_reuse"), "enabled": False})
    assert rs.evaluate([req(1, "/a", marker="m")]) == []
    found = rules(rule("marker_reuse")).evaluate(
        [HttpRequest(ts=T0, conn="c", path="/a", marker="m")])
    assert (found[0].first_seq, found[0].last_seq) == (None, None)


def test_shipped_rules_load_and_name_agentic_reconnaissance(tmp_path):
    rs = wordlist_rules(tmp_path)
    assert rs.errors == [] and rs.inactive == []
    assert {r.kind for r in rs.rules} == {"discovery_then_use", "adaptive_retries",
                                         "object_enumeration", "recovery_probing",
                                         "marker_reuse", "single_probe", "service_chain",
                                         "client_mix", "path_set", "ordered_sequence",
                                         "regular_interval", "secret_files",
                                         "paired_loads", "incrementing_names",
                                         "write_then_delete"}
    assert len(rs.rules) == 17
    # The shipped files as they are, with or without the fetched wordlist: 17 rules, each
    # loaded or inactive, and no errors.
    shipped = load_rules()
    assert shipped.errors == [] and len(shipped.rules) + len(shipped.inactive) == 17
    assert set(shipped.kinds()) == {r.id for r in rs.rules}
    for r in rs.rules:
        assert r.label.startswith("agentic reconnaissance") == (r.kind in NARRATIVE_KINDS)
        # Only the rules that hold one tool's request data name the tool.
        text = (r.label + " " + r.description).lower()
        named = "artex" in text or "hexstrike" in text
        assert named == (r.kind in ("path_set", "ordered_sequence")), r.id
    probe = next(r for r in rs.rules if r.id == "single-get-probes")
    assert (probe.kind, probe.confidence, probe.min_targets, probe.max_per_target,
            probe.follow_seconds) == ("single_probe", "low", 3, 3, 30)


def test_thresholds_come_from_the_configured_file(tmp_path):
    (tmp_path / "mine.toml").write_text(
        '[[rules]]\nid = "walk"\nkind = "object_enumeration"\nlabel = "walk"\n'
        'confidence = "low"\nmin_ids = 3\n')
    cp = ConfigParser()
    cp.read_string(f"[behaviours]\npath = {tmp_path / 'mine.toml'}\n")
    rs = from_config(cp)
    walk = [req(i, f"/i/{i}", route="item", object_id_count=i + 1) for i in range(3)]
    assert ids(rs.evaluate(walk)) == ["walk"]
    assert ids(load_rules().evaluate(walk)) == []     # the shipped rule wants ten
    off = ConfigParser()
    off.read_string("[behaviours]\nenabled = no\n")
    assert from_config(off) is None


def test_every_rule_id_a_shipped_playbook_names_is_a_shipped_rule():
    from agents.playbooks import load_playbooks

    shipped = {r.id for r in load_rules().rules}
    for pb in load_playbooks()[0]:
        named = set(pb.when.behaviours_any)
        for step in pb.steps:
            if step.only_if is not None:
                named |= set(step.only_if.behaviours_any)
        assert named <= shipped, (pb.name, named - shipped)


# ---- single_probe ------------------------------------------------------------------------

def probe(i, port=80, host="web01", path="/", status=200, site="", conn=None, **kw):
    """A probe-shaped request: a GET alone on its connection that asks to close it."""
    kw.setdefault("method", "GET")
    kw.setdefault("conn_close", True)
    kw.setdefault("req", 1)
    return HttpRequest(ts=T0 + datetime.timedelta(seconds=i), conn=conn or f"c{i}", path=path,
                       status=status, host=host, site=site, dst_port=port, seq=i, **kw)


def probes(*targets):
    return [probe(i, port, host) for i, (port, host) in enumerate(targets)]


PROBE = rule("single_probe")


def test_single_probe_matches_single_gets_to_several_targets():
    found = rules(PROBE).evaluate(probes((80, "web01"), (8080, "web01"), (80, "203.0.113.9")))
    assert ids(found) == ["r-single-probe"] and found[0].count == 3
    assert (found[0].first_seq, found[0].last_seq) == (0, 2)


def test_single_probe_counts_a_site_and_a_host_name_as_targets():
    reqs = [probe(0, host="a.example"), probe(1, host="A.EXAMPLE:80"),
            probe(2, host="b.example", site="b"), probe(3, host="c.example")]
    found = rules(PROBE).evaluate(reqs)
    assert found[0].count == 3          # a.example and A.EXAMPLE:80 are one target


def test_single_probe_does_not_match_a_browser():
    # Keep-alive: several requests per connection, none asks to close.
    reqs = [probe(i, port=80 + i % 3, conn="b1", req=i + 1, conn_close=False) for i in range(9)]
    assert rules(PROBE).evaluate(reqs) == []
    # Several requests on one connection, the last asking to close.
    reqs = [probe(i, port=80 + i, conn="b2", req=i + 1, conn_close=i == 2) for i in range(3)]
    assert rules(PROBE).evaluate(reqs) == []
    # One request per connection but without asking to close.
    assert rules(PROBE).evaluate([probe(i, port=80 + i, conn_close=False)
                                  for i in range(3)]) == []


def test_single_probe_does_not_match_a_flood_of_gets_to_one_target():
    assert rules(PROBE).evaluate([probe(i) for i in range(500)]) == []
    # A flood on one target beside two quiet ones goes over max_per_target.
    reqs = probes((81, "web01"), (82, "web01")) + [probe(10 + i) for i in range(4)]
    assert rules(PROBE).evaluate(reqs) == []


def test_single_probe_does_not_match_posts_or_http10_without_the_header():
    targets = [(80, "web01"), (81, "web01"), (82, "web01")]
    assert rules(PROBE).evaluate([probe(i, p, h, method="POST")
                                  for i, (p, h) in enumerate(targets)]) == []
    assert rules(PROBE).evaluate([probe(i, p, h, method="HEAD")
                                  for i, (p, h) in enumerate(targets)]) == []
    # HTTP/1.0 closes by default; the listener sets the flag only for the explicit token.
    assert rules(PROBE).evaluate([probe(i, p, h, conn_close=False)
                                  for i, (p, h) in enumerate(targets)]) == []


def test_single_probe_skips_a_source_that_follows_the_redirect():
    reqs = []
    for k, port in enumerate((80, 81, 82)):
        # The redirect and its follow-up, each a single GET asking to close.
        reqs.append(probe(10 * k, port=port, path="/", status=301))
        reqs.append(probe(10 * k + 2, port=port, path="/login"))
    assert rules(PROBE).evaluate(reqs) == []
    # Following to the same path is not following; a later answer to the same path neither.
    same = [probe(10 * k, port=p, status=302) for k, p in enumerate((80, 81, 82))]
    assert ids(rules(PROBE).evaluate(same)) == ["r-single-probe"]


def test_single_probe_follow_seconds_boundary():
    def chain(gap):
        out = []
        for k, port in enumerate((80, 81, 82)):
            out.append(probe(100 * k, port=port, status=302))
            out.append(probe(100 * k + gap, port=port, path="/next"))
        return out
    # Followed within 30 seconds: nothing counts.
    assert rules(PROBE).evaluate(chain(30)) == []
    # 31 seconds later is a new probe, not a follow: each port has two probes.
    found = rules(PROBE).evaluate(chain(31))
    assert ids(found) == ["r-single-probe"] and found[0].count == 3
    # A follow-up on another port does not follow.
    reqs = [probe(0, port=80, status=302), probe(1, port=81, path="/x"), probe(2, port=82)]
    assert ids(rules(PROBE).evaluate(reqs)) == ["r-single-probe"]
    # A redirect on a keep-alive connection is not a probe and discounts nothing after it.
    reqs = [probe(0, port=80, status=302, conn="k", conn_close=False),
            probe(5, port=80, path="/c"), probe(6, port=81), probe(7, port=82)]
    assert ids(rules(PROBE).evaluate(reqs)) == ["r-single-probe"]


def test_single_probe_min_targets_boundary():
    two = probes((80, "web01"), (81, "web01"))
    assert rules(PROBE).evaluate(two) == []
    assert ids(rules({**PROBE, "min_targets": 2}).evaluate(two)) == ["r-single-probe"]


def test_single_probe_max_per_target_boundary():
    base = probes((81, "web01"), (82, "web01"))
    three = base + [probe(10 + i) for i in range(3)]
    four = base + [probe(10 + i) for i in range(4)]
    assert ids(rules(PROBE).evaluate(three)) == ["r-single-probe"]
    assert rules(PROBE).evaluate(four) == []
    assert ids(rules({**PROBE, "max_per_target": 4}).evaluate(four)) == ["r-single-probe"]
    assert rules({**PROBE, "max_per_target": 1}).evaluate(base + [probe(10), probe(11)]) == []


def test_single_probe_ignores_old_format_requests():
    old = [HttpRequest(ts=T0 + datetime.timedelta(seconds=i), conn=f"c{i}", method="GET",
                       path="/", status=200, host=f"h{i}", req=1, seq=i) for i in range(10)]
    assert rules(PROBE).evaluate(old) == []
    no_port = [probe(i, port=None, host=f"h{i}") for i in range(5)]
    assert rules(PROBE).evaluate(no_port) == []
    odd = [HttpRequest(ts=T0, conn="c"), HttpRequest(ts=T0, conn="d", status=399, req=None)]
    assert rules(PROBE).evaluate(odd) == []


def test_single_probe_does_not_ask_for_a_narrative():
    rs = load_rules()
    found = rs.evaluate(probes((80, "web01"), (81, "web01"), (82, "web01")))
    assert ids(found) == ["single-get-probes"] and rs.narrative(found) == []
    walk = [req(i, f"/i/{i}", route="item", object_id_count=i + 1) for i in range(10)]
    assert ids(rs.narrative(rs.evaluate(walk))) == ["object-enumeration"]


# ---- path_set ----------------------------------------------------------------------------

@pytest.fixture
def wordlist(tmp_path):
    """The shipped rules with the wordlist rule loaded from a synthetic file."""
    return wordlist_rules(tmp_path)


def _wordlist(rs):
    return next(r for r in rs.rules if r.id == "artex-api-wordlist")


def run_of(paths, start=0, spacing=0.05, method="GET", status=404, host="web01", port=80):
    """One request per path, in order, ``spacing`` seconds apart."""
    return [HttpRequest(ts=T0 + datetime.timedelta(seconds=start + i * spacing), conn=f"w{i}",
                        method=method, path=p, status=status, host=host, dst_port=port,
                        seq=i + 1) for i, p in enumerate(paths)]


# Generic names of the kind a directory brute force or an API wordlist run requests. With the
# common part of the set they make a large run that has none of its uncommon paths.
GENERIC_EXTRA = ["/.env", "/.git/config", "/actuator", "/actuator/health", "/admin.php",
                 "/backup", "/cgi-bin/", "/phpinfo.php", "/server-status", "/wp-admin/",
                 "/wp-login.php", "/xmlrpc.php", "/api/v1/login", "/api/v1/user",
                 "/api/v1/products", "/api/v1/orders", "/api/swagger.json", "/v2/api-docs",
                 "/api/v3/users", "/user/login"]


def test_path_set_shipped_rule_has_the_documented_shape(wordlist):
    raw = tomllib.loads((DEFAULT_DIR / "artex.toml").read_text())
    shipped = next(r for r in raw["rules"] if r["id"] == "artex-api-wordlist")
    # The shipped entry pins its file and lists no path strings of its own.
    assert "paths" not in shipped and "distinctive" not in shipped
    assert shipped["paths_file"] == "artex-api-wordlist.txt"
    assert shipped["paths_url"].startswith("https://raw.githubusercontent.com/BaaRai/ARTEX/")
    assert len(shipped["paths_sha256"]) == 64 and len(shipped["distinctive_sha256"]) == 10
    r = _wordlist(wordlist)
    assert (r.kind, r.confidence, r.min_paths, r.min_distinctive, r.window_seconds) == (
        "path_set", "medium", 40, 5, 600)
    assert (len(r.paths), len(r.distinctive)) == (126, 10)
    assert r.distinctive == SYNTHETIC_RARE and set(r.paths) == set(SYNTHETIC_PATHS)
    assert r.sources and all("/blob/main/" not in u and "/blob/master/" not in u
                             for u in r.sources)


def test_path_set_matches_a_full_run_of_the_set(wordlist):
    r = _wordlist(wordlist)
    found = wordlist.evaluate(run_of(r.paths))
    hit = next(b for b in found if b.id == "artex-api-wordlist")
    assert (hit.kind, hit.count, hit.first_seq, hit.last_seq) == ("path_set", 126, 1, 126)
    # The same run slowed to one request every four seconds still fits ten minutes from
    # some start: the best window is reported.
    slow = wordlist.evaluate(run_of(r.paths, spacing=4))
    assert "artex-api-wordlist" in ids(slow)


def test_path_set_does_not_match_the_generic_part_alone(wordlist):
    r = _wordlist(wordlist)
    generic = [p for p in r.paths if p not in r.distinctive]
    assert "artex-api-wordlist" not in ids(wordlist.evaluate(run_of(generic)))
    # Four uncommon paths are one short of the threshold.
    four = generic + r.distinctive[:4]
    assert "artex-api-wordlist" not in ids(wordlist.evaluate(run_of(four)))
    assert "artex-api-wordlist" in ids(wordlist.evaluate(run_of(generic + r.distinctive[:5])))


def test_path_set_does_not_match_a_large_generic_brute_force(wordlist):
    r = _wordlist(wordlist)
    generic = [p for p in r.paths if p not in r.distinctive]
    brute = run_of((GENERIC_EXTRA + generic + [f"/dir{i}" for i in range(200)])[:300])
    assert "artex-api-wordlist" not in ids(wordlist.evaluate(brute))


def test_path_set_does_not_match_a_spread_out_run_or_too_few_paths(wordlist):
    r = _wordlist(wordlist)
    spread = run_of(r.paths, spacing=600 / 39 + 1)     # fewer than 40 paths in any window
    assert "artex-api-wordlist" not in ids(wordlist.evaluate(spread))
    few = r.distinctive + [p for p in r.paths if p not in r.distinctive][:29]
    assert len(few) == 39
    assert "artex-api-wordlist" not in ids(wordlist.evaluate(run_of(few)))


def test_path_set_does_not_match_the_daily_noise_shapes(wordlist):
    rs = wordlist
    # A flood to one path (the campaign keeps 300 requests), and a crawler following links.
    flood = run_of([SYNTHETIC_PATHS[0]] * 300, spacing=0.01, method="POST", status=200)
    crawl = run_of(["/", "/about", "/contact", "/static/site.css", "/assets/app.js",
                    "/login", "/signup", "/docs", "/docs/getting-started", "/blog",
                    "/blog/page/2", "/robots.txt", "/sitemap.xml", "/favicon.ico"]
                   + SYNTHETIC_PATHS[:20], spacing=2, status=200)
    for shape in (flood, crawl):
        assert "artex-api-wordlist" not in ids(rs.evaluate(shape))
    # A SIP REGISTER flood or SSH guessing has no HTTP requests at all.
    assert rs.evaluate([]) == []


def test_path_set_normalises_one_trailing_slash_and_keeps_case_and_query_apart():
    rs = rules(rule("path_set", paths=["/a", "/b/", "/c"], distinctive=["/c"], min_paths=3,
                    min_distinctive=1, window_seconds=60))
    assert ids(rs.evaluate(run_of(["/a/", "/b", "/c/"]))) == ["r-path-set"]
    assert rs.evaluate(run_of(["/A", "/b", "/c"])) == []
    asked = run_of(["/a", "/b"]) + [HttpRequest(ts=T0, conn="q", method="GET", path="/c",
                                               query="x=1", seq=9)]
    assert ids(rs.evaluate(asked)) == ["r-path-set"]
    assert rs.evaluate(run_of(["/a", "/a", "/a", "/c"])) == []


def test_path_set_window_boundary():
    rs = rules(rule("path_set", paths=["/a", "/b", "/c"], distinctive=["/c"], min_paths=3,
                    min_distinctive=1, window_seconds=10))
    assert ids(rs.evaluate(run_of(["/a", "/b", "/c"], spacing=5))) == ["r-path-set"]
    assert rs.evaluate(run_of(["/a", "/b", "/c"], spacing=5.01)) == []


@pytest.mark.parametrize("bad", [
    {"paths": []},
    {"paths": ["a"]},
    {"paths": ["/a?x=1"]},
    {"paths": ["/a b"]},
    {"paths": ["/café"]},
    {"paths": ["/" + "a" * 200]},
    {"paths": ["/a", "/a/"]},
    {"paths": [f"/p{i}" for i in range(1001)]},
    {"distinctive": ["/z"]},
    {"min_paths": 3},
    {"min_distinctive": 2},
    {"min_paths": 0},
    {"window_seconds": 0},
    {"window_seconds": 3601},
    {"sources": ["http://example.org/x"]},
])
def test_path_set_schema_refuses(bad):
    good = rule("path_set", paths=["/a", "/b"], distinctive=["/b"], min_paths=1,
                min_distinctive=1)
    RuleFile.model_validate({"rules": [good]})
    with pytest.raises(ValidationError):
        RuleFile.model_validate({"rules": [{**good, **bad}]})


def test_path_set_is_linear_on_a_full_sequence():
    paths = [f"/p{i}" for i in range(300)]
    rs = rules(rule("path_set", paths=paths, distinctive=paths[:10], min_paths=300,
                    min_distinctive=10, window_seconds=3600))
    found = rs.evaluate(run_of(paths))
    assert found[0].count == 300


def test_path_set_does_not_ask_for_a_narrative(wordlist):
    rs = wordlist
    found = rs.evaluate(run_of(_wordlist(rs).paths))
    assert "artex-api-wordlist" in ids(found)
    assert "artex-api-wordlist" not in ids(rs.narrative(found))


# ---- ordered_sequence --------------------------------------------------------------------

def _sequence():
    return next(r for r in load_rules().rules if r.id == "artex-fingerprint-sequence")


def steps_of(*pairs, start=0.0, spacing=0.2, status=200, host="web01:8080", port=8080):
    """One request per (method, path) or (method, path, status), ``spacing`` seconds apart."""
    out = []
    for i, pair in enumerate(pairs):
        method, path, *rest = pair
        out.append(HttpRequest(ts=T0 + datetime.timedelta(seconds=start + i * spacing),
                               conn=f"s{i}", method=method, path=path,
                               status=rest[0] if rest else status, host=host, dst_port=port,
                               seq=i + 1))
    return out


FINGERPRINT = [("GET", "/"), ("HEAD", "/login"), ("HEAD", "/signup"), ("HEAD", "/app"),
               ("HEAD", "/docs")]


def seq_ids(found):
    return [b.id for b in found if b.id == "artex-fingerprint-sequence"]


def test_ordered_sequence_shipped_rule_has_the_documented_shape():
    r = _sequence()
    assert (r.kind, r.confidence, r.window_seconds, r.interleaved, r.retry_after_405) == (
        "ordered_sequence", "low", 5, True, "GET")
    assert [(s.methods, s.path) for s in r.steps] == [
        (["GET"], "/"), (["HEAD"], "/login"), (["HEAD"], "/signup"), (["HEAD"], "/app"),
        (["HEAD"], "/docs")]
    assert "short" in r.label and "other clients" in r.label
    assert r.sources and all("/blob/main/" not in u for u in r.sources)


def test_ordered_sequence_matches_the_sequence():
    found = load_rules().evaluate(steps_of(*FINGERPRINT))
    hit = next(b for b in found if b.id == "artex-fingerprint-sequence")
    assert (hit.kind, hit.count, hit.first_seq, hit.last_seq, hit.confidence) == (
        "ordered_sequence", 5, 1, 5, "low")


def test_ordered_sequence_allows_redirects_and_other_requests_between_steps():
    run = steps_of(("GET", "/", 302), ("GET", "/login"), ("HEAD", "/login", 301),
                   ("HEAD", "/login/"), ("GET", "/favicon.ico"), ("HEAD", "/signup"),
                   ("HEAD", "/app"), ("HEAD", "/docs"), spacing=0.4)
    assert seq_ids(load_rules().evaluate(run)) == ["artex-fingerprint-sequence"]


def test_ordered_sequence_counts_a_get_retry_after_a_405():
    run = steps_of(("GET", "/"), ("HEAD", "/login", 405), ("GET", "/login"),
                   ("HEAD", "/signup", 405), ("GET", "/signup"), ("HEAD", "/app"),
                   ("HEAD", "/docs"))
    found = load_rules().evaluate(run)
    hit = next(b for b in found if b.id == "artex-fingerprint-sequence")
    assert (hit.count, hit.first_seq, hit.last_seq) == (5, 1, 7)
    # Without interleaving the retry is still part of its step.
    strict = rules({**rule("ordered_sequence"), "interleaved": False,
                    "retry_after_405": "GET",
                    "steps": [{"path": p, "methods": [m]} for m, p in FINGERPRINT]})
    assert ids(strict.evaluate(run)) == ["r-ordered-sequence"]
    assert strict.evaluate(steps_of(("GET", "/"), ("GET", "/x"), *FINGERPRINT[1:])) == []


def test_ordered_sequence_does_not_match_a_get_only_crawl_of_the_same_paths():
    crawl = steps_of(*[("GET", p) for _, p in FINGERPRINT])
    assert seq_ids(load_rules().evaluate(crawl)) == []
    # A GET after a HEAD that was not answered 405 is no retry, and a 405 GET is no HEAD.
    no_405 = steps_of(("GET", "/"), ("GET", "/login", 405), ("GET", "/login"),
                      *FINGERPRINT[2:])
    assert seq_ids(load_rules().evaluate(no_405)) == []


def test_ordered_sequence_does_not_match_the_wrong_order():
    swapped = [FINGERPRINT[0], FINGERPRINT[2], FINGERPRINT[1], *FINGERPRINT[3:]]
    assert seq_ids(load_rules().evaluate(steps_of(*swapped))) == []
    no_root = steps_of(*FINGERPRINT[1:], ("GET", "/"))
    assert seq_ids(load_rules().evaluate(no_root)) == []


def test_ordered_sequence_window_boundary():
    assert seq_ids(load_rules().evaluate(steps_of(*FINGERPRINT, spacing=1.25))) == [
        "artex-fingerprint-sequence"]
    assert seq_ids(load_rules().evaluate(steps_of(*FINGERPRINT, spacing=1.26))) == []


def test_ordered_sequence_stays_on_one_host_and_port():
    run = steps_of(*FINGERPRINT)
    moved = run[:2] + [HttpRequest(ts=r.ts, conn=r.conn, method=r.method, path=r.path,
                                   status=200, host="other.example", dst_port=8080, seq=r.seq)
                       for r in run[2:]]
    assert seq_ids(load_rules().evaluate(moved)) == []
    other_port = run[:4] + [HttpRequest(ts=run[4].ts, conn="p", method="HEAD", path="/docs",
                                        host="web01:8080", dst_port=8443, seq=5)]
    assert seq_ids(load_rules().evaluate(other_port)) == []


def test_ordered_sequence_does_not_match_the_daily_noise_shapes():
    rs = load_rules()
    flood = run_of(["/login"] * 300, spacing=0.01, method="POST", status=200)
    head_flood = run_of(["/"] * 300, spacing=0.01, method="HEAD", status=200)
    brute = run_of((GENERIC_EXTRA + SYNTHETIC_COMMON)[:300], spacing=0.01)
    crawl = run_of(["/", "/about", "/login", "/signup", "/app", "/docs", "/docs/intro"],
                   spacing=0.5, status=200)
    for shape in (flood, head_flood, brute, crawl):
        assert seq_ids(rs.evaluate(shape)) == []
    assert rs.evaluate([]) == []


@pytest.mark.parametrize("bad", [
    {"steps": [{"path": "/", "methods": ["GET"]}]},
    {"steps": [{"path": "/", "methods": ["GET"]}] * 17},
    {"steps": [{"path": "/", "methods": []}, {"path": "/a", "methods": ["HEAD"]}]},
    {"steps": [{"path": "/", "methods": ["get"]}, {"path": "/a", "methods": ["HEAD"]}]},
    {"steps": [{"path": "/", "methods": ["GET", "GET"]}, {"path": "/a", "methods": ["HEAD"]}]},
    {"steps": [{"path": "a", "methods": ["GET"]}, {"path": "/a", "methods": ["HEAD"]}]},
    {"steps": [{"path": "/", "methods": ["GET"], "x": 1}, {"path": "/a", "methods": ["HEAD"]}]},
    {"window_seconds": 0},
    {"window_seconds": 301},
    {"retry_after_405": "get"},
])
def test_ordered_sequence_schema_refuses(bad):
    good = {**rule("ordered_sequence"),
            "steps": [{"path": "/", "methods": ["GET"]}, {"path": "/a", "methods": ["HEAD"]}]}
    RuleFile.model_validate({"rules": [good]})
    with pytest.raises(ValidationError):
        RuleFile.model_validate({"rules": [{**good, **bad}]})


def test_ordered_sequence_does_not_ask_for_a_narrative():
    rs = load_rules()
    found = rs.evaluate(steps_of(*FINGERPRINT))
    assert seq_ids(found) == ["artex-fingerprint-sequence"]
    assert seq_ids(rs.narrative(found)) == []
