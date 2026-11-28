"""``[[sites]]``: schema, host matching, placeholders and the scenario checker."""

from __future__ import annotations

import copy
import types

import pytest
from pydantic import ValidationError

from scenarios import check
from scenarios.loader import load_scenario
from scenarios.schema import MAX_SITE_BODY, MAX_SITE_BYTES_TOTAL, MAX_SITES, Scenario
from scenarios.sites import SiteIndex, fill_site, normalise_host

BASE = {
    "name": "t_sites", "title": "t", "description": "t",
    "identity": {"org_name": "Harbor Tools", "hostname": "web01", "domain": "harbor.test",
                 "internal_ips": ["10.0.0.5"], "os_pretty_name": "Debian", "kernel": "Linux"},
    "services": {"http": {"enabled": True, "port": 0},
                 "sip": {"enabled": True, "port": 0, "realm": "harbor.test"}},
}
SITE_A = {"name": "alpha", "hosts": ["www.alpha.example", "*.alpha.example"],
          "org_name": "Alpha Supply", "domain": "alpha.example",
          "pages": [{"path": "/", "content_type": "text/html",
                     "body": "<h1>{site:org_name}</h1>"}],
          "login": {"path": "/login", "title": "Sign in"}}
SITE_B = {"name": "beta", "hosts": ["Portal.Beta.TEST"], "sip_realm": "beta.test"}


def scenario(*sites, **extra) -> Scenario:
    doc = copy.deepcopy(BASE)
    doc["sites"] = [copy.deepcopy(s) for s in sites]
    doc.update(extra)
    return Scenario.model_validate(doc)


def error_of(*sites, **extra) -> str:
    with pytest.raises(ValidationError) as info:
        scenario(*sites, **extra)
    return str(info.value)


# ---- schema ---------------------------------------------------------------------------------

def test_a_scenario_without_sites_is_unchanged():
    sc = Scenario.model_validate(copy.deepcopy(BASE))
    assert sc.sites == []
    assert "sites" not in sc.model_dump(exclude_defaults=True)


def test_sites_fill_unset_identity_from_the_scenario_and_lower_case_hosts():
    sc = scenario(SITE_A, SITE_B)
    a, b = sc.sites
    assert (a.org_name, a.domain, a.hostname) == ("Alpha Supply", "alpha.example", "web01")
    assert (b.org_name, b.domain, b.hostname) == ("Harbor Tools", "harbor.test", "web01")
    assert b.hosts == ["portal.beta.test"]
    assert a.login.fields.user_input == "username" and a.login.after == "fail"


@pytest.mark.parametrize("site, message", [
    ({**SITE_B, "hosts": ["bad_host.test"]}, "bad site host"),
    ({**SITE_B, "hosts": ["*.test"]}, "bad site host"),
    ({**SITE_B, "hosts": ["*.*.beta.test"]}, "bad site host"),
    ({**SITE_B, "hosts": ["10.0.0.1"]}, "bad site host"),
    ({**SITE_B, "hosts": ["a" * 64 + ".test"]}, "bad site host"),
    ({**SITE_B, "hosts": ["a.test", "A.test"]}, "listed twice"),
    ({**SITE_B, "hosts": []}, "at least 1"),
    ({**SITE_B, "name": "Bad Name"}, "name"),
    ({**SITE_B, "pages": [{"path": "/x", "content_type": "image/svg+xml", "body": "<svg/>"}]},
     "is not allowed"),
    ({**SITE_B, "pages": [{"path": "/x", "content_type": "text/html",
                           "body": "x" * (MAX_SITE_BODY + 1)}]}, "at most"),
    ({**SITE_B, "pages": [{"path": "/x", "content_type": "application/json",
                           "body": "{nope"}]}, "not valid JSON"),
    ({**SITE_B, "pages": [{"path": "/x.vxml", "content_type": "application/voicexml+xml",
                           "body": "<vxml><menu></vxml>"}]}, "not well-formed XML"),
    ({**SITE_B, "pages": [{"path": "/x.xml", "content_type": "text/xml",
                           "body": '<!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>'}]}, "DOCTYPE"),
    ({**SITE_B, "pages": [{"path": "/x", "content_type": "text/html",
                           "body": "{site:password}"}]}, "unknown placeholder"),
    ({**SITE_B, "pages": [{"path": "/x", "content_type": "text/html", "body": "a"},
                          {"path": "/x", "content_type": "text/plain", "body": "b"}]},
     "share a path"),
    ({**SITE_B, "pages": [{"path": "/x", "content_type": "text/html", "body": "a",
                           "status": 302}]}, "status"),
    ({**SITE_B, "login": {"title": "Sign in"}}, "path"),
    ({**SITE_B, "login": {"path": "/login"}}, "title"),
    ({**SITE_B, "login": {"path": "/login", "title": "t", "after": "redirect"}}, "needs redirect"),
    ({**SITE_B, "login": {"path": "/login", "title": "t", "after": "redirect",
                          "redirect": "/nowhere"}}, "not one of this site's pages"),
    ({**SITE_B, "login": {"path": "/login", "title": "t",
                          "fields": {"user_input": "a", "password_input": "a"}}}, "must be different"),
    ({**SITE_B, "login": {"path": "/login", "title": "t",
                          "body": '<form action="https://elsewhere.example/x">'
                                  '<input name="username"><input name="password"></form>'}},
     "another origin"),
    ({**SITE_B, "login": {"path": "/login", "title": "t",
                          "body": '<form action="/login"><input name="username">'
                                  '<input name="password"><img src="//cdn.example/p.gif">'
                                  "</form>"}}, "another origin"),
    ({**SITE_B, "login": {"path": "/login", "title": "t",
                          "body": '<form><a href="&#47;&#47;cdn.example/">x</a>'
                                  '<input name="username"><input name="password"></form>'}},
     "another origin"),
    ({**SITE_B, "login": {"path": "/login", "title": "t",
                          "body": '<style>@import "http://cdn.example/a.css";</style>'
                                  '<input name="username"><input name="password">'}},
     "another origin"),
    ({**SITE_B, "login": {"path": "/login", "title": "t",
                          "body": '<form>{site:error}<input name="user"><input name="password"></form>'}},
     "no input named 'username'"),
    ({**SITE_B, "login": {"path": "/login", "title": "t",
                          "body": '<form><input name="username"><input name="password"></form>'}},
     "needs {site:error}"),
])
def test_invalid_sites_are_refused_with_a_clear_message(site, message):
    assert message in error_of(site)


HTML_PAGE = {"path": "/p", "content_type": "text/html"}
LOGIN = {"path": "/login", "title": "t"}
INPUTS = '<input name="username"><input name="password">{site:error}'


@pytest.mark.parametrize("body", [
    '<meta http-equiv="refresh" content="0; url=https://elsewhere.example/">',
    "<META HTTP-EQUIV=Refresh CONTENT='1;URL=//elsewhere.example'>",
    '<base href="/">',
    "<script>window.location = 'https://elsewhere.example/'</script>",
    '<script>location.href="//elsewhere.example"</script>',
    "<script>document.location.assign('http://elsewhere.example')</script>",
    '<img src="https://elsewhere.example/p.gif">',
    '<a href="&#x2F;&#x2F;elsewhere.example">x</a>',
])
def test_off_origin_html_is_refused_in_pages_and_login_bodies(body):
    assert "another origin" in error_of({**SITE_B, "pages": [{**HTML_PAGE, "body": body}]})
    assert "another origin" in error_of({**SITE_B, "login": {**LOGIN, "body": body + INPUTS}})


@pytest.mark.parametrize("body", [
    '<a href="/portal/login">Sign in</a><form method="post" action="/x"></form>',
    '<meta http-equiv="refresh" content="5; url=/portal/welcome">',
    "<script>location.href = '/portal/welcome'</script>",
    '<p>See https://elsewhere.example in plain text</p>',
])
def test_local_html_stays_allowed(body):
    scenario({**SITE_B, "pages": [{**HTML_PAGE, "body": body}]})


def test_off_origin_check_skips_non_html_pages():
    scenario({**SITE_B, "pages": [{"path": "/v.vxml", "content_type": "application/voicexml+xml",
                                   "body": '<vxml xmlns="http://www.w3.org/2001/vxml"/>'}]})


@pytest.mark.parametrize("path", ["//elsewhere.example", "//", "/\\elsewhere"])
def test_site_paths_start_with_exactly_one_slash(path):
    error_of({**SITE_B, "pages": [{**HTML_PAGE, "path": path, "body": "x"}]})
    error_of({**SITE_B, "login": {**LOGIN, "path": path}})
    error_of({**SITE_B, "pages": [{**HTML_PAGE, "body": "x"}],
              "login": {**LOGIN, "after": "redirect", "redirect": path}})


def test_hosts_names_and_defaults_are_unique_across_sites():
    assert "listed by both alpha and beta" in error_of(
        SITE_A, {**SITE_B, "hosts": ["WWW.alpha.example"]})
    assert "share a name" in error_of(SITE_A, {**SITE_B, "name": "alpha"})
    assert "at most one site" in error_of({**SITE_A, "default": True},
                                          {**SITE_B, "default": True})


def test_site_caps():
    many = [{"name": f"s{i}", "hosts": [f"s{i}.example"]} for i in range(MAX_SITES + 1)]
    assert "at most" in error_of(*many)
    big = "x" * (MAX_SITE_BODY - 10)
    pages = [{"path": f"/p{i}", "content_type": "text/plain", "body": big} for i in range(9)]
    assert str(MAX_SITE_BYTES_TOTAL) in error_of({**SITE_B, "pages": pages})
    markers = " ".join(f"{{marker:m{i}}}" for i in range(17))
    assert "marker names" in error_of(
        {**SITE_B, "pages": [{"path": "/m", "content_type": "text/plain", "body": markers}]})


def test_pages_need_http_and_a_realm_needs_sip():
    doc = copy.deepcopy(BASE)
    doc["services"] = {}
    doc["sites"] = [SITE_A]
    with pytest.raises(ValidationError, match="need \\[services.http\\]"):
        Scenario.model_validate(doc)
    doc["sites"] = [SITE_B]
    with pytest.raises(ValidationError, match="sip_realm needs"):
        Scenario.model_validate(doc)


# ---- host matching --------------------------------------------------------------------------

@pytest.mark.parametrize("raw, host", [
    ("www.alpha.example", "www.alpha.example"), ("WWW.Alpha.Example", "www.alpha.example"),
    ("www.alpha.example:8080", "www.alpha.example"), ("www.alpha.example.", "www.alpha.example"),
    (" www.alpha.example ", "www.alpha.example"), ("localhost", "localhost"),
    (None, None), ("", None), ("10.0.0.5", None), ("10.0.0.5:80", None), ("[::1]:80", None),
    ("a..b", None), ("-a.test", None), ("a_b.test", None), ("a.test:99999x", None),
    ("a.test..", None), ("x" * 400, None), ("a" * 64 + ".test", None),
    ("<script>.test", None), ("a.test\r\nX: y", None), ("a.test/x", None), ("a.test@b", None),
])
def test_normalise_host(raw, host):
    assert normalise_host(raw) == host


def test_matching_rules_exact_beats_wildcard_and_longest_suffix_wins():
    site = types.SimpleNamespace
    a = site(name="a", hosts=["*.example.net"], default=False)
    b = site(name="b", hosts=["*.shop.example.net", "example.net"], default=False)
    c = site(name="c", hosts=["exact.shop.example.net"], default=False)
    index = SiteIndex([a, b, c])
    assert index.lookup("exact.shop.example.net") is c
    assert index.lookup("x.shop.example.net") is b
    assert index.lookup("y.x.shop.example.net") is b
    assert index.lookup("shop.example.net") is a
    assert index.lookup("example.net") is b            # the apex only by its exact name
    assert index.lookup("other.test") is None
    assert index.match("other.test") is None and index.match(None) is None
    d = site(name="d", hosts=["d.test"], default=True)
    assert SiteIndex([a, d]).match("nothing.test") is d
    assert SiteIndex([a, d]).match(None) is d
    assert not SiteIndex([])


def test_fill_site_escapes_for_the_content_type():
    s = types.SimpleNamespace(name="n", org_name="Tom & Jerry's", domain="t.test",
                              hostname="www")
    assert fill_site("<b>{site:org_name}</b>", s, "text/html") == "<b>Tom &amp; Jerry&#x27;s</b>"
    assert fill_site('{"o": "{site:org_name}"}', s, "application/json") == \
        '{"o": "Tom & Jerry\'s"}'
    assert fill_site("{site:fqdn} {site:name} {site:nope}", s, "text/plain") == \
        "www.t.test n {site:nope}"
    assert fill_site("<p>{site:error}</p>", s, "text/html", error="<x>") == "<p>&lt;x&gt;</p>"
    assert fill_site("{site:error}", s, "text/html") == ""


# ---- shipped example and the checker -------------------------------------------------------

def test_shipped_example_sites_load_and_check_clean():
    loaded = load_scenario("sip_provider", seed="t")
    names = [s.name for s in loaded.scenario.sites]
    assert names == ["thistledown", "bramblecall"]
    assert not any(s.default for s in loaded.scenario.sites)
    lark, bramble = loaded.scenario.sites
    assert lark.login is not None and lark.login.after == "redirect"
    assert any(p.content_type == "application/voicexml+xml" for p in bramble.pages)
    assert check.check_scenario(loaded) == []


def test_checker_refuses_site_names_outside_reserved_domains():
    loaded = load_scenario("sip_provider", seed="t")
    site = loaded.scenario.sites[0]
    site.domain = "thistledown-voice.corp"
    site.hosts = ["voice.thistledown-voice.internal", "*.example.net"]
    problems = check.check_scenario(loaded)
    assert any("site thistledown: domain 'thistledown-voice.corp'" in p for p in problems)
    assert any("host 'voice.thistledown-voice.internal'" in p for p in problems)
    assert not any("*.example.net" in p for p in problems)


def test_checker_scans_site_bodies_for_real_data():
    loaded = load_scenario("sip_provider", seed="t")
    loaded.scenario.sites[1].pages[1].body = '{"support": "help@' + 'carrier.corp"}'
    assert any("email on non-reserved domain" in p for p in check.check_scenario(loaded))


def test_checker_load_error_names_the_site_and_field():
    with pytest.raises(ValidationError) as info:
        scenario(SITE_A, {**SITE_B, "hosts": ["WWW.alpha.example"]})
    text = check.load_error(info.value)
    assert text.startswith("1 problem(s)")
    assert "host 'www.alpha.example' is listed by both alpha and beta" in text
    with pytest.raises(ValidationError) as info:
        scenario({**SITE_B, "pages": [{"path": "/x", "content_type": "image/png", "body": ""}]})
    assert "sites.0.pages.0.content_type: content_type 'image/png' is not allowed" in \
        check.load_error(info.value)
    assert check.load_error(ValueError("plain")) == "plain"


@pytest.mark.parametrize("name", ["api_platform", "bank", "contact_center", "dev_portal",
                                  "healthcare", "saas", "sip_provider"])
def test_every_shipped_scenario_checks_clean(name, capsys):
    assert check.main([name]) == 0
    assert capsys.readouterr().out.strip() == f"{name}: ok"


def test_describe_lists_the_sites():
    from scenarios.describe import describe

    text = describe("sip_provider")
    assert "Site thistledown: voice.thistledown.example, *.thistledown.example" in text
    assert "page /ivr/main.vxml (application/voicexml+xml, status 200)" in text
    assert 'login /portal/login "Sign in to Thistledown Voice" (after a submit: redirect to ' \
        "/portal/welcome)" in text
    assert "Site " not in describe("dev_portal")
