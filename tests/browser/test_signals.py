"""Signals in Chromium: the Records filter bar's Frameworks, Techniques, Behaviours,
Indicators, Feeds and "What this is" panels, their filters in the route hash, the framework
badge on a row, the map's framework ring entry and "only" toggle, hostile labels shown as
text, a client mix match's families listed as text, a regular interval match's measure, a
file rule's names listed as text, and threat feed matches as their own group and listed on
the record page as text."""

from __future__ import annotations

import datetime
import json
import re

import pytest

pytest.importorskip("playwright")

from playwright.sync_api import expect  # noqa: E402

from browser_support import CANARY_SVG, watch  # noqa: E402
from test_browser_console import assert_nothing_injected, map_answer, open_section  # noqa: E402
from ui_fixture import _record, add_feed_records, add_signal_records, triage  # noqa: E402

pytestmark = pytest.mark.browser


def bar(page):
    return page.get_by_role("group", name="Record filters")


def open_group(page, name):
    """Open the filter bar's panel for group ``name`` and return the panel."""
    toggle = bar(page).get_by_role("button", name=re.compile("^" + name))
    if toggle.get_attribute("aria-expanded") != "true":
        toggle.click()
    panel = bar(page).get_by_role("group", name=name, exact=True)
    expect(panel).to_be_visible()
    return panel


def remove(page, label):
    return bar(page).get_by_role("button", name="Remove filter: " + label)


def rows(page):
    return page.locator("main tbody tr")


def test_a_signal_filters_the_records_sets_the_hash_and_survives_reload(signed_in, lab):
    page, seen = signed_in
    add_signal_records(lab.tree, label="request bursts")
    open_section(page, lab.base_url, "#/records")
    # One group per kind after "What this is" and "Network", most records first in each.
    expect(bar(page).locator(".filterbar-button")).to_have_text(
        ["What this is", "Network", "Frameworks", "Techniques", "Engage", "Behaviours",
         "Indicators"])
    group = open_group(page, "Frameworks")
    artex = group.get_by_role("button", name=re.compile(r"^ARTEX \d+$"))
    expect(artex).to_have_attribute("aria-pressed", "false")
    expect(artex).to_contain_text("2")
    expect(rows(page)).to_have_count(8)
    expect(group.locator(".filterbar-kind")).to_have_count(0)
    labels = open_group(page, "Techniques").locator(".filterbar-label").all_inner_texts()
    assert labels[0] == "T1110 Brute Force"
    artex = open_group(page, "Frameworks").get_by_role("button", name=re.compile(r"^ARTEX \d+$"))
    artex.click()
    expect(page).to_have_url(re.compile(r"framework=ARTEX"))
    expect(rows(page)).to_have_count(2)
    # The panel stays open on the option just toggled.
    again = open_group(page, "Frameworks").get_by_role("button", name=re.compile(r"^ARTEX \d+$"))
    expect(again).to_have_attribute("aria-pressed", "true")
    expect(again).to_be_focused()
    expect(remove(page, "ARTEX")).to_be_visible()
    badge = rows(page).first.locator(".badge.fw")
    expect(badge).to_have_text(re.compile(r"^ARTEX"))
    expect(badge).to_have_attribute("title", re.compile(r"Matched an ARTEX indicator, \w+ confidence"))
    page.reload()
    page.wait_for_load_state("networkidle")
    expect(rows(page)).to_have_count(2)
    expect(open_group(page, "Frameworks").get_by_role("button", name=re.compile(r"^ARTEX \d+$"))
           ).to_have_attribute("aria-pressed", "true")
    # A technique on top: T1110 also selects its sub-techniques.
    open_group(page, "Techniques").get_by_role(
        "button", name=re.compile(r"^T1110 Brute Force \d+$")).click()
    expect(page).to_have_url(re.compile(r"technique=T1110"))
    expect(rows(page)).to_have_count(2)
    bar(page).get_by_role("button", name="Clear all").click()
    expect(rows(page)).to_have_count(8)
    assert "framework=" not in page.url and "technique=" not in page.url
    expect(bar(page).get_by_role("button", name="Clear all")).to_have_count(0)
    open_group(page, "Techniques").get_by_role(
        "button", name=re.compile(r"^T1110 Brute Force \d+$")).click()
    expect(rows(page)).to_have_count(3)
    assert seen.problems() == []


def test_the_filter_form_keeps_an_active_chip(signed_in, lab):
    page, seen = signed_in
    add_signal_records(lab.tree, label="request bursts")
    page.goto(f"{lab.base_url}/#/records?framework=ARTEX")
    page.wait_for_load_state("networkidle")
    page.get_by_label("Judgement").select_option("MALICIOUS")
    expect(page).to_have_url(re.compile(r"judgement=MALICIOUS"))
    assert "framework=ARTEX" in page.url
    expect(rows(page)).to_have_count(1)
    assert seen.problems() == []


def test_no_signal_group_when_no_record_has_a_signal(signed_in, lab):
    page, seen = signed_in
    open_section(page, lab.base_url, "#/records")
    expect(rows(page)).to_have_count(5)
    for name in ("Signals", "Frameworks", "Techniques", "Behaviours", "Indicators", "Feeds",
                 "Rules"):
        expect(bar(page).get_by_role("button", name=re.compile("^" + name))).to_have_count(0)
    assert page.locator("main .badge.fw").count() == 0
    assert seen.problems() == []


def test_every_signal_is_listed_and_hostile_labels_are_text(browser, lab):
    context = browser.new_context(bypass_csp=True)
    page = context.new_page()
    seen = watch(page)
    add_signal_records(lab.tree, label=CANARY_SVG)
    try:
        page.goto(lab.sign_in_url)
        page.get_by_role("navigation", name="Sections").wait_for()
        open_section(page, lab.base_url, "#/records")
        counts = {"Frameworks": 1, "Techniques": 4, "Behaviours": 2, "Indicators": 3}
        for name, n in counts.items():
            expect(open_group(page, name).locator(".filterbar-option")).to_have_count(n)
        group = open_group(page, "Behaviours")
        expect(group).to_contain_text(CANARY_SVG)
        group.locator(".filterbar-option", has_text=CANARY_SVG).click()
        expect(rows(page)).to_have_count(1)
        assert "behaviour=hostile-label" in page.url
        expect(remove(page, CANARY_SVG)).to_be_visible()
        assert_nothing_injected(page)
        assert seen.problems() == []
    finally:
        context.close()


def test_a_bad_signal_in_the_hash_is_ignored(signed_in, lab):
    page, seen = signed_in
    page.goto(f"{lab.base_url}/#/records?framework=%3Cb%3E&technique=T1&signal=..%2Fx"
              "&behaviour=Bad&indicator=..%2Fx&feed=%3Cb%3E&rule=rule.x.%3Cscript%3E")
    page.wait_for_load_state("networkidle")
    expect(rows(page)).to_have_count(5)
    assert seen.problems() == []


def test_an_activity_row_marks_a_source_whose_record_matched_a_framework(signed_in, lab):
    from agents.indicators import IndicatorMatch

    page, seen = signed_in
    rec = _record("campaign-ftp-198_51_100_20-signals", "campaign", "ftp", "198.51.100.20",
                  lab.tree.now, "SUSPICIOUS", indicator_matches=[IndicatorMatch(
                      id="artex-addr", framework="ARTEX", label="ARTEX address",
                      confidence="low", count=1)])
    triage.write_record(rec, lab.tree.reports)
    page.goto(f"{lab.base_url}/#/activity?src=198.51.100.20")
    page.wait_for_load_state("networkidle")
    badge = page.locator("main tbody tr").first.locator(".badge.fw")
    expect(badge).to_have_attribute("title", re.compile(
        r"This source's latest record matched an ARTEX indicator"))
    assert seen.problems() == []


def framework_map(lab) -> dict:
    sources = ["198.51.100.7", "198.51.100.8", "198.51.100.20"]
    now = lab.tree.now.isoformat()
    data = map_answer(3, sources)
    data["sources"][0].update(judgement="SUSPICIOUS", frameworks=["ARTEX"], last=now)
    data["sources"][1].update(judgement="MALICIOUS", last=now)
    data["items"] = [{"src": s, "service": "ssh", "offset": 10 + i, "time": now, "kind": "input",
                      "summary": "uname -a", **({"frameworks": ["ARTEX"]} if i == 0 else {})}
                     for i, s in enumerate(sources)]
    return data


def test_the_map_marks_framework_sources_and_can_show_only_them(signed_in, lab):
    page, seen = signed_in
    data = framework_map(lab)
    page.route("**/api/map?*", lambda route: route.fulfill(json=data))
    open_section(page, lab.base_url, "#/map")
    feed = page.get_by_role("list", name="Events, newest first")
    expect(feed.locator("li")).to_have_count(3)
    expect(page.locator(".map-reading-key")).to_contain_text("matched an ARTEX indicator")
    expect(feed.locator("li").filter(has_text="198.51.100.7").locator(".badge.fw")).to_have_count(1)
    only = page.get_by_role("button", name="ARTEX only")
    expect(only).to_have_attribute("aria-pressed", "false")
    only.click()
    expect(only).to_have_attribute("aria-pressed", "true")
    expect(feed.locator("li")).to_have_count(1)
    expect(feed).to_contain_text("198.51.100.7")
    sources_tile = page.locator(".map-counters .tile", has_text="Sources shown")
    expect(sources_tile.locator(".tile-value")).to_have_text("1")
    page.locator("canvas.map-canvas").focus()
    page.keyboard.press("ArrowRight")
    details = page.locator(".map-detail")
    expect(details).to_contain_text("latest record matched an ARTEX indicator")
    page.keyboard.press("ArrowRight")                 # only one source is shown
    expect(details).to_contain_text("198.51.100.7")
    only.click()
    expect(feed.locator("li")).to_have_count(3)
    details.get_by_role("link", name=re.compile("Records with ARTEX indicators")).click()
    expect(page.get_by_role("heading", level=1)).to_have_text("Records")
    assert "framework=ARTEX" in page.url
    assert seen.problems() == []


def test_a_feed_row_follows_its_source_when_the_match_goes(signed_in, lab):
    page, seen = signed_in
    first = framework_map(lab)
    first["sources"][2].update(frameworks=["ARTEX"], last=lab.tree.now.isoformat())
    later = json.loads(json.dumps(first))
    later["items"] = []
    del later["sources"][0]["frameworks"]             # a newer record no longer matches

    def answer(route):
        route.fulfill(json=later if "after=" in route.request.url else first)

    page.route("**/api/map?*", answer)
    open_section(page, lab.base_url, "#/map")
    feed = page.get_by_role("list", name="Events, newest first")
    row = feed.locator("li").filter(has_text="198.51.100.7")
    expect(row.locator(".badge.fw")).to_have_count(1)
    # The next poll: the row's badge goes, and the toggle (still there for another source)
    # hides the row with its marker.
    expect(row.locator(".badge.fw")).to_have_count(0, timeout=12000)
    page.get_by_role("button", name="ARTEX only").click()
    expect(feed.locator("li")).to_have_count(1)
    expect(feed).to_contain_text("198.51.100.20")
    assert seen.problems() == []


def test_the_map_has_no_framework_toggle_or_key_without_a_framework_source(signed_in, lab):
    page, seen = signed_in
    data = map_answer(2, ["198.51.100.7", "198.51.100.8"])
    page.route("**/api/map?*", lambda route: route.fulfill(json=data))
    page.goto(f"{lab.base_url}/#/map?frameworks=1")
    page.wait_for_load_state("networkidle")
    expect(page.locator(".map-counters .tile", has_text="Sources shown")
           .locator(".tile-value")).to_have_text("2")
    expect(page.get_by_role("button", name=re.compile("only$"))).to_be_hidden()
    expect(page.locator(".map-reading-key")).not_to_contain_text("indicator")
    assert seen.problems() == []


def identities(page):
    return open_group(page, "What this is")


def test_an_identity_option_filters_sets_the_hash_survives_reload_and_clears(browser, lab):
    context = browser.new_context(bypass_csp=True)
    page = context.new_page()
    seen = watch(page)
    add_signal_records(lab.tree, label=CANARY_SVG)
    try:
        page.goto(lab.sign_in_url)
        page.get_by_role("navigation", name="Sections").wait_for()
        open_section(page, lab.base_url, "#/records")
        group = identities(page)
        # Its own group first, with fixed names, most records first.
        assert group.locator(".filterbar-label").all_inner_texts() == [
            "Unidentified", "Behaviour", "Framework-like"]
        behaviour = group.get_by_role("button", name=re.compile(r"^Behaviour \d+$"))
        expect(behaviour).to_contain_text("2")
        behaviour.click()
        expect(page).to_have_url(re.compile(r"identity=behaviour"))
        expect(rows(page)).to_have_count(2)
        again = identities(page).get_by_role("button", name=re.compile(r"^Behaviour \d+$"))
        expect(again).to_have_attribute("aria-pressed", "true")
        expect(again).to_be_focused()
        # The label of each row is the record's own words, shown as text.
        expect(rows(page).locator(".identity")).to_have_count(2)
        expect(page.locator("main tbody")).to_contain_text(CANARY_SVG)
        page.reload()
        page.wait_for_load_state("networkidle")
        expect(rows(page)).to_have_count(2)
        expect(identities(page).get_by_role("button", name=re.compile(r"^Behaviour \d+$"))
               ).to_have_attribute("aria-pressed", "true")
        # Its chip removes the identity filter alone.
        page.goto(f"{lab.base_url}/#/records?identity=behaviour&framework=ARTEX")
        page.wait_for_load_state("networkidle")
        expect(rows(page)).to_have_count(1)
        remove(page, "Behaviour").click()
        expect(rows(page)).to_have_count(2)
        assert "identity=" not in page.url and "framework=ARTEX" in page.url
        expect(remove(page, "Behaviour")).to_have_count(0)
        expect(remove(page, "ARTEX")).to_be_visible()
        assert_nothing_injected(page)
        assert seen.problems() == []
    finally:
        context.close()


def test_an_identity_filter_keeps_its_group_when_every_record_is_unidentified(signed_in, lab):
    page, seen = signed_in
    page.goto(f"{lab.base_url}/#/records?identity=unidentified")
    page.wait_for_load_state("networkidle")
    expect(rows(page)).to_have_count(5)
    group = identities(page)
    expect(group.get_by_role("button", name=re.compile(r"^Unidentified \d+$"))).to_have_attribute(
        "aria-pressed", "true")
    bar(page).get_by_role("button", name="Clear all").click()
    expect(rows(page)).to_have_count(5)
    assert "identity=" not in page.url
    expect(bar(page).get_by_role("button", name=re.compile("^What this is"))).to_have_count(0)
    for name in ("Signals", "Frameworks", "Techniques", "Behaviours", "Indicators"):
        expect(bar(page).get_by_role("button", name=re.compile("^" + name))).to_have_count(0)
    assert seen.problems() == []


def test_the_acknowledge_probe_identities_are_options_with_their_labels(signed_in, lab):
    from agents.triage import AckProbeInfo, write_record

    page, seen = signed_in
    now = lab.tree.now - datetime.timedelta(minutes=5)
    write_record(_record("session-ssh-198_51_100_90-ack", "session", "ssh", "198.51.100.90",
                         now, "SUSPICIOUS", ack_probe=AckProbeInfo(
                             judgments={"sent": 1}, notes=2, arm="probe", reaction="strict",
                             meaning="ai_agent")), lab.tree.reports)
    write_record(_record("session-telnet-198_51_100_91-ack", "session", "telnet",
                         "198.51.100.91", now, "SUSPICIOUS", ack_probe=AckProbeInfo(
                             judgments={"sent": 1}, arm="control", reaction="stale",
                             meaning="replayed_script")), lab.tree.reports)
    open_section(page, lab.base_url, "#/records")
    group = identities(page)
    labels = group.locator(".filterbar-label").all_inner_texts()
    assert "AI agent" in labels and "Replayed script" in labels
    group.get_by_role("button", name=re.compile(r"^AI agent \d+$")).click()
    expect(page).to_have_url(re.compile(r"identity=agent"))
    expect(rows(page)).to_have_count(1)
    expect(rows(page).locator(".identity")).to_have_text("AI agent, followed the planted note")
    page.goto(f"{lab.base_url}/#/records?identity=replay")
    page.wait_for_load_state("networkidle")
    expect(rows(page)).to_have_count(1)
    expect(rows(page).locator(".identity")).to_have_text("Replayed script")
    assert seen.problems() == []


def test_a_filtered_map_drops_a_source_whose_latest_record_changed_class(signed_in, lab):
    page, seen = signed_in
    first = framework_map(lab)
    for s in first["sources"]:
        s.update(identity={"class": "tool", "label": "curl"})
    first["sources_complete"] = True                  # the list holds every tool source
    later = json.loads(json.dumps(first))
    later["items"] = []
    del later["sources"][0]                           # its newest record is no longer a tool
    asked = []

    def answer(route):
        asked.append(route.request.url)
        route.fulfill(json=later if "after=" in route.request.url else first)

    page.route("**/api/map?*", answer)
    page.goto(f"{lab.base_url}/#/map?identity=tool")
    page.wait_for_load_state("networkidle")
    feed = page.get_by_role("list", name="Events, newest first")
    expect(feed.locator("li")).to_have_count(2, timeout=12000)
    expect(feed).not_to_contain_text("198.51.100.7")
    expect(page.locator(".map-counters .tile", has_text="Sources shown")
           .locator(".tile-value")).to_have_text("2")
    assert asked and all("identity=tool" in u for u in asked)
    assert any("after=" in u for u in asked)
    assert seen.problems() == []


def test_a_client_mix_match_lists_its_families_as_text(signed_in, lab):
    from agents.behaviours import BehaviourMatch, ClientFamily

    page, _ = signed_in
    hostile = "<svg onload=\"window.__winnie_xss=1\">"
    families = [ClientFamily(name=hostile, services=["http"]),
                ClientFamily(name="Go SSH library", services=["ssh"]),
                ClientFamily(name="SIPVicious", services=["sip"])]
    match = BehaviourMatch(id="client-family-mix", kind="client_mix",
                           label="several known client families from one source",
                           confidence="low", count=4, families=families)
    record = _record("campaign-http-203_0_113_41-mix", "campaign", "http", "203.0.113.41",
                     lab.tree.now - datetime.timedelta(minutes=4), "BENIGN",
                     behaviours=[match])
    triage.write_record(record, lab.tree.reports)
    page.goto(f"{lab.base_url}/#/records/{record.id}")
    page.wait_for_load_state("networkidle")
    item = page.locator("li").filter(has_text="several known client families")
    expect(item.first).to_contain_text("low confidence · 4 client families")
    listed = page.get_by_role("list", name="Client families").locator("li")
    expect(listed).to_have_text([hostile + ": on http", "Go SSH library: on ssh",
                                 "SIPVicious: on sip", "1 more"])
    assert_nothing_injected(page)


def test_a_regular_interval_match_shows_what_it_measured(signed_in, lab):
    from agents.behaviours import BehaviourMatch, IntervalStats

    page, _ = signed_in
    stats = IntervalStats(service="ssh", attempts=412, users=37, span_seconds=845,
                          median_gap_ms=1020, tolerance_ms=510, regular_percent=94)
    match = BehaviourMatch(id="regular-interval-guessing", kind="regular_interval",
                           label="machine-regular guessing: steady short gaps",
                           confidence="low", count=412, interval=stats)
    record = _record("campaign-ssh-203_0_113_42-interval", "campaign", "ssh", "203.0.113.42",
                     lab.tree.now - datetime.timedelta(minutes=4), "BENIGN",
                     behaviours=[match])
    triage.write_record(record, lab.tree.reports)
    page.goto(f"{lab.base_url}/#/records/{record.id}")
    page.wait_for_load_state("networkidle")
    item = page.locator("li").filter(has_text="machine-regular guessing")
    expect(item.first).to_contain_text("low confidence · 412 attempts")
    listed = page.get_by_role("list", name="Attempt interval").locator("li")
    expect(listed).to_have_text(["37 user names over 14 min on ssh: median gap 1.02 s, "
                                 "94% of gaps within 0.51 s of it"])
    assert_nothing_injected(page)


def test_a_file_rule_match_lists_its_names_as_text(signed_in, lab):
    from agents.behaviours import BehaviourMatch

    page, _ = signed_in
    hostile = "<img src=x onerror=\"window.__winnie_xss=1\">.php"
    match = BehaviourMatch(id="incrementing-script-names", kind="incrementing_names",
                           label="incrementing script file names written",
                           confidence="medium", count=4,
                           names=[hostile, "shell2.php", "shell3.php"])
    record = _record("campaign-http-203_0_113_52-files", "campaign", "http", "203.0.113.52",
                     lab.tree.now - datetime.timedelta(minutes=4), "BENIGN",
                     behaviours=[match])
    triage.write_record(record, lab.tree.reports)
    page.goto(f"{lab.base_url}/#/records/{record.id}")
    page.wait_for_load_state("networkidle")
    item = page.locator("li").filter(has_text="incrementing script file names")
    expect(item.first).to_contain_text("medium confidence · 4 files")
    listed = page.get_by_role("list", name="File names").locator("li")
    expect(listed).to_have_text([hostile, "shell2.php", "shell3.php", "1 more"])
    assert_nothing_injected(page)


def test_feed_matches_are_their_own_group_and_listed_as_text(browser, lab):
    context = browser.new_context(bypass_csp=True)
    page = context.new_page()
    seen = watch(page)
    add_signal_records(lab.tree, label="request bursts")
    ids = add_feed_records(lab.tree, name=CANARY_SVG)
    try:
        page.goto(lab.sign_in_url)
        page.get_by_role("navigation", name="Sections").wait_for()
        open_section(page, lab.base_url, "#/records")
        expect(rows(page)).to_have_count(10)
        # Feeds come last, after behaviours and indicators, most records first.
        expect(bar(page).locator(".filterbar-button").last).to_have_text("Feeds")
        feeds = open_group(page, "Feeds")
        expect(feeds.locator(".filterbar-label")).to_have_text([CANARY_SVG, "Example extra list"])
        expect(feeds.locator(".chip-count")).to_have_text(["2", "1"])
        feeds.get_by_role("button", name=re.compile(r"^Example extra list \d+$")).click()
        expect(page).to_have_url(re.compile(r"feed=feed\.example-extra"))
        expect(rows(page)).to_have_count(1)
        expect(remove(page, "Example extra list")).to_be_visible()
        page.reload()
        page.wait_for_load_state("networkidle")
        expect(rows(page)).to_have_count(1)
        # The record page lists each match: feed name, matched entry and feed date, as text.
        page.goto(f"{lab.base_url}/#/records/{ids['feed_a']}")
        page.wait_for_load_state("networkidle")
        expect(page.get_by_role("heading", name="Behaviours, indicators and feeds")).to_be_visible()
        listed = page.get_by_role("list", name="Feed matches").locator("li")
        expect(listed).to_have_text([
            "Example extra list · feed match · 198.51.100.81/32 · feed of 2026-12-02",
            CANARY_SVG + " · feed match · 198.51.100.0/24 · feed of 2026-12-01"])
        assert_nothing_injected(page)
        assert seen.problems() == []
    finally:
        context.close()
