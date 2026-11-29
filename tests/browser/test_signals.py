"""Signals in Chromium: the chip row on Records, its filters in the route hash, the framework
badge on a row, the map's framework ring entry and "only" toggle, and hostile labels shown as
text, and a client mix match's families listed as text."""

from __future__ import annotations

import datetime
import json
import re

import pytest

pytest.importorskip("playwright")

from playwright.sync_api import expect  # noqa: E402

from browser_support import CANARY_SVG, watch  # noqa: E402
from test_browser_console import assert_nothing_injected, map_answer, open_section  # noqa: E402
from ui_fixture import _record, add_signal_records, triage  # noqa: E402

pytestmark = pytest.mark.browser


def chips(page):
    return page.get_by_role("group", name="Signals")


def rows(page):
    return page.locator("main tbody tr")


def test_a_chip_filters_the_records_sets_the_hash_and_survives_reload(signed_in, lab):
    page, seen = signed_in
    add_signal_records(lab.tree, label="request bursts")
    open_section(page, lab.base_url, "#/records")
    group = chips(page)
    artex = group.get_by_role("button", name=re.compile(r"^ARTEX \d+$"))
    expect(artex).to_have_attribute("aria-pressed", "false")
    expect(artex).to_contain_text("2")
    expect(rows(page)).to_have_count(8)
    # Frameworks come first, then techniques, then behaviours and indicators.
    labels = group.locator(".chip-label").all_inner_texts()
    assert labels[0] == "ARTEX" and labels[1] == "T1110 Brute Force"
    artex.click()
    expect(page).to_have_url(re.compile(r"framework=ARTEX"))
    expect(rows(page)).to_have_count(2)
    expect(chips(page).get_by_role("button", name=re.compile(r"^ARTEX \d+$"))).to_have_attribute(
        "aria-pressed", "true")
    expect(chips(page).get_by_role("button", name=re.compile(r"^ARTEX \d+$"))).to_be_focused()
    badge = rows(page).first.locator(".badge.fw")
    expect(badge).to_have_text(re.compile(r"^ARTEX"))
    expect(badge).to_have_attribute("title", re.compile(r"Matched an ARTEX indicator, \w+ confidence"))
    page.reload()
    page.wait_for_load_state("networkidle")
    expect(rows(page)).to_have_count(2)
    expect(chips(page).get_by_role("button", name=re.compile(r"^ARTEX \d+$"))).to_have_attribute(
        "aria-pressed", "true")
    # A technique chip on top: T1110 also selects its sub-techniques.
    chips(page).get_by_role("button", name=re.compile(r"^T1110 Brute Force \d+$")).click()
    expect(page).to_have_url(re.compile(r"technique=T1110"))
    expect(rows(page)).to_have_count(2)
    chips(page).get_by_role("button", name="Clear").click()
    expect(rows(page)).to_have_count(8)
    assert "framework=" not in page.url and "technique=" not in page.url
    expect(chips(page).get_by_role("button", name="Clear")).to_have_count(0)
    chips(page).get_by_role("button", name=re.compile(r"^T1110 Brute Force \d+$")).click()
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


def test_no_chip_row_when_no_record_has_a_signal(signed_in, lab):
    page, seen = signed_in
    open_section(page, lab.base_url, "#/records")
    expect(rows(page)).to_have_count(5)
    expect(chips(page)).to_be_hidden()
    assert page.locator("main .badge.fw").count() == 0
    assert seen.problems() == []


def test_more_reveals_the_rest_and_hostile_labels_are_text(browser, lab):
    context = browser.new_context(bypass_csp=True)
    page = context.new_page()
    seen = watch(page)
    add_signal_records(lab.tree, label=CANARY_SVG)
    try:
        page.goto(lab.sign_in_url)
        page.get_by_role("navigation", name="Sections").wait_for()
        open_section(page, lab.base_url, "#/records")
        group = chips(page)
        expect(group.locator(".chip")).to_have_count(8)
        more = group.get_by_role("button", name=re.compile(r"^More"))
        expect(more).to_have_attribute("aria-expanded", "false")
        more.click()
        expect(group.locator(".chip")).to_have_count(10)
        expect(group).to_contain_text(CANARY_SVG)
        group.get_by_role("button", name=CANARY_SVG).click()
        expect(rows(page)).to_have_count(1)
        assert "signal=hostile-label" in page.url
        assert_nothing_injected(page)
        assert seen.problems() == []
    finally:
        context.close()


def test_a_bad_signal_in_the_hash_is_ignored(signed_in, lab):
    page, seen = signed_in
    page.goto(f"{lab.base_url}/#/records?framework=%3Cb%3E&technique=T1&signal=..%2Fx")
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
    return page.get_by_role("group", name="What this is")


def test_an_identity_chip_filters_sets_the_hash_survives_reload_and_clears(browser, lab):
    context = browser.new_context(bypass_csp=True)
    page = context.new_page()
    seen = watch(page)
    add_signal_records(lab.tree, label=CANARY_SVG)
    try:
        page.goto(lab.sign_in_url)
        page.get_by_role("navigation", name="Sections").wait_for()
        open_section(page, lab.base_url, "#/records")
        group = identities(page)
        # Its own row above Signals, strongest class first, with fixed names.
        assert group.locator(".chip-label").all_inner_texts() == [
            "Behaviour", "Framework-like", "Unidentified"]
        chips(page).get_by_role("button", name=re.compile(r"^ARTEX \d+$")).wait_for()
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
        # Signals has its own Clear; this row's Clear resets the identity alone.
        expect(chips(page).get_by_role("button", name="Clear")).to_have_count(0)
        identities(page).get_by_role("button", name="Clear").click()
        expect(rows(page)).to_have_count(8)
        assert "identity=" not in page.url
        expect(identities(page).get_by_role("button", name="Clear")).to_have_count(0)
        assert_nothing_injected(page)
        assert seen.problems() == []
    finally:
        context.close()


def test_an_identity_filter_keeps_its_row_when_every_record_is_unidentified(signed_in, lab):
    page, seen = signed_in
    page.goto(f"{lab.base_url}/#/records?identity=unidentified")
    page.wait_for_load_state("networkidle")
    expect(rows(page)).to_have_count(5)
    group = identities(page)
    expect(group.get_by_role("button", name=re.compile(r"^Unidentified \d+$"))).to_have_attribute(
        "aria-pressed", "true")
    group.get_by_role("button", name="Clear").click()
    expect(group).to_be_hidden()
    expect(chips(page)).to_be_hidden()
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
