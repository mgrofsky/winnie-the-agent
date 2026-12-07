"""Sigma rule matches in Chromium: the filter bar's Rules group filters the list by a rule
or an ATT&CK technique a rule names, and the record page lists each match with its title, level, author
and techniques, set as text."""

from __future__ import annotations

import re

import pytest

pytest.importorskip("playwright")

from playwright.sync_api import expect  # noqa: E402

from test_browser_console import assert_nothing_injected, open_section  # noqa: E402
from test_filter_bar import bar, panel, rows, toggle  # noqa: E402
from ui_fixture import RULE_A, add_rule_records  # noqa: E402

pytestmark = pytest.mark.browser

HOSTILE = "<img src=x onerror=\"window.__winnie_xss='rule'\"> download"


def test_a_rule_signal_filters_the_records(signed_in, lab):
    page, seen = signed_in
    add_rule_records(lab.tree, title=HOSTILE, author="Example <b>Author</b>")
    open_section(page, lab.base_url, "#/records")
    toggle(page, "Rules").click()
    group = panel(page, "Rules").get_by_role("group", name="Rule matches")
    expect(group).to_be_visible()
    label = HOSTILE + " (by Example <b>Author</b>)"
    # A plain substring: a "/" inside a regex name breaks Playwright's selector parser.
    group.get_by_role("button", name=label).click()
    expect(page).to_have_url(re.compile(r"rule=rule\.example-sigma\." + RULE_A))
    expect(rows(page)).to_have_count(2)
    expect(bar(page).locator(".filterbar-chip")).to_have_count(1)
    bar(page).get_by_role("button", name="Clear all").click()
    toggle(page, "Rules").click()
    techniques = panel(page, "Rules").get_by_role("group", name="ATT&CK techniques")
    techniques.get_by_role("button", name=re.compile(r"^ATT&CK T1053\.003 \d+$")).click()
    expect(page).to_have_url(re.compile(r"rule=attack\.t1053\.003"))
    expect(rows(page)).to_have_count(1)
    # An older signal= link to a rule still narrows the list, with a chip that removes it.
    page.goto(f"{page.url.split('#')[0]}#/records?signal=attack.t1053.003")
    page.wait_for_load_state("networkidle")
    expect(rows(page)).to_have_count(1)
    bar(page).get_by_role("button", name="Remove filter: ATT&CK T1053.003").click()
    expect(page).not_to_have_url(re.compile(r"signal="))
    expect(rows(page)).not_to_have_count(1)
    assert_nothing_injected(page)
    assert seen.problems() == []


def test_the_record_page_shows_title_level_author_and_techniques(signed_in, lab):
    page, seen = signed_in
    ids = add_rule_records(lab.tree, title=HOSTILE)
    page.goto(f"{lab.base_url}/#/records/{ids['rule_a']}")
    page.wait_for_load_state("networkidle")
    matches = page.get_by_role("list", name="Rule matches")
    items = matches.locator(":scope > li")
    expect(items).to_have_count(2)
    expect(items.nth(0).locator("strong")).to_have_text(HOSTILE)
    expect(items.nth(0)).to_contain_text("rule · high · 2 events")
    expect(items.nth(0)).to_contain_text("Author: Example Author · source example-sigma")
    expect(items.nth(0)).to_contain_text("ATT&CK: T1105")
    expect(items.nth(1)).to_contain_text("Author: not given")
    expect(page.get_by_role("heading", name="Behaviours, indicators, feeds and rules")).to_be_visible()
    assert_nothing_injected(page)
    assert seen.problems() == []
