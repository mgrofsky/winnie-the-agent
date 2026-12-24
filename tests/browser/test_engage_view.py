"""MITRE Engage labels in Chromium: the Records filter bar's "Engage" group and its filter in
the route hash, and the record page's Engage section with the paired ATT&CK techniques."""

from __future__ import annotations

import re

import pytest

pytest.importorskip("playwright")

from playwright.sync_api import expect  # noqa: E402

from test_browser_console import assert_nothing_injected, open_section  # noqa: E402
from ui_fixture import add_signal_records  # noqa: E402

pytestmark = pytest.mark.browser


def rows(page):
    return page.locator("main tbody tr")


def test_records_filter_by_an_engage_activity(signed_in, lab):
    page, seen = signed_in
    add_signal_records(lab.tree, label="request bursts")
    open_section(page, lab.base_url, "#/records")
    bar = page.get_by_role("group", name="Record filters")
    bar.get_by_role("button", name=re.compile("^Engage")).click()
    group = bar.get_by_role("group", name="Engage", exact=True)
    labels = group.locator(".filterbar-label").all_inner_texts()
    assert "EAC0002 Network Monitoring" in labels and "EAC0005 Lures" in labels
    group.get_by_role("button", name=re.compile(r"^EAC0004 Network Analysis \d+$")).click()
    expect(page).to_have_url(re.compile(r"engage=EAC0004"))
    expect(rows(page)).to_have_count(3)
    page.reload()
    page.wait_for_load_state("networkidle")
    expect(rows(page)).to_have_count(3)
    bar.get_by_role("button", name=re.compile("^Remove filter: EAC0004")).click()
    expect(page).not_to_have_url(re.compile(r"engage="))
    assert seen.problems() == []
    assert_nothing_injected(page)


def test_the_record_page_shows_its_engage_activities(signed_in, lab):
    page, seen = signed_in
    ids = add_signal_records(lab.tree, label="request bursts")
    page.goto(f"{lab.base_url}/#/records/" + ids["artex_b"])
    page.wait_for_load_state("networkidle")
    box = page.locator(".section").filter(has=page.get_by_role("heading", name="Engage",
                                                               exact=True))
    expect(box.locator("thead th")).to_have_text(["Activity", "Approach", "Goal",
                                                 "ATT&CK techniques", "Carried out by"])
    lures = box.locator("tbody tr").filter(has_text="EAC0005")
    expect(lures).to_contain_text("Lures")
    expect(lures).to_contain_text("EAP0002 Detect")
    expect(lures).to_contain_text("EGO0001 Expose")
    expect(lures).to_contain_text("T1110")
    expect(lures).to_contain_text("HTTP trap")
    assert seen.problems() == []
    assert_nothing_injected(page)
