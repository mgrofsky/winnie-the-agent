"""The "Known sources" control in Chromium: hidden rows by default, the checkbox shows them
tagged with the entry name, and the control is absent without [known_sources] entries."""

from __future__ import annotations

import pytest

pytest.importorskip("playwright")

from playwright.sync_api import expect  # noqa: E402

from browser_support import plant_canaries, plant_map_events  # noqa: E402
from console_lab import start  # noqa: E402
from test_browser_console import assert_nothing_injected, open_section  # noqa: E402

from agents import knownsources  # noqa: E402

pytestmark = pytest.mark.browser

KNOWN_IP = "198.51.100.7"


@pytest.fixture
def lab(tmp_path):
    console = start(tmp_path / "tree",
                    known_sources=knownsources.from_entries([("scanner", KNOWN_IP)]))
    plant_canaries(console)
    plant_map_events(console)
    yield console
    console.stop()


def rows(page):
    return page.locator("main tbody tr")


def test_records_hide_a_known_source_until_the_control_shows_it(signed_in, lab):
    page, seen = signed_in
    open_section(page, lab.base_url, "#/records")
    control = page.locator("label.known-toggle").first
    expect(control).to_be_visible()
    expect(control).to_have_attribute("title", "Show the addresses [known_sources] names "
                                               "(scanner). They are hidden and counted out "
                                               "by default.")
    expect(rows(page).filter(has_text=KNOWN_IP)).to_have_count(0)
    hidden = rows(page).count()
    control.get_by_role("checkbox", name="Known sources").check()
    known = rows(page).filter(has_text=KNOWN_IP)
    expect(known).not_to_have_count(0)
    expect(known.first.locator(".tag-known")).to_have_text("known: scanner")
    assert rows(page).count() == hidden + known.count()
    control.get_by_role("checkbox", name="Known sources").uncheck()
    expect(rows(page).filter(has_text=KNOWN_IP)).to_have_count(0)
    assert_nothing_injected(page)
    assert seen.problems() == []


def test_without_entries_there_is_no_control(page, tmp_path):
    console = start(tmp_path / "plain")
    try:
        page.goto(console.sign_in_url)
        page.get_by_role("navigation", name="Sections").wait_for()
        open_section(page, console.base_url, "#/records")
        expect(rows(page).filter(has_text=KNOWN_IP)).not_to_have_count(0)
        expect(page.locator("label.known-toggle")).to_have_count(1)
        expect(page.locator("label.known-toggle")).to_be_hidden()
    finally:
        console.stop()


def test_the_record_page_tags_a_known_source(signed_in, lab):
    page, _ = signed_in
    page.goto(f"{lab.base_url}/#/records/" + lab.tree.ids["session_a"])
    page.wait_for_load_state("networkidle")
    expect(page.locator(".tag-known").first).to_have_text("known: scanner")
