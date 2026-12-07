"""The actor assessment in Chromium: the record page's section in the standard format (six
categories in order, each with rows or "none", then Against, and the note that it is an
assessment and not an attribution), the label beside the source on the Records list, the
"Actor" filter group, and a hostile client name shown as text."""

from __future__ import annotations

import datetime
import re

import pytest

pytest.importorskip("playwright")

from playwright.sync_api import expect  # noqa: E402

from test_browser_console import assert_nothing_injected, open_section  # noqa: E402
from ui_fixture import SCRIPT, _record, add_signal_records, triage  # noqa: E402

from agents import actor  # noqa: E402

pytestmark = pytest.mark.browser

CATEGORY_NAMES = ["Network", "Location", "Prior activity", "Tactics", "Tooling", "Behaviour"]


def assess(lab) -> str:
    """Write a hostile-client record and two more of one automated source, assess every
    source, and return the hostile record's id."""
    now = lab.tree.now
    rid = "campaign-ssh-192_0_2_61-actor"
    triage.write_record(_record(rid, "campaign", "ssh", "192.0.2.61", now, "SUSPICIOUS",
                                stage="CREDENTIAL_ACCESS", clients=[SCRIPT]),
                        lab.tree.reports)
    triage.write_record(_record("campaign-ssh-192_0_2_61-actor-2", "campaign", "ssh",
                                "192.0.2.61", now - datetime.timedelta(hours=2),
                                "SUSPICIOUS", stage="CREDENTIAL_ACCESS"), lab.tree.reports)
    add_signal_records(lab.tree)
    actor.run_actors(lab.tree.reports, actor.ActorSettings(), None)
    return rid


def section(page):
    return page.locator("section.section").filter(
        has=page.get_by_role("heading", name="Actor assessment"))


def bar(page):
    return page.get_by_role("group", name="Record filters")


def test_record_page_shows_the_standard_format(signed_in, lab):
    page, _ = signed_in
    rid = assess(lab)
    page.goto(f"{lab.base_url}/#/records/{rid}")
    page.wait_for_load_state("networkidle")
    box = section(page)
    expect(box).to_be_visible()
    expect(box).to_contain_text("An assessment, not an attribution")
    expect(box.locator("dt")).to_have_text(
        ["Assessment", "Confidence", "Basis", "Covers", *CATEGORY_NAMES, "Against"])
    expect(box.locator("dd strong")).to_have_text("Automated scanning or botnet")
    expect(box).to_contain_text("Address 192.0.2.61")
    # An empty category reads "none".
    expect(box.locator("dd .faint", has_text="none").first).to_be_visible()
    # The hostile client name is text, never markup.
    expect(box).to_contain_text(SCRIPT)
    assert_nothing_injected(page)


def test_records_list_label_and_actor_filter(signed_in, lab):
    page, _ = signed_in
    assess(lab)
    open_section(page, lab.base_url, "#/records")
    tag = page.locator("main tbody .actor-tag", has_text="Automated scanning or botnet")
    expect(tag.first).to_be_visible()
    group = bar(page).get_by_role("button", name=re.compile("^Actor"))
    expect(bar(page).locator(".filterbar-button").first).to_have_text("Actor")
    group.click()
    panel = bar(page).get_by_role("group", name="Actor", exact=True)
    option = panel.get_by_role("button", name=re.compile(r"^Automated scanning or botnet \d+$"))
    count = int(option.locator(".chip-count").inner_text())
    option.click()
    expect(page).to_have_url(re.compile(r"actor=automated"))
    expect(page.locator("main tbody tr")).to_have_count(count)
    expect(bar(page).get_by_role("button", name="Remove filter: Automated scanning or botnet"))\
        .to_be_visible()
    bar(page).get_by_role("button", name="Clear all").click()
    expect(page).not_to_have_url(re.compile(r"actor="))
    assert_nothing_injected(page)
