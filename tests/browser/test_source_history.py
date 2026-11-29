"""The record page's Source history line in Chromium: the first date in the records kept,
the earlier records linked to the Records view of that source, none on the oldest record,
an IPv6 source grouped by its /64, no line for the aggregated unverified record, and a
hostile value shown as text."""

from __future__ import annotations

import datetime
import re

import pytest

pytest.importorskip("playwright")

from playwright.sync_api import expect  # noqa: E402

from test_browser_console import assert_nothing_injected  # noqa: E402
from ui_fixture import SCRIPT, _record, triage  # noqa: E402

pytestmark = pytest.mark.browser


def write(lab, rid, ip, days, **kw):
    seen = lab.tree.now - datetime.timedelta(days=days)
    triage.write_record(_record(rid, "session", "ssh", ip, seen, "SUSPICIOUS", **kw),
                        lab.tree.reports)
    return seen


def history(page):
    return page.locator(".fact").filter(has=page.locator(".label", has_text="Source history"))


def open_record(page, lab, rid):
    page.goto(f"{lab.base_url}/#/records/{rid}")
    page.wait_for_load_state("networkidle")


def test_the_newest_record_links_its_earlier_records(signed_in, lab):
    page, _ = signed_in
    first = write(lab, "session-hist-1", "192.0.2.44", 5, username=SCRIPT)
    write(lab, "session-hist-2", "192.0.2.44", 3)
    write(lab, "session-hist-3", "192.0.2.44", 1)
    write(lab, "session-other", "192.0.2.45", 9)
    open_record(page, lab, "session-hist-3")
    line = history(page)
    expect(line).to_contain_text("First seen in the records kept")
    expect(line.locator("time")).to_have_text(first.strftime("%Y-%m-%d %H:%M:%S") + " UTC")
    earlier = line.get_by_role("link", name="2 earlier records")
    expect(earlier).to_have_attribute("href", "#/records?src=192.0.2.44")
    earlier.click()
    expect(page).to_have_url(re.compile(r"#/records\?src=192\.0\.2\.44$"))
    expect(page.locator("main tbody tr")).to_have_count(3)
    assert_nothing_injected(page)


def test_the_oldest_record_has_none_earlier(signed_in, lab):
    page, _ = signed_in
    write(lab, "session-hist-1", "192.0.2.44", 5)
    write(lab, "session-hist-2", "192.0.2.44", 3)
    open_record(page, lab, "session-hist-1")
    line = history(page)
    expect(line).to_contain_text("no earlier records")
    expect(line.get_by_role("link")).to_have_count(0)


def test_an_ipv6_source_is_grouped_by_its_64(signed_in, lab):
    page, _ = signed_in
    write(lab, "session-v6-1", "2001:db8:1:2::5", 4)
    write(lab, "session-v6-2", "2001:db8:1:2::9", 2)
    write(lab, "session-v6-3", "2001:db8:1:3::5", 3)
    open_record(page, lab, "session-v6-2")
    link = history(page).get_by_role("link", name="1 earlier record")
    expect(link).to_have_attribute("href", "#/records?src=2001%3Adb8%3A1%3A2%3A%3A%2F64")
    link.click()
    expect(page.locator("main tbody tr")).to_have_count(2)


def test_the_unverified_aggregate_has_no_line(signed_in, lab):
    page, _ = signed_in
    open_record(page, lab, lab.tree.ids["sip"])
    expect(page.locator(".fact .label", has_text="Source").first).to_be_visible()
    expect(history(page)).to_have_count(0)
