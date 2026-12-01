"""Network class in Chromium: the glyph and label beside a source's place, the Records
filter bar's "Network" panel and its filter in the route hash, the record page's provider and source,
the map's Network filter, and a hostile provider name shown as text."""

from __future__ import annotations

import datetime
import re

import pytest

pytest.importorskip("playwright")

from playwright.sync_api import expect  # noqa: E402

from test_browser_console import assert_nothing_injected, open_section  # noqa: E402
from ui_fixture import SCRIPT, _append, _record, map_lines, triage  # noqa: E402

pytestmark = pytest.mark.browser


def rows(page):
    return page.locator("main tbody tr")


def test_records_show_the_class_as_text_and_filter_by_it(signed_in, lab):
    page, _ = signed_in
    open_section(page, lab.base_url, "#/records")
    cloud = rows(page).filter(has_text="198.51.100.7").first.locator(".net")
    expect(cloud).to_have_class(re.compile(r"\bnet-cloud\b"))
    expect(cloud.locator(".net-label")).to_have_text("Cloud provider")
    expect(cloud.locator(".net-icon")).to_have_attribute("aria-hidden", "true")
    expect(cloud).to_have_attribute("title", "Network: Cloud provider, high confidence, "
                                             "from the AS number list")
    # The label and glyph are text nodes, nothing else.
    kinds = cloud.evaluate("(n) => [...n.querySelectorAll('*')].flatMap((e) => "
                           "[...e.childNodes].map((c) => c.nodeType))")
    assert set(kinds) == {3}
    bar = page.get_by_role("group", name="Record filters")
    bar.get_by_role("button", name=re.compile("^Network")).click()
    group = bar.get_by_role("group", name="Network", exact=True)
    labels = group.locator(".filterbar-label").all_inner_texts()
    assert any(label.endswith("Cloud provider") for label in labels)
    assert any(label.endswith("Business") for label in labels)
    group.locator("button", has_text="Hosting").click()
    expect(page).to_have_url(re.compile(r"net=hosting"))
    expect(rows(page)).to_have_count(1)
    expect(rows(page).first).to_contain_text("198.51.100.21")
    page.reload()
    page.wait_for_load_state("networkidle")
    expect(rows(page)).to_have_count(1)
    expect(bar.get_by_role("button", name=re.compile(r"^Network\s*1 selected"))).to_be_visible()
    bar.get_by_role("button", name=re.compile("^Remove filter: .*Hosting")).click()
    expect(page).not_to_have_url(re.compile(r"net="))
    assert_nothing_injected(page)


def test_record_page_names_the_provider_and_source_as_text(signed_in, lab):
    page, _ = signed_in
    page.goto(f"{lab.base_url}/#/records/" + lab.tree.ids["redis"])
    page.wait_for_load_state("networkidle")
    fact = page.locator(".fact").filter(has=page.locator(".label", has_text="Network"))
    expect(fact.locator(".net-label")).to_have_text("Hosting / data centre")
    expect(fact.locator(".net-provider")).to_have_text(" · " + SCRIPT)
    expect(fact).to_contain_text("(names.toml keyword hosting)")
    assert_nothing_injected(page)


def test_a_research_scanner_network_reads_as_research_in_what_this_is(signed_in, lab):
    page, _ = signed_in
    seen = lab.tree.now - datetime.timedelta(minutes=3)
    triage.write_record(_record("campaign-http-203_0_113_14-scan", "campaign", "http",
                                "203.0.113.14", seen, "BENIGN"), lab.tree.reports)
    page.goto(f"{lab.base_url}/#/records?identity=research")
    page.wait_for_load_state("networkidle")
    expect(rows(page)).to_have_count(1)
    expect(rows(page).first.locator(".identity")).to_have_text("Example Measurement research scanner")


def test_map_filters_by_network(signed_in, lab):
    page, _ = signed_in
    now = datetime.datetime.now(datetime.timezone.utc)
    _append(lab.tree.log, map_lines(now - datetime.timedelta(seconds=110), 40, step=2.5))
    open_section(page, lab.base_url, "#/map")
    expect(page.locator(".map-feed-list li .net").first).to_be_visible()
    select = page.locator("select[name=net]")
    expect(select.locator("option")).to_have_count(13)
    with page.expect_response(re.compile(r"/api/map\?.*net=tor")):
        select.select_option("tor")
    feed = page.locator(".map-feed-list li")
    expect(feed.first.locator(".net-label")).to_have_text("Tor exit")
    for row in feed.all():
        expect(row.locator(".net-label")).to_have_text("Tor exit")
        expect(row).to_contain_text("203.0.113.11")
    assert_nothing_injected(page)
