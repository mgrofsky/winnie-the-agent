"""Scenario sites in Chromium: the record page lists the sites a campaign named, an
Activity row shows a request's site after its service, and hostile site text is text."""

from __future__ import annotations

import datetime

import pytest

pytest.importorskip("playwright")

from playwright.sync_api import expect  # noqa: E402

from test_browser_console import assert_nothing_injected, open_section  # noqa: E402
from ui_fixture import _append, _record  # noqa: E402

pytestmark = pytest.mark.browser

HOSTILE = "<img src=x onerror=alert(1)>"      # fits the 32-character site cap


def test_record_page_lists_the_sites_and_shows_hostile_text_as_text(signed_in, lab):
    from agents.triage import write_record

    page, seen = signed_in
    rid = "campaign-http-198.51.100.91-sites"
    write_record(_record(rid, "campaign", "http", "198.51.100.91", lab.tree.now,
                         "SUSPICIOUS", sites=["thistledown", HOSTILE]), lab.tree.reports)
    page.goto(f"{lab.base_url}/#/records/{rid}")
    page.wait_for_load_state("networkidle")
    fact = page.locator(".facts").get_by_text("Sites", exact=True).locator("..")
    expect(fact).to_contain_text("thistledown")
    expect(fact).to_contain_text(HOSTILE)
    expect(fact.locator(".tag")).to_have_count(2)
    assert_nothing_injected(page)
    assert seen.problems() == []


def test_activity_row_shows_the_site_after_the_service(signed_in, lab):
    page, seen = signed_in
    now = datetime.datetime.now(datetime.timezone.utc)

    def line(task: str, minutes: int, site):
        data = {"method": "GET", "path": "/portal/login", "status": 200}
        if site is not None:
            data.update(site=site, host="voice.thistledown.example")
        return {"timestamp": (now - datetime.timedelta(minutes=minutes)).isoformat(),
                "task_name": task, "src_ip": "198.51.100.92", "src_port": 40000,
                "dst_ip": "10.0.0.5", "dst_port": 8080, "message": "GET /portal/login",
                "sensor_protocol": "http", "event": "command", "transport": "tcp",
                "data": data}

    _append(lab.tree.log, [line("http-site-a", 3, "thistledown"), line("http-site-b", 2, HOSTILE),
                           line("http-site-c", 1, None)])
    open_section(page, lab.base_url, "#/activity")
    rows = page.locator("main tbody tr.nav-row")
    expect(rows.filter(has_text="· thistledown")).to_have_count(1)
    hostile = rows.filter(has_text=HOSTILE)
    expect(hostile).to_have_count(1)
    expect(hostile.locator(".site-name")).to_have_text(" · " + HOSTILE)
    expect(page.locator(".site-name")).to_have_count(2)
    assert_nothing_injected(page)
    assert seen.problems() == []
