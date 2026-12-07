"""The Settings screen's Configuration part in Chromium: config.ini grouped by section, values
only for allowlisted keys, "set" for the rest, known sources by entry name and count, and the
restart line. The Known sources part is in test_settings_known.py."""

from __future__ import annotations

import pytest

pytest.importorskip("playwright")

from playwright.sync_api import expect  # noqa: E402

from console_lab import LAB_SECRET  # noqa: E402
from test_browser_console import assert_nothing_injected, open_section  # noqa: E402

pytestmark = pytest.mark.browser


def group(page, name):
    return page.locator(".settings-group", has=page.get_by_role("heading", name=f"[{name}]",
                                                                 exact=True))


def row(page, section, key):
    return group(page, section).locator("tbody tr", has=page.get_by_text(key, exact=True))


def test_the_configuration_lists_each_section_and_hides_secrets(signed_in, lab):
    page, seen = signed_in
    open_section(page, lab.base_url, "#/settings")
    main = page.locator("main")
    expect(main.get_by_role("heading", name="Configuration")).to_be_visible()
    expect(main).to_contain_text("Configuration is changed in config.ini, not here.")
    expect(main).to_contain_text("needs a restart")
    expect(row(page, "honeypot", "sensor_name")).to_contain_text("lab-sensor")
    expect(row(page, "honeypot", "log_file").locator("td").nth(1)).to_have_text("set")
    expect(row(page, "ui", "port")).to_contain_text("8480")
    expect(row(page, "user_accounts", "root").locator("td").nth(1)).to_have_text("set")
    expect(row(page, "connector.webhook", "enabled")).to_contain_text("false")
    expect(row(page, "connector.webhook", "url").locator("td").nth(1)).to_have_text("set")
    expect(group(page, "known_sources").locator("tbody tr")).to_have_count(1)
    expect(group(page, "known_sources").locator("tbody tr")).to_contain_text("scanner")
    expect(group(page, "known_sources").locator("tbody tr")).to_contain_text("2")
    doc = group(page, "known_sources").get_by_role(
        "link", name="docs/configuration.md#known-sources")
    expect(doc).to_have_attribute("href", "https://github.com/mgrofsky/winnie-the-agent/blob/"
                                          "main/docs/configuration.md#known-sources")
    expect(doc).to_have_attribute("target", "_blank")
    expect(doc).to_have_attribute("rel", "noopener noreferrer")
    # A [DEFAULT] key is listed once, under [DEFAULT].
    expect(main.get_by_text("note", exact=True)).to_have_count(1)
    expect(group(page, "DEFAULT")).to_contain_text("note")
    assert LAB_SECRET not in page.content()
    configuration = page.locator("section", has=page.get_by_role(
        "heading", name="Configuration", exact=True))
    expect(configuration).not_to_contain_text("192.0.2.10")
    assert seen.problems() == []
    assert_nothing_injected(page)


def test_settings_is_in_the_system_group_without_a_number_key(signed_in, lab):
    page, seen = signed_in
    nav = page.get_by_role("navigation", name="Sections")
    link = nav.get_by_role("group", name="System").get_by_role("link", name="Settings")
    expect(link).to_be_visible()
    expect(link).not_to_have_attribute("aria-keyshortcuts", "1")
    assert link.get_attribute("aria-keyshortcuts") is None
    link.click()
    expect(page.get_by_role("heading", level=1).first).to_have_text("Settings")
    expect(link).to_have_attribute("aria-current", "page")
    assert seen.problems() == []
