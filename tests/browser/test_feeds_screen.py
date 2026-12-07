"""The Feeds screen in Chromium: the catalog with its switches, terms links and credit; a
switch that changes the operator file on disk; adding a custom feed; a server refusal shown
next to its field; a test that lists samples (the lab's transport answers from memory); and
the read-only screen when actions or feeds are off."""

from __future__ import annotations

import datetime
import re
import time

import pytest

pytest.importorskip("playwright")

from playwright.sync_api import expect  # noqa: E402

from browser_support import watch  # noqa: E402
from console_lab import lab_sigma_zip, start  # noqa: E402
from test_browser_console import assert_nothing_injected, open_section  # noqa: E402

from agents import feeds, rulestore  # noqa: E402

pytestmark = pytest.mark.browser


def catalog_rows(page):
    return page.locator("section", has=page.get_by_role("heading", name="Catalog")).locator("tbody tr")


def custom_rows(page):
    return page.locator("section", has=page.get_by_role("heading", name="Custom feeds")).locator(
        "tbody tr")


def wait_for_file(path, predicate, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if path.exists() and predicate(feeds.load_operator(path)):
            return True
        time.sleep(0.05)
    return False


def test_the_screen_renders_the_catalog_with_terms_and_credit(signed_in, lab):
    page, seen = signed_in
    open_section(page, lab.base_url, "#/feeds")
    expect(catalog_rows(page)).to_have_count(3)
    first = catalog_rows(page).first
    expect(first).to_contain_text("Lab drop list")
    expect(first).to_contain_text("Example Lab Feeds, synthetic data")
    terms = first.get_by_role("link", name="Terms")
    expect(terms).to_have_attribute("href", "https://feeds.example.com/terms")
    expect(terms).to_have_attribute("target", "_blank")
    expect(terms).to_have_attribute("rel", "noopener noreferrer")
    switch = page.get_by_role("switch", name="Lab drop list")
    expect(switch).not_to_be_checked()
    expect(switch).to_be_enabled()
    expect(catalog_rows(page).nth(1)).to_contain_text("No key named")
    expect(custom_rows(page)).to_have_count(0)
    expect(page.get_by_role("button", name="Add feed")).to_be_enabled()
    assert seen.problems() == []
    assert_nothing_injected(page)


def test_a_switch_turns_a_feed_on_and_the_file_on_disk_changes(signed_in, lab):
    page, seen = signed_in
    open_section(page, lab.base_url, "#/feeds")
    switch = page.get_by_role("switch", name="Lab drop list")
    switch.check()
    expect(page.locator("main")).to_contain_text("Lab drop list is on")
    expect(page.get_by_role("switch", name="Lab drop list")).to_be_checked()
    assert wait_for_file(lab.feeds.operator_file,
                         lambda op: op.catalog.get("lab-drop") is not None
                         and op.catalog["lab-drop"].enabled)
    page.get_by_role("switch", name="Lab drop list").uncheck()
    expect(page.locator("main")).to_contain_text("Lab drop list is off")
    assert wait_for_file(lab.feeds.operator_file,
                         lambda op: not op.catalog["lab-drop"].enabled)
    # A keyed feed asks for its key's name before it can be turned on.
    page.get_by_role("switch", name="Lab keyed list").click()
    expect(page.locator("main")).to_contain_text("Lab keyed list needs a key")
    expect(page.get_by_role("switch", name="Lab keyed list")).not_to_be_checked()
    catalog_rows(page).nth(1).get_by_role("button", name="Name the key").click()
    expect(page.locator(".feed-key-form")).to_contain_text("WINNIE_FEED_")
    page.get_by_label("Name or path (not the key)").fill("WINNIE_FEED_LAB_KEY")
    page.get_by_role("button", name="Save").click()
    expect(catalog_rows(page).nth(1)).to_contain_text("WINNIE_FEED_LAB_KEY")
    page.get_by_role("switch", name="Lab keyed list").check()
    expect(page.locator("main")).to_contain_text("Lab keyed list is on")
    assert wait_for_file(lab.feeds.operator_file,
                         lambda op: op.catalog["lab-keyed"].enabled
                         and op.catalog["lab-keyed"].secret_env == "WINNIE_FEED_LAB_KEY")
    assert seen.problems() == []


def test_a_rule_source_titles_switch_writes_show_titles(signed_in, lab):
    page, seen = signed_in
    open_section(page, lab.base_url, "#/feeds")
    row = catalog_rows(page).nth(2)
    expect(row).to_contain_text("Lab Sigma")
    titles = row.get_by_label("Show rule titles")
    expect(titles).to_be_checked()
    expect(catalog_rows(page).first.get_by_label("Show rule titles")).to_have_count(0)
    titles.uncheck()
    expect(page.locator("main")).to_contain_text("shows rule ids in place of titles")
    assert wait_for_file(lab.feeds.operator_file,
                         lambda op: op.catalog.get("lab-sigma") is not None
                         and op.catalog["lab-sigma"].show_titles is False)
    expect(catalog_rows(page).nth(2).get_by_label("Show rule titles")).not_to_be_checked()
    catalog_rows(page).nth(2).get_by_label("Show rule titles").check()
    expect(page.locator("main")).to_contain_text("shows its rule titles")
    assert wait_for_file(lab.feeds.operator_file,
                         lambda op: op.catalog["lab-sigma"].show_titles is True)
    assert seen.problems() == []


def fill_form(page, **values):
    form = page.get_by_role("form", name="Add a custom feed")
    for label, value in values.items():
        form.get_by_label(label, exact=True).fill(value)
    return form


def test_adding_a_custom_feed_shows_it_in_the_list(signed_in, lab):
    page, seen = signed_in
    open_section(page, lab.base_url, "#/feeds")
    form = fill_form(page, Name="My test list", Address="https://lists.example.com/a.txt")
    form.get_by_label("Turn it on when added").check()
    form.get_by_role("button", name="Add feed").click()
    expect(form).to_contain_text("Added My test list; it is on.")
    expect(custom_rows(page)).to_have_count(1)
    row = custom_rows(page).first
    expect(row).to_contain_text("My test list")
    expect(row).to_contain_text("my-test-list")
    expect(row).to_contain_text("https://lists.example.com/a.txt")
    expect(page.get_by_role("switch", name="My test list")).to_be_checked()
    # The form is empty again, with its defaults back.
    expect(form.get_by_label("Name", exact=True)).to_have_value("")
    expect(form.get_by_label("Fetch every (minutes)")).to_have_value("60")
    [item] = feeds.load_operator(lab.feeds.operator_file).custom
    assert item.feed.id == "my-test-list" and item.enabled
    # Remove asks first, then takes it out of the file.
    row.get_by_role("button", name=re.compile("^Remove")).click()
    page.get_by_role("group", name="Confirmation").get_by_role("button", name="Remove").click()
    expect(custom_rows(page)).to_have_count(0)
    assert feeds.load_operator(lab.feeds.operator_file).custom == ()
    assert seen.problems() == []


def test_a_server_validation_error_shows_next_to_its_field(signed_in, lab):
    page, seen = signed_in
    open_section(page, lab.base_url, "#/feeds")
    form = fill_form(page, Name="Plain list", Address="http://lists.example.com/a.txt")
    form.get_by_role("button", name="Add feed").click()
    address = form.get_by_label("Address", exact=True)
    expect(address).to_have_attribute("aria-invalid", "true")
    expect(form.locator("#feed-form-url-error")).to_have_text("url: the URL must use https")
    expect(address).to_be_focused()
    expect(custom_rows(page)).to_have_count(0)
    assert not lab.feeds.operator_file.exists()
    # Fixing the field clears the message on the next try.
    address.fill("https://lists.example.com/a.txt")
    form.get_by_role("button", name="Add feed").click()
    expect(custom_rows(page)).to_have_count(1)
    expect(form.locator("#feed-form-url-error")).to_be_hidden()
    # The one refusal is the only failed request; the browser logs it as a failed load.
    assert [e for e in seen.console_errors if "status of 400" not in e] == []
    assert seen.dialogs == []
    assert len(seen.console_errors) == 1
    assert [f for f in seen.failed if "/api/feeds/add" not in f] == []


def test_test_shows_the_counts_and_samples(signed_in, lab):
    page, seen = signed_in
    open_section(page, lab.base_url, "#/feeds")
    page.get_by_role("button", name="Test Lab drop list").click()
    result = page.locator(".feed-test").first
    expect(result).to_contain_text("Test of Lab drop list: 3 entries, 1 dropped. Nothing was saved.")
    samples = result.locator(".feed-samples li")
    expect(samples).to_have_text(["198.51.100.70/32", "198.51.100.71/32", "198.51.100.96/28"])
    assert lab.feed_transport.calls == 1
    # An unsaved definition from the form, tested before it is added.
    form = fill_form(page, Name="Draft list", Address="https://lists.example.com/draft.txt")
    form.get_by_role("button", name="Test", exact=True).click()
    expect(form).to_contain_text("Test of the new feed: 3 entries, 1 dropped.")
    assert lab.feed_transport.calls == 2 and not lab.feeds.operator_file.exists()
    assert seen.problems() == []


def test_a_rule_source_row_shows_its_kind_files_and_test_counts(signed_in, lab):
    page, seen = signed_in
    root = lab.feeds.rules_root
    now = datetime.datetime.now(datetime.timezone.utc)
    rulestore.build(root, "lab-sigma", "sigma", "archive", body=lab_sigma_zip(),
                    fetched_at=now, expires_at=now + datetime.timedelta(hours=72))
    open_section(page, lab.base_url, "#/feeds")
    row = catalog_rows(page).filter(has_text="Lab Sigma rules")
    expect(row).to_have_count(1)
    expect(row).to_contain_text("Sigma rules")
    expect(row).to_contain_text("Archive of rule files")
    expect(row).to_contain_text("2 files")
    expect(row).to_contain_text("left out: extension not kept: 1")
    expect(row).to_contain_text("Example Lab Rules, synthetic data")
    expect(page.get_by_role("switch", name="Lab Sigma rules")).not_to_be_checked()
    page.get_by_role("button", name="Test Lab Sigma rules").click()
    result = page.locator(".feed-test").first
    expect(result).to_contain_text("Test of Lab Sigma rules: 2 rule files kept. Left out: "
                                   "extension not kept: 1. Nothing was saved.")
    kept = result.locator(".feed-samples li")
    expect(kept).to_have_count(2)
    expect(kept.first).to_have_text(re.compile(r"^[0-9a-f]{32}\.yml \(\d+ bytes\)$"))
    # No rule text reaches the page.
    assert "lab-synthetic-marker" not in page.content()
    # The add form offers the rule kinds for a rule format, and a folder takes a path.
    form = page.get_by_role("form", name="Add a custom feed")
    form.get_by_label("Format").select_option("archive")
    expect(form.get_by_label("Holds")).to_have_value("sigma")
    form.get_by_label("Format").select_option("folder")
    expect(form.get_by_label("Rule folder")).to_be_visible()
    expect(form.get_by_label("Address", exact=True)).to_be_hidden()
    expect(form).to_contain_text("Rule folders need [feeds] rules_dir")
    form.get_by_label("Format").select_option("lines")
    expect(form.get_by_label("Holds")).to_have_value("address")
    expect(form.get_by_label("Rule folder")).to_be_hidden()
    assert seen.problems() == []
    assert_nothing_injected(page)


@pytest.fixture
def read_only_lab(tmp_path):
    console = start(tmp_path / "tree", actions=False)
    yield console
    console.stop()


@pytest.fixture
def feeds_off_lab(tmp_path):
    console = start(tmp_path / "tree", feeds_enabled=False)
    yield console
    console.stop()


def open_feeds(page, lab):
    seen = watch(page)
    page.goto(lab.sign_in_url)
    page.get_by_role("navigation", name="Sections").wait_for()
    open_section(page, lab.base_url, "#/feeds")
    return seen


def assert_read_only(page):
    expect(catalog_rows(page)).to_have_count(3)
    for name in ("Lab drop list", "Lab keyed list"):
        expect(page.get_by_role("switch", name=name)).to_be_disabled()
        expect(page.get_by_role("button", name="Test " + name)).to_be_disabled()
    expect(page.get_by_role("button", name="Add feed")).to_be_disabled()
    expect(page.get_by_role("form", name="Add a custom feed").get_by_label(
        "Name", exact=True)).to_be_disabled()
    expect(page.get_by_role("button", name="Name the key")).to_have_count(0)


def test_read_only_mode_disables_every_control(read_only_lab, page):
    seen = open_feeds(page, read_only_lab)
    expect(page.locator(".readonly-line")).to_contain_text(
        "restart the console with actions enabled")
    assert_read_only(page)
    assert seen.problems() == []
    assert read_only_lab.feed_transport.calls == 0


def test_with_feeds_off_the_screen_says_so_and_is_read_only(feeds_off_lab, page):
    seen = open_feeds(page, feeds_off_lab)
    expect(page.locator("main")).to_contain_text("Threat feeds are off")
    assert_read_only(page)
    assert seen.problems() == []


def add_notice(page):
    return page.locator(".feed-add-notice")


def test_the_add_form_notice_names_each_reason_and_what_turns_it_on(tmp_path, page):
    console = start(tmp_path / "tree", actions=False, feeds_enabled=False)
    try:
        seen = open_feeds(page, console)
        items = add_notice(page).locator("li")
        expect(items).to_have_count(2)
        expect(items.nth(0)).to_contain_text("[ui] actions is off")
        expect(items.nth(0)).to_contain_text("--actions")
        expect(items.nth(1)).to_contain_text("Set enabled = true under [feeds]")
        expect(page.locator("main")).to_contain_text(
            "Sigma, YARA and STIX rules are added here as rule sources")
        assert_read_only(page)
        assert seen.problems() == []
    finally:
        console.stop()


def test_a_missing_catalog_is_named_above_the_add_form(tmp_path, page):
    console = start(tmp_path / "tree")
    try:
        console.feeds.catalog.unlink()
        seen = open_feeds(page, console)
        expect(add_notice(page).locator("li")).to_have_count(1)
        expect(add_notice(page)).to_contain_text("The feed catalog file is missing")
        expect(page.get_by_role("button", name="Add feed")).to_be_disabled()
        assert seen.problems() == []
    finally:
        console.stop()


def test_a_usable_add_form_has_no_notice(signed_in, lab):
    page, seen = signed_in
    open_section(page, lab.base_url, "#/feeds")
    expect(page.get_by_role("button", name="Add feed")).to_be_enabled()
    expect(add_notice(page)).to_be_empty()
    assert seen.problems() == []
