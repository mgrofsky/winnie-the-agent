"""The Settings screen's Known sources part in Chromium: config.ini entries marked and not
editable, adding an entry after the confirmation, editing, widening with a confirmation, and
removing, each with its audit record and the list redrawn."""

from __future__ import annotations

import json

import pytest

pytest.importorskip("playwright")

from playwright.sync_api import expect  # noqa: E402

from browser_support import plant_canaries, plant_map_events  # noqa: E402
from console_lab import start  # noqa: E402
from test_browser_console import assert_nothing_injected, open_section  # noqa: E402

from agents import knownsources  # noqa: E402

pytestmark = pytest.mark.browser

CONFIRM_TEXT = ("Winnie stops judging, responding to and sharing these addresses, and what they "
                "send while the entry exists is never triaged, also after the entry is removed.")


@pytest.fixture
def lab(tmp_path):
    console = start(tmp_path / "tree",
                    known_sources=knownsources.from_entries([("scanner", "192.0.2.10")]))
    plant_canaries(console)
    plant_map_events(console)
    yield console
    console.stop()


def part(page):
    return page.locator("section", has=page.get_by_role("heading", name="Known sources",
                                                          exact=True))


def entry(page, name):
    return part(page).locator(".known-list tbody tr",
                              has=page.get_by_text(name, exact=True))


def confirmation(page):
    return page.get_by_role("group", name="Confirmation")


def console_file(lab):
    return lab.tree.state / knownsources.CONSOLE_FILE


def audits(lab) -> list[dict]:
    folder = lab.tree.reports / "response"
    return [json.loads(p.read_text())["known_source"]
            for p in sorted(folder.glob("*-known-*.json"))]


def add(page, name, networks):
    form = page.get_by_role("form", name="Add a known source")
    form.get_by_label("Name").fill(name)
    form.get_by_label("Addresses and ranges").fill(networks)
    form.get_by_role("button", name="Add entry").click()


def open_settings(page, lab):
    open_section(page, lab.base_url, "#/settings")
    expect(entry(page, "scanner")).to_be_visible()


def test_a_config_entry_is_marked_and_has_no_actions(signed_in, lab):
    page, seen = signed_in
    open_settings(page, lab)
    row = entry(page, "scanner")
    expect(row).to_contain_text("from config.ini")
    expect(row).to_contain_text("192.0.2.10")
    expect(row.get_by_role("button")).to_have_count(0)
    expect(part(page)).to_contain_text("No overlay is configured, so the traps honor the "
                                       "entries in config.ini only.")
    expect(page.get_by_role("form", name="Add a known source")).to_be_visible()
    assert seen.problems() == []
    assert_nothing_injected(page)


def test_adding_an_entry_asks_first_and_writes_the_audit_record(signed_in, lab):
    page, seen = signed_in
    open_settings(page, lab)
    # A /16 typed where a narrower range was meant is named before it is confirmed.
    add(page, "scanner_b", "198.51.100.7\n10.20.0.0/16, 203.0.113.0/24")
    box = confirmation(page)
    expect(box).to_contain_text("Add the known source scanner_b?")
    expect(box.locator("dd").nth(0)).to_have_text("10.20.0.0/16")
    expect(box.locator("dd").nth(1)).to_have_text("198.51.100.7/32, 10.20.0.0/16, "
                                                   "203.0.113.0/24")
    expect(box).to_contain_text("3 items")
    expect(box).to_contain_text(CONFIRM_TEXT)
    box.get_by_role("button", name="Cancel").click()
    expect(confirmation(page)).to_have_count(0)
    assert not console_file(lab).exists() and audits(lab) == []

    add(page, "scanner_b", "198.51.100.7\n203.0.113.0/24")
    expect(confirmation(page)).to_contain_text("203.0.113.0/24")
    with page.expect_response(lambda r: r.url.endswith("/api/settings/known/save")) as answer:
        confirmation(page).get_by_role("button", name="Add").click()
    assert answer.value.status == 200
    sent = json.loads(answer.value.request.post_data)
    assert sent["mode"] == "add" and sent["confirmed"] is True
    row = entry(page, "scanner_b")
    expect(row).to_contain_text("console")
    expect(row).to_contain_text("198.51.100.7/32, 203.0.113.0/24")
    expect(row.get_by_role("button", name="Edit")).to_be_visible()
    expect(page.get_by_role("form", name="Add a known source")).to_contain_text(
        "Added scanner_b.")
    assert [name for name, _ in knownsources.read_console(lab.tree.state)] == ["scanner_b"]
    assert audits(lab) == [{"action": "add", "name": "scanner_b", "before": None,
                            "after": ["198.51.100.7/32", "203.0.113.0/24"],
                            "by": audits(lab)[0]["by"]}]
    # The refused requests are the two unconfirmed ones the confirmations were drawn from.
    assert seen.failed == [f"409 POST {lab.base_url}/api/settings/known/save"] * 2
    assert seen.dialogs == []
    assert_nothing_injected(page)


def test_the_confirmation_shows_server_text_as_text(signed_in, lab):
    page, _ = signed_in
    open_settings(page, lab)
    page.route("**/api/settings/known/save", lambda route: route.fulfill(
        status=409, content_type="application/json", body=json.dumps({
            "error": "this change adds addresses", "needs_confirmation": True,
            "networks": ["<img src=x onerror=window.__injected=1>"] * 25, "more": 7,
            "widest": ["<b>198.51.100.0/24</b>"]})))
    add(page, "scanner_b", "198.51.100.7")
    box = confirmation(page)
    expect(box.locator("dd").nth(0)).to_have_text("<b>198.51.100.0/24</b>")
    expect(box.locator("dd").nth(1)).to_contain_text("<img src=x")
    expect(box.locator("dd").nth(1)).to_contain_text(", and 7 more")
    expect(box).to_contain_text("27 items")                   # 20 listed and 7 more
    assert box.locator("img, b").count() == 0
    assert_nothing_injected(page)


def test_a_narrower_edit_saves_and_a_wider_one_asks_first(signed_in, lab):
    page, seen = signed_in
    knownsources.write_console(lab.tree.state, [knownsources.console_entry(
        "scanner_b", ["203.0.113.0/24"])])
    open_settings(page, lab)
    row = entry(page, "scanner_b")
    row.get_by_role("button", name="Edit").click()
    area = row.get_by_label("Addresses and ranges of scanner_b")
    expect(area).to_have_value("203.0.113.0/24")
    area.fill("203.0.113.0/25")
    row.get_by_role("button", name="Save").click()
    expect(part(page)).to_contain_text("Saved scanner_b.")
    expect(entry(page, "scanner_b")).to_contain_text("203.0.113.0/25")
    expect(confirmation(page)).to_have_count(0)

    row = entry(page, "scanner_b")
    row.get_by_role("button", name="Edit").click()
    row.get_by_label("Addresses and ranges of scanner_b").fill("203.0.113.0/25, 198.51.100.7")
    row.get_by_role("button", name="Save").click()
    box = confirmation(page)
    expect(box).to_contain_text("Widen the known source scanner_b?")
    expect(box.locator("dd").nth(1)).to_have_text("203.0.113.0/25, 198.51.100.7/32")
    expect(box).to_contain_text(CONFIRM_TEXT)
    assert [str(n) for n in knownsources.read_console(lab.tree.state)[0][1]] == [
        "203.0.113.0/25"]
    # A change typed while the confirmation is open is not what gets saved.
    row.get_by_label("Addresses and ranges of scanner_b").fill("10.20.0.0/16")
    box.get_by_role("button", name="Save").click()
    expect(entry(page, "scanner_b")).to_contain_text("203.0.113.0/25, 198.51.100.7/32")
    assert [str(n) for n in knownsources.read_console(lab.tree.state)[0][1]] == [
        "203.0.113.0/25", "198.51.100.7/32"]
    assert sorted((a["action"], a["before"], a["after"]) for a in audits(lab)) == [
        ("replace", ["203.0.113.0/24"], ["203.0.113.0/25"]),
        ("replace", ["203.0.113.0/25"], ["203.0.113.0/25", "198.51.100.7/32"])]
    # The one refused request is the widening save sent before the confirmation.
    assert seen.failed == [f"409 POST {lab.base_url}/api/settings/known/save"]
    assert len(seen.console_errors) == 1 and "409" in seen.console_errors[0]
    assert seen.dialogs == []
    assert_nothing_injected(page)


def test_removing_an_entry_asks_first(signed_in, lab):
    page, seen = signed_in
    knownsources.write_console(lab.tree.state, [knownsources.console_entry(
        "scanner_b", ["198.51.100.7"])])
    open_settings(page, lab)
    entry(page, "scanner_b").get_by_role("button", name="Remove").click()
    box = confirmation(page)
    expect(box).to_contain_text("Remove the known source scanner_b?")
    with page.expect_response(lambda r: r.url.endswith("/api/settings/known/remove")) as answer:
        box.get_by_role("button", name="Remove").click()
    assert answer.value.status == 200
    expect(entry(page, "scanner_b")).to_have_count(0)
    expect(part(page)).to_contain_text("Removed scanner_b.")
    expect(entry(page, "scanner")).to_be_visible()
    assert knownsources.read_console(lab.tree.state) == ()
    assert [a["action"] for a in audits(lab)] == ["remove"]
    assert seen.problems() == []


def test_a_console_entry_with_a_config_ini_name_is_marked_and_removable(signed_in, lab):
    page, seen = signed_in
    knownsources.write_console(lab.tree.state, [knownsources.console_entry(
        "scanner", ["203.0.113.5"])])
    open_section(page, lab.base_url, "#/settings")
    expect(entry(page, "scanner")).to_have_count(2)
    clash =part(page).locator(".known-list tbody tr", has=page.locator(".tag-clash"))
    expect(clash).to_have_count(1)
    expect(clash).to_contain_text("console, name also in config.ini")
    expect(clash.get_by_role("button", name="Edit")).to_have_count(0)
    expect(part(page)).to_contain_text("is refused")
    expect(part(page)).to_contain_text('Remove the entry marked "name also in config.ini"')
    expect(part(page)).not_to_contain_text("Saving an entry here replaces the file.")
    clash.get_by_role("button", name="Remove").click()
    confirmation(page).get_by_role("button", name="Remove").click()
    expect(part(page).locator(".tag-clash")).to_have_count(0)
    expect(entry(page, "scanner")).to_contain_text("from config.ini")
    assert knownsources.read_console(lab.tree.state) == ()
    assert seen.problems() == []


def test_a_read_only_console_offers_no_changes(page, tmp_path):
    console = start(tmp_path / "ro", actions=False,
                    known_sources=knownsources.from_entries([("scanner", "192.0.2.10")]))
    try:
        knownsources.write_console(console.tree.state, [knownsources.console_entry(
            "scanner_b", ["198.51.100.7"])])
        page.goto(console.sign_in_url)
        page.get_by_role("navigation", name="Sections").wait_for()
        open_settings(page, console)
        expect(entry(page, "scanner_b")).to_contain_text("console")
        expect(part(page).get_by_role("button")).to_have_count(0)
        expect(page.get_by_role("form", name="Add a known source")).to_have_count(0)
        expect(part(page)).to_contain_text("This console is read-only")
    finally:
        console.stop()
