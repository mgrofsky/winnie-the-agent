"""The Settings screen's Known sources part in Chromium: config.ini entries marked and not
editable, adding an entry after the confirmation, editing, widening with a confirmation, and
removing, each with its audit record and the list redrawn."""

from __future__ import annotations

import json

import pytest

pytest.importorskip("playwright")

from playwright.sync_api import expect  # noqa: E402

from browser_support import plant_canaries, plant_map_events  # noqa: E402
from console_lab import lab_known, start  # noqa: E402
from test_browser_console import assert_nothing_injected, open_section  # noqa: E402

from agents import knownsources  # noqa: E402

pytestmark = pytest.mark.browser

CONFIRM_TEXT = ("Winnie stops judging, responding to and sharing these addresses, and what they "
                "send while the entry exists is never triaged, also after the entry is removed.")
REPLACE_TEXT = ("The existing file could not be parsed. Saving replaces it; entries it held "
                "are not kept.")


@pytest.fixture
def lab(tmp_path):
    # The known sources of the lab's own config text, as the console reads them, so the list
    # and the Configuration part describe the same entry.
    console = start(tmp_path / "tree", known_sources=lab_known())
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
    expect(row).to_contain_text("192.0.2.10/32, 198.51.100.0/28")
    expect(row.get_by_role("button")).to_have_count(0)
    # The Configuration part counts the same entry's addresses and ranges.
    configuration = page.locator(".settings-group", has=page.get_by_role(
        "heading", name="[known_sources]", exact=True)).locator("tbody tr")
    expect(configuration).to_have_count(1)
    expect(configuration.locator("td").nth(1)).to_have_text("2")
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
                            "by": audits(lab)[0]["by"], "change": audits(lab)[0]["change"]}]
    assert "replace_file" not in sent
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
    # The open confirmation shows the new ranges inside the row, so wait for it to close.
    expect(confirmation(page)).to_have_count(0)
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
    expect(part(page)).not_to_contain_text("Saving an entry here replaces the file")
    clash.get_by_role("button", name="Remove").click()
    confirmation(page).get_by_role("button", name="Remove").click()
    expect(part(page).locator(".tag-clash")).to_have_count(0)
    expect(entry(page, "scanner")).to_contain_text("from config.ini")
    assert knownsources.read_console(lab.tree.state) == ()
    assert seen.problems() == []


def _replace_refused_file(page, console):
    """Add an entry over a console file whose content is refused: the confirmation says the
    file is replaced, and the confirmed request carries ``replace_file``."""
    add(page, "scanner_b", "198.51.100.7")
    box = confirmation(page)
    expect(box).to_contain_text("Add the known source scanner_b?")
    expect(box).to_contain_text(REPLACE_TEXT)
    expect(box).to_contain_text(CONFIRM_TEXT)
    assert "not toml" in console_file(console).read_text()
    with page.expect_response(lambda r: r.url.endswith("/api/settings/known/save")) as answer:
        box.get_by_role("button", name="Add").click()
    assert answer.value.status == 200
    sent = json.loads(answer.value.request.post_data)
    assert sent["confirmed"] is True and sent["replace_file"] is True
    expect(entry(page, "scanner_b")).to_contain_text("console")
    assert [n for n, _ in knownsources.read_console(console.tree.state)] == ["scanner_b"]
    (record,) = audits(console)
    assert knownsources.CONSOLE_FILE in record["replaced_unreadable_file"]
    return box


def test_replacing_a_refused_file_says_so_first(signed_in, lab):
    page, seen = signed_in
    console_file(lab).parent.mkdir(parents=True, exist_ok=True)
    console_file(lab).write_text("not toml = = =\n")
    open_settings(page, lab)
    expect(part(page)).to_contain_text("is refused")
    expect(part(page)).to_contain_text("Saving an entry here replaces the file; entries it held "
                                       "are not kept.")
    _replace_refused_file(page, lab)
    expect(part(page)).not_to_contain_text("is refused")
    assert seen.failed == [f"409 POST {lab.base_url}/api/settings/known/save"]
    assert seen.dialogs == []
    assert_nothing_injected(page)


def test_at_380_px_the_replacement_sentence_is_shown_whole(page, tmp_path):
    page.set_viewport_size({"width": 380, "height": 800})
    console = start(tmp_path / "narrow", known_sources=lab_known())
    try:
        console_file(console).parent.mkdir(parents=True, exist_ok=True)
        console_file(console).write_text("not toml = = =\n")
        page.goto(console.sign_in_url)
        page.get_by_role("navigation", name="Sections").wait_for()
        open_settings(page, console)
        add(page, "scanner_b", "198.51.100.7")
        sentence = confirmation(page).get_by_text(REPLACE_TEXT[:40])
        expect(sentence).to_be_visible()
        width = page.evaluate("() => document.documentElement.clientWidth")
        box = sentence.bounding_box()
        assert box["x"] >= 0 and box["x"] + box["width"] <= width + 0.5, (box, width)
        confirmation(page).get_by_role("button", name="Cancel").click()
        _replace_refused_file(page, console)
    finally:
        console.stop()


def test_a_file_that_could_not_be_read_keeps_its_entries_listed(signed_in, lab):
    page, _ = signed_in
    knownsources.write_console(lab.tree.state, [knownsources.console_entry(
        "scanner_b", ["198.51.100.7"])])

    def read_failed(route):
        answer = route.fetch()
        body = answer.json()
        body["known_sources"].update(problem="known_sources.toml in the state folder cannot "
                                             "be read (OSError)", read_failed=True)
        route.fulfill(response=answer, json=body)

    page.route("**/api/settings", read_failed)
    open_settings(page, lab)
    expect(entry(page, "scanner_b")).to_contain_text("198.51.100.7/32")
    expect(part(page)).to_contain_text("could not be read just now")
    expect(part(page)).to_contain_text("The entries last read stay in force")
    expect(part(page)).not_to_contain_text("Saving an entry here replaces the file")


def test_the_confirmation_opens_below_the_button_row(signed_in, lab):
    page, _ = signed_in
    open_settings(page, lab)
    form = page.get_by_role("form", name="Add a known source")
    button = form.get_by_role("button", name="Add entry")
    before = button.bounding_box()
    add(page, "scanner_b", "198.51.100.7")
    box = confirmation(page)
    expect(box).to_be_visible()
    after = button.bounding_box()
    assert (after["width"], after["height"]) == (before["width"], before["height"])
    row = form.locator(".confirm-buttons").first.bounding_box()
    assert box.bounding_box()["y"] >= row["y"] + row["height"]


# What each cell of the list shows, as the page lays it out: the extent of its content,
# which can spill past the cell's own box, so the check sees what the eye sees.
CELLS = """() => [...document.querySelectorAll('.known-list tbody td')]
  .map((td) => { const r = document.createRange(); r.selectNodeContents(td);
                 return r.getBoundingClientRect(); })
  .filter((r) => r.width > 0 && r.height > 0)
  .map((r) => [r.left, r.top, r.right, r.bottom])"""


def test_at_380_px_each_entry_is_stacked_with_nothing_overlapping_or_cut_off(page, tmp_path):
    page.set_viewport_size({"width": 380, "height": 800})
    console = start(tmp_path / "narrow", known_sources=lab_known())
    try:
        knownsources.write_console(console.tree.state, [knownsources.console_entry(
            "monitoring_probe_b", ["2001:db8:5:1::/64", "203.0.113.0/24", "198.51.100.77"])])
        page.goto(console.sign_in_url)
        page.get_by_role("navigation", name="Sections").wait_for()
        open_section(page, console.base_url, "#/settings")
        row = entry(page, "monitoring_probe_b")
        expect(row).to_contain_text("2001:db8:5:1::/64")
        cells = page.evaluate(CELLS)
        assert len(cells) >= 7                       # two entries, the second with buttons
        for i, a in enumerate(cells):
            for b in cells[i + 1:]:
                overlap_x = min(a[2], b[2]) - max(a[0], b[0])
                overlap_y = min(a[3], b[3]) - max(a[1], b[1])
                assert overlap_x <= 0.5 or overlap_y <= 0.5, (a, b)
        width = page.evaluate("() => document.documentElement.clientWidth")
        assert all(c[0] >= 0 and c[2] <= width + 0.5 for c in cells), (cells, width)
        for name in ("Edit", "Remove"):
            box = row.get_by_role("button", name=name).bounding_box()
            assert box["x"] >= 0 and box["x"] + box["width"] <= width, (name, box, width)
        # The addresses wrap below the name, and the buttons sit below the addresses.
        name_box = row.locator("td").nth(0).bounding_box()
        nets_box = row.locator("td").nth(2).bounding_box()
        actions_box = row.locator("td").nth(3).bounding_box()
        assert nets_box["y"] >= name_box["y"] + name_box["height"] - 0.5
        assert actions_box["y"] >= nets_box["y"] + nets_box["height"] - 0.5
        assert nets_box["x"] + nets_box["width"] <= width
    finally:
        console.stop()


def test_a_read_only_console_offers_no_changes(page, tmp_path):
    console = start(tmp_path / "ro", actions=False, known_sources=lab_known())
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
