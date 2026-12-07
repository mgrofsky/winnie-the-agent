"""The Settings screen's Feature switches part in Chromium: a change asks first and then
writes settings.toml and its audit record, the confirmation's sentence for what turning a
switch on makes possible, the Configuration part's mark, a hand-edited or refused file drawn
as text, a choice surviving a refresh, a read-only console, and the layout at 380 px."""

from __future__ import annotations

import configparser
import json
import os

import pytest

pytest.importorskip("playwright")

from playwright.sync_api import expect  # noqa: E402

from console_lab import start  # noqa: E402
from test_browser_console import assert_nothing_injected, open_section  # noqa: E402

from agents import switches  # noqa: E402

pytestmark = pytest.mark.browser

ROUTE = "/api/settings/switches/save"


@pytest.fixture
def lab(tmp_path):
    console = start(tmp_path / "tree")
    yield console
    console.stop()


def part(page):
    return page.locator("section", has=page.get_by_role("heading", name="Feature switches",
                                                          exact=True))


def config_part(page):
    return page.locator("section", has=page.get_by_role("heading", name="Configuration",
                                                          exact=True))


def row(page, sid):
    return part(page).locator(f'[data-switch="{sid}"]')


def choice(page, label):
    return part(page).get_by_label(label, exact=True)


def confirmation(page):
    return page.get_by_role("group", name="Confirmation")


def file(lab):
    return switches.path(lab.tree.state)


def audits(lab) -> list[dict]:
    folder = lab.tree.reports / "response"
    return [json.loads(p.read_text())["switches"]
            for p in sorted(folder.glob("*-switches-*.json"))]


def open_settings(page, lab):
    open_section(page, lab.base_url, "#/settings")
    expect(part(page)).to_contain_text("Each pipeline run reads these at its start")


def test_a_change_asks_first_then_writes_the_file(signed_in, lab):
    page, seen = signed_in
    open_settings(page, lab)
    beh = row(page, "behaviours.enabled")
    expect(beh).to_contain_text("[behaviours] enabled")
    expect(beh).to_contain_text("not set (default on)")
    expect(beh).to_contain_text("on, default")
    choice(page, "Behaviour rules").select_option("off")
    part(page).get_by_role("button", name="Save switches").click()
    box = confirmation(page)
    expect(box).to_contain_text("Change the feature switches?")
    expect(box).to_contain_text("[behaviours] enabled")
    expect(box).to_contain_text("on → off (set here)")
    expect(box).to_contain_text("Picked up by the next pipeline run")
    assert not file(lab).exists() and audits(lab) == []
    with page.expect_response(lambda r: r.url.endswith(ROUTE)) as answer:
        box.get_by_role("button", name="Save").click()
    assert answer.value.status == 200
    sent = json.loads(answer.value.request.post_data)
    assert sent["values"] == {"behaviours.enabled": "off"} and sent["confirmed"] is True
    assert len(sent["confirm_hash"]) == 64 and sent["file_sha256"] == "none"
    assert len(sent["config_sha256"]) == 64
    expect(box).to_be_hidden()
    expect(part(page)).to_contain_text("Saved. The next pipeline run uses the new values.")
    expect(row(page, "behaviours.enabled")).to_contain_text("off, set here")
    expect(row(page, "behaviours.enabled")).to_contain_text("This console runs with it on")
    assert switches.read(lab.tree.state).values == {"behaviours.enabled": False}
    [record] = audits(lab)
    assert record["keys"][0]["before"] == "on" and record["keys"][0]["after"] == "off"
    conf = config_part(page).locator(".settings-group", has=page.get_by_text("[behaviours]"))
    expect(conf).to_contain_text("effective off, from settings.toml")
    assert seen.failed == [f"409 POST {lab.base_url}{ROUTE}"]
    assert seen.dialogs == []
    assert_nothing_injected(page)


def test_turning_a_switch_on_says_what_it_makes_possible(signed_in, lab):
    page, seen = signed_in
    file(lab).write_text("[rules]\nyara_scan_events = false\n")
    open_settings(page, lab)
    expect(row(page, "rules.yara_scan_events")).to_contain_text("off, set here")
    choice(page, "YARA over event text").select_option("config")
    part(page).get_by_role("button", name="Save switches").click()
    box = confirmation(page)
    expect(box).to_contain_text("off → on (default)")
    expect(box).to_contain_text("can notify through the connectors config.ini turns on")
    expect(box).to_contain_text("after a restart")
    with page.expect_response(lambda r: r.url.endswith(ROUTE)):
        box.get_by_role("button", name="Save").click()
    expect(box).to_be_hidden()
    expect(row(page, "rules.yara_scan_events")).to_contain_text("on, default")
    assert not file(lab).exists()
    assert [a["action"] for a in audits(lab)] == ["remove"]
    assert seen.dialogs == []


def test_no_choice_changed_sends_nothing(signed_in, lab):
    page, seen = signed_in
    open_settings(page, lab)
    part(page).get_by_role("button", name="Save switches").click()
    expect(part(page)).to_contain_text("No change: every switch is as saved.")
    assert seen.failed == [] and not file(lab).exists()


def test_a_hand_edited_file_is_drawn_as_text_and_replaced(signed_in, lab):
    page, seen = signed_in
    file(lab).write_text('["<img src=x onerror=window.__injected=1>"]\nk = true\n'
                         "[ui]\nactions = true\n[netclass]\nnames = false\n")
    open_settings(page, lab)
    expect(part(page)).to_contain_text("a save here drops them")
    expect(part(page)).to_contain_text("[(section)] k: not a feature switch")
    expect(part(page)).to_contain_text("[ui] actions: not a feature switch")
    assert part(page).locator("img, script").count() == 0
    choice(page, "Indicators").select_option("off")
    part(page).get_by_role("button", name="Save switches").click()
    box = confirmation(page)
    expect(box).to_contain_text("Dropped")
    with page.expect_response(lambda r: r.url.endswith(ROUTE)):
        box.get_by_role("button", name="Save").click()
    expect(box).to_be_hidden()
    expect(part(page)).not_to_contain_text("a save here drops them")
    assert switches.read(lab.tree.state).values == {"indicators.enabled": False,
                                                    "netclass.names": False}
    assert "[ui]" not in file(lab).read_text()
    assert_nothing_injected(page)


def test_a_refused_file_is_named_and_replacing_it_asks(signed_in, lab):
    page, seen = signed_in
    file(lab).write_text("[behaviours]\nenabled = false\nnot toml <script>window.__injected=1</script>\n")
    open_settings(page, lab)
    expect(part(page)).to_contain_text("settings.toml in the state folder is refused")
    expect(part(page)).to_contain_text("config.ini alone decides every switch")
    expect(row(page, "behaviours.enabled")).to_contain_text("on, default")
    choice(page, "Network class").select_option("on")
    part(page).get_by_role("button", name="Save switches").click()
    box = confirmation(page)
    expect(box).to_contain_text("Replace the refused settings.toml?")
    with page.expect_response(lambda r: r.url.endswith(ROUTE)):
        box.get_by_role("button", name="Save").click()
    expect(box).to_be_hidden()
    assert switches.read(lab.tree.state).values == {"netclass.enabled": True}
    assert audits(lab)[0]["replaced_refused_file"] is True
    assert_nothing_injected(page)


def test_a_choice_survives_a_refresh(signed_in, lab):
    page, _ = signed_in
    open_settings(page, lab)
    choice(page, "Network owner names").select_option("off")
    file(lab).write_text("[behaviours]\nenabled = false\n")
    page.evaluate("() => document.activeElement.blur()")
    page.keyboard.press("r")                         # the console's refresh key
    expect(choice(page, "Network owner names")).to_have_value("off")


def test_an_unreadable_file_offers_no_save(signed_in, lab, tmp_path):
    page, _ = signed_in
    (tmp_path / "elsewhere.toml").write_text("[behaviours]\nenabled = false\n")
    os.symlink(tmp_path / "elsewhere.toml", file(lab))
    open_settings(page, lab)
    expect(part(page)).to_contain_text("cannot be read")
    expect(part(page).get_by_role("button", name="Save switches")).to_have_count(0)
    expect(choice(page, "Behaviour rules")).to_be_disabled()


def _reader(target):
    def read():
        cp = configparser.ConfigParser()
        try:
            with open(target) as handle:
                cp.read_file(handle)
        except (OSError, configparser.Error):
            return None
        return cp
    return read


def test_a_switch_config_ini_holds_shows_why_and_has_no_control(page, tmp_path):
    ini = tmp_path / "config.ini"
    ini.write_text("[DEFAULT]\nenabled = true\n[indicators]\nenabled = true\n")
    console = start(tmp_path / "held", switch_config=_reader(ini))
    try:
        page.goto(console.sign_in_url)
        page.get_by_role("navigation", name="Sections").wait_for()
        open_settings(page, console)
        held = row(page, "rules.yara_scan_events")
        expect(held).to_contain_text("Not applied: config.ini has no [rules] section")
        expect(held).to_contain_text("the section must exist in config.ini")
        expect(held.locator("select")).to_have_count(0)
        expect(choice(page, "Indicators")).to_be_enabled()
        # config.ini that cannot be read is said, and nothing can be saved.
        ini.unlink()
        ini.mkdir()
        page.evaluate("() => document.activeElement.blur()")
        page.keyboard.press("r")
        expect(part(page)).to_contain_text("config.ini cannot be read")
        expect(part(page).get_by_role("button", name="Save switches")).to_have_count(0)
    finally:
        console.stop()


def test_the_actor_and_titles_switches_say_what_turning_them_on_sends(page, tmp_path):
    ini = tmp_path / "config.ini"
    ini.write_text("[actor]\nenabled = false\nmodel = false\n[suricata]\nshow_titles = false\n")
    console = start(tmp_path / "out", switch_config=_reader(ini))
    try:
        page.goto(console.sign_in_url)
        page.get_by_role("navigation", name="Sections").wait_for()
        open_settings(page, console)
        actor_row = row(page, "actor.enabled")
        expect(actor_row).to_contain_text("[actor] enabled")
        expect(actor_row).to_contain_text("[actor] model is off in config.ini now")
        expect(row(page, "suricata.show_titles")).to_contain_text("[suricata] show_titles")
        choice(page, "Actor assessment").select_option("on")
        choice(page, "Suricata rule titles").select_option("on")
        part(page).get_by_role("button", name="Save switches").click()
        box = confirmation(page)
        expect(box).to_contain_text("off → on (set here)")
        expect(box).to_contain_text("within [actor] max_calls_per_run")
        expect(box).to_contain_text("asks the analyst model nothing")
        expect(box).to_contain_text("the evidence of queued approvals")
        expect(box).not_to_contain_text("tracked export")
        expect(box).to_contain_text("A rule set's licence may restrict passing its titles on.")
        with page.expect_response(lambda r: r.url.endswith(ROUTE)) as answer:
            box.get_by_role("button", name="Save").click()
        assert answer.value.status == 200
        expect(box).to_be_hidden()
        assert switches.read(console.tree.state).values == {"actor.enabled": True,
                                                            "suricata.show_titles": True}
        assert_nothing_injected(page)
    finally:
        console.stop()


def test_a_read_only_console_offers_no_save(page, tmp_path):
    console = start(tmp_path / "ro", actions=False)
    try:
        page.goto(console.sign_in_url)
        page.get_by_role("navigation", name="Sections").wait_for()
        open_settings(page, console)
        expect(part(page).get_by_role("button", name="Save switches")).to_have_count(0)
        expect(choice(page, "Indicators")).to_be_disabled()
        expect(part(page)).to_contain_text("This console is read-only")
    finally:
        console.stop()


BOXES = """(sel) => [...document.querySelectorAll(sel)]
  .map((n) => n.getBoundingClientRect())
  .filter((r) => r.width > 0 && r.height > 0)
  .map((r) => [r.left, r.top, r.right, r.bottom])"""


def test_at_380_px_nothing_overlaps_or_is_cut_off(page, tmp_path):
    page.set_viewport_size({"width": 380, "height": 900})
    console = start(tmp_path / "narrow")
    try:
        file(console).write_text("[ui]\nactions = true\n[rules]\nstix_feed_store = false\n")
        page.goto(console.sign_in_url)
        page.get_by_role("navigation", name="Sections").wait_for()
        open_settings(page, console)
        choice(page, "STIX indicators in the feed store").select_option("config")
        choice(page, "YARA over event text").select_option("off")
        choice(page, "Actor assessment").select_option("off")
        choice(page, "Suricata rule titles").select_option("off")
        part(page).get_by_role("button", name="Save switches").click()
        expect(confirmation(page)).to_be_visible()
        width = page.evaluate("() => document.documentElement.clientWidth")
        sel = (".switch-slot > *, .switch-row > *, .switch-values > *, "
               ".switch-form .confirm .kv > *")
        boxes = page.evaluate(BOXES, sel)
        assert len(boxes) >= 40
        assert all(b[0] >= -0.5 and b[2] <= width + 0.5 for b in boxes), (boxes, width)
        for row_sel in ('[data-switch="rules.stix_feed_store"] > *',
                        '[data-switch="behaviours.enabled"] > *',
                        '[data-switch="actor.enabled"] > *',
                        '[data-switch="suricata.show_titles"] > *'):
            kids = page.evaluate(BOXES, row_sel)
            for i, a in enumerate(kids):
                for b in kids[i + 1:]:
                    overlap_x = min(a[2], b[2]) - max(a[0], b[0])
                    overlap_y = min(a[3], b[3]) - max(a[1], b[1])
                    assert overlap_x <= 0.5 or overlap_y <= 0.5, (row_sel, a, b)
        for name in ("Save", "Cancel"):
            box = confirmation(page).get_by_role("button", name=name).bounding_box()
            assert box["x"] >= 0 and box["x"] + box["width"] <= width, (name, box, width)
        assert page.evaluate("() => document.documentElement.scrollWidth") <= width + 0.5
    finally:
        console.stop()
