"""The Records filter bar in Chromium: one line of group buttons whose panels float over the
list, selected filters as removable chips with "Clear all", the keyboard (Esc closes and
returns focus, Tab reaches the options, Space and Enter toggle them), a click outside, a
narrow screen, and forty signal labels that leave the page's height alone and narrow as you
type."""

from __future__ import annotations

import re

import pytest

pytest.importorskip("playwright")

from playwright.sync_api import expect  # noqa: E402

from test_browser_console import assert_nothing_injected, open_section  # noqa: E402
from ui_fixture import add_signal_records  # noqa: E402

pytestmark = pytest.mark.browser

MANY = 40


def many_signals(n: int = MANY) -> list[dict]:
    """``n`` synthetic signal facet entries, half behaviours and half indicators, with
    counts that differ so the order is known."""
    return [{"id": f"synthetic-signal-{i:02d}", "label": f"synthetic signal {i:02d}",
             "type": "behaviour" if i % 2 else "indicator", "records": i + 1}
            for i in range(n)]


def serve_many_signals(page, n: int = MANY) -> None:
    """Answer every Records list request with the server's own answer plus ``n`` signals."""
    def answer(route):
        response = route.fetch()
        data = response.json()
        data["facets"]["signals"] = data["facets"].get("signals", []) + many_signals(n)
        route.fulfill(response=response, json=data)

    page.route(re.compile(r"/api/records\?"), answer)


def bar(page):
    return page.get_by_role("group", name="Record filters")


def toggle(page, name):
    return bar(page).get_by_role("button", name=re.compile("^" + name))


def panel(page, name):
    return bar(page).get_by_role("group", name=name, exact=True)


def rows(page):
    return page.locator("main tbody tr")


def layout(page) -> dict:
    return page.evaluate("""() => {
        const bar = document.querySelector('.filterbar').getBoundingClientRect();
        const list = document.querySelectorAll('main .section')[1].getBoundingClientRect();
        return { bar: bar.height, list: list.top + scrollY,
                 page: document.documentElement.scrollHeight,
                 wide: document.documentElement.scrollWidth > document.documentElement.clientWidth };
    }""")


def test_open_select_chip_remove_and_clear_all(signed_in, lab):
    page, seen = signed_in
    add_signal_records(lab.tree, label="request bursts")
    open_section(page, lab.base_url, "#/records")
    expect(bar(page).get_by_role("button")).to_have_count(3)
    for name in ("What this is", "Network", "Signals"):
        expect(toggle(page, name)).to_have_attribute("aria-expanded", "false")
        expect(toggle(page, name)).to_have_text(name)
        expect(panel(page, name)).to_be_hidden()
    signals = toggle(page, "Signals")
    signals.click()
    expect(signals).to_have_attribute("aria-expanded", "true")
    expect(panel(page, "Signals")).to_be_visible()
    # Most records first within a kind.
    techniques = panel(page, "Signals").get_by_role("group", name="Techniques")
    counts = [int(c) for c in techniques.locator(".chip-count").all_inner_texts()]
    assert counts == sorted(counts, reverse=True) and len(counts) >= 2
    # Opening another group closes this one.
    toggle(page, "Network").click()
    expect(panel(page, "Signals")).to_be_hidden()
    expect(panel(page, "Network")).to_be_visible()
    toggle(page, "Signals").click()
    panel(page, "Signals").get_by_role("button", name=re.compile(r"^ARTEX \d+$")).click()
    expect(page).to_have_url(re.compile(r"framework=ARTEX"))
    expect(rows(page)).to_have_count(2)
    expect(toggle(page, "Signals")).to_have_accessible_name(re.compile(r"^Signals\s*1 selected"))
    expect(toggle(page, "Signals").locator(".filterbar-count")).to_have_text("1")
    panel(page, "What this is")  # still closed
    toggle(page, "What this is").click()
    panel(page, "What this is").get_by_role("button", name=re.compile(r"^Behaviour \d+$")).click()
    expect(page).to_have_url(re.compile(r"identity=behaviour"))
    expect(rows(page)).to_have_count(1)
    chips = bar(page).locator(".filterbar-chip")
    expect(chips).to_have_count(2)
    expect(chips).to_have_text([re.compile("Behaviour"), re.compile("ARTEX")])
    # A chip removes its own filter and focus moves to its group's button.
    bar(page).get_by_role("button", name="Remove filter: ARTEX").click()
    expect(rows(page)).to_have_count(2)
    assert "framework=" not in page.url and "identity=behaviour" in page.url
    expect(toggle(page, "Signals")).to_be_focused()
    expect(chips).to_have_count(1)
    bar(page).get_by_role("button", name="Clear all").click()
    expect(rows(page)).to_have_count(8)
    assert "identity=" not in page.url
    expect(chips).to_have_count(0)
    expect(bar(page).get_by_role("button", name="Clear all")).to_have_count(0)
    assert seen.problems() == []


def test_the_filters_keep_their_hash_and_api_parameters(signed_in, lab):
    page, seen = signed_in
    add_signal_records(lab.tree, label="request bursts")
    open_section(page, lab.base_url, "#/records")
    asked = []
    page.on("request", lambda req: "/api/records?" in req.url and asked.append(req.url))
    toggle(page, "Signals").click()
    panel(page, "Signals").get_by_role("button", name=re.compile(r"^T1110 Brute Force \d+$")).click()
    expect(rows(page)).to_have_count(3)
    assert page.url.endswith("#/records?technique=T1110")
    assert asked and "technique=T1110" in asked[-1] and "page=1" in asked[-1]
    # A link written before the bar opens the same list with its options selected.
    with page.expect_response(re.compile(r"/api/records\?.*framework=ARTEX")):
        page.goto(f"{lab.base_url}/#/records?framework=ARTEX&identity=behaviour&net=cloud&signal=path-env")
    for param in ("framework=ARTEX", "identity=behaviour", "net=cloud", "signal=path-env"):
        assert param in asked[-1], param
    expect(bar(page).locator(".filterbar-chip")).to_have_count(4)
    assert seen.problems() == []


def test_keyboard_esc_tab_space_and_enter(signed_in, lab):
    page, seen = signed_in
    add_signal_records(lab.tree, label="request bursts")
    open_section(page, lab.base_url, "#/records")
    signals = toggle(page, "Signals")
    signals.focus()
    page.keyboard.press("Enter")
    expect(signals).to_have_attribute("aria-expanded", "true")
    expect(signals).to_be_focused()
    # Esc closes the panel and leaves focus on its button.
    page.keyboard.press("Tab")
    expect(panel(page, "Signals").locator(".filterbar-option").first).to_be_focused()
    page.keyboard.press("Escape")
    expect(panel(page, "Signals")).to_be_hidden()
    expect(signals).to_have_attribute("aria-expanded", "false")
    expect(signals).to_be_focused()
    # Space opens it, Tab reaches the second option, Space toggles it.
    page.keyboard.press("Space")
    expect(panel(page, "Signals")).to_be_visible()
    page.keyboard.press("Tab")
    page.keyboard.press("Tab")
    second = panel(page, "Signals").locator(".filterbar-option").nth(1)
    expect(second).to_be_focused()
    name = second.locator(".filterbar-label").inner_text()
    page.keyboard.press("Space")
    expect(page).to_have_url(re.compile(r"technique="))
    again = panel(page, "Signals").locator(".filterbar-option").filter(has_text=name)
    expect(again).to_have_attribute("aria-pressed", "true")
    expect(again).to_be_focused()
    # Enter toggles it back off.
    page.keyboard.press("Enter")
    expect(page).not_to_have_url(re.compile(r"technique="))
    expect(panel(page, "Signals").locator(".filterbar-option").filter(has_text=name)
           ).to_have_attribute("aria-pressed", "false")
    # Tabbing out of the panel closes it.
    page.keyboard.press("Escape")
    toggle(page, "Network").focus()
    page.keyboard.press("Enter")
    expect(panel(page, "Network")).to_be_visible()
    for _ in range(panel(page, "Network").locator(".filterbar-option").count() + 1):
        page.keyboard.press("Tab")
    expect(panel(page, "Network")).to_be_hidden()
    assert seen.problems() == []


def test_a_click_outside_closes_the_panel(signed_in, lab):
    page, seen = signed_in
    add_signal_records(lab.tree, label="request bursts")
    open_section(page, lab.base_url, "#/records")
    toggle(page, "Signals").click()
    expect(panel(page, "Signals")).to_be_visible()
    # A click on a kind heading inside the panel keeps it open.
    panel(page, "Signals").locator(".filterbar-kind").first.click()
    expect(panel(page, "Signals")).to_be_visible()
    page.get_by_role("heading", level=1).click()
    expect(panel(page, "Signals")).to_be_hidden()
    expect(toggle(page, "Signals")).to_have_attribute("aria-expanded", "false")
    # The button closes its own panel too.
    toggle(page, "Signals").click()
    toggle(page, "Signals").click()
    expect(panel(page, "Signals")).to_be_hidden()
    assert seen.problems() == []


def test_a_narrow_screen_gets_a_full_width_panel(signed_in, lab):
    page, seen = signed_in
    add_signal_records(lab.tree, label="request bursts")
    serve_many_signals(page)
    page.set_viewport_size({"width": 380, "height": 800})
    page.goto(f"{lab.base_url}/#/records?framework=ARTEX")
    page.wait_for_load_state("networkidle")
    expect(rows(page)).to_have_count(2)
    before = layout(page)
    assert before["wide"] is False
    toggle(page, "Signals").click()
    box = panel(page, "Signals").bounding_box()
    bar_box = bar(page).bounding_box()
    assert box["x"] >= 0 and box["x"] + box["width"] <= 380
    assert box["width"] >= bar_box["width"] - 40
    after = layout(page)
    assert after["wide"] is False and after["list"] == before["list"]
    assert seen.problems() == []


def test_forty_signal_labels_keep_the_page_height_and_narrow_as_you_type(signed_in, lab):
    page, seen = signed_in
    add_signal_records(lab.tree, label="request bursts")
    open_section(page, lab.base_url, "#/records")
    few = layout(page)
    serve_many_signals(page)
    page.reload()
    page.wait_for_load_state("networkidle")
    expect(rows(page)).to_have_count(8)
    many = layout(page)
    assert many == few, (few, many)
    toggle(page, "Signals").click()
    signals = panel(page, "Signals")
    expect(signals.locator(".filterbar-option")).to_have_count(10 + MANY)
    # The panel floats over the list and scrolls inside its own height.
    assert layout(page) == few
    scroller = signals.locator(".filterbar-options")
    assert scroller.evaluate("(n) => n.scrollHeight > n.clientHeight")
    box = signals.bounding_box()
    assert box["height"] < 520
    # Behaviours and indicators keep their kind, most records first.
    behaviours = signals.get_by_role("group", name="Behaviours")
    counts = [int(c) for c in behaviours.locator(".chip-count").all_inner_texts()]
    assert counts == sorted(counts, reverse=True)
    # Groups of ten or fewer have no narrowing box.
    expect(bar(page).get_by_role("textbox")).to_have_count(1)
    narrow = signals.get_by_role("textbox", name="Narrow Signals")
    narrow.fill("signal 1")
    shown = signals.locator(".filterbar-option:visible")
    expect(shown).to_have_count(10)
    expect(signals.get_by_role("group", name="Techniques")).to_be_hidden()
    expect(signals.get_by_role("group", name="Behaviours")).to_be_visible()
    narrow.fill("SIGNAL 07")
    expect(shown).to_have_count(1)
    shown.first.click()
    expect(page).to_have_url(re.compile(r"signal=synthetic-signal-07"))
    # The panel comes back open on the option, with the narrowing text kept.
    expect(panel(page, "Signals").get_by_role("textbox", name="Narrow Signals")).to_have_value("SIGNAL 07")
    expect(panel(page, "Signals").locator(".filterbar-option:visible")).to_have_count(1)
    expect(bar(page).get_by_role("button", name="Remove filter: synthetic signal 07")).to_be_visible()
    panel(page, "Signals").get_by_role("textbox", name="Narrow Signals").fill("nothing like this")
    expect(panel(page, "Signals").locator(".filterbar-option:visible")).to_have_count(0)
    expect(panel(page, "Signals")).to_contain_text("No option matches.")
    assert_nothing_injected(page)
    assert seen.problems() == []


def test_a_refresh_with_new_options_keeps_the_open_panel(signed_in, lab):
    page, seen = signed_in
    add_signal_records(lab.tree, label="request bursts")
    serve_many_signals(page)
    open_section(page, lab.base_url, "#/records")
    toggle(page, "Signals").click()
    narrow = panel(page, "Signals").get_by_role("textbox", name="Narrow Signals")
    narrow.fill("signal 3")
    expect(panel(page, "Signals").locator(".filterbar-option:visible")).to_have_count(10)
    page.unroute(re.compile(r"/api/records\?"))
    serve_many_signals(page, MANY + 1)                # one more option arrives
    with page.expect_response(re.compile(r"/api/records\?")):
        page.evaluate("() => document.body.dispatchEvent(new KeyboardEvent('keydown', "
                      "{ key: 'r', bubbles: true }))")
    expect(panel(page, "Signals").locator(".filterbar-option")).to_have_count(10 + MANY + 1)
    expect(panel(page, "Signals")).to_be_visible()
    narrow = panel(page, "Signals").get_by_role("textbox", name="Narrow Signals")
    expect(narrow).to_have_value("signal 3")
    expect(narrow).to_be_focused()
    expect(panel(page, "Signals").locator(".filterbar-option:visible")).to_have_count(10)
    assert seen.problems() == []
