"""The Records filter bar in Chromium: one line of group buttons, one per kind, whose panels
float over the list, selected filters as removable chips with "Clear all", one option of each
kind on together, an older ``signal=`` link, the keyboard (Esc closes and returns focus, Tab
reaches the options, Space and Enter toggle them), a click outside, a narrow screen with every
group populated, and forty signal labels that leave the page's height alone and narrow as you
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
GROUPS = ("What this is", "Network", "Frameworks", "Techniques", "Engage", "Behaviours",
          "Indicators")
EVERY_GROUP = GROUPS + ("Feeds", "Rules")


def many_signals(n: int = MANY) -> list[dict]:
    """``n`` synthetic signal facet entries, behaviours at odd numbers and indicators at even
    ones, with counts that differ so the order is known."""
    return [{"id": f"synthetic-signal-{i:02d}", "label": f"synthetic signal {i:02d}",
             "type": "behaviour" if i % 2 else "indicator", "records": i + 1}
            for i in range(n)]


# One entry of every other type, each under its group's second sub-heading or its own group.
OTHER_KINDS = [
    {"id": "llm_model_verification", "label": "synthetic trap signal", "type": "trap", "records": 1},
    {"id": "feed.example-drop", "label": "Example drop list", "type": "feed", "records": 2},
    {"id": "malware.examplebot", "label": "Examplebot", "type": "feed", "records": 1},
    {"id": "rule.example-sigma.Example_Rule", "label": "Example rule", "type": "rule", "records": 2},
    {"id": "attack.t1105", "label": "ATT&CK T1105", "type": "rule", "records": 1},
]


def serve_many_signals(page, n: int = MANY, extra: list[dict] | None = None) -> None:
    """Answer every Records list request with the server's own answer plus ``n`` signals
    (and ``extra`` entries)."""
    def answer(route):
        response = route.fetch()
        data = response.json()
        data["facets"]["signals"] = data["facets"].get("signals", []) + many_signals(n) + \
            (extra or [])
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
    expect(bar(page).locator(".filterbar-button")).to_have_count(len(GROUPS))
    expect(bar(page).locator(".filterbar-button")).to_have_text(list(GROUPS))
    for name in GROUPS:
        expect(toggle(page, name)).to_have_attribute("aria-expanded", "false")
        expect(panel(page, name)).to_be_hidden()
    expect(bar(page).get_by_role("button", name=re.compile("^Signals"))).to_have_count(0)
    techniques = toggle(page, "Techniques")
    techniques.click()
    expect(techniques).to_have_attribute("aria-expanded", "true")
    expect(panel(page, "Techniques")).to_be_visible()
    # Most records first.
    counts = [int(c) for c in panel(page, "Techniques").locator(".chip-count").all_inner_texts()]
    assert counts == sorted(counts, reverse=True) and len(counts) >= 2
    # Opening another group closes this one.
    toggle(page, "Network").click()
    expect(panel(page, "Techniques")).to_be_hidden()
    expect(panel(page, "Network")).to_be_visible()
    toggle(page, "Frameworks").click()
    panel(page, "Frameworks").get_by_role("button", name=re.compile(r"^ARTEX \d+$")).click()
    expect(page).to_have_url(re.compile(r"framework=ARTEX"))
    expect(rows(page)).to_have_count(2)
    expect(toggle(page, "Frameworks")).to_have_accessible_name(re.compile(r"^Frameworks\s*1 selected"))
    expect(toggle(page, "Frameworks").locator(".filterbar-count")).to_have_text("1")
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
    expect(toggle(page, "Frameworks")).to_be_focused()
    expect(chips).to_have_count(1)
    bar(page).get_by_role("button", name="Clear all").click()
    expect(rows(page)).to_have_count(8)
    assert "identity=" not in page.url
    expect(chips).to_have_count(0)
    expect(bar(page).get_by_role("button", name="Clear all")).to_have_count(0)
    assert seen.problems() == []


def test_a_behaviour_and_an_indicator_stay_on_together(signed_in, lab):
    page, seen = signed_in
    add_signal_records(lab.tree, label="request bursts")
    open_section(page, lab.base_url, "#/records")
    toggle(page, "Behaviours").click()
    panel(page, "Behaviours").get_by_role(
        "button", name=re.compile(r"^agentic reconnaissance \d+$")).click()
    expect(page).to_have_url(re.compile(r"behaviour=discovered-routes-used"))
    expect(rows(page)).to_have_count(1)
    toggle(page, "Indicators").click()
    panel(page, "Indicators").get_by_role(
        "button", name=re.compile(r"^ARTEX default user agent \(agent web fetch\) \d+$")).click()
    expect(page).to_have_url(re.compile(r"indicator=artex-ua-norma"))
    # Choosing the indicator kept the behaviour.
    assert "behaviour=discovered-routes-used" in page.url
    expect(rows(page)).to_have_count(1)
    expect(bar(page).locator(".filterbar-chip")).to_have_count(2)
    expect(toggle(page, "Behaviours").locator(".filterbar-count")).to_have_text("1")
    expect(toggle(page, "Indicators").locator(".filterbar-count")).to_have_text("1")
    bar(page).get_by_role("button", name=re.compile("^Remove filter: agentic")).click()
    expect(page).not_to_have_url(re.compile(r"behaviour="))
    assert "indicator=artex-ua-norma" in page.url
    expect(toggle(page, "Behaviours")).to_be_focused()
    bar(page).get_by_role("button", name="Clear all").click()
    expect(rows(page)).to_have_count(8)
    assert "indicator=" not in page.url
    assert seen.problems() == []


def test_the_filters_keep_their_hash_and_api_parameters(signed_in, lab):
    page, seen = signed_in
    add_signal_records(lab.tree, label="request bursts")
    open_section(page, lab.base_url, "#/records")
    asked = []
    page.on("request", lambda req: "/api/records?" in req.url and asked.append(req.url))
    toggle(page, "Techniques").click()
    panel(page, "Techniques").get_by_role("button", name=re.compile(r"^T1110 Brute Force \d+$")).click()
    expect(rows(page)).to_have_count(3)
    assert page.url.endswith("#/records?technique=T1110")
    assert asked and "technique=T1110" in asked[-1] and "page=1" in asked[-1]
    # A link written before the per-kind groups opens the same list with its options
    # selected; its signal shows in the group of its kind.
    with page.expect_response(re.compile(r"/api/records\?.*framework=ARTEX")):
        page.goto(f"{lab.base_url}/#/records?framework=ARTEX&identity=behaviour&net=cloud&signal=path-env")
    for param in ("framework=ARTEX", "identity=behaviour", "net=cloud", "signal=path-env"):
        assert param in asked[-1], param
    expect(bar(page).locator(".filterbar-chip")).to_have_count(4)
    expect(toggle(page, "Indicators").locator(".filterbar-count")).to_have_text("1")
    # Choosing another indicator replaces the older link's signal (`signal` narrows every
    # group, so the other indicator is served here).
    serve_many_signals(page, 1)
    page.goto(f"{lab.base_url}/#/records?signal=path-env")
    page.wait_for_load_state("networkidle")
    expect(rows(page)).to_have_count(1)
    toggle(page, "Indicators").click()
    panel(page, "Indicators").get_by_role(
        "button", name=re.compile(r"^synthetic signal 00 \d+$")).click()
    expect(page).to_have_url(re.compile(r"indicator=synthetic-signal-00"))
    assert "signal=path-env" not in page.url
    expect(toggle(page, "Indicators").locator(".filterbar-count")).to_have_text("1")
    page.unroute(re.compile(r"/api/records\?"))
    # The page's own links carry each kind's value.
    with page.expect_response(re.compile(r"/api/records\?.*behaviour=")):
        page.goto(f"{lab.base_url}/#/records?behaviour=discovered-routes-used&indicator=artex-ua-norma")
    for param in ("behaviour=discovered-routes-used", "indicator=artex-ua-norma"):
        assert param in asked[-1], param
    expect(rows(page)).to_have_count(1)
    expect(bar(page).locator(".filterbar-chip")).to_have_count(2)
    assert seen.problems() == []


def test_an_old_signal_link_that_matches_nothing_keeps_a_removable_chip(signed_in, lab):
    page, seen = signed_in
    add_signal_records(lab.tree, label="request bursts")
    page.goto(f"{lab.base_url}/#/records?signal=no-such-signal")
    page.wait_for_load_state("networkidle")
    expect(rows(page)).to_have_count(0)
    chip = bar(page).get_by_role("button", name="Remove filter: no-such-signal")
    expect(chip).to_be_visible()
    chip.click()
    expect(rows(page)).to_have_count(8)
    assert "signal=" not in page.url
    expect(bar(page).locator(".filterbar-chip")).to_have_count(0)
    assert seen.problems() == []


def test_keyboard_esc_tab_space_and_enter(signed_in, lab):
    page, seen = signed_in
    add_signal_records(lab.tree, label="request bursts")
    open_section(page, lab.base_url, "#/records")
    techniques = toggle(page, "Techniques")
    techniques.focus()
    page.keyboard.press("Enter")
    expect(techniques).to_have_attribute("aria-expanded", "true")
    expect(techniques).to_be_focused()
    # Esc closes the panel and leaves focus on its button.
    page.keyboard.press("Tab")
    expect(panel(page, "Techniques").locator(".filterbar-option").first).to_be_focused()
    page.keyboard.press("Escape")
    expect(panel(page, "Techniques")).to_be_hidden()
    expect(techniques).to_have_attribute("aria-expanded", "false")
    expect(techniques).to_be_focused()
    # Space opens it, Tab reaches the second option, Space toggles it.
    page.keyboard.press("Space")
    expect(panel(page, "Techniques")).to_be_visible()
    page.keyboard.press("Tab")
    page.keyboard.press("Tab")
    second = panel(page, "Techniques").locator(".filterbar-option").nth(1)
    expect(second).to_be_focused()
    name = second.locator(".filterbar-label").inner_text()
    page.keyboard.press("Space")
    expect(page).to_have_url(re.compile(r"technique="))
    again = panel(page, "Techniques").locator(".filterbar-option").filter(has_text=name)
    expect(again).to_have_attribute("aria-pressed", "true")
    expect(again).to_be_focused()
    # Enter toggles it back off.
    page.keyboard.press("Enter")
    expect(page).not_to_have_url(re.compile(r"technique="))
    expect(panel(page, "Techniques").locator(".filterbar-option").filter(has_text=name)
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
    serve_many_signals(page, 0, OTHER_KINDS)
    open_section(page, lab.base_url, "#/records")
    toggle(page, "Behaviours").click()
    expect(panel(page, "Behaviours")).to_be_visible()
    # A click on a sub-heading inside the panel keeps it open.
    panel(page, "Behaviours").locator(".filterbar-kind").first.click()
    expect(panel(page, "Behaviours")).to_be_visible()
    page.get_by_role("heading", level=1).click()
    expect(panel(page, "Behaviours")).to_be_hidden()
    expect(toggle(page, "Behaviours")).to_have_attribute("aria-expanded", "false")
    # The button closes its own panel too.
    toggle(page, "Behaviours").click()
    toggle(page, "Behaviours").click()
    expect(panel(page, "Behaviours")).to_be_hidden()
    assert seen.problems() == []


def test_a_group_of_two_kinds_shows_a_sub_heading_for_each(signed_in, lab):
    page, seen = signed_in
    add_signal_records(lab.tree, label="request bursts")
    serve_many_signals(page, 0, OTHER_KINDS)
    open_section(page, lab.base_url, "#/records")
    expect(bar(page).locator(".filterbar-button")).to_have_text(list(EVERY_GROUP))
    for group, first, second in (("Behaviours", "Behaviour matches", "Trap signals"),
                                 ("Feeds", "Feed matches", "Malware families"),
                                 ("Rules", "Rule matches", "ATT&CK techniques")):
        toggle(page, group).click()
        expect(panel(page, group).locator(".filterbar-kind")).to_have_text([first, second])
    # A group of one kind has no sub-heading.
    toggle(page, "Indicators").click()
    expect(panel(page, "Indicators").locator(".filterbar-kind")).to_have_count(0)
    toggle(page, "Rules").click()
    panel(page, "Rules").get_by_role("button", name=re.compile(r"^ATT&CK T1105 \d+$")).click()
    expect(page).to_have_url(re.compile(r"rule=attack\.t1105"))
    toggle(page, "Feeds").click()
    panel(page, "Feeds").get_by_role("button", name=re.compile(r"^Examplebot \d+$")).click()
    expect(page).to_have_url(re.compile(r"feed=malware\.examplebot"))
    assert "rule=attack.t1105" in page.url
    assert seen.problems() == []


def test_a_narrow_screen_wraps_every_group_and_gets_a_full_width_panel(signed_in, lab):
    page, seen = signed_in
    add_signal_records(lab.tree, label="request bursts")

    # Every group has options and every signal kind has one on, whatever the filters left.
    def answer(route):
        response = route.fetch()
        data = response.json()
        fx = data["facets"]
        fx["identities"] = [{"class": "behaviour", "records": 2}, {"class": "tool", "records": 1}]
        fx["networks"] = [{"class": "cloud", "records": 2}]
        fx["frameworks"] = [{"name": "ARTEX", "records": 2}]
        fx["techniques"] = [{"id": "T1110", "name": "Brute Force", "records": 3}]
        fx["engage"] = [{"id": "EAC0005", "name": "Lures", "records": 3}]
        fx["signals"] = many_signals() + OTHER_KINDS
        route.fulfill(response=response, json=data)

    page.route(re.compile(r"/api/records\?"), answer)
    page.set_viewport_size({"width": 380, "height": 800})
    page.goto(f"{lab.base_url}/#/records?framework=ARTEX&technique=T1110&net=cloud"
              "&identity=behaviour&behaviour=synthetic-signal-07&indicator=synthetic-signal-08"
              "&feed=feed.example-drop&rule=attack.t1105&engage=EAC0005")
    page.wait_for_load_state("networkidle")
    expect(bar(page).locator(".filterbar-chip")).to_have_count(len(EVERY_GROUP))
    expect(bar(page).locator(".filterbar-button")).to_have_count(len(EVERY_GROUP))
    before = layout(page)
    assert before["wide"] is False
    # Buttons and chips wrap inside the bar and never overlap.
    boxes = [b.bounding_box() for b in bar(page).locator(".filterbar-button, .filterbar-chip, "
                                                         ".btn-link").all()]
    for b in boxes:
        assert b["x"] >= 0 and b["x"] + b["width"] <= 380, b
    for i, a in enumerate(boxes):
        for b in boxes[i + 1:]:
            apart = (a["x"] + a["width"] <= b["x"] or b["x"] + b["width"] <= a["x"]
                     or a["y"] + a["height"] <= b["y"] or b["y"] + b["height"] <= a["y"])
            assert apart, (a, b)
    toggle(page, "Behaviours").click()
    box = panel(page, "Behaviours").bounding_box()
    bar_box = bar(page).bounding_box()
    assert box["x"] >= 0 and box["x"] + box["width"] <= 380
    assert box["width"] >= bar_box["width"] - 40
    after = layout(page)
    assert after["wide"] is False and after["list"] == before["list"]
    # Esc still closes it and returns focus to its button.
    page.keyboard.press("Escape")
    expect(panel(page, "Behaviours")).to_be_hidden()
    expect(toggle(page, "Behaviours")).to_be_focused()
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
    toggle(page, "Behaviours").click()
    behaviours = panel(page, "Behaviours")
    expect(behaviours.locator(".filterbar-option")).to_have_count(2 + MANY // 2)
    # The panel floats over the list and scrolls inside its own height.
    assert layout(page) == few
    scroller = behaviours.locator(".filterbar-options")
    assert scroller.evaluate("(n) => n.scrollHeight > n.clientHeight")
    box = behaviours.bounding_box()
    assert box["height"] < 520
    # Most records first.
    counts = [int(c) for c in behaviours.locator(".chip-count").all_inner_texts()]
    assert counts == sorted(counts, reverse=True)
    # Only the open panel's narrowing box is shown.
    expect(bar(page).get_by_role("textbox")).to_have_count(1)
    narrow = behaviours.get_by_role("textbox", name="Narrow Behaviours")
    narrow.fill("signal 1")
    shown = behaviours.locator(".filterbar-option:visible")
    expect(shown).to_have_count(5)
    narrow.fill("SIGNAL 07")
    expect(shown).to_have_count(1)
    shown.first.click()
    expect(page).to_have_url(re.compile(r"behaviour=synthetic-signal-07"))
    # The panel comes back open on the option, with the narrowing text kept.
    expect(panel(page, "Behaviours").get_by_role("textbox", name="Narrow Behaviours")).to_have_value("SIGNAL 07")
    expect(panel(page, "Behaviours").locator(".filterbar-option:visible")).to_have_count(1)
    expect(bar(page).get_by_role("button", name="Remove filter: synthetic signal 07")).to_be_visible()
    panel(page, "Behaviours").get_by_role("textbox", name="Narrow Behaviours").fill("nothing like this")
    expect(panel(page, "Behaviours").locator(".filterbar-option:visible")).to_have_count(0)
    expect(panel(page, "Behaviours")).to_contain_text("No option matches.")
    assert_nothing_injected(page)
    assert seen.problems() == []


def test_a_refresh_with_new_options_keeps_the_open_panel(signed_in, lab):
    page, seen = signed_in
    add_signal_records(lab.tree, label="request bursts")
    serve_many_signals(page)
    open_section(page, lab.base_url, "#/records")
    toggle(page, "Behaviours").click()
    narrow = panel(page, "Behaviours").get_by_role("textbox", name="Narrow Behaviours")
    narrow.fill("signal 3")
    expect(panel(page, "Behaviours").locator(".filterbar-option:visible")).to_have_count(5)
    page.unroute(re.compile(r"/api/records\?"))
    serve_many_signals(page, MANY + 2)                # one more behaviour arrives
    with page.expect_response(re.compile(r"/api/records\?")):
        page.evaluate("() => document.body.dispatchEvent(new KeyboardEvent('keydown', "
                      "{ key: 'r', bubbles: true }))")
    expect(panel(page, "Behaviours").locator(".filterbar-option")).to_have_count(2 + MANY // 2 + 1)
    expect(panel(page, "Behaviours")).to_be_visible()
    narrow = panel(page, "Behaviours").get_by_role("textbox", name="Narrow Behaviours")
    expect(narrow).to_have_value("signal 3")
    expect(narrow).to_be_focused()
    expect(panel(page, "Behaviours").locator(".filterbar-option:visible")).to_have_count(5)
    assert seen.problems() == []
