"""The Settings screen's Behaviour rules part in Chromium: saving the operator's rule file
after the confirmation, a refusal listing its problems, removing the file with an empty
text, file text drawn as text, the Rules screen marking an operator rule, and the layout at
380 px."""

from __future__ import annotations

import json

import pytest

pytest.importorskip("playwright")

from playwright.sync_api import expect  # noqa: E402

from console_lab import start  # noqa: E402
from test_browser_console import assert_nothing_injected, open_section  # noqa: E402

from agents import behaviours  # noqa: E402

pytestmark = pytest.mark.browser

ROUTE = "/api/settings/behaviours/save"
RULE = """
[[rules]]
id = "{id}"
kind = "path_set"
label = "{label}"
confidence = "medium"
paths = ["/lab-admin", "/lab-console", "/lab-export"]
min_paths = 2
"""


def rule(rid="op-lab-paths", label="Our lab admin paths") -> str:
    return RULE.format(id=rid, label=label)


@pytest.fixture
def lab(tmp_path):
    console = start(tmp_path / "tree")
    yield console
    console.stop()


def part(page):
    return page.locator("section", has=page.get_by_role("heading", name="Behaviour rules",
                                                          exact=True))


def area(page):
    return page.get_by_label("behaviours.toml in the state folder")


def confirmation(page):
    return page.get_by_role("group", name="Confirmation")


def file(lab):
    return behaviours.operator_path(lab.tree.state)


def audits(lab) -> list[dict]:
    folder = lab.tree.reports / "response"
    return [json.loads(p.read_text())["behaviours"]
            for p in sorted(folder.glob("*-behaviours-*.json"))]


def open_settings(page, lab):
    open_section(page, lab.base_url, "#/settings")
    expect(part(page)).to_contain_text("shipped rules")


def test_saving_asks_first_then_writes_the_text(signed_in, lab):
    page, seen = signed_in
    open_settings(page, lab)
    expect(part(page)).to_contain_text("and 0 operator rules.")
    expect(part(page)).to_contain_text("detections/README.md")
    expect(part(page)).to_contain_text("Operator behaviour rules")
    expect(part(page)).to_contain_text("at the next pipeline run")
    text = "# our own\n" + rule()
    area(page).fill(text)
    part(page).get_by_role("button", name="Save").click()
    box = confirmation(page)
    expect(box).to_contain_text("Save the operator behaviour rules?")
    expect(box).to_contain_text("op-lab-paths")
    expect(box).to_contain_text("behaviours_any")
    assert not file(lab).exists() and audits(lab) == []
    # A change typed while the confirmation is open is not what gets saved.
    area(page).fill(rule("op-other"))
    with page.expect_response(lambda r: r.url.endswith(ROUTE)) as answer:
        box.get_by_role("button", name="Save").click()
    assert answer.value.status == 200
    sent = json.loads(answer.value.request.post_data)
    assert sent["text"] == text and sent["confirmed"] is True
    assert len(sent["confirm_hash"]) == 64
    expect(part(page)).to_contain_text("Saved the operator behaviour rules.")
    expect(part(page)).to_contain_text("and 1 operator rule.")
    expect(area(page)).to_have_value(text)
    assert file(lab).read_text() == text
    assert [a["added"] for a in audits(lab)] == [["op-lab-paths"]]
    assert seen.failed == [f"409 POST {lab.base_url}{ROUTE}"]
    assert seen.dialogs == []
    assert_nothing_injected(page)


def test_a_wording_change_saves_without_asking(signed_in, lab):
    page, seen = signed_in
    file(lab).write_text(rule())
    open_settings(page, lab)
    expect(part(page)).to_contain_text("and 1 operator rule.")
    area(page).fill(rule(label="Our lab admin paths, renamed"))
    with page.expect_response(lambda r: r.url.endswith(ROUTE)) as answer:
        part(page).get_by_role("button", name="Save").click()
    assert answer.value.status == 200
    expect(part(page)).to_contain_text("Saved the operator behaviour rules.")
    expect(confirmation(page)).to_have_count(0)
    assert "renamed" in file(lab).read_text()
    assert seen.failed == []


def test_a_refusal_lists_its_problems_as_text(signed_in, lab):
    page, seen = signed_in
    open_settings(page, lab)
    area(page).fill(rule() + rule() + "<script>window.__injected=1</script> = 1\n")
    part(page).get_by_role("button", name="Save").click()
    problems = part(page).locator(".behaviour-problems li")
    expect(problems.first).to_be_visible()
    expect(part(page)).to_contain_text("The behaviour rules were not saved")
    expect(part(page)).to_contain_text("not valid TOML")
    area(page).fill(rule() + rule())
    part(page).get_by_role("button", name="Save").click()
    expect(part(page)).to_contain_text(
        "rule 2 (id op-lab-paths): field id: the id is used by rule 1")
    area(page).fill(rule("secret-file-reads"))
    part(page).get_by_role("button", name="Save").click()
    expect(part(page)).to_contain_text("field id: the id is used by a shipped rule")
    area(page).fill(rule().replace("min_paths = 2", 'paths_file = "../x"'))
    part(page).get_by_role("button", name="Save").click()
    expect(part(page)).to_contain_text("field paths_file")
    assert not file(lab).exists() and audits(lab) == []
    assert seen.dialogs == []
    assert_nothing_injected(page)


def test_an_empty_text_removes_the_file(signed_in, lab):
    page, seen = signed_in
    file(lab).write_text(rule())
    open_settings(page, lab)
    expect(area(page)).to_have_value(rule())
    expect(part(page)).to_contain_text("and 1 operator rule.")
    area(page).fill("")
    part(page).get_by_role("button", name="Save").click()
    expect(part(page)).to_contain_text("Removed the operator behaviour rule file.")
    expect(part(page)).to_contain_text("and 0 operator rules.")
    assert not file(lab).exists()
    assert [a["action"] for a in audits(lab)] == ["remove"]
    assert seen.problems() == []


def test_a_refused_file_is_shown_as_text_and_replaced(signed_in, lab):
    page, seen = signed_in
    hostile = rule(label="<img src=x onerror=window.__injected=1>") + \
        '[x]\nlabel = "<script>window.__injected=1</script>"\n'
    file(lab).write_text(hostile)
    open_settings(page, lab)
    expect(part(page)).to_contain_text("refused as it is on disk")
    expect(area(page)).to_have_value(hostile)
    expect(part(page).locator(".behaviour-problems li").first).to_contain_text(
        "other than [[rules]]")
    assert part(page).locator("img, script").count() == 0
    area(page).fill(rule())
    part(page).get_by_role("button", name="Save").click()
    box = confirmation(page)
    expect(box).to_contain_text("Replace the refused behaviour rule file?")
    expect(box).to_contain_text("this text replaces it")
    box.get_by_role("button", name="Save").click()
    expect(part(page)).to_contain_text("and 1 operator rule.")
    assert file(lab).read_text() == rule()
    assert audits(lab)[0]["replaced_refused_file"] is True
    assert_nothing_injected(page)


def test_labels_with_markup_are_drawn_as_text_on_the_rules_screen(signed_in, lab):
    page, seen = signed_in
    file(lab).write_text(rule(label="<img src=x onerror=window.__injected=1><b>bold</b>"))
    open_section(page, lab.base_url, "#/rules")
    row = page.locator("tr", has=page.get_by_text("op-lab-paths", exact=True))
    expect(row).to_contain_text("<img src=x onerror=window.__injected=1><b>bold</b>")
    expect(row.locator(".tag-operator")).to_have_text("operator")
    assert row.locator("img, b").count() == 0
    expect(page.locator(".tag-operator")).to_have_count(1)
    assert_nothing_injected(page)


def test_typed_text_survives_a_refresh(signed_in, lab):
    page, _ = signed_in
    open_settings(page, lab)
    area(page).fill("# typing\n")
    file(lab).write_text(rule())
    page.evaluate("() => document.activeElement.blur()")
    page.keyboard.press("r")                         # the console's refresh key
    expect(part(page)).to_contain_text("and 1 operator rule.")
    expect(area(page)).to_have_value("# typing\n")


def test_a_read_only_console_offers_no_save(page, tmp_path):
    console = start(tmp_path / "ro", actions=False)
    try:
        file(console).write_text(rule())
        page.goto(console.sign_in_url)
        page.get_by_role("navigation", name="Sections").wait_for()
        open_settings(page, console)
        expect(part(page).get_by_role("button", name="Save")).to_be_hidden()
        expect(area(page)).to_have_value(rule())
        expect(area(page)).not_to_be_editable()
        expect(part(page)).to_contain_text("This console is read-only")
    finally:
        console.stop()


# What each element of the part shows, as the page lays it out.
BOXES = """(sel) => [...document.querySelectorAll(sel)]
  .map((n) => n.getBoundingClientRect())
  .filter((r) => r.width > 0 && r.height > 0)
  .map((r) => [r.left, r.top, r.right, r.bottom])"""


def test_at_380_px_nothing_overlaps_or_is_cut_off(page, tmp_path):
    page.set_viewport_size({"width": 380, "height": 900})
    console = start(tmp_path / "narrow")
    try:
        long_label = "A very long label for the lab admin paths that has to wrap " * 2
        file(console).write_text(rule(label=long_label.strip()[:120]) + '[x]\ny = 1\n')
        page.goto(console.sign_in_url)
        page.get_by_role("navigation", name="Sections").wait_for()
        open_settings(page, console)
        page.locator(".behaviour-example summary").click()
        area(page).fill(rule("op-a") + rule("op-b"))
        part(page).get_by_role("button", name="Save").click()
        expect(confirmation(page)).to_be_visible()
        width = page.evaluate("() => document.documentElement.clientWidth")
        sel = ("section:has(h2) .behaviour-info > *, .behaviour-form > *, "
               ".behaviour-form .confirm .kv > *")
        boxes = page.evaluate(BOXES, sel)
        assert len(boxes) >= 8
        assert all(b[0] >= -0.5 and b[2] <= width + 0.5 for b in boxes), (boxes, width)
        siblings = page.evaluate(BOXES, ".behaviour-form > *")
        for i, a in enumerate(siblings):
            for b in siblings[i + 1:]:
                overlap_x = min(a[2], b[2]) - max(a[0], b[0])
                overlap_y = min(a[3], b[3]) - max(a[1], b[1])
                assert overlap_x <= 0.5 or overlap_y <= 0.5, (a, b)
        for name in ("Save", "Cancel"):
            box = confirmation(page).get_by_role("button", name=name).bounding_box()
            assert box["x"] >= 0 and box["x"] + box["width"] <= width, (name, box, width)
        assert page.evaluate("() => document.documentElement.scrollWidth") <= width + 0.5
    finally:
        console.stop()
