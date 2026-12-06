"""The Queue screen's bulk decisions in Chromium: selecting cards, the confirmation summary,
one request for the selection, the result summary and the list and count afterwards."""

from __future__ import annotations

import json
import re

import pytest

pytest.importorskip("playwright")

from playwright.sync_api import expect  # noqa: E402

from agents import triage  # noqa: E402
from agents.addresses import public_for_tests  # noqa: E402
from agents.playbooks import Playbook  # noqa: E402
from agents.respond import queue_enforce_action  # noqa: E402
from ui_fixture import DETECTION_PENDING  # noqa: E402

pytestmark = pytest.mark.browser


def queue(lab, record: str, action: str, params=None) -> str:
    tree = lab.tree
    rec = next(r for r in triage.load_records(tree.reports) if r.id == tree.ids[record])
    pb = Playbook.model_validate({"name": "bulk_pb", "when": {"signals": ["redis_takeover"]},
                                  "steps": [{"action": action}]})
    with public_for_tests("198.51.100.0/24"):
        _, aid = queue_enforce_action(tree.state, pb, rec, pb.steps[0], tree.now, 72,
                                      params or {}, summary=f"{action} for {record}")
    assert aid
    return aid


def status(lab, aid) -> str:
    return json.loads((lab.tree.state / "approvals" / f"{aid}.json").read_text())["status"]


def open_queue(page, lab):
    page.goto(f"{lab.base_url}/#/queue")
    page.wait_for_load_state("networkidle")
    expect(page.get_by_role("heading", level=1).first).to_have_text("Approval queue")


def box(page, aid):
    return page.get_by_role("checkbox", name=re.compile(re.escape(f"({aid})") + "$"))


def bar(page):
    return page.get_by_role("group", name="Selected items")


def test_reject_two_of_three_selected(signed_in, lab):
    page, seen = signed_in
    first, second = lab.tree.ids["pending"], queue(lab, "ftp", "export_blocklist")
    third = queue(lab, "redis", "open_ticket")
    open_queue(page, lab)
    controls = bar(page)
    expect(controls.get_by_role("button", name="Reject selected")).to_be_disabled()
    expect(controls.get_by_role("button", name="Approve selected")).to_be_disabled()
    expect(controls).to_contain_text("0 items selected")

    box(page, first).check()
    box(page, second).check()
    expect(controls).to_contain_text("2 items selected")
    controls.get_by_role("button", name="Reject selected").click()
    confirm = page.get_by_role("group", name="Confirmation")
    expect(confirm).to_contain_text("Reject 2 items?")
    expect(confirm.locator("dt")).to_have_text(["export_blocklist", "Targets"])
    expect(confirm.locator("dd")).to_have_text(["2 items", "198.51.100.21, 198.51.100.20"])
    expect(confirm).to_contain_text("Nothing is executed. Each item is closed as rejected.")
    expect(confirm.get_by_role("button", name="Cancel")).to_be_focused()

    with page.expect_response(lambda r: r.url.endswith("/api/queue/bulk")) as answer:
        confirm.get_by_role("button", name="Reject selected").click()
    response = answer.value
    assert response.status == 200
    sent = json.loads(response.request.post_data)
    assert sent["verb"] == "reject" and [i["id"] for i in sent["items"]] == [first, second]
    expect(page.get_by_role("status").filter(
        has_text="Reject selected: 2 decided, 0 failed, 0 refused.")).to_be_visible()
    assert [status(lab, aid) for aid in (first, second, third)] == \
        ["rejected", "rejected", "pending"]

    cards = page.locator("main .card")
    expect(cards).to_have_count(1)
    expect(cards.first).to_contain_text(third)
    expect(box(page, third)).not_to_be_checked()
    expect(controls).to_contain_text("0 items selected")
    expect(controls.get_by_role("button", name="Reject selected")).to_be_disabled()
    nav = page.get_by_role("navigation", name="Sections")
    expect(nav.get_by_role("link", name=re.compile(r"Queue, 1 pending approval$"))).to_be_visible()
    assert seen.problems() == []


def test_select_all_shown_and_approve_leaves_out_what_needs_a_connector(signed_in, lab):
    page, seen = signed_in
    ids = [lab.tree.ids["pending"], queue(lab, "ftp", "export_blocklist"),
           queue(lab, "ftp", "publish_detection", {"files": ["0b1b2c3d-missing-rule.yml"]}),
           queue(lab, "redis", "publish_detection", {"files": [DETECTION_PENDING]})]
    ticket = queue(lab, "redis", "open_ticket")
    open_queue(page, lab)
    controls = bar(page)
    controls.get_by_role("button", name="Select all shown").click()
    for aid in [*ids, ticket]:
        expect(box(page, aid)).to_be_checked()
    expect(controls).to_contain_text("5 items selected")
    # The same button clears, and then nothing can be decided.
    controls.get_by_role("button", name="Clear selection").click()
    expect(controls).to_contain_text("0 items selected")
    expect(controls.get_by_role("button", name="Approve selected")).to_be_disabled()
    # Keyboard: the boxes are ordinary checkboxes.
    box(page, ids[0]).focus()
    page.keyboard.press("Space")
    expect(box(page, ids[0])).to_be_checked()
    controls.get_by_role("button", name="Select all shown").click()

    controls.get_by_role("button", name="Approve selected").click()
    confirm = page.get_by_role("group", name="Confirmation")
    expect(confirm).to_contain_text("Approve 4 items?")
    terms = confirm.locator("dt")
    expect(terms).to_have_count(4)
    assert sorted(terms.all_inner_texts()) == ["Detection files", "Targets", "export_blocklist",
                                               "publish_detection"]
    # A publish_detection item is named by its files, not by the source address.
    expect(terms.nth(2)).to_have_text("Targets")
    expect(confirm.locator("dd").nth(2)).to_have_text(re.compile(r"^[0-9a-f.:]+, [0-9a-f.:]+$"))
    expect(confirm.locator("dd").nth(3)).to_contain_text(DETECTION_PENDING)
    expect(confirm.locator("dd").nth(3)).to_contain_text("0b1b2c3d-missing-rule.yml")
    expect(confirm).to_contain_text("1 selected item is left out")
    with page.expect_response(lambda r: r.url.endswith("/api/queue/bulk")):
        confirm.get_by_role("button", name="Approve selected").click()
    summary = page.get_by_role("status").filter(has_text="Approve selected:")
    expect(summary).to_contain_text("1 left out (need a connector)")
    assert status(lab, ticket) == "pending"
    assert [status(lab, aid) for aid in ids] == ["done", "done", "failed", "done"]
    # A detection file that is gone: the approval runs and fails; the summary says so.
    expect(summary).to_contain_text("3 decided, 1 failed, 0 refused")
    expect(summary).to_contain_text(f"{ids[2]} failed: published 0")
    expect(page.locator("main .card")).to_have_count(1)
    assert seen.problems() == []


def test_an_item_changed_since_the_page_loaded_is_refused_on_its_own(signed_in, lab):
    page, seen = signed_in
    first, second = lab.tree.ids["pending"], queue(lab, "ftp", "export_blocklist")
    open_queue(page, lab)
    box(page, first).check()
    box(page, second).check()
    path = lab.tree.state / "approvals" / f"{second}.json"
    changed = json.loads(path.read_text())
    changed["summary"] = "edited since the page loaded"
    path.write_text(json.dumps(changed))
    bar(page).get_by_role("button", name="Reject selected").click()
    with page.expect_response(lambda r: r.url.endswith("/api/queue/bulk")):
        page.get_by_role("group", name="Confirmation").get_by_role(
            "button", name="Reject selected").click()
    summary = page.get_by_role("status").filter(has_text="Reject selected:")
    expect(summary).to_contain_text("1 decided, 0 failed, 1 refused")
    expect(summary).to_contain_text(f"{second} changed after this page loaded")
    assert status(lab, first) == "rejected" and status(lab, second) == "pending"
    assert seen.problems() == []


def test_read_only_console_shows_no_selection(browser, tmp_path):
    from console_lab import start

    console = start(tmp_path / "tree", actions=False)
    try:
        page = browser.new_page()
        page.goto(console.sign_in_url)
        page.get_by_role("navigation", name="Sections").wait_for()
        open_queue(page, console)
        expect(page.locator("main .card")).to_have_count(1)
        assert page.get_by_role("checkbox").count() == 0
        assert bar(page).count() == 0
        page.close()
    finally:
        console.stop()
