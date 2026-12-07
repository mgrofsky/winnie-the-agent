"""The Rules screen in Chromium: the shipped rules with their switches, counts and "Also
covered by"; a switch that writes the choices file; the bulk preview, confirmation and apply;
and the read-only screen when actions are off."""

from __future__ import annotations

import datetime
import time

import pytest

pytest.importorskip("playwright")

from playwright.sync_api import expect  # noqa: E402

from browser_support import watch  # noqa: E402
from console_lab import start  # noqa: E402
from test_browser_console import assert_nothing_injected, open_section  # noqa: E402
from ui_fixture import _record  # noqa: E402

from agents import rulechoices, triage  # noqa: E402
from agents.indicators import IndicatorMatch  # noqa: E402
from agents.triage import RuleMatchInfo  # noqa: E402

pytestmark = pytest.mark.browser

SQLMAP = "scanner-ua-sqlmap"
SQLMAP_NAME = "Scanner tooling: sqlmap"
RULE_A = "5b2f1c1e-0d6a-4c39-9a70-1f2e3d4c5b6a"          # a synthetic Sigma rule id
HOSTILE = "<img src=x onerror=\"window.__winnie_xss='rules'\"> scanner"


def source_on(lab, on: bool = True) -> None:
    lab.feeds.operator_file.parent.mkdir(parents=True, exist_ok=True)
    lab.feeds.operator_file.write_text(
        f"[catalog.lab-sigma]\nenabled = {'true' if on else 'false'}\n", encoding="utf-8")


def plant(tree, n: int = 5, title: str = HOSTILE) -> None:
    """``n`` HTTP campaign records that matched sqlmap and lab-sigma's rule A."""
    match = RuleMatchInfo(source_id="lab-sigma", format="sigma", kind="event", rule_id=RULE_A,
                          title=title, author="Example Author", level="high",
                          techniques=["T1190"])
    for i in range(n):
        ip = f"198.51.100.{180 + i}"
        triage.write_record(_record(
            f"campaign-http-{ip.replace('.', '_')}-rules", "campaign", "http", ip,
            tree.now - datetime.timedelta(minutes=5 + i), "SUSPICIOUS",
            indicator_matches=[IndicatorMatch(id=SQLMAP, label="sqlmap", confidence="low",
                                              count=1)],
            rule_matches=[match]), tree.reports)


def row(page, name: str):
    return page.locator("tr", has=page.get_by_role("switch", name=name, exact=True))


def wait_for_choice(state, expected, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        p = rulechoices.path(state)
        if p.exists() and rulechoices.load(p).indicators.get(SQLMAP) is expected:
            return True
        time.sleep(0.05)
    return False


def test_the_screen_lists_shipped_rules_with_counts_and_covered_by(signed_in, lab):
    page, seen = signed_in
    plant(lab.tree)
    open_section(page, lab.base_url, "#/rules")
    switch = page.get_by_role("switch", name=SQLMAP_NAME, exact=True)
    expect(switch).to_be_checked()
    expect(switch).to_be_enabled()
    sq = row(page, SQLMAP_NAME)
    expect(sq).to_contain_text(SQLMAP)
    expect(sq).to_contain_text("tool")
    expect(sq).to_contain_text(f"rule.lab-sigma.{RULE_A}")
    expect(sq).to_contain_text(HOSTILE + " (by Example Author)")   # as text, never markup
    expect(sq).to_contain_text("5 records")
    expect(page.get_by_role("heading", name="Behaviour rules")).to_be_visible()
    assert seen.problems() == []
    assert_nothing_injected(page)


def test_a_switch_turns_a_rule_off_and_on_in_the_choices_file(signed_in, lab):
    page, seen = signed_in
    open_section(page, lab.base_url, "#/rules")
    page.get_by_role("switch", name=SQLMAP_NAME, exact=True).uncheck()
    expect(page.locator("main")).to_contain_text(SQLMAP_NAME + " is off.")
    assert wait_for_choice(lab.tree.state, False)
    switch = page.get_by_role("switch", name=SQLMAP_NAME, exact=True)
    expect(switch).not_to_be_checked()
    expect(row(page, SQLMAP_NAME)).to_contain_text("(shipped on)")
    switch.check()
    expect(page.locator("main")).to_contain_text(SQLMAP_NAME + " is on.")
    assert wait_for_choice(lab.tree.state, None)     # back to the default: no choice kept
    expect(row(page, SQLMAP_NAME)).not_to_contain_text("(shipped on)")
    assert seen.problems() == []


def test_bulk_preview_confirm_and_apply_turns_off_what_a_source_covers(signed_in, lab):
    page, seen = signed_in
    source_on(lab)
    plant(lab.tree, title="Example scanner rule")
    open_section(page, lab.base_url, "#/rules")
    expect(page.get_by_role("switch", name=SQLMAP_NAME, exact=True)).to_be_checked()
    expect(page.locator("#rules-bulk-source")).to_have_value("lab-sigma")
    page.locator("#rules-bulk-min").fill("5")
    page.get_by_role("button", name="Preview").click()
    preview = page.locator("table", has=page.get_by_role("columnheader", name="Would turn off"))
    expect(preview.locator("tbody tr")).to_have_count(1)
    expect(preview).to_contain_text(SQLMAP_NAME)
    assert not rulechoices.path(lab.tree.state).exists()       # a preview writes nothing

    page.get_by_role("button", name="Turn these off").click()
    confirm = page.get_by_role("group", name="Confirmation")
    expect(confirm).to_contain_text("Turn off 1 shipped rule covered by lab-sigma?")
    with page.expect_response(lambda r: r.url.endswith("/api/rules/bulk_off")) as answer:
        confirm.get_by_role("button", name="Turn off").click()
    assert answer.value.status == 200
    expect(page.locator("main")).to_contain_text("Turned off 1 shipped rule.")
    assert wait_for_choice(lab.tree.state, False)
    expect(page.get_by_role("switch", name=SQLMAP_NAME, exact=True)).not_to_be_checked()
    assert len(list((lab.tree.reports / "response").glob("*-rule-*.json"))) == 1
    assert seen.problems() == []


def test_a_preview_with_a_higher_minimum_lists_nothing(signed_in, lab):
    page, seen = signed_in
    source_on(lab)
    plant(lab.tree, n=2, title="Example scanner rule")
    open_section(page, lab.base_url, "#/rules")
    expect(page.locator("#rules-bulk-source")).to_have_value("lab-sigma")
    page.get_by_role("button", name="Preview").click()
    expect(page.locator("main")).to_contain_text("No shipped rule that is on is covered by lab-sigma")
    expect(page.get_by_role("button", name="Turn these off")).to_have_count(0)
    assert seen.problems() == []


def test_a_cut_window_is_shown_and_cannot_be_applied(signed_in, lab, monkeypatch):
    from agents.ui import rulescreen

    page, seen = signed_in
    source_on(lab)
    plant(lab.tree, title="Example scanner rule")
    monkeypatch.setattr(rulescreen, "MAX_RECORDS", 6)
    open_section(page, lab.base_url, "#/rules")
    expect(page.locator("#rules-bulk-source")).to_have_value("lab-sigma")
    page.locator("#rules-bulk-min").fill("1")
    page.get_by_role("button", name="Preview").click()
    expect(page.locator("main")).to_contain_text("Only 6 records of the window were read")
    expect(page.locator("main")).to_contain_text("Preview with fewer days.")
    preview = page.locator("table", has=page.get_by_role("columnheader", name="Would turn off"))
    expect(preview).to_contain_text(SQLMAP_NAME)       # what was read is listed, marked cut
    expect(page.get_by_role("button", name="Turn these off")).to_have_count(1)
    expect(page.get_by_role("button", name="Turn these off")).to_be_disabled()
    assert not rulechoices.path(lab.tree.state).exists()
    assert seen.problems() == []


def test_a_source_that_is_off_is_not_offered(signed_in, lab):
    page, seen = signed_in
    source_on(lab, False)
    plant(lab.tree, title="Example scanner rule")
    open_section(page, lab.base_url, "#/rules")
    expect(row(page, SQLMAP_NAME)).to_contain_text(f"rule.lab-sigma.{RULE_A}")
    expect(page.locator("#rules-bulk-source option")).to_have_count(0)
    expect(page.get_by_role("button", name="Preview")).to_be_disabled()
    assert seen.problems() == []


def test_without_actions_the_switches_and_bulk_action_are_read_only(tmp_path, page):
    lab = start(tmp_path / "tree", actions=False)
    try:
        source_on(lab)
        plant(lab.tree, title="Example scanner rule")
        seen = watch(page)
        page.goto(lab.sign_in_url)
        page.get_by_role("navigation", name="Sections").wait_for()
        open_section(page, lab.base_url, "#/rules")
        expect(page.locator("main")).to_contain_text("Read-only.")
        expect(page.get_by_role("switch", name=SQLMAP_NAME, exact=True)).to_be_disabled()
        expect(page.get_by_role("button", name="Preview")).to_be_disabled()
        assert seen.problems() == []
    finally:
        lab.stop()
