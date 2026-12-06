"""The record page's Files table in Chromium: each file a campaign's source wrote or deleted
is a row, a captured upload shows the start of its SHA-256 with the full value in the
title, and hostile names are text."""

from __future__ import annotations

import re

import pytest

pytest.importorskip("playwright")

from playwright.sync_api import expect  # noqa: E402

from test_browser_console import assert_nothing_injected  # noqa: E402
from ui_fixture import _record  # noqa: E402

pytestmark = pytest.mark.browser

HOSTILE = "<img src=x onerror=alert(1)>.php"
SHA = "0123456789abcdef" * 4                    # synthetic


def test_file_rows_show_the_hash_and_hostile_names_as_text(signed_in, lab):
    from agents.triage import FileEntry, write_record

    page, seen = signed_in
    rid = "campaign-ftp-198.51.100.95-files"
    write_record(_record(rid, "campaign", "ftp", "198.51.100.95", lab.tree.now, "SUSPICIOUS",
                         files=[FileEntry(at="2026-11-01T12:00:00+00:00", op="write",
                                          name=HOSTILE, size=2048, service="ftp", sha256=SHA),
                                FileEntry(at="2026-11-01T12:00:02+00:00", op="delete",
                                          name=HOSTILE, service="ftp")]),
                 lab.tree.reports)
    page.goto(f"{lab.base_url}/#/records/{rid}")
    page.wait_for_load_state("networkidle")
    files = page.locator("section.section", has=page.get_by_role("heading", name="Files (2)"))
    rows = files.locator("tbody tr")
    expect(rows).to_have_count(2)
    expect(rows.nth(0)).to_contain_text(HOSTILE)
    short = rows.nth(0).get_by_text(SHA[:12] + "…", exact=True)
    expect(short).to_have_attribute("title", SHA)
    expect(rows.nth(0)).not_to_contain_text(SHA)
    expect(rows.nth(1)).to_contain_text("delete")
    expect(rows.nth(1).locator("td").last).to_have_text("-")
    assert_nothing_injected(page)
    assert seen.problems() == []


def test_a_hash_feed_match_shows_its_feed_name_beside_the_hash(signed_in, lab):
    from agents.feedstore import FeedMatch
    from agents.triage import FileEntry, with_feeds, write_record

    page, seen = signed_in
    rid = "campaign-ftp-198.51.100.97-feedfiles"
    hostile_feed = "<img src=x onerror=\"window.__winnie_xss=1\"> hashes"

    class Matcher:
        def __call__(self, src):
            return []

        def lookup_hash(self, sha):
            return [FeedMatch("example-hashes", hostile_feed, "hash", SHA,
                              "2026-12-03T06:00:00Z")]

    record = with_feeds(_record(rid, "campaign", "ftp", "198.51.100.97", lab.tree.now,
                                "SUSPICIOUS",
                                files=[FileEntry(at="2026-11-01T12:00:00+00:00", op="write",
                                                 name="/up/a.bin", size=40, service="ftp",
                                                 sha256=SHA)]), Matcher())
    write_record(record, lab.tree.reports)
    page.goto(f"{lab.base_url}/#/records/{rid}")
    page.wait_for_load_state("networkidle")
    files = page.locator("section.section", has=page.get_by_role("heading", name="Files (1)"))
    cell = files.locator("tbody tr").nth(0).locator("td").last
    expect(cell).to_contain_text(SHA[:12] + "…")
    expect(cell).to_contain_text("in feed: " + hostile_feed)
    expect(cell.get_by_text(SHA[:12] + "…", exact=True)).to_have_attribute("title", SHA)
    assert_nothing_injected(page)
    assert seen.problems() == []


def test_a_malwarebazaar_family_shows_beside_the_hash_with_the_feed_name(signed_in, lab):
    from agents.feedstore import FeedMatch
    from agents.triage import FileEntry, with_bazaar, with_feeds, write_record

    page, seen = signed_in
    rid = "campaign-ftp-198.51.100.95-family"

    class Matcher:
        def __call__(self, src):
            return []

        def lookup_hash(self, sha):
            return [FeedMatch("example-hashes", "Example hash list", "hash", SHA,
                              "2026-12-03T06:00:00Z")]

    answer = {"family": "Examplebot (v2)", "first_seen": "2026-11-30", "file_type": "elf"}
    record = with_feeds(_record(rid, "campaign", "ftp", "198.51.100.95", lab.tree.now,
                                "SUSPICIOUS",
                                files=[FileEntry(at="2026-11-01T12:00:00+00:00", op="write",
                                                 name="/up/a.bin", size=40, service="ftp",
                                                 sha256=SHA)]), Matcher())
    write_record(with_bazaar(record, lambda sha: answer), lab.tree.reports)
    page.goto(f"{lab.base_url}/#/records/{rid}")
    page.wait_for_load_state("networkidle")
    files = page.locator("section.section", has=page.get_by_role("heading", name="Files (1)"))
    cell = files.locator("tbody tr").nth(0).locator("td").last
    expect(cell).to_contain_text(SHA[:12] + "…")
    expect(cell).to_contain_text("MalwareBazaar: Examplebot (v2) (first seen 2026-11-30, "
                                 "type elf)")
    expect(cell).to_contain_text("in feed: Example hash list")
    expect(cell.get_by_text("Examplebot (v2)", exact=True)).to_have_attribute(
        "title", "MalwareBazaar family Examplebot (v2), first seen 2026-11-30, type elf")
    assert_nothing_injected(page)
    assert seen.problems() == []


def test_a_yara_match_shows_its_rule_and_author_beside_the_hash(signed_in, lab):
    from agents.triage import FileEntry, with_rule_matches, write_record

    page, seen = signed_in
    rid = "campaign-ftp-198.51.100.98-yarafiles"
    hostile_title = "<img src=x onerror=\"window.__winnie_xss=1\"> dropper"

    def match(rule_id, title, author, kind="file"):
        return {"source_id": "example-yara", "rule_id": rule_id, "title": title,
                "author": author, "level": "high", "techniques": ["T1105"], "format": "yara",
                "kind": kind, "time": "2026-11-01T12:00:00+00:00", "protocol": "ftp",
                "session": "ftp-1", "src_ip": "198.51.100.98", "sha256": SHA}

    class Reader:
        def for_item(self, *args, **kw):
            return []

        def for_files(self, shas):
            return {SHA: [match("Example_Dropper", hostile_title, "Example Author")]}

    record = with_rule_matches(_record(rid, "campaign", "ftp", "198.51.100.98", lab.tree.now,
                                       "SUSPICIOUS",
                                       files=[FileEntry(at="2026-11-01T12:00:00+00:00",
                                                        op="write", name="/up/a.bin", size=40,
                                                        service="ftp", sha256=SHA)]),
                               Reader(), None)
    write_record(record, lab.tree.reports)
    page.goto(f"{lab.base_url}/#/records/{rid}")
    page.wait_for_load_state("networkidle")
    files = page.locator("section.section", has=page.get_by_role("heading", name="Files (1)"))
    cell = files.locator("tbody tr").nth(0).locator("td").last
    expect(cell).to_contain_text(SHA[:12] + "…")
    expect(cell).to_contain_text("YARA: " + hostile_title + " (by Example Author)")
    assert_nothing_injected(page)
    assert seen.problems() == []


def test_a_record_without_files_has_no_files_section(signed_in, lab):
    from agents.triage import write_record

    page, seen = signed_in
    rid = "campaign-ftp-198.51.100.96-nofiles"
    write_record(_record(rid, "campaign", "ftp", "198.51.100.96", lab.tree.now, "SUSPICIOUS"),
                 lab.tree.reports)
    page.goto(f"{lab.base_url}/#/records/{rid}")
    page.wait_for_load_state("networkidle")
    expect(page.get_by_role("heading", name="Narrative")).to_be_visible()
    expect(page.get_by_role("heading", name=re.compile(r"^Files \("))).to_have_count(0)
    assert seen.problems() == []
