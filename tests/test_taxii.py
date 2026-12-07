"""TAXII 2.1 collections as STIX rule sources (agents/taxii.py) through the feed fetcher.
A fake transport answers every request; synthetic objects, documentation addresses only."""

from __future__ import annotations

import datetime
import json
import logging
import uuid
from urllib.parse import parse_qs, urlsplit

import pytest
from test_feeds import KEY, NOW, FakeTransport, make_settings, rule_table
from test_feeds import run as fetch

from agents import feeds, rulestore, stixmatch, taxii

URL = "https://taxii.example.com/api1/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/objects/"
TAXII = "application/taxii+json;version=2.1"


def ind(n: int, port: int = 22, modified: str = "2026-01-01T00:00:00Z") -> dict:
    return {"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.UUID(int=n)}",
            "created": "2026-01-01T00:00:00Z", "modified": modified,
            "name": f"Example indicator {n}", "pattern_type": "stix",
            "pattern": f"[network-traffic:dst_port = {port}]",
            "valid_from": "2026-01-01T00:00:00Z"}


def page(objects, more=False, nxt=None, added_last="2026-11-20T11:00:00.000Z", **headers):
    doc: dict = {"objects": objects, "more": more}
    if nxt is not None:
        doc["next"] = nxt
    hdrs = {"Content-Type": TAXII, **headers}
    if added_last:
        hdrs["X-TAXII-Date-Added-Last"] = added_last
    return 200, hdrs, json.dumps(doc).encode()


def table(**over) -> dict:
    return rule_table(**{"kind": "stix", "format": "taxii", "url": URL, **over})


def settings(tmp_path, operator="[catalog.rules-src]\nenabled = true\n", **table_over):
    tmp_path.mkdir(parents=True, exist_ok=True)
    return make_settings(tmp_path, catalog=[table(**table_over)], operator=operator)


def queries(transport) -> list[dict]:
    return [{k: v[0] for k, v in parse_qs(urlsplit(c["url"]).query).items()}
            for c in transport.calls]


def loaded(s, now=NOW) -> stixmatch.StixRules:
    stixmatch._CACHE.clear()
    return stixmatch.load(s, now=now)


@pytest.fixture(autouse=True)
def _clean_cache():
    from agents.addresses import public_for_tests

    stixmatch._CACHE.clear()
    with public_for_tests("198.51.100.0/24", "203.0.113.0/24"):
        yield
    stixmatch._CACHE.clear()


# ---- the catalog --------------------------------------------------------------------------

@pytest.mark.parametrize("over, why", [
    ({"kind": "sigma"}, "format taxii is for kind stix"),
    ({"url": "https://taxii.example.com/api1/collections/x/"}, "must end in /collections"),
    ({"url": URL + "?limit=5", "allow_query": True}, "must not have a query string"),
    ({"redirect_hosts": ["assets.example.net"]}, "redirect_hosts is not used"),
])
def test_a_taxii_source_is_checked_when_the_catalog_loads(tmp_path, over, why):
    with pytest.raises(feeds.CatalogError, match=why):
        feeds.load_catalog(make_settings(tmp_path, catalog=[table(**over)]).catalog)


# ---- reading pages ----------------------------------------------------------------------------

def test_pages_are_followed_while_more_is_true_and_stored_as_one_source(tmp_path):
    s = settings(tmp_path)
    t = FakeTransport(page([ind(1), ind(2)], more=True, nxt="token-1"),
                      page([ind(3)], more=True, nxt="token 2&x=y"),
                      page([ind(4, port=23)], added_last="2026-11-20T11:30:00.000Z"))
    out = fetch(s, t)
    r = out["feeds"]["rules-src"]
    assert (r["status"], r["pages"], r["objects"], r["full"]) == ("fetched", 3, 4, True), out
    q = queries(t)
    assert [x.get("next") for x in q] == [None, "token-1", "token 2&x=y"]
    assert all(x["limit"] == str(taxii.PAGE_LIMIT) and "added_after" not in x for x in q)
    assert all(c["headers"]["Accept"] == TAXII for c in t.calls)
    assert all(urlsplit(c["url"]).path == urlsplit(URL).path for c in t.calls)
    assert "rules-src: fetched (1 files, 0 left out, 3 pages, 4 objects, full read)" in \
        feeds._fetch_text(out)
    rules = loaded(s)
    assert rules.indicator_count == 4
    info = rulestore.source_info(s.rules_root, "rules-src", NOW)
    assert (info.kind, info.format) == ("stix", "taxii")


def test_a_fetch_given_no_transport_uses_the_default_one(tmp_path, monkeypatch):
    t = FakeTransport(page([ind(1)]))
    monkeypatch.setattr(feeds, "UrlTransport", lambda: t)
    out = fetch(settings(tmp_path), None)
    assert out["feeds"]["rules-src"]["status"] == "fetched", out
    assert len(t.calls) == 1


def test_the_next_fetch_asks_only_for_what_was_added_and_merges_it(tmp_path):
    s = settings(tmp_path)
    fetch(s, FakeTransport(page([ind(1), ind(2)], added_last="2026-11-20T11:00:00.000Z")))
    later = NOW + datetime.timedelta(hours=25)
    t = FakeTransport(page([ind(2, port=23, modified="2026-11-20T11:10:00Z"), ind(3)],
                           added_last="2026-11-21T12:00:00.000Z"))
    out = fetch(s, t, now=later)
    r = out["feeds"]["rules-src"]
    assert (r["status"], r["full"], r["objects"]) == ("fetched", False, 3), out
    assert queries(t)[0]["added_after"] == "2026-11-20T11:00:00.000Z"
    rules = loaded(s, later)
    assert rules.indicator_count == 3
    # The newer version of indicator 2 replaced the older one.
    from agent_fakes import trap_event

    from agents import normevent
    from agents.addresses import public_for_tests

    with public_for_tests("198.51.100.0/24"):
        ev = normevent.normalize(trap_event("telnet", "auth_attempt", "198.51.100.9", "t",
                                            dst_port=23, username="a", password="b"))
    assert sorted(m.rule_id for m in rules.match(ev)[0]) == [
        f"indicator--{uuid.UUID(int=2)}"]
    # A third fetch starts from the newest watermark.
    t3 = FakeTransport(page([], added_last=None))
    fetch(s, t3, now=later + datetime.timedelta(hours=25))
    assert queries(t3)[0]["added_after"] == "2026-11-21T12:00:00.000Z"


def test_a_stale_copy_or_an_old_full_fetch_reads_everything_again(tmp_path):
    s = settings(tmp_path)
    fetch(s, FakeTransport(page([ind(1), ind(2)])))
    # expires_hours (72) after the full fetch, the collection is read in full: indicator 2,
    # gone from the server, leaves the copy.
    much_later = NOW + datetime.timedelta(hours=73)
    t = FakeTransport(page([ind(1)]))
    out = fetch(s, t, now=much_later)
    assert out["feeds"]["rules-src"]["full"] is True
    assert "added_after" not in queries(t)[0]
    assert loaded(s, much_later).indicator_count == 1


def test_a_fresh_copy_is_read_in_full_again_expires_hours_after_the_last_full_read(tmp_path):
    s = settings(tmp_path)
    fetch(s, FakeTransport(page([ind(1), ind(2)])))
    fulls = []
    for hours in (25, 50, 75):
        t = FakeTransport(page([ind(1)]))
        out = fetch(s, t, now=NOW + datetime.timedelta(hours=hours))
        fulls.append((out["feeds"]["rules-src"]["full"], "added_after" in queries(t)[0]))
    # The copy is never stale (each fetch renews it); at 75 hours the last full read is 75
    # hours old, past expires_hours (72).
    assert fulls == [(False, True), (False, True), (True, False)]
    assert loaded(s, NOW + datetime.timedelta(hours=75)).indicator_count == 1


@pytest.mark.parametrize("answer, why", [
    ((200, {"Content-Type": TAXII}, b'{"objects": [], "more": tru'), "not valid JSON"),
    ((200, {"Content-Type": TAXII}, b'[1, 2]'), "not a TAXII envelope"),
    ((200, {"Content-Type": TAXII}, b'{"objects": {}, "more": false}'), "not a TAXII envelope"),
    ((200, {"Content-Type": TAXII}, b'{"objects": [], "more": "yes"}'), "not a TAXII envelope"),
    ((200, {"Content-Type": TAXII}, b'{"objects": [], "more": true}'), "no usable next"),
    ((200, {"Content-Type": TAXII},
      json.dumps({"objects": [], "more": True, "next": "a\nb"}).encode()), "no usable next"),
    ((200, {"Content-Type": "text/html"}, b"<html>"), "not application/taxii\\+json"),
    ((200, {"Content-Type": TAXII}, b"[" * 100 + b"]" * 100), "not a TAXII envelope"),
    ((302, {"Location": "https://elsewhere.example.net/"}, b""), "redirect refused"),
    ((401, {}, b""), "HTTP 401"),
    (ConnectionResetError("reset by 198.51.100.1"), "the request failed"),
])
def test_a_cut_or_broken_page_keeps_the_last_good_copy(tmp_path, answer, why):
    s = settings(tmp_path)
    fetch(s, FakeTransport(page([ind(1)])))
    before = rulestore.source_info(s.rules_root, "rules-src", NOW).digest
    later = NOW + datetime.timedelta(hours=1)
    out = fetch(s, FakeTransport(page([ind(2)], more=True, nxt="n1"), answer), now=later,
                force=True)
    r = out["feeds"]["rules-src"]
    assert r["status"] == "error", out
    assert __import__("re").search(why, r["error"]), r["error"]
    assert rulestore.source_info(s.rules_root, "rules-src", later).digest == before
    assert loaded(s, later).indicator_count == 1


def test_pages_objects_and_bytes_are_bounded(tmp_path):
    from dataclasses import replace

    s = replace(settings(tmp_path), taxii_max_pages=3)
    endless = FakeTransport(page([ind(1)], more=True, nxt="again"))
    r = fetch(s, endless)["feeds"]["rules-src"]
    assert r["status"] == "error" and "more than 3 pages" in r["error"]
    assert len(endless.calls) == 3
    s = replace(settings(tmp_path / "b"), taxii_max_objects=2)
    r = fetch(s, FakeTransport(page([ind(1), ind(2), ind(3)])))["feeds"]["rules-src"]
    assert r["status"] == "error" and "more than 2 objects" in r["error"]
    s = settings(tmp_path / "c", max_bytes=2048)
    big = [ind(i) for i in range(1, 9)]                 # about 330 bytes each
    t = FakeTransport(page(big[:5], more=True, nxt="n"), page(big[5:]))
    r = fetch(s, t)["feeds"]["rules-src"]
    assert r["status"] == "error" and "larger than 2048 bytes" in r["error"]
    # Each request may take only what the earlier pages left of the cap.
    assert t.calls[1]["max_bytes"] < t.calls[0]["max_bytes"]


def _gzipped(objects, **kw):
    import gzip

    status, hdrs, body = page(objects, **kw)
    return status, {**hdrs, "Content-Encoding": "gzip"}, gzip.compress(body)


def test_the_decompressed_size_is_bounded_over_the_whole_fetch(tmp_path):
    s = settings(tmp_path, max_bytes=4096)
    fetch(s, FakeTransport(page([ind(1)])))
    before = rulestore.source_info(s.rules_root, "rules-src", NOW).digest
    padded = [dict(ind(i), description="x" * 2500) for i in (2, 3)]
    # Each page is small sent and under the cap once decompressed; together they are over.
    t = FakeTransport(_gzipped(padded[:1], more=True, nxt="n"), _gzipped(padded[1:]))
    later = NOW + datetime.timedelta(hours=1)
    r = fetch(s, t, now=later, force=True)["feeds"]["rules-src"]
    assert r["status"] == "error" and "once decompressed" in r["error"], r
    assert rulestore.source_info(s.rules_root, "rules-src", later).digest == before


def test_one_object_is_bounded(tmp_path):
    s = settings(tmp_path)
    fetch(s, FakeTransport(page([ind(1)])))
    before = rulestore.source_info(s.rules_root, "rules-src", NOW).digest
    huge = dict(ind(2), description="x" * (taxii.MAX_OBJECT_BYTES + 1))
    later = NOW + datetime.timedelta(hours=1)
    r = fetch(s, FakeTransport(page([huge])), now=later, force=True)["feeds"]["rules-src"]
    assert r["status"] == "error" and "an object of the collection is larger" in r["error"], r
    assert rulestore.source_info(s.rules_root, "rules-src", later).digest == before


def test_objects_without_a_type_or_id_are_dropped(tmp_path):
    s = settings(tmp_path)
    t = FakeTransport(page([ind(1), {"type": "indicator"}, {"id": "x"}, None, 5,
                            {"type": "indicator", "id": "indicator--not-a-uuid"}]))
    r = fetch(s, t)["feeds"]["rules-src"]
    assert (r["status"], r["objects"]) == ("fetched", 1)


def test_the_key_is_sent_on_every_page_and_never_logged(tmp_path, monkeypatch, caplog,
                                                       capfd):
    caplog.set_level(logging.DEBUG)
    monkeypatch.setenv("WINNIE_FEED_TAXII_KEY", KEY)
    s = settings(tmp_path, operator='[catalog.rules-src]\nenabled = true\n'
                                    'secret_env = "WINNIE_FEED_TAXII_KEY"\n',
                 needs_key=True, key_header="Authorization", key_prefix="Bearer ")
    t = FakeTransport(page([ind(1)], more=True, nxt="n1"), page([ind(2)]))
    out = fetch(s, t)
    assert out["feeds"]["rules-src"]["status"] == "fetched", out
    assert [c["headers"]["Authorization"] for c in t.calls] == [f"Bearer {KEY}"] * 2
    # A failing page: the key reaches no message either.
    bad = FakeTransport(page([ind(1)], more=True, nxt="n1"),
                        RuntimeError(f"failed with Authorization: Bearer {KEY}"))
    out2 = fetch(s, bad, now=NOW + datetime.timedelta(hours=1), force=True)
    assert out2["feeds"]["rules-src"]["status"] == "error"
    status = feeds.status(s, NOW + datetime.timedelta(hours=1))
    text = json.dumps([out, out2, status], default=str)
    assert KEY not in text and "n1" not in text
    assert KEY not in caplog.text
    o, e = capfd.readouterr()
    assert KEY not in o + e
    for p in tmp_path.rglob("*"):
        if p.is_file():
            assert KEY.encode() not in p.read_bytes(), p


def test_the_source_test_reads_the_collection_and_stores_nothing(tmp_path):
    s = settings(tmp_path)
    (active,) = [f for f in feeds.load_feeds(s)[0] if f.feed.id == "rules-src"]
    got = feeds.try_active(s, active, transport=FakeTransport(page([ind(1), ind(2)])),
                           resolver=__import__("test_feeds").PUBLIC)
    assert got["status"] == "ok" and got["files"] == 1 and got["kind"] == "stix", got
    assert rulestore.source_info(s.rules_root, "rules-src", NOW) is None


def test_bundle_parts_split_large_collections_and_carry_the_watermark_once():
    objects = [ind(i) for i in range(1, 41)]
    parts = taxii.bundle_parts(objects, {"added_last": "x"}, part_bytes=2000)
    assert len(parts) > 1
    docs = [json.loads(p) for p in parts]
    assert [taxii.STATE_KEY in d for d in docs] == [True] + [False] * (len(docs) - 1)
    assert sum(len(d["objects"]) for d in docs) == 40
    src = stixmatch.compile_source("t", [(f"{i}.json", p) for i, p in enumerate(parts)],
                                   stixmatch.Limits(), NOW)
    assert src.loaded == 40 and dict(src.left_out) == {}
