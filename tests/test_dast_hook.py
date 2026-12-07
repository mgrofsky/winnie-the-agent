"""The DAST hook's seeded requests (``tests/dast/zap_hook.py``) against the lab the scan
uses (``tests/console_lab.py``), with a stand-in for ZAP's API that sends each request over
HTTP the way ZAP does, its replacer headers added. Every seeded request is answered 200, so
each active rule starts from a true answer."""

from __future__ import annotations

import http.client
import importlib.util
import json
import urllib.parse
from pathlib import Path

import pytest
from console_lab import start

HOOK = Path(__file__).resolve().parent / "dast" / "zap_hook.py"


def _hook():
    spec = importlib.util.spec_from_file_location("zap_hook_under_test", HOOK)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Zap:
    """The parts of ZAP's API the hook calls. Each request it sends is kept with its answer,
    in order, as ZAP's history keeps it."""

    def __init__(self):
        self.headers: dict[str, str] = {}
        self.history: list[tuple[str, str, bytes, int, str]] = []
        self.replacer = self
        self.core = self

    def add_rule(self, description, enabled, matchtype, matchregex, matchstring, replacement,
                 url):
        assert matchtype == "REQ_HEADER" and enabled == "true"
        self.headers[matchstring] = replacement

    def _send(self, method: str, url: str, headers: dict, body: bytes) -> tuple[int, str, str]:
        parts = urllib.parse.urlsplit(url)
        conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=10)
        try:
            target = parts.path + ("?" + parts.query if parts.query else "")
            conn.request(method, target, body=body or None, headers={**headers, **self.headers})
            res = conn.getresponse()
            text = res.read().decode("utf-8", "replace")
            head = "HTTP/1.1 %d %s\r\n" % (res.status, res.reason)
        finally:
            conn.close()
        self.history.append((method, url, body, res.status, text))
        return res.status, head, text

    def access_url(self, url, followredirects):
        self._send("GET", url, {}, b"")

    def send_request(self, request, followredirects):
        head, _, body = request.partition("\r\n\r\n")
        lines = head.split("\r\n")
        method, url, _ = lines[0].split(" ", 2)
        headers = dict(line.split(": ", 1) for line in lines[1:])
        headers.pop("Content-Length", None)
        headers.pop("Host", None)
        _, header, text = self._send(method, url, headers, body.encode("utf-8"))
        return [{"responseHeader": header, "responseBody": text}]

    def posts(self, path_part: str) -> list[tuple[str, dict, int, str]]:
        return [(urllib.parse.urlsplit(url).path, json.loads(body), status, text)
                for method, url, body, status, text in self.history
                if method == "POST" and path_part in url]


@pytest.fixture
def seeded(tmp_path, monkeypatch):
    lab = start(tmp_path / "tree")
    try:
        work = tmp_path / "wrk"
        work.mkdir()
        (work / "lab.json").write_text(json.dumps({"url": lab.base_url, "ids": lab.tree.ids}))
        hook = _hook()
        monkeypatch.setattr(hook, "WORK", str(work))
        monkeypatch.setenv("WINNIE_UI_TOKEN", lab.token)
        zap = _Zap()
        hook.zap_started(zap, lab.base_url + "/")
        yield lab, zap
    finally:
        lab.stop()


def test_every_seeded_request_is_answered_200(seeded):
    _, zap = seeded
    answers = [(method, urllib.parse.urlsplit(url).path, status)
               for method, url, _, status, _ in zap.history]
    assert answers and all(status == 200 for *_, status in answers), answers
    known = [(path.rsplit("/", 1)[1], status) for path, _, status, _ in
             zap.posts("/api/settings/known/")]
    assert known == [("save", 200), ("remove", 200), ("save", 200), ("save", 200)]
    for route in ("indicators", "behaviours"):
        saves = zap.posts(f"/api/settings/{route}/save")
        assert [status for *_, status, _ in saves] == [200, 200], route
        assert [json.loads(text)["changed"] for *_, text in saves] == [True, False], route
    saves = zap.posts("/api/settings/switches/save")
    assert [status for *_, status, _ in saves] == [200, 200]
    assert [json.loads(text)["changed"] for *_, text in saves] == [True, False]


def test_the_seeded_switch_file_is_the_one_the_console_writes(seeded):
    from agents import switches

    lab, _ = seeded
    hook = _hook()
    values = {sid: choice == "on" for sid, choice in hook.DAST_SWITCHES.items()}
    assert hook.DAST_SWITCHES_FILE == switches.render(values)
    assert switches.read(lab.tree.state).values == values


def test_the_seeded_behaviour_rule_is_in_force_in_the_lab(seeded):
    lab, _ = seeded
    view = lab.server.routes.behaviours
    assert view.configured is not None
    assert view.current.kinds()["dast-lab-paths"] == "path_set"
