"""The operator console on loopback with the synthetic fixture tree, for browser tests and DAST.

``start(root)`` builds the tree from ``ui_fixture.build_tree`` under ``root`` and serves the
console on 127.0.0.1 with actions on, in a background thread. The TEST-NET-2 range the
fixture uses counts as public while it runs, so approvals can be decided, and
``ui_fixture.FakeGeo`` places the fixture's documentation addresses for the map. Threat feeds
are on with a synthetic catalog, and a feed test is answered from memory
(``LabFeedTransport``), so the lab never sends a request off the machine. Run it as a
process for a scanner::

    WINNIE_UI_TOKEN=<24+ characters> python tests/console_lab.py <dir> --port 8480

It prints one JSON line with the port and the tree's ids once it is serving, then serves
until interrupted. The token comes only from ``WINNIE_UI_TOKEN`` or is generated, and is
never printed.
"""

from __future__ import annotations

import argparse
import configparser
import datetime
import io
import json
import os
import secrets
import sys
import threading
import zipfile
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTS = Path(__file__).resolve().parent
for entry in (ROOT, TESTS):
    if str(entry) not in sys.path:
        sys.path.insert(0, str(entry))

from ui_fixture import LAB_NETS, FakeGeo, Tree, build_tree  # noqa: E402

from agents import engage, knownsources  # noqa: E402
from agents.addresses import public_for_tests  # noqa: E402
from agents.behaviours import load_rules  # noqa: E402
from agents.feeds import FeedsSettings  # noqa: E402
from agents.indicators import load_indicators  # noqa: E402
from agents.ui import settingsscreen  # noqa: E402
from agents.ui.api import Api  # noqa: E402
from agents.ui.server import UiServer, UiSettings, build_server  # noqa: E402

OPERATOR = "lab operator"
FIXTURE_NET = "198.51.100.0/24"

# Threat feeds in the lab: a synthetic catalog, and a transport and resolver that answer
# every feed test from memory, so nothing leaves the machine.
LAB_FEED_SERVER = "198.51.100.34"
LAB_FEED_BODY = (b"# lab list\n198.51.100.70\n198.51.100.71\n198.51.100.96/28\n"
                 b"not-an-address\n")
LAB_CATALOG = """\
[[feed]]
id = "lab-drop"
name = "Lab drop list"
url = "https://feeds.example.com/drop.txt"
format = "lines"
kind = "address"
interval_minutes = 60
needs_key = false
terms_url = "https://feeds.example.com/terms"
attribution = "Example Lab Feeds, synthetic data"
expires_hours = 24

[[feed]]
id = "lab-keyed"
name = "Lab keyed list"
url = "https://feeds.example.com/keyed.txt"
format = "lines"
kind = "address"
interval_minutes = 120
needs_key = true
key_header = "X-Lab-Key"
terms_url = "https://feeds.example.com/terms"
expires_hours = 24

[[feed]]
id = "lab-sigma"
name = "Lab Sigma rules"
url = "https://feeds.example.com/lab-sigma.zip"
format = "archive"
kind = "sigma"
interval_minutes = 1440
needs_key = false
terms_url = "https://feeds.example.com/terms"
attribution = "Example Lab Rules, synthetic data"
expires_hours = 72
"""

# A synthetic Sigma rule archive: two rules kept, one README left out.
LAB_SIGMA_RULE = """\
title: Lab rule, synthetic
id: 00000000-0000-4000-8000-0000000000d1
status: test
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|contains: lab-synthetic-marker
  condition: selection
level: low
"""


def lab_sigma_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("rules/linux/lab_one.yml", LAB_SIGMA_RULE)
        zf.writestr("rules/linux/lab_two.yml", LAB_SIGMA_RULE.replace("low", "medium"))
        zf.writestr("README.md", "Synthetic lab rules.\n")
    return buf.getvalue()


class LabFeedTransport:
    """Answers every feed fetch with ``LAB_FEED_BODY`` (a rule archive's URL with
    ``lab_sigma_zip``) and counts the calls."""

    def __init__(self, body: bytes = LAB_FEED_BODY) -> None:
        self.body = body
        self.calls = 0

    def fetch(self, method, url, headers, body, timeout, address, max_bytes=64 * 1024):
        self.calls += 1
        if str(url).endswith(".zip"):
            return 200, {}, lab_sigma_zip()
        return 200, {}, self.body


def lab_resolver(host, port, proto=0):
    return [(2, 1, proto, "", (LAB_FEED_SERVER, port))]   # AF_INET, SOCK_STREAM


def lab_feed_settings(tree: Tree, enabled: bool = True) -> FeedsSettings:
    catalog = tree.detections / "feeds" / "catalog.toml"
    catalog.parent.mkdir(parents=True, exist_ok=True)
    catalog.write_text(LAB_CATALOG, encoding="utf-8")
    return FeedsSettings(catalog=catalog, store=tree.state / "feeds.sqlite",
                         operator_file=tree.state / "feeds.toml", enabled=enabled)


# The lab's config.ini for the Settings screen: synthetic values, one of each kind of key.
LAB_SECRET = "lab-secret-value-never-shown"
LAB_CONFIG = f"""\
[DEFAULT]
note = lab default

[honeypot]
sensor_name = lab-sensor
log_file = /data/lab.log

[ui]
port = 8480
actions = true

[user_accounts]
root = {LAB_SECRET}

[feeds]
enabled = true
catalog = /app/detections/feeds/catalog.toml

[connector.webhook]
enabled = false
url = https://hooks.example.com/{LAB_SECRET}

[known_sources]
scanner = 192.0.2.10, 198.51.100.0/28
"""


def lab_configuration(text: str = LAB_CONFIG) -> dict:
    """The Settings screen's Configuration part for ``text``, as the console builds it."""
    cp = configparser.ConfigParser()
    cp.read_string(text)
    state, problem = settingsscreen.file_state(cp, None)
    return settingsscreen.configuration(settingsscreen.from_running(cp), state, problem)


def lab_known(text: str = LAB_CONFIG):
    """``[known_sources]`` of ``text``, as the console reads it, so the Known sources part
    and the Configuration part describe the same entries."""
    cp = configparser.ConfigParser()
    cp.read_string(text)
    return knownsources.from_config(cp)


def lab_shipped_rules() -> tuple:
    """The rules that ship in the package, for the Rules screen (the tree has none)."""
    return load_indicators(), load_rules(), {"indicators": True, "behaviours": True}


@dataclass
class Lab:
    server: UiServer
    tree: Tree
    token: str
    _stack: ExitStack
    feeds: FeedsSettings | None = None
    feed_transport: LabFeedTransport | None = None

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    @property
    def sign_in_url(self) -> str:
        return f"{self.base_url}/?token={self.token}"

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._stack.close()


def start(root: Path | str, port: int = 0, token: str = "",
          now: datetime.datetime | None = None, actions: bool = True,
          feeds_enabled: bool = True, known_sources=None, switch_config=None) -> Lab:
    """Build the fixture tree under ``root``, dated around ``now`` (the wall clock by
    default), and serve the console on 127.0.0.1:``port``. ``known_sources`` is an
    ``agents.knownsources.KnownSources`` (none by default); ``switch_config`` reads
    config.ini for the feature switches (an empty configuration by default)."""
    stack = ExitStack()
    stack.enter_context(public_for_tests(FIXTURE_NET))
    try:
        tree = build_tree(root, now)
        token = token or secrets.token_urlsafe(32)
        feeds = lab_feed_settings(tree, feeds_enabled)
        transport = LabFeedTransport()
        api = Api(tree.api_paths(), cache_seconds=0, operator=OPERATOR, geo=FakeGeo(nets=LAB_NETS),
                  sensor="fixture", map_home=(40.7, -74.0), map_label="Lab sensor",
                  feed_settings=feeds, feed_transport=transport, feed_resolver=lab_resolver,
                  rules_on=True, shipped_rules=lab_shipped_rules,
                  # [indicators] and [behaviours] on, as a console started from
                  # config.ini has them.
                  indicators=load_indicators(), behaviours=load_rules(),
                  # [engage] on, its default.
                  engage=engage.load(),
                  actions=actions, configuration=lab_configuration(),
                  **({"known_sources": known_sources} if known_sources is not None else {}),
                  **({"switch_config": switch_config} if switch_config is not None else {}))
        server = build_server(UiSettings(bind="127.0.0.1", port=port, token=token,
                                         actions=actions, operator=OPERATOR), api)
    except BaseException:
        stack.close()
        raise
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05},
                     daemon=True).start()
    return Lab(server=server, tree=tree, token=token, _stack=stack, feeds=feeds,
               feed_transport=transport)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("root", help="empty directory for the synthetic data tree")
    parser.add_argument("--port", type=int, default=8480)
    args = parser.parse_args(argv)
    lab = start(args.root, args.port, os.environ.get("WINNIE_UI_TOKEN", ""))
    print(json.dumps({"url": lab.base_url, "ids": lab.tree.ids}), flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        lab.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
