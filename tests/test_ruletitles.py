"""``show_titles``: parsing, the policy, and its fail-closed cases."""

from __future__ import annotations

import pytest
from console_lab import lab_feed_settings
from test_connectors import make_config
from ui_fixture import build_tree

from agents import feeds, ruletitles, suricata
from agents.sigmamatch import RuleMatch
from agents.triage import RuleMatchInfo
from agents.ui.api import Api


@pytest.fixture
def tree(tmp_path):
    return build_tree(tmp_path / "tree")


def _match(source="lab-sigma", rule="r_1", title="A title", author="Someone"):
    return RuleMatch(source_id=source, rule_id=rule, title=title, author=author, level="high",
                     techniques=(), format="yara", kind="event", time="2026-11-01T12:00:00Z",
                     protocol="redis", session="s1", src_ip="203.0.113.7")


# ---- parsing -----------------------------------------------------------------------------

def test_the_docs_say_titles_turned_back_on_apply_from_then_on():
    from pathlib import Path

    repo = Path(__file__).resolve().parents[1]
    ops = " ".join((repo / "docs" / "operations.md").read_text(encoding="utf-8").split())
    template = " ".join((repo / "SSH" / "config.ini.TEMPLATE").read_text(encoding="utf-8")
                        .replace("#", " ").split())
    assert "turning titles back on shows them for matches stored from then on" in ops
    assert "Matches stored before the switch follow it" not in ops
    assert "stored alerts follow" not in template
    assert "turning it back on shows signatures for alerts stored from then on" in template


def test_the_hidden_titles_list_round_trips_sorted():
    op = feeds.parse_operator('[titles]\nhidden = ["b-rules", "a-rules"]\n')
    assert op.hidden_titles == ("a-rules", "b-rules")
    assert feeds.parse_operator(feeds.operator_text(op)) == op
    assert "[titles]" not in feeds.operator_text(feeds.OperatorFeeds())


@pytest.mark.parametrize("text", [
    '[titles]\nhidden = "a-rules"\n',
    '[titles]\nhidden = ["Bad Id"]\n',
    '[titles]\nhidden = [3]\n',
    '[titles]\nhidden = ["a-rules", "a-rules"]\n',
    '[titles]\nshown = []\n',
    'titles = 3\n',
])
def test_a_bad_hidden_titles_list_is_refused(text):
    with pytest.raises(feeds.OperatorError):
        feeds.parse_operator(text)


def test_the_hidden_titles_list_is_bounded():
    ids = ", ".join(f'"s-{i}"' for i in range(feeds.MAX_HIDDEN_TITLES + 1))
    with pytest.raises(feeds.OperatorError, match="more than"):
        feeds.parse_operator(f"[titles]\nhidden = [{ids}]\n")
    before = feeds.OperatorFeeds(hidden_titles=tuple(
        sorted(f"s-{i}" for i in range(feeds.MAX_HIDDEN_TITLES))))
    gone = feeds.custom_feed({"id": "one-more", "name": "x", "url": "https://r.example.com/r.zip",
                              "format": "archive", "kind": "sigma", "interval_minutes": 1440,
                              "expires_hours": 72, "needs_key": False, "show_titles": False})
    with pytest.raises(feeds.OperatorError, match="more than"):
        feeds.remember_hidden((), feeds.OperatorFeeds(custom=(gone,),
                                                      hidden_titles=before.hidden_titles),
                              before)


def test_a_catalog_choice_takes_show_titles_and_round_trips():
    op = feeds.parse_operator("[catalog.lab-sigma]\nenabled = true\nshow_titles = false\n")
    assert op.catalog["lab-sigma"].show_titles is False
    assert feeds.parse_operator(feeds.operator_text(op)) == op
    assert feeds.parse_operator("[catalog.lab-sigma]\nenabled = true\n"
                                ).catalog["lab-sigma"].show_titles is None


@pytest.mark.parametrize("value", ['"no"', "0", "[]"])
def test_show_titles_must_be_true_or_false(value):
    with pytest.raises(feeds.OperatorError, match="show_titles must be true or false"):
        feeds.parse_operator(f"[catalog.lab-sigma]\nshow_titles = {value}\n")


def test_a_custom_rule_source_takes_show_titles_and_a_list_feed_refuses_it():
    rule = {"id": "mine", "name": "Mine", "url": "https://rules.example.com/r.zip",
            "format": "archive", "kind": "sigma", "interval_minutes": 60, "expires_hours": 24,
            "needs_key": False}
    assert feeds.custom_feed({**rule, "show_titles": False}).feed.show_titles is False
    assert feeds.custom_feed(rule).feed.show_titles is True
    listed = {**rule, "format": "lines", "kind": "address"}
    with pytest.raises(feeds.OperatorError, match="show_titles is for rule sources"):
        feeds.custom_feed({**listed, "show_titles": True})


def test_a_catalog_choice_on_a_list_feed_is_refused(tree):
    s = lab_feed_settings(tree, True)
    s.operator_file.parent.mkdir(parents=True, exist_ok=True)
    s.operator_file.write_text("[catalog.lab-drop]\nshow_titles = false\n")
    with pytest.raises(feeds.OperatorError, match="show_titles is for rule sources"):
        feeds.resolve(feeds.load_catalog(s.catalog), feeds.load_operator(s.operator_file))
    # Which titles to hide is then unknown: every title is hidden.
    assert feeds.titles_hidden(s) is None
    assert ruletitles.policy(s) == ruletitles.TitlePolicy(every=True)


@pytest.mark.parametrize("value,expected", [("", True), ("true", True), ("off", False),
                                            ("no", False)])
def test_suricata_show_titles(value, expected):
    cp = make_config({"suricata": {"show_titles": value}} if value else {})
    assert suricata.SuricataSettings.from_config(cp).show_titles is expected


def test_a_bad_suricata_show_titles_is_refused_and_hides_every_title(tree):
    cp = make_config({"suricata": {"show_titles": "maybe"}})
    with pytest.raises(suricata.ConfigError, match="show_titles must be true or false"):
        suricata.SuricataSettings.from_config(cp)
    assert ruletitles.from_config(cp, tree.state, tree.detections).every is True


# ---- the policy --------------------------------------------------------------------------

def test_the_policy_hides_only_sources_set_off(tree):
    s = lab_feed_settings(tree, True)
    assert ruletitles.policy(s) == ruletitles.SHOWN
    assert ruletitles.policy(None, False).hidden == {"suricata"}
    s.operator_file.parent.mkdir(parents=True, exist_ok=True)
    s.operator_file.write_text("[catalog.lab-sigma]\nshow_titles = false\n")
    p = ruletitles.policy(s)
    assert p.hides("lab-sigma") and not p.hides("suricata") and not p.hides("other")
    # A source turned off still hides its titles: stored matches outlive the switch.
    assert feeds.titles_hidden(s) == {"lab-sigma"}


def test_hiding_a_match_shows_the_rule_id_and_no_author():
    p = ruletitles.TitlePolicy(frozenset({"lab-sigma"}))
    hidden = ruletitles.hide_match(_match(), p)
    assert (hidden.title, hidden.author, hidden.rule_id) == ("r_1", "", "r_1")
    other = _match(source="other")
    assert ruletitles.hide_match(other, p) is other
    # An incomplete match has no source and keeps its fixed title.
    assert ruletitles.TitlePolicy(every=True).hides("") is False


def test_hiding_dicts_infos_and_approvals():
    p = ruletitles.TitlePolicy(every=True)
    d = {"source_id": "x", "rule_id": "r", "title": "T", "author": "A"}
    assert ruletitles.hide_dict(d, p) == {"source_id": "x", "rule_id": "r", "title": "r",
                                          "author": ""}
    assert ruletitles.hide_dict({"source_id": "x", "title": "T"}, p)["title"] == "T"
    info = RuleMatchInfo.model_construct(source_id="x", rule_id="r_1", title="T", author="A")
    assert (ruletitles.hide_infos([info], p)[0].title,
            ruletitles.hide_infos([info], p)[0].author) == ("r_1", "")
    a = {"id": "q1", "evidence": {"rule_matches": [d]}}
    shown = ruletitles.hide_approval(a, p)
    assert shown["evidence"]["rule_matches"][0]["title"] == "r" and a["evidence"][
        "rule_matches"][0]["title"] == "T"
    assert ruletitles.hide_approval(a, ruletitles.SHOWN) is a
    assert ruletitles.hide_approval({"id": "q2"}, p) == {"id": "q2"}


# ---- the console -------------------------------------------------------------------------

def test_the_console_hides_every_title_when_feeds_or_suricata_do_not_read(tree):
    s = lab_feed_settings(tree, True)
    assert Api(tree.api_paths(), feed_settings=s)._titles() == ruletitles.SHOWN
    assert Api(tree.api_paths(), feed_settings=None,
               feed_settings_error="bad")._titles().every is True
    assert Api(tree.api_paths(), feed_settings=s,
               suricata_show_titles=None)._titles().every is True
    assert Api(tree.api_paths(), feed_settings=s,
               suricata_show_titles=False)._titles().hidden == {"suricata"}
