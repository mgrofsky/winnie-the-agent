"""STIX indicators from rule sources (agents.stixmatch) and the match stage around them."""

from __future__ import annotations

import datetime
import json
import logging
import sqlite3
import uuid

import pytest
from agent_fakes import T0, trap_event, write_log

from agents import normevent, rulematch, sigmamatch, stixmatch
from agents.addresses import public_for_tests
from agents.rulematch import MatchReader, RulesSettings, store_path
from agents.stixmatch import Limits, StixRules, StixState

UTC = datetime.timezone.utc
LATER = T0 + datetime.timedelta(days=1)
SRC = "198.51.100.23"
OTHER = "203.0.113.40"
V6 = "2001:db8:1:2::7"
SHA = "a" * 64


@pytest.fixture(autouse=True)
def _public():
    with public_for_tests("198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"):
        yield


def iid(n: int = 0) -> str:
    return f"indicator--{uuid.UUID(int=n + 1)}"


def indicator(pattern: str, n: int = 0, **extra) -> dict:
    out = {"type": "indicator", "spec_version": "2.1", "id": iid(n),
           "created": "2026-01-01T00:00:00Z", "modified": "2026-01-01T00:00:00Z",
           "name": f"Example indicator {n}", "pattern_type": "stix", "pattern": pattern,
           "valid_from": "2026-01-01T00:00:00Z"}
    out.update(extra)
    return out


def bundle(*objects) -> bytes:
    return json.dumps({"type": "bundle", "id": f"bundle--{uuid.UUID(int=99)}",
                       "objects": list(objects)}).encode()


def compiled(*objects, limits: Limits | None = None, source_id: str = "test-stix",
             now: datetime.datetime = LATER) -> stixmatch.CompiledSource:
    return stixmatch.compile_source(source_id, [("a.json", bundle(*objects))],
                                    limits or Limits(), now)


def stixset(*objects, limits: Limits | None = None, source_id: str = "test-stix") -> StixRules:
    limits = limits or Limits()
    return StixRules([compiled(*objects, limits=limits, source_id=source_id)], limits)


def event(rec: dict) -> dict:
    return normevent.normalize(rec)


def ids(found) -> list[str]:
    return sorted(m.rule_id for m in found)


def ssh_command(cmd: str, ip: str = SRC, minutes: float = 0.1, task: str = "t1") -> dict:
    import base64
    return {"timestamp": (T0 + datetime.timedelta(minutes=minutes)).isoformat(),
            "level": "INFO", "task_name": task, "src_ip": ip, "src_port": 50000,
            "dst_ip": "10.0.0.5", "dst_port": 22, "sensor_name": "t", "sensor_protocol": "ssh",
            "message": "User input", "details": base64.b64encode(cmd.encode()).decode()}


def http(path: str = "/wp-login.php", ip: str = SRC, minutes: float = 0.1, task: str = "h1",
         **data) -> dict:
    fields = {"method": "GET", "path": path, "host": "www.example.com", **data}
    return trap_event("http", "command", ip, task, minutes=minutes, dst_port=80,
                      client="curl/8.0", data=fields)


def login(user: str = "admin", password: str = "hunter2", ip: str = SRC,
          minutes: float = 0.1) -> dict:
    return trap_event("telnet", "auth_attempt", ip, "t9", minutes=minutes, dst_port=23,
                      username=user, password=password, success=False)


def upload(name: str = "x.bin", sha: str = SHA, size: int = 40, ip: str = SRC) -> dict:
    return trap_event("ftp", "command", ip, "ftp-1", minutes=0.2, dst_port=21,
                      data={"cmd": "STOR", "path": "/up/" + name, "filename": name,
                            "size": size, "stored": True, "sha256": sha})


# ---- one observation: object types and operators -------------------------------------------

CASES = [
    # (pattern, event, should match)
    ("[ipv4-addr:value = '198.51.100.23']", ssh_command("ls"), True),
    ("[ipv4-addr:value = '198.51.100.24']", ssh_command("ls"), False),
    ("[ipv4-addr:value ISSUBSET '198.51.100.0/24']", ssh_command("ls"), True),
    ("[ipv4-addr:value ISSUBSET '203.0.113.0/24']", ssh_command("ls"), False),
    ("[ipv4-addr:value NOT ISSUBSET '203.0.113.0/24']", ssh_command("ls"), True),
    ("[ipv6-addr:value ISSUBSET '2001:db8:1::/48']", ssh_command("ls", ip=V6), True),
    ("[ipv6-addr:value ISSUBSET '2001:db8:1::/48']", ssh_command("ls"), False),
    ("[network-traffic:src_ref.value = '198.51.100.23']", ssh_command("ls"), True),
    ("[network-traffic:dst_port = 22]", ssh_command("ls"), True),
    ("[network-traffic:dst_port != 22]", ssh_command("ls"), False),
    ("[network-traffic:dst_port > 20 AND network-traffic:dst_port <= 22]", ssh_command("ls"),
     True),
    ("[network-traffic:dst_port < 22]", ssh_command("ls"), False),
    ("[network-traffic:dst_port >= 22.0]", ssh_command("ls"), True),
    ("[network-traffic:dst_port IN (21, 22, 23)]", ssh_command("ls"), True),
    ("[network-traffic:dst_port NOT IN (21, 23)]", ssh_command("ls"), True),
    ("[network-traffic:dst_port = '22']", ssh_command("ls"), False),
    ("[network-traffic:dst_port NOT = '22']", ssh_command("ls"), False),
    ("[network-traffic:protocols[*] = 'ssh']", ssh_command("ls"), True),
    ("[network-traffic:protocols[*] = 'tcp']", http(), True),
    ("[network-traffic:protocols[0] = 'tcp']", http(), True),
    ("[network-traffic:protocols[*] = 'udp']", http(), False),
    ("[process:command_line MATCHES '^wget\\\\s+http']", ssh_command("wget http://x"), True),
    ("[process:command_line MATCHES 'http']", ssh_command("wget http://x"), True),
    ("[process:command_line MATCHES '^http']", ssh_command("wget http://x"), False),
    ("[process:command_line LIKE 'wget %']", ssh_command("wget http://x"), True),
    ("[process:command_line LIKE 'wget']", ssh_command("wget http://x"), False),
    ("[process:command_line LIKE 'w_et http://_']", ssh_command("wget http://x"), True),
    ("[process:command_line NOT LIKE '%curl%']", ssh_command("wget http://x"), True),
    ("[process:command_line = 'uname -a']", ssh_command("uname -a"), True),
    ("[process:command_line = 'it\\'s']", ssh_command("it's"), True),
    ("[process:command_line MATCHES 'x']", http(), False),
    ("[user-account:account_login = 'admin']", login(), True),
    ("[user-account:credential = 'hunter2']", login(), True),
    ("[user-account:account_login = 'root']", login(), False),
    ("[file:name = 'x.bin']", upload(), True),
    ("[file:size >= 40]", upload(), True),
    ("[file:hashes.'SHA-256' LIKE 'aaaa%']", upload(), True),
    ("[file:hashes.SHA256 = '" + "a" * 64 + "' AND file:name = 'y.bin']", upload(), False),
    ("[url:value = 'http://www.example.com/wp-login.php?x=1']",
     http("/wp-login.php", query="x=1"), True),
    ("[url:value LIKE '%/wp-login.php%']", http(), True),
    ("[domain-name:value = 'www.example.com']", http(), True),
    ("[domain-name:value = 'example.org']", http(), False),
    ("[network-traffic:extensions.'http-request-ext'.request_method = 'GET']", http(), True),
    ("[network-traffic:extensions.'http-request-ext'.request_value = '/wp-login.php']",
     http(), True),
    ("[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' "
     "LIKE 'curl/%']", http(), True),
    ("[network-traffic:extensions.'http-request-ext'.request_header.'user-agent' "
     "= 'curl/8.0']", http(), True),
    ("[network-traffic:extensions.'http-request-ext'.request_header.'Host' = "
     "'www.example.com']", http(), True),
    ("[EXISTS network-traffic:extensions.'http-request-ext'.request_header.'Referer']",
     http(), False),
    ("[NOT EXISTS network-traffic:extensions.'http-request-ext'.request_header.'Referer']",
     http(), True),
    ("[process:command_line = 'ls' OR user-account:account_login = 'admin']", login(), True),
    ("[process:command_line = 'ls' AND user-account:account_login = 'admin']", login(), False),
    ("[(process:command_line = 'ls' OR file:name = 'x.bin') AND ipv4-addr:value = "
     "'198.51.100.23']", upload(), True),
    ("[process:command_line = 'ls'] OR [file:name = 'x.bin']", upload(), True),
    ("[file:name = 'x.bin'] START t'2026-01-01T00:00:00Z' STOP t'2027-01-01T00:00:00Z'",
     upload(), True),
    ("[file:name = 'x.bin'] START t'2027-01-01T00:00:00Z' STOP t'2028-01-01T00:00:00Z'",
     upload(), False),
    ("[file:name = 'x.bin'] WITHIN 5 SECONDS", upload(), True),
]


@pytest.mark.parametrize("pattern, rec, hit", CASES)
def test_each_object_type_and_operator(pattern, rec, hit):
    rules = stixset(indicator(pattern))
    assert rules.rule_count == 1, rules.source_status()
    found, complete = rules.match(event(rec))
    assert complete
    assert bool(found) == hit, pattern
    if hit:
        (m,) = found
        assert (m.format, m.kind, m.rule_id, m.title) == \
            ("stix", "event", iid(0), "Example indicator 0")
        assert m.src_ip == normevent.normalize(rec)["src_ip"]


def test_a_value_too_long_for_one_field_is_matched_at_its_start_and_end():
    # Longer than stix_max_field_chars (2048), shorter than what normevent keeps (4096).
    long_cmd = "wget http://x " + "A" * 3000 + " ; sh tail.sh"
    rules = stixset(indicator("[process:command_line LIKE 'wget %']"),
                    indicator("[process:command_line LIKE '%sh tail.sh']", 1),
                    indicator("[process:command_line MATCHES 'A{2500}']", 2))
    found, complete = rules.match(event(ssh_command(long_cmd)))
    assert complete
    assert ids(found) == [iid(0), iid(1)]


# ---- what an indicator carries ----------------------------------------------------------------

AUTHOR = {"type": "identity", "spec_version": "2.1", "id": f"identity--{uuid.UUID(int=500)}",
          "created": "2026-01-01T00:00:00Z", "modified": "2026-01-01T00:00:00Z",
          "name": "Example Intel Team", "identity_class": "organization"}
PATTERN = {"type": "attack-pattern", "spec_version": "2.1",
           "id": f"attack-pattern--{uuid.UUID(int=600)}", "created": "2026-01-01T00:00:00Z",
           "modified": "2026-01-01T00:00:00Z", "name": "Ingress Tool Transfer",
           "external_references": [{"source_name": "mitre-attack", "external_id": "T1105"}]}


def relationship(src: str, dst: str, n: int = 0) -> dict:
    return {"type": "relationship", "spec_version": "2.1",
            "id": f"relationship--{uuid.UUID(int=700 + n)}", "created": "2026-01-01T00:00:00Z",
            "modified": "2026-01-01T00:00:00Z", "relationship_type": "indicates",
            "source_ref": src, "target_ref": dst}


def test_name_author_phases_techniques_and_level():
    ind = indicator("[process:command_line LIKE 'wget %']", name="Download with wget",
                    created_by_ref=AUTHOR["id"], confidence=85,
                    kill_chain_phases=[{"kill_chain_name": "mitre-attack",
                                        "phase_name": "command-and-control"}],
                    external_references=[{"source_name": "mitre-attack",
                                          "external_id": "T1059.004"},
                                         {"source_name": "other", "external_id": "T9999"}])
    rules = stixset(AUTHOR, PATTERN, ind, relationship(iid(0), PATTERN["id"]))
    (m,) = rules.match(event(ssh_command("wget http://x")))[0]
    assert (m.title, m.author, m.level) == ("Download with wget", "Example Intel Team", "high")
    assert m.techniques == ("T1059.004", "T1105")
    assert m.phases == ("mitre-attack:command-and-control",)
    info = m.as_dict()
    assert info["format"] == "stix" and info["phases"] == ["mitre-attack:command-and-control"]


@pytest.mark.parametrize("extra, level", [
    ({}, ""),
    ({"confidence": 0}, "informational"),
    ({"confidence": 10}, "low"),
    ({"confidence": 50}, "medium"),
    ({"confidence": 100}, "high"),
    ({"labels": ["critical"], "confidence": 10}, "critical"),
    ({"labels": ["malicious-activity"]}, ""),
])
def test_level_from_a_label_or_the_confidence(extra, level):
    rules = stixset(indicator("[network-traffic:dst_port = 22]", **extra))
    (m,) = rules.match(event(ssh_command("ls")))[0]
    assert m.level == level


def test_without_a_name_the_title_is_the_indicator_id():
    ind = indicator("[network-traffic:dst_port = 22]")
    del ind["name"]
    (m,) = stixset(ind).match(event(ssh_command("ls")))[0]
    assert m.title == iid(0)


def test_a_stix_2_0_indicator_without_a_pattern_type_is_read():
    ind = indicator("[network-traffic:dst_port = 22]")
    del ind["pattern_type"]
    ind["spec_version"] = "2.0"
    assert stixset(ind).rule_count == 1


# ---- validity, revocation, versions -----------------------------------------------------------

def test_the_validity_window_is_checked_at_the_event_time():
    at = T0 + datetime.timedelta(minutes=0.1)
    before = (at - datetime.timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    after = (at + datetime.timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    rules = stixset(indicator("[network-traffic:dst_port = 22]", 0, valid_from=after),
                    indicator("[network-traffic:dst_port = 22]", 1, valid_from=before),
                    indicator("[network-traffic:dst_port = 22]", 2, valid_from=before,
                              valid_until=before.replace("12:", "12:")),
                    indicator("[network-traffic:dst_port = 22]", 3,
                              valid_until="2026-12-01T00:00:00Z"))
    # Indicator 2 ends where it begins (valid_until is exclusive); 0 begins after the event.
    found, _ = rules.match(event(ssh_command("ls")))
    assert ids(found) == [iid(1), iid(3)]


def test_an_expired_or_revoked_indicator_is_counted_and_never_matched():
    src = compiled(
        indicator("[network-traffic:dst_port = 22]", 0, valid_until="2026-02-01T00:00:00Z"),
        indicator("[network-traffic:dst_port = 22]", 1, revoked=True),
        # A later version of indicator 2 revokes it; the earlier one is not used.
        indicator("[network-traffic:dst_port = 22]", 2),
        indicator("[network-traffic:dst_port = 22]", 2, revoked=True,
                  modified="2026-03-01T00:00:00Z"),
        # A later version of indicator 3 changes its pattern; only the later one matches.
        indicator("[network-traffic:dst_port = 22]", 3),
        indicator("[network-traffic:dst_port = 23]", 3, modified="2026-03-01T00:00:00Z"),
        indicator("[network-traffic:dst_port = 22]", 4))
    assert (src.expired, src.revoked, src.loaded) == (1, 2, 2)
    rules = StixRules([src], Limits())
    found, _ = rules.match(event(ssh_command("ls")))
    assert ids(found) == [iid(4)]


def test_an_indicator_that_expires_after_loading_is_dropped_at_the_next_load():
    until = "2026-11-10T00:00:00Z"
    rules = stixset(indicator("[network-traffic:dst_port = 22]", valid_until=until),
                    indicator("[network-traffic:dst_port = 22]", 1))
    later = stixmatch.copy_rules(rules, datetime.datetime(2026, 11, 11, tzinfo=UTC))
    assert later.rule_count == 1 and later.source_status()[0]["expired"] == 1
    assert rules.rule_count == 2


# ---- not applicable and left out --------------------------------------------------------------

@pytest.mark.parametrize("pattern", [
    "[process:pid = 4]",
    "[file:hashes.MD5 = '" + "0" * 32 + "']",
    "[email-addr:value = 'a@example.com']",
    "[network-traffic:dst_ref.value = '198.51.100.1']",
    "[network-traffic:dst_port = 22 AND windows-registry-key:key = 'x']",
    "[network-traffic:extensions.'http-request-ext'.request_header.'X-Custom' = 'y']",
])
def test_a_path_the_sensor_cannot_fill_is_not_applicable(pattern):
    src = compiled(indicator(pattern), indicator("[network-traffic:dst_port = 22]", 1))
    assert (src.not_applicable, src.loaded) == (1, 1)
    assert dict(src.left_out) == {}


def _hostile_bundle(depth: int) -> bytes:
    inner: object = 1
    for _ in range(depth):
        inner = [inner]
    return json.dumps({"type": "bundle", "id": "bundle--x", "objects": [], "x": inner}).encode()


@pytest.mark.parametrize("data, reason, limits", [
    (b"x" * 2048, stixmatch.FILE_TOO_LARGE, Limits(max_file_bytes=1024)),
    (b"\xff\xfe{}", stixmatch.NOT_UTF8, None),
    (b"{not json", stixmatch.NOT_JSON, None),
    (_hostile_bundle(100), stixmatch.JSON_TOO_DEEP, None),
    (_hostile_bundle(5000), stixmatch.JSON_TOO_DEEP, None),
    (b"[1, 2]", stixmatch.NOT_A_BUNDLE, None),
    (json.dumps({"type": "report", "object_refs": []}).encode(), stixmatch.NOT_A_BUNDLE, None),
    (json.dumps({"type": "bundle", "objects": "x"}).encode(), stixmatch.NOT_A_BUNDLE, None),
    (bundle(*[indicator("[network-traffic:dst_port = 22]", i) for i in range(5)]),
     stixmatch.TOO_MANY_OBJECTS, Limits(max_objects=4)),
])
def test_a_hostile_file_is_left_out_and_counted(data, reason, limits):
    limits = limits or Limits()
    src = stixmatch.compile_source("test-stix", [("bad.json", data),
                                                 ("good.json", bundle(indicator(
                                                     "[network-traffic:dst_port = 22]")))],
                                   limits, LATER)
    assert dict(src.left_out) == {reason: 1}
    assert src.loaded == 1


LONG_SET = "(" + ", ".join(str(i) for i in range(300)) + ")"
DEEP = "[" + "(" * 40 + "network-traffic:dst_port = 22" + ")" * 40 + "]"
VERY_DEEP = "[" + "(" * 3000 + "network-traffic:dst_port = 22" + ")" * 3000 + "]"


@pytest.mark.parametrize("pattern, reason, limits", [
    ("[network-traffic:dst_port = 22", stixmatch.PATTERN_INVALID, None),
    ("network-traffic:dst_port = 22", stixmatch.PATTERN_INVALID, None),
    ("[network-traffic:dst_port ~ 22]", stixmatch.PATTERN_INVALID, None),
    ("[process:command_line = '" + "a" * 5000 + "']", stixmatch.PATTERN_TOO_LONG, None),
    (DEEP, stixmatch.PATTERN_TOO_DEEP, None),
    (VERY_DEEP, stixmatch.PATTERN_TOO_LONG, None),
    (VERY_DEEP, stixmatch.PATTERN_TOO_DEEP, Limits(max_pattern_length=10_000)),
    (" OR ".join(["[network-traffic:dst_port = 22]"] * 8), stixmatch.PATTERN_TOO_BIG,
     Limits(max_pattern_nodes=5)),
    ("[network-traffic:dst_port IN " + LONG_SET + "]", stixmatch.SET_TOO_LONG, None),
    ("[network-traffic:dst_port = 22] REPEATS 100000 TIMES", stixmatch.REPEATS_TOO_MANY, None),
    ("[network-traffic:dst_port = 22] WITHIN 999999 SECONDS", stixmatch.WINDOW_TOO_LONG, None),
    ("[process:command_line MATCHES '(a)\\\\1']", stixmatch.REGEX_REFUSED, None),
    ("[process:command_line MATCHES '" + "a" * 2000 + "']", stixmatch.REGEX_TOO_LONG, None),
    ("[process:command_line MATCHES 'a{1000}{1000}']", stixmatch.REGEX_REFUSED, None),
    ("[file:hashes.'SHA-256' = h'00ff']", stixmatch.LITERAL_UNSUPPORTED, None),
    ("[ipv4-addr:value ISSUBSET '198.51.100.0/99']", stixmatch.BAD_ADDRESS, None),
])
def test_a_hostile_pattern_is_left_out_and_counted(pattern, reason, limits):
    src = compiled(indicator(pattern), indicator("[network-traffic:dst_port = 22]", 1),
                   limits=limits)
    assert dict(src.left_out) == {reason: 1}, pattern
    assert src.loaded == 1


def test_the_regex_budget_and_the_indicator_caps():
    regex = "[process:command_line MATCHES '(abc|def|ghi)+x']"
    one = compiled(indicator(regex))
    assert one.regex_size > 0
    src = compiled(*[indicator(regex, i) for i in range(4)],
                   limits=Limits(max_regex_size_per_source=one.regex_size * 2))
    assert (src.loaded, dict(src.left_out)) == (2, {stixmatch.OVER_REGEX_BUDGET: 2})
    src = compiled(*[indicator("[network-traffic:dst_port = 22]", i) for i in range(5)],
                   limits=Limits(max_indicators_per_source=3))
    assert (src.loaded, dict(src.left_out)) == (3, {stixmatch.OVER_SOURCE_CAP: 2})
    limits = Limits(max_indicators=4)
    a = compiled(*[indicator("[network-traffic:dst_port = 22]", i) for i in range(3)],
                 source_id="a-stix")
    b = compiled(*[indicator("[network-traffic:dst_port = 22]", i) for i in range(3)],
                 source_id="b-stix")
    rules = StixRules([a, b], limits)
    assert rules.indicator_count == 4
    assert rules.source_status()[1]["left_out"] == {stixmatch.OVER_TOTAL_CAP: 2}
    # The regular expression budget over all sources.
    a = compiled(*[indicator(regex, i) for i in range(2)], source_id="a-stix")
    b = compiled(*[indicator(regex, i) for i in range(2)], source_id="b-stix")
    rules = StixRules([a, b], Limits(max_regex_size=one.regex_size * 3))
    assert rules.indicator_count == 3
    assert rules.source_status()[1]["left_out"] == {stixmatch.OVER_REGEX_BUDGET: 1}


@pytest.mark.parametrize("pattern", [
    "[process:command_line MATCHES '(a+)+$']",
    "[process:command_line MATCHES '(a|aa)*c']",
    "[process:command_line LIKE '%a%a%a%a%a%a%a%a%a%a%a%a%b']",
])
def test_a_catastrophic_pattern_runs_in_linear_time(pattern):
    rules = stixset(indicator(pattern))
    assert rules.rule_count == 1
    clock = Ticks()
    found, complete = rules.match(event(ssh_command("a" * 2000 + "!")), deadline=1.0,
                                  clock=clock)
    assert (found, complete) == ([], True)


@pytest.mark.parametrize("bad", [
    {"src_ip": "not an address"},
    {"src_ip": ["198.51.100.23"]},
    {"dst_port": "22"},
    {"dst_port": 2 ** 70},
    {"username": {"a": 1}},
    {"timestamp": "yesterday"},
    {"details": "@@@not base64@@@"},
])
def test_a_hostile_event_matches_nothing_and_never_raises(bad):
    rules = stixset(indicator("[network-traffic:dst_port = 22]"),
                    indicator("[ipv4-addr:value = '198.51.100.23']", 1),
                    indicator("[user-account:account_login = 'a']", 2),
                    indicator("[process:command_line MATCHES 'x']", 3))
    rec = {**ssh_command("ls"), **bad}
    rules.match(normevent.normalize(rec))
    rules.match(rec)
    rules.match(None)
    rules.match("text")


def test_a_bundle_as_hostile_objects_never_raises():
    weird = [None, 1, "x", [], {"type": "indicator"}, {"type": "indicator", "id": 5},
             {"type": "indicator", "id": iid(9), "pattern": 5},
             {"type": "indicator", "id": iid(8), "pattern": "[network-traffic:dst_port = 22]",
              "valid_from": "not a time"},
             {"type": "indicator", "id": iid(7), "pattern": "[network-traffic:dst_port = 22]",
              "name": {"x": 1}, "confidence": "high", "labels": "x",
              "kill_chain_phases": "x", "external_references": [None, 1]},
             {"type": "identity", "id": AUTHOR["id"], "name": ["x"]},
             {"type": "relationship", "relationship_type": "indicates", "id": "relationship--x"},
             {"type": "indicator", "id": "indicator--not-a-uuid",
              "pattern": "[network-traffic:dst_port = 22]"}]
    src = compiled(*weird)
    assert src.loaded == 1                      # indicator 7: the odd fields are dropped
    assert src.left_out[stixmatch.INVALID_INDICATOR] >= 4


# ---- patterns over several events -------------------------------------------------------------

class Ticks:
    """A clock that moves one second each time it is read."""

    def __init__(self, start: float = 0.0, step: float = 1.0) -> None:
        self.t = start - step
        self.step = step

    def __call__(self) -> float:
        self.t += self.step
        return self.t


def temporal(*patterns: str) -> StixRules:
    return stixset(*[indicator(p, i) for i, p in enumerate(patterns)])


def feed(rules: StixRules, state: StixState, *recs: dict) -> list[str]:
    out = []
    for n, rec in enumerate(recs):
        line = f"{n:016x}"
        out += [m.rule_id for m in rules.match(event(rec), state, line)[0]]
    return out


def fresh(rules: StixRules) -> StixState:
    return StixState(rules.limits, rules.active_keys())


def test_followedby_needs_the_order_and_the_window():
    rules = temporal("([process:command_line LIKE 'wget %'] FOLLOWEDBY "
                     "[process:command_line LIKE 'chmod %']) WITHIN 300 SECONDS")
    assert rules.has_temporal
    first, then = ssh_command("wget http://x", minutes=1), ssh_command("chmod +x x", minutes=2)
    assert feed(rules, fresh(rules), first, then) == [iid(0)]
    # Order is by event time, not by when the lines are read.
    assert feed(rules, fresh(rules), then, first) == [iid(0)]
    early = ssh_command("chmod +x x", minutes=0.5)
    assert feed(rules, fresh(rules), first, early) == []
    late = ssh_command("chmod +x x", minutes=10)
    assert feed(rules, fresh(rules), first, late) == []
    elsewhere = ssh_command("chmod +x x", ip=OTHER, minutes=2)
    assert feed(rules, fresh(rules), first, elsewhere) == []


def test_and_and_or_between_observations():
    rules = temporal("[process:command_line = 'id'] AND [user-account:account_login = 'root']",
                     "[process:command_line = 'id'] OR [user-account:account_login = 'root']")
    st = fresh(rules)
    assert feed(rules, st, ssh_command("id")) == [iid(1)]
    assert sorted(feed(rules, st, login("root", minutes=0.5))) == [iid(0), iid(1)]


def test_repeats_counts_distinct_events_and_one_line_counts_once():
    rules = temporal("[network-traffic:dst_port = 23] REPEATS 3 TIMES WITHIN 60 SECONDS")
    st = fresh(rules)
    rec = login(minutes=0.1)
    for _ in range(4):
        assert rules.match(event(rec), st, "00000000000000aa")[0] == []
    hits = [m.rule_id for i in range(3)
            for m in rules.match(event(login(minutes=0.2 + i / 60)), st, f"{i + 1:016x}")[0]]
    assert hits == [iid(0)]


def test_a_match_over_several_events_is_a_correlation():
    rules = temporal("[process:command_line = 'id'] FOLLOWEDBY [process:command_line = 'w']")
    st = fresh(rules)
    feed(rules, st, ssh_command("id", minutes=1))
    (m,) = rules.match(event(ssh_command("w", minutes=2)), st, "0000000000000009")[0]
    assert (m.kind, m.format) == ("correlation", "stix")


def _run(tmp_path, recs, now, append=False, **kw):
    log = tmp_path / "events.jsonl"
    if append:
        with log.open("a") as f:
            for r in recs:
                f.write(json.dumps(r) + "\n")
    else:
        write_log(log, recs)
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    settings = kw.pop("settings", None) or RulesSettings(enabled=True,
                                                          quarantine_dir=tmp_path / "q")
    return rulematch.run(settings, state, log, rules=sigmamatch.SigmaRules([]), now=now, **kw)


def _stored(state) -> list[tuple]:
    con = sqlite3.connect(store_path(state))
    try:
        return con.execute("SELECT source_id, rule_id, kind, format, src_ip, phases FROM matches "
                           "WHERE format = 'stix' ORDER BY seq").fetchall()
    finally:
        con.close()


def test_followedby_within_and_repeats_across_two_runs(tmp_path):
    def rules():
        return temporal(
            "([process:command_line LIKE 'wget %'] FOLLOWEDBY [process:command_line LIKE "
            "'chmod %']) WITHIN 600 SECONDS",
            "[user-account:account_login = 'admin'] REPEATS 3 TIMES WITHIN 300 SECONDS",
            "[network-traffic:dst_port = 22]")
    out = _run(tmp_path, [ssh_command("wget http://x", minutes=1), login(minutes=1),
                          login(minutes=1.5)], LATER, stix_rules=rules())
    assert out["stix"]["events"] == 3
    assert [r[1] for r in _stored(tmp_path / "state")] == [iid(2)]
    assert (tmp_path / "state" / rulematch.STIX_STATE_FILE).is_file()
    _run(tmp_path, [ssh_command("chmod +x x", minutes=3), login(minutes=2),
                    ssh_command("chmod +x y", ip=OTHER, minutes=3)], LATER, append=True,
         stix_rules=rules())
    rows = _stored(tmp_path / "state")
    # In one event, single-event matches come before those over several events.
    assert [(r[1], r[2], r[4]) for r in rows] == [
        (iid(2), "event", SRC), (iid(2), "event", SRC), (iid(0), "correlation", SRC),
        (iid(1), "correlation", SRC), (iid(2), "event", OTHER)]


def test_the_state_drops_what_is_older_than_the_longest_window(tmp_path):
    def rules():
        return temporal("([process:command_line LIKE 'wget %'] FOLLOWEDBY "
                        "[process:command_line LIKE 'chmod %']) WITHIN 600 SECONDS")
    _run(tmp_path, [ssh_command("wget http://x", minutes=1)], LATER, stix_rules=rules())
    _run(tmp_path, [ssh_command("chmod +x x", minutes=30)], LATER, append=True,
         stix_rules=rules())
    assert _stored(tmp_path / "state") == []


def test_a_damaged_state_file_starts_again_and_says_so(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    path = state / rulematch.STIX_STATE_FILE
    path.write_text("{not json")
    path.chmod(0o600)
    out = _run(tmp_path, [ssh_command("wget http://x", minutes=1)], LATER, stix_rules=temporal(
        "[process:command_line LIKE 'wget %'] FOLLOWEDBY [process:command_line = 'x']"))
    assert out.get("stix_state_note")
    assert json.loads(path.read_text())["version"] == stixmatch.STATE_VERSION


def test_the_state_is_bounded_per_source_and_in_sources():
    limits = Limits(max_events=3, max_sources=2)
    rules = stixset(indicator("[network-traffic:dst_port = 22] FOLLOWEDBY "
                              "[process:command_line = 'never']"), limits=limits)
    st = fresh(rules)
    for i in range(10):
        rules.match(event(ssh_command("ls", minutes=i / 10)), st, f"{i:016x}")
    for ip in ("198.51.100.1", "198.51.100.2", "198.51.100.3"):
        rules.match(event(ssh_command("ls", ip=ip)), st, f"{hash(ip) & 0xffff:016x}")
    assert len(st.sources) <= 2
    assert all(len(e.get("events", [])) <= 3 for e in st.sources.values())
    again = StixState.from_dict(json.loads(json.dumps(st.to_dict())), limits,
                                rules.active_keys())
    assert again.to_dict() == st.to_dict()


# ---- the time budget --------------------------------------------------------------------------

def test_past_the_budget_events_are_not_evaluated_and_are_counted(tmp_path):
    settings = RulesSettings(enabled=True, quarantine_dir=tmp_path / "q",
                             stix=Limits(budget_s=3.0))
    recs = [ssh_command("ls", minutes=i / 10, task=f"t{i}") for i in range(10)]
    out = _run(tmp_path, recs, LATER, settings=settings, clock=Ticks(),
               stix_rules=stixset(indicator("[network-traffic:dst_port = 22]"),
                                  limits=settings.stix))
    s = out["stix"]
    assert s["budget_spent"] and s["events_skipped"] > 0
    assert s["events"] + s["events_skipped"] == 10
    note = rulematch.load_stix_run(tmp_path / "state")
    assert note["budget_spent"] and note["events_skipped"] == s["events_skipped"]
    text = rulematch.status_text(rulematch.status(settings, tmp_path / "state",
                                                  tmp_path / "events.jsonl",
                                                  rules=sigmamatch.SigmaRules([]),
                                                  stix_rules=stixset(), now=LATER))
    assert "STIX time budget spent" in text


def test_speed_the_deadline_is_checked_between_indicators():
    rules = stixset(*[indicator(f"[network-traffic:dst_port = {i}]", i) for i in range(50)])
    clock = Ticks()
    found, complete = rules.match(event(ssh_command("ls")), deadline=5.0, clock=clock)
    assert not complete
    assert rules.stats["indicators_skipped"] >= 44
    # An event that fills none of the indicators' paths is never compared with them.
    rules = stixset(*[indicator(f"[file:name = 'f{i}']", i) for i in range(1000)])
    rules.match(event(ssh_command("ls")))
    assert rules.stats["comparisons"] == 0


# ---- simple indicators in the feed store ------------------------------------------------------

def _stix_source(tmp_path, data: bytes, now: datetime.datetime | None = None, **table):
    from test_feeds import NOW, FakeTransport, ok, rule_settings, rule_table
    from test_feeds import run as fetch

    now = now or NOW
    s = rule_settings(tmp_path, catalog=[rule_table(kind="stix", format="file",
                                                    url="https://rules.example.com/b.json",
                                                    **table)])
    out = fetch(s, FakeTransport(ok(data)), now=now)
    assert out["feeds"]["rules-src"]["status"] == "fetched", out
    stixmatch._CACHE.clear()
    return s, now


SIMPLE = bundle(
    indicator("[ipv4-addr:value = '198.51.100.23']", 0),
    indicator(f"[file:hashes.'SHA-256' = '{SHA}']", 1),
    indicator("[domain-name:value = 'bad.example.com']", 2),
    indicator("[url:value = 'http://bad.example.com/x']", 3),
    indicator("[ipv6-addr:value = '2001:db8:5::1']", 4),
    indicator("[ipv4-addr:value = '10.0.0.1']", 5),           # not public: evaluated here
    indicator("[process:command_line LIKE 'CONFIG SET %']", 6))


def test_simple_indicators_go_to_the_feed_store_and_the_rest_are_evaluated(tmp_path):
    from agents import feedstore

    s, now = _stix_source(tmp_path, SIMPLE)
    rules = stixmatch.load(s, now=now)
    assert rules.indicator_count == 7
    out = stixmatch.sync_feed_store(rules, s, tmp_path / "state-x", now)
    assert out == {"written": 1, "failed": 0, "removed": 0}
    (st,) = rules.source_status()
    assert st["feed_store"] == 5
    # Domains and URLs are written, but triage looks up only addresses and hashes.
    assert sorted(i.meta.rule_id for i in rules.evaluated) == [iid(2), iid(3), iid(5), iid(6)]
    reader = feedstore.FeedReader(s.store)
    try:
        assert [m.feed_id for m in reader.lookup_address(SRC, now=now)] == ["rules-src"]
        assert reader.lookup_address(SRC, now=now)[0].kind == "address"
        assert [m.kind for m in reader.lookup_value("hash", SHA, now=now)] == ["hash"]
        assert reader.lookup_address("2001:db8:5::1", now=now)
        (row,) = [r for r in reader.feeds_status(now) if r.feed_id == "rules-src"]
        assert row.kind == "stix" and row.entry_count == 5
    finally:
        reader.close()
    # A second sync with nothing changed writes nothing.
    again = stixmatch.load(s, now=now)
    assert stixmatch.sync_feed_store(again, s, tmp_path / "state-x", now)["written"] == 0
    assert again.source_status()[0]["feed_store"] == 5


def test_a_feed_store_entry_never_outlives_its_indicator(tmp_path):
    from agents import feedstore

    data = bundle(indicator("[ipv4-addr:value = '198.51.100.23']", 0,
                            valid_until="2026-11-21T00:00:00Z"),
                  indicator("[ipv4-addr:value = '198.51.100.24']", 1),
                  # Under two hours left: evaluated, not written.
                  indicator("[ipv4-addr:value = '198.51.100.25']", 2,
                            valid_until="2026-11-20T13:00:00Z"))
    s, now = _stix_source(tmp_path, data)
    rules = stixmatch.load(s, now=now)
    stixmatch.sync_feed_store(rules, s, tmp_path / "st", now)
    assert [i.meta.rule_id for i in rules.evaluated] == [iid(2)]
    reader = feedstore.FeedReader(s.store)
    try:
        (row,) = [r for r in reader.feeds_status(now) if r.feed_id == "rules-src"]
        assert row.expires_at == "2026-11-21T00:00:00Z"
        assert reader.lookup_address("198.51.100.24", now=now)
        assert not reader.lookup_address("198.51.100.25", now=now)
    finally:
        reader.close()
    # Near the earliest valid_until the row is written again without indicator 0.
    soon = datetime.datetime(2026, 11, 20, 23, 30, tzinfo=UTC)
    rules = stixmatch.load(s, now=soon)
    assert stixmatch.sync_feed_store(rules, s, tmp_path / "st", soon)["written"] == 1
    assert sorted(i.meta.rule_id for i in rules.evaluated) == [iid(0)]
    reader = feedstore.FeedReader(s.store)
    try:
        assert not reader.lookup_address(SRC, now=soon)
        assert reader.lookup_address("198.51.100.24", now=soon)
    finally:
        reader.close()


def test_feed_store_rows_survive_the_next_fetch_and_triage_finds_them(tmp_path):
    from test_feeds import FakeTransport, ok
    from test_feeds import run as fetch
    from test_triage_feeds import ftp_upload, redis_takeover

    from agents import feeds
    from agents.triage import load_records, run_triage

    # Triage looks feeds up at the wall clock's time, so the source is fetched at it.
    wall = datetime.datetime.now(UTC).replace(microsecond=0)
    s, now = _stix_source(tmp_path, SIMPLE, now=wall)
    state = tmp_path / "state"
    # The events are dated T0, so retention stays off: their matches are kept on any date.
    settings = RulesSettings(enabled=True, quarantine_dir=tmp_path / "q", feeds=s,
                             retention_days=0)
    log = tmp_path / "events.jsonl"
    # Campaigns triage records without a model: a Redis takeover and a captured upload.
    write_log(log, redis_takeover(ip=SRC) + ftp_upload(ip=OTHER, sha=SHA))
    out = rulematch.run(settings, state, log, rules=sigmamatch.SigmaRules([]), now=now)
    assert out["stix_feed_store"]["written"] == 1
    assert [m.feed_id for m in feeds.matcher(s)(SRC, now)] == ["rules-src"]
    # The fetcher runs again: the STIX source's feed store row stays.
    later = now + datetime.timedelta(minutes=5)
    fetch(s, FakeTransport(ok(SIMPLE)), now=later)
    assert [m.feed_id for m in feeds.matcher(s)(SRC, later)] == ["rules-src"]
    reports = tmp_path / "reports"
    run_triage(log, reports, None, now=later, state_dir=state, feeds=feeds.matcher(s),
               rule_matches=MatchReader(store_path(state)),
               end_offset=rulematch.triage_bound(state, log))
    records = {r.src_ip: r for r in load_records(reports)}
    assert [(m.feed_id, m.kind) for m in records[SRC].feed_matches] == [("rules-src", "address")]
    assert [(m.format, m.rule_id) for m in records[SRC].rule_matches] == [("stix", iid(6))]
    hashes = [m for f in records[OTHER].files for m in getattr(f, "feed_matches", [])]
    assert [(m.feed_id, m.kind) for m in hashes] == [("rules-src", "hash")]


def test_a_revoked_simple_indicator_leaves_the_feed_store_at_the_next_run(tmp_path):
    from test_feeds import FakeTransport, ok
    from test_feeds import run as fetch

    from agents import feedstore

    s, now = _stix_source(tmp_path, bundle(indicator("[ipv4-addr:value = '198.51.100.23']"),
                                           indicator("[process:pid = 1]", 1)))
    settings = RulesSettings(enabled=True, quarantine_dir=tmp_path / "q", feeds=s)
    _run(tmp_path, [ssh_command("ls", minutes=1)], now, settings=settings)

    def held(at):
        reader = feedstore.FeedReader(s.store)
        try:
            return [m.feed_id for m in reader.lookup_address(SRC, now=at)]
        finally:
            reader.close()

    assert held(now) == ["rules-src"]
    later = now + datetime.timedelta(minutes=5)
    fetch(s, FakeTransport(ok(bundle(
        indicator("[ipv4-addr:value = '198.51.100.23']", revoked=True,
                  modified="2026-06-01T00:00:00Z"),
        indicator("[process:pid = 1]", 1)))), now=later, force=True)
    stixmatch._CACHE.clear()
    out = _run(tmp_path, [ssh_command("ls", minutes=2)], later, append=True, settings=settings)
    assert out["stix_feed_store"]["removed"] == 1
    assert held(later) == []


def test_with_the_feed_store_off_every_indicator_is_evaluated(tmp_path):
    s, now = _stix_source(tmp_path, SIMPLE)
    rules = stixmatch.load(s, Limits(feed_store=False), now=now)
    assert stixmatch.sync_feed_store(rules, s, tmp_path / "st", now)["written"] == 0
    assert rules.rule_count == 7
    found, _ = rules.match(event(ssh_command("ls")))
    assert ids(found) == [iid(0)]


def test_load_reads_only_the_stix_sources_that_are_on(tmp_path):
    from agents import yaramatch

    s, now = _stix_source(tmp_path, bundle(indicator("[network-traffic:dst_port = 22]"),
                                           indicator("[process:pid = 1]", 1)))
    rules = stixmatch.load(s, now=now)
    (st,) = rules.source_status()
    assert (st["source_id"], st["indicators"], st["not_applicable"]) == ("rules-src", 1, 1)
    first = stixmatch._CACHE.copy()
    stixmatch.load(s, now=now)
    assert stixmatch._CACHE == first
    sigmamatch._CACHE.clear()
    yaramatch._CACHE.clear()
    assert sigmamatch.load(s, now=now).rule_count == 0
    assert yaramatch.load(s, now=now).rule_count == 0


# ---- status, triage and the console -----------------------------------------------------------

def test_status_lists_each_stix_source(tmp_path):
    s, now = _stix_source(tmp_path, bundle(
        indicator("[ipv4-addr:value = '198.51.100.23']", 0),
        indicator("[network-traffic:dst_port = 22]", 1),
        indicator("[process:pid = 1]", 2),
        indicator("[network-traffic:dst_port = 22]", 3, revoked=True),
        indicator("[network-traffic:dst_port = 22]", 4, valid_until="2026-02-01T00:00:00Z"),
        indicator("[network-traffic:dst_port IN " + LONG_SET + "]", 5)))
    settings = RulesSettings(enabled=True, quarantine_dir=tmp_path / "q", feeds=s)
    state = tmp_path / "state"
    an_hour_ago = (now - T0).total_seconds() / 60 - 60
    _run(tmp_path, [ssh_command("ls", minutes=an_hour_ago)], now, settings=settings)
    out = rulematch.status(settings, state, tmp_path / "events.jsonl",
                           rules=sigmamatch.SigmaRules([]), now=now)
    (src,) = [x for x in out["sources"] if x["source_id"] == "rules-src"]
    assert {k: src[k] for k in ("format", "indicators", "feed_store", "evaluated",
                                "not_applicable", "revoked", "expired", "left_out",
                                "matches_last_day")} == {
        "format": "stix", "indicators": 2, "feed_store": 1, "evaluated": 1,
        "not_applicable": 1, "revoked": 1, "expired": 1,
        "left_out": {stixmatch.SET_TOO_LONG: 1}, "matches_last_day": 1}
    text = rulematch.status_text(out)
    assert ("rules-src (stix): 2 indicators loaded, 1 written to the feed store, 1 evaluated, "
            "1 not applicable, 1 left out") in text


def test_triage_and_the_console_show_a_stix_match(tmp_path):
    import ui_fixture

    from agents.triage import load_records, run_triage
    from agents.ui.api import Api

    from test_triage_feeds import redis_takeover

    tree = ui_fixture.build_tree(tmp_path / "tree")
    log = write_log(tmp_path / "events.jsonl", redis_takeover(ip=SRC))
    state = tmp_path / "state"
    ind = indicator("[process:command_line LIKE 'CONFIG SET %']", name="Redis takeover",
                    confidence=80, kill_chain_phases=[{"kill_chain_name": "mitre-attack",
                                                       "phase_name": "execution"}],
                    external_references=[{"source_name": "mitre-attack",
                                          "external_id": "T1105"}])
    rulematch.run(RulesSettings(enabled=True, quarantine_dir=tmp_path / "q"), state, log,
                  rules=sigmamatch.SigmaRules([]), stix_rules=stixset(ind), now=LATER)
    run_triage(log, tree.reports, None, now=LATER, state_dir=state,
               rule_matches=MatchReader(store_path(state)),
               end_offset=rulematch.triage_bound(state, log))
    (record,) = [r for r in load_records(tree.reports) if r.rule_matches]
    (m,) = record.rule_matches
    assert (m.format, m.rule_id, m.title, m.level, m.techniques, m.phases) == \
        ("stix", iid(0), "Redis takeover", "high", ["T1105"], ["mitre-attack:execution"])
    signal = f"rule.test-stix.{iid(0)}"
    api = Api(tree.api_paths(), cache_seconds=0)
    code, body = api.get(f"/api/records/{record.id}", {})
    assert code == 200 and body["findings"]["rules"][0]["signal"] == signal
    code, listing = api.get("/api/records", {"signal": signal})
    assert code == 200 and [i["id"] for i in listing["items"]] == [record.id]


def test_the_match_loop_runs_a_playbook_on_a_stix_match(tmp_path):
    from test_matchloop import IP, Env, _append, _event

    env = Env(tmp_path)
    env.rules = sigmamatch.SigmaRules([])
    stix = stixset(indicator("[process:command_line LIKE 'CONFIG SET dir %']",
                             name="Redis dump directory changed", confidence=90))

    def stage(settings, state_dir, log_path, *, rules, now):
        return rulematch.run(settings, state_dir, log_path, rules=rules, now=now,
                             stix_rules=stixmatch.copy_rules(stix, now))

    loop = env.loop(stage=stage)
    assert loop.turn() is False
    _append(env.log, _event())
    assert loop.turn() is True
    entry = env.entry(IP)
    assert entry is not None and entry.reasons == ["rule_match_high"]
    from agents import matchloop

    (note,) = matchloop.read_notes(env.state)
    assert note["rules"] == [{"source_id": "test-stix", "rule_id": iid(0), "kind": "event"}]


def test_the_stix_and_taxii_settings_and_their_bounds():
    import configparser

    from agents import feeds

    cfg = configparser.ConfigParser()
    cfg.read_string("[rules]\nstix_max_pattern_length = 2000\nstix_budget_s = 2.5\n"
                    "stix_feed_store = false\nstix_max_repeats = 10\n"
                    "[feeds]\ntaxii_max_pages = 7\ntaxii_max_objects = 900\n")
    s = RulesSettings.from_config(cfg, "/nonexistent/s", "/nonexistent/d")
    assert (s.stix.max_pattern_length, s.stix.budget_s, s.stix.feed_store,
            s.stix.max_repeats) == (2000, 2.5, False, 10)
    assert RulesSettings.from_config(None, "/nonexistent/s", "/nonexistent/d").stix == Limits()
    f = feeds.FeedsSettings.from_config(cfg, "/nonexistent/s", "/nonexistent/d")
    assert (f.taxii_max_pages, f.taxii_max_objects) == (7, 900)
    for bad in ("stix_max_pattern_length = 1", "stix_budget_s = 0", "stix_feed_store = maybe",
                "stix_max_set_size = x"):
        cfg = configparser.ConfigParser()
        cfg.read_string("[rules]\n" + bad + "\n")
        with pytest.raises(rulematch.ConfigError):
            RulesSettings.from_config(cfg, "/nonexistent/s", "/nonexistent/d")
    cfg = configparser.ConfigParser()
    cfg.read_string("[feeds]\ntaxii_max_pages = 0\n")
    with pytest.raises(feeds.ConfigError):
        feeds.FeedsSettings.from_config(cfg, "/nonexistent/s", "/nonexistent/d")


def test_a_record_without_phases_serializes_as_before():
    from agents.triage import RuleMatchInfo

    info = RuleMatchInfo(source_id="s", rule_id=str(uuid.UUID(int=3)), format="sigma",
                         kind="event", title="t")
    assert "phases" not in info.model_dump() and "phases" not in info.model_dump_json()


def test_the_runtime_does_not_import_stix2_or_its_matcher():
    import subprocess
    import sys

    code = ("import sys, agents.stixmatch, agents.rulematch; "
            "print(sorted(m for m in sys.modules if m.split('.')[0] in "
            "('stix2', 'stix2matcher')))")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         check=True)
    assert out.stdout.strip() == "[]"


def test_nothing_is_logged_while_loading_hostile_content(caplog):
    caplog.set_level(logging.DEBUG)
    marker = "WINNIE-MARKER-" + uuid.uuid4().hex
    compiled(indicator(f"[process:command_line MATCHES '({marker}'"),
             indicator(f"[process:command_line = '{marker}'", 1),
             indicator(VERY_DEEP.replace("22", f"'{marker}'"), 2))
    assert marker not in caplog.text


# ---- review: bounds, consistency and replays --------------------------------------------------

def _many_temporal(n: int, limits: Limits | None = None) -> StixRules:
    return stixset(*[indicator(f"[network-traffic:dst_port = 22] FOLLOWEDBY "
                               f"[process:command_line = 'never-{i}']", i) for i in range(n)],
                   limits=limits)


def test_the_deadline_is_checked_in_the_path_over_several_events(monkeypatch):
    rules = _many_temporal(6)
    now = [0.0]
    real = stixmatch._bindings

    def slow(*a, **kw):
        now[0] = 100.0           # one indicator's bindings take the whole budget
        return real(*a, **kw)

    monkeypatch.setattr(stixmatch, "_bindings", slow)
    found, complete = rules.match(event(ssh_command("ls")), fresh(rules), "0000000000000001",
                                  deadline=50.0, clock=lambda: now[0])
    assert found == [] and not complete
    assert rules.stats["indicators_skipped"] == 5


def test_one_event_adds_at_most_max_events_rows_and_eviction_keeps_the_newest():
    limits = Limits(max_events=3)
    rules = _many_temporal(5, limits)
    st = fresh(rules)
    rules.match(event(ssh_command("ls", minutes=1)), st, "0000000000000001")
    (entry,) = st.sources.values()
    assert sum(len(r) for r in entry["h"].values()) == 3
    assert st.stats["rows_cut"] == 2
    # A later event pushes out the oldest rows, by event time.
    rules.match(event(ssh_command("ls", minutes=2)), st, "0000000000000002")
    rows = [r for rs in entry["h"].values() for r in rs]
    assert len(rows) == 3 and all(r[3] == "0000000000000002" for r in rows)


def test_compiling_a_source_is_bounded_in_time_and_marked_partial(tmp_path):
    objs = [indicator(f"[network-traffic:dst_port = {i}]", i) for i in range(10)]
    src = stixmatch.compile_source("test-stix", [("a.json", bundle(*objs))],
                                   Limits(compile_time_s=3.5), LATER, clock=Ticks())
    assert src.partial and 0 < src.loaded < 10
    assert src.loaded + src.left_out[stixmatch.OVER_COMPILE_TIME] == 10
    rules = StixRules([src], Limits(), [{"source_id": "test-stix", "stale": False,
                                         "fetched_at": None, "expires_at": None}])
    assert rules.source_status()[0]["partial"] is True
    state = tmp_path / "state"
    state.mkdir()
    write_log(tmp_path / "events.jsonl", [])
    text = rulematch.status_text(rulematch.status(
        RulesSettings(enabled=True, quarantine_dir=tmp_path / "q"), state,
        tmp_path / "events.jsonl", rules=sigmamatch.SigmaRules([]), stix_rules=rules,
        now=LATER))
    assert "loaded only in part (compile time bound)" in text


def test_refused_patterns_count_toward_the_source_cap():
    bad = [indicator("[network-traffic:dst_port = ", i) for i in range(3)]
    good = [indicator(f"[network-traffic:dst_port = {i}]", 10 + i) for i in range(2)]
    src = compiled(*bad, *good, limits=Limits(max_indicators_per_source=3))
    assert src.loaded == 0
    assert src.left_out[stixmatch.PATTERN_INVALID] == 3
    assert src.left_out[stixmatch.OVER_SOURCE_CAP] == 2


def test_staggered_valid_from_does_not_rewrite_the_row_every_call(tmp_path):
    from test_feeds import NOW

    data = bundle(indicator("[ipv4-addr:value = '198.51.100.30']", 0),
                  *[indicator(f"[ipv4-addr:value = '198.51.100.{31 + i}']", 1 + i,
                              valid_from=f"2026-11-20T12:0{1 + i}:00Z") for i in range(5)])
    s, now = _stix_source(tmp_path, data, now=NOW)
    written = []
    for seconds in (0, 90, 150, 210):
        at = now + datetime.timedelta(seconds=seconds)
        rules = stixmatch.load(s, now=at)
        written.append(stixmatch.sync_feed_store(rules, s, tmp_path / "st", at)["written"])
    assert written == [1, 0, 0, 0]
    # Between rewrites, an indicator that became valid after the row was written is
    # evaluated here, so nothing is missed.
    assert iid(1) in [i.meta.rule_id for i in rules.evaluated]
    found, _ = rules.match(event(ssh_command("ls", ip="198.51.100.32",
                                             minutes=(at - T0).total_seconds() / 60)))
    assert ids(found) == [iid(2)]
    # Past the floor the row is written again with them.
    at = now + datetime.timedelta(seconds=stixmatch.Limits().feed_min_rewrite_s + 1)
    rules = stixmatch.load(s, now=at)
    assert stixmatch.sync_feed_store(rules, s, tmp_path / "st", at)["written"] == 1
    assert rules.evaluated == []


def test_repeats_over_the_bindings_kept_is_left_out():
    assert Limits().max_repeats <= stixmatch.MAX_BINDINGS
    src = compiled(indicator("[network-traffic:dst_port = 23] REPEATS 33 TIMES", 0),
                   indicator("[network-traffic:dst_port = 23] REPEATS 32 TIMES", 1),
                   limits=Limits(max_repeats=1000, max_events=1000))
    assert [i.meta.rule_id for i in src.indicators] == [iid(1)]
    assert src.left_out[stixmatch.REPEATS_TOO_MANY] == 1
    import configparser

    cfg = configparser.ConfigParser()
    cfg.read_string("[rules]\nstix_max_repeats = 100\n")
    with pytest.raises(rulematch.ConfigError, match="stix_max_repeats"):
        RulesSettings.from_config(cfg, "/nonexistent/state", "/nonexistent/det")


@pytest.mark.parametrize("pattern, hit", [
    (f"[file:hashes.'SHA-256' = '{SHA.upper()}']", True),
    (f"[file:hashes.'SHA-256' IN ('{'b' * 64}', '{SHA.upper()}')]", True),
    (f"[file:hashes.'SHA-256' != '{SHA.upper()}']", False),
])
def test_hashes_compare_without_regard_to_case(pattern, hit):
    rules = stixset(indicator(pattern))
    found, _ = rules.match(event(upload()))
    assert ids(found) == ([iid(0)] if hit else [])


def test_address_equality_is_on_the_value_and_only_single_addresses_are_simple():
    rules = stixset(indicator("[ipv4-addr:value = '198.51.100.0/24']", 0),
                    indicator("[ipv4-addr:value = '198.51.100.23/32']", 1),
                    indicator("[ipv4-addr:value ISSUBSET '198.51.100.0/24']", 2))
    found, _ = rules.match(event(ssh_command("ls")))
    assert ids(found) == [iid(1), iid(2)]
    entries = {i.meta.rule_id: i.feed_entry for s in rules.sources for i in s.indicators}
    assert entries[iid(0)] is None
    assert entries[iid(1)] == ("address", SRC + "/32")


def test_a_match_takes_only_the_events_it_used():
    rules = temporal("[process:command_line = 'id'] FOLLOWEDBY [process:command_line = 'w']")
    st = fresh(rules)
    got = feed(rules, st, ssh_command("id", minutes=1), ssh_command("id", minutes=2),
               ssh_command("w", minutes=3), ssh_command("w", minutes=4))
    assert got == [iid(0), iid(0)]


def test_a_replay_after_a_stop_makes_no_new_match():
    rules = temporal("[process:command_line = 'id'] FOLLOWEDBY [process:command_line = 'w']")
    st = fresh(rules)
    recs = [ssh_command("id", minutes=1), ssh_command("id", minutes=2),
            ssh_command("w", minutes=3)]
    assert feed(rules, st, *recs) == [iid(0)]
    saved = json.loads(json.dumps(st.to_dict()))
    # The state was saved, the cursor was not: the same lines are read again.
    again = StixState.from_dict(saved, rules.limits, rules.active_keys())
    assert feed(rules, again, *recs) == []
    assert again.stats["replayed"] == 2
    bad = json.loads(json.dumps(saved))
    next(iter(bad["sources"].values()))["c"] = ["not-a-digest"]
    assert StixState.from_dict(bad, rules.limits, rules.active_keys()).note


def test_a_feed_store_error_falls_back_to_evaluation(tmp_path, monkeypatch):
    from agents import feedstore

    s, now = _stix_source(tmp_path, SIMPLE)

    def full(*_a, **_k):
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(feedstore, "replace_feed", full)
    rules = stixmatch.load(s, now=now)
    out = stixmatch.sync_feed_store(rules, s, tmp_path / "st", now)
    assert out["failed"] == 1 and out["written"] == 0
    assert rules.rule_count == 7


def test_rows_are_removed_when_the_feed_store_is_off_or_the_source_is_gone(tmp_path):
    from agents import feedstore

    def held(s, at):
        reader = feedstore.FeedReader(s.store)
        try:
            return [m.feed_id for m in reader.lookup_address(SRC, now=at)]
        finally:
            reader.close()

    for off in (True, False):
        (tmp_path / str(off)).mkdir()
        s, now = _stix_source(tmp_path / str(off), SIMPLE)
        st = tmp_path / str(off) / "st"
        stixmatch.sync_feed_store(stixmatch.load(s, now=now), s, st, now)
        assert held(s, now) == ["rules-src"]
        rules = stixmatch.load(s, Limits(feed_store=False), now=now) if off else \
            StixRules([], Limits())
        assert stixmatch.sync_feed_store(rules, s, st, now)["removed"] == 1
        assert held(s, now) == []
        assert stixmatch.sync_feed_store(rules, s, st, now)["removed"] == 0
