"""Deciding several queued items in one command: ids, --all with its filters, the bound,
the dry run, one failing item among good ones, exit codes and the audit marker."""

import json
from pathlib import Path

import pytest

from ui_fixture import build_tree

import agents.__main__ as cli
from agents import respond, triage
from agents.playbooks import Playbook
from agents.respond import queue_enforce_action

pytestmark = pytest.mark.usefixtures("public_test_net")


@pytest.fixture
def tree(tmp_path):
    return build_tree(tmp_path / "tree")


def queue(tree, record: str, action: str, playbook: str = "extra_pb", params=None) -> str:
    """Queue one enforce action for one of the fixture's records."""
    rec = next(r for r in triage.load_records(tree.reports) if r.id == tree.ids[record])
    pb = Playbook.model_validate({"name": playbook, "when": {"signals": ["redis_takeover"]},
                                  "steps": [{"action": action}]})
    _, aid = queue_enforce_action(tree.state, pb, rec, pb.steps[0], tree.now, 72,
                                  params or {}, summary=f"{action} for {record}")
    assert aid
    return aid


def args(tree, *extra) -> list[str]:
    cfg = tree.root.parent / "bulk-config.ini"    # outside the tree its snapshots cover
    cfg.write_text("[respond]\n")
    return [*extra, "--config", str(cfg), "--reports-dir", str(tree.reports),
            "--state-dir", str(tree.state), "--detections-dir", str(tree.detections),
            "--by", "night-shift"]


def status(tree, aid) -> str:
    return json.loads((tree.state / "approvals" / f"{aid}.json").read_text())["status"]


def snapshot(root: Path) -> dict:
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*"))
            if p.is_file()}


def audit(tree, aid) -> list[dict]:
    return [json.loads(p.read_text()) for p in (tree.reports / "response").glob(f"*-{aid}.json")]


def pending(tree) -> set[str]:
    return {a["id"] for a in respond.peek_queue(tree.state)}


def test_several_ids_are_each_rejected_with_one_line_and_a_total(tree, capsys):
    ids = [tree.ids["pending"], queue(tree, "ftp", "open_ticket"),
           queue(tree, "redis", "publish_detection", params={"files": []})]
    code = cli.main(args(tree, "reject", *ids))
    assert code == 0
    assert [status(tree, aid) for aid in ids] == ["rejected"] * 3
    lines = capsys.readouterr().out.strip().splitlines()
    assert lines[0] == f"{ids[0]}  export_blocklist  198.51.100.21  rejected"
    assert lines[1] == f"{ids[1]}  open_ticket  198.51.100.20  rejected"
    assert lines[-1] == "3 items: 3 rejected, 0 not rejected or failed"
    # Each decision has its own audit record, marked with the one bulk request it came from.
    batches = {audit(tree, aid)[0]["batch"]["id"] for aid in ids}
    assert len(batches) == 1
    assert audit(tree, ids[0])[0]["batch"]["size"] == 3
    assert audit(tree, ids[0])[0]["batch"]["via"] == "cli"
    assert audit(tree, ids[0])[0]["approval"]["rejected_by"] == "night-shift"


def test_one_bad_id_among_good_ones_never_stops_the_rest_and_fails_the_exit_code(tree, capsys):
    good = [tree.ids["pending"], queue(tree, "ftp", "export_blocklist")]
    missing, closed = "a-000000000000", tree.ids["rejected"]
    code = cli.main(args(tree, "approve", good[0], missing, closed, good[1], "../x"))
    assert code == 2
    assert [status(tree, aid) for aid in good] == ["done", "done"]
    assert status(tree, closed) == "rejected"
    lines = capsys.readouterr().out.strip().splitlines()
    assert lines[1] == f"{missing}  -  -  no such approval {missing}"
    assert lines[2] == f"{closed}  open_ticket  198.51.100.20  {closed} is rejected, not pending"
    assert lines[4] == "../x  -  -  bad approval id"
    assert lines[-1] == "5 items: 2 approved, 3 not approved or failed"
    out = cli.run(args(tree, "approve", good[0], good[1]))
    assert out["approvals"]["error"] == "2 of 2 items were not approved"


def test_an_approval_that_runs_and_fails_counts_as_failed(tree):
    # open_ticket without its connector: respond takes the item and ends it failed.
    ticket = queue(tree, "redis", "open_ticket")
    out = cli.run(args(tree, "approve", ticket, tree.ids["pending"]))["approvals"]
    assert [i["ok"] for i in out["items"]] == [False, True]
    assert out["items"][0]["result"].startswith("failed")
    assert out["failed"] == 1 and "error" in out


def test_repeated_ids_are_decided_once(tree):
    aid = tree.ids["pending"]
    out = cli.run(args(tree, "reject", aid, aid, aid))["approvals"]
    assert out["total"] == 1 and out["ok"] == 1 and "error" not in out
    assert len(audit(tree, aid)) == 1


@pytest.mark.parametrize("flag,value,expected", [
    ("--playbook", "extra_pb", {"ftp_export", "redis_ticket"}),
    ("--action", "export_blocklist", {"pending", "ftp_export"}),
    ("--source", "198.51.100.20", {"ftp_export"}),
    ("--source", "::ffff:198.51.100.21", {"pending", "redis_ticket"}),
])
def test_all_with_each_filter_rejects_only_what_matches(tree, flag, value, expected):
    made = {"pending": tree.ids["pending"], "ftp_export": queue(tree, "ftp", "export_blocklist"),
            "redis_ticket": queue(tree, "redis", "open_ticket")}
    out = cli.run(args(tree, "reject", "--all", flag, value))["approvals"]
    assert {i["id"] for i in out["items"]} == {made[k] for k in expected}
    assert pending(tree) == {made[k] for k in made if k not in expected}
    # The expired item is never selected.
    assert status(tree, tree.ids["overdue"]) == "pending"


def test_reject_all_alone_rejects_every_pending_item(tree):
    extra = queue(tree, "ftp", "export_blocklist")
    out = cli.run(args(tree, "reject", "--all"))["approvals"]
    assert sorted(i["id"] for i in out["items"]) == sorted([tree.ids["pending"], extra])
    assert pending(tree) == set()


def test_approve_all_with_a_filter_approves(tree):
    extra = queue(tree, "ftp", "export_blocklist")
    out = cli.run(args(tree, "approve", "--all", "--action", "export_blocklist"))["approvals"]
    assert out["ok"] == 2 and "error" not in out
    assert status(tree, extra) == "done" and status(tree, tree.ids["pending"]) == "done"
    blocked = (tree.reports / "blocklist" / "approved.txt").read_text().split()
    assert {"198.51.100.20", "198.51.100.21"} <= set(blocked)


@pytest.mark.parametrize("argv,error", [
    (["approve", "--all"], "approve --all needs at least one of --playbook, --action or "
                           "--source"),
    (["reject", "--playbook", "fixture_pb"], "--playbook, --action and --source select with "
                                             "--all"),
    (["reject", "--all", "a-000000000000"], "give approval ids or --all, not both"),
    (["reject", "--all", "--source", "198.51.100.0/24"], "--source must be an address or IPv6 "
                                                         "/64"),
])
def test_refused_selections_change_nothing(tree, capsys, argv, error):
    before = snapshot(tree.root)
    assert cli.main(args(tree, *argv)) == 2
    assert snapshot(tree.root) == before
    assert json.loads(capsys.readouterr().err)["approvals"] == {"error": error}


def test_more_than_the_bound_is_refused_with_the_count(tree, capsys, monkeypatch):
    ids = [f"a-{i:012x}" for i in range(respond.BULK_MAX + 1)]
    before = snapshot(tree.root)
    assert cli.main(args(tree, "reject", *ids)) == 2
    assert json.loads(capsys.readouterr().err)["approvals"] == {
        "error": "201 items matched; at most 200 are decided in one command"}
    monkeypatch.setattr(respond, "BULK_MAX", 1)
    queue(tree, "ftp", "export_blocklist")
    before = snapshot(tree.root)
    out = cli.run(args(tree, "reject", "--all"))
    assert out["approvals"] == {"error": "2 items matched; at most 1 are decided in one command"}
    assert snapshot(tree.root) == before


def test_exactly_the_bound_is_accepted(tree):
    ids = [f"a-{i:012x}" for i in range(respond.BULK_MAX)]
    out = cli.run(args(tree, "reject", *ids))["approvals"]
    assert out["total"] == respond.BULK_MAX and out["failed"] == respond.BULK_MAX


def test_dry_run_lists_what_would_be_decided_and_changes_nothing(tree, capsys):
    extra = queue(tree, "ftp", "export_blocklist")
    before = snapshot(tree.root)
    code = cli.main(args(tree, "approve", "--all", "--action", "export_blocklist", "--dry-run"))
    assert code == 0
    assert snapshot(tree.root) == before
    lines = capsys.readouterr().out.strip().splitlines()
    assert sorted(lines[:-1]) == sorted([
        f"{tree.ids['pending']}  export_blocklist  198.51.100.21  would approve",
        f"{extra}  export_blocklist  198.51.100.20  would approve"])
    assert lines[-1] == "dry run, nothing decided: 2 of 2 would be approved"
    # Named ids: the overdue one is reported as not pending, still without writing.
    out = cli.run(args(tree, "reject", "--dry-run", tree.ids["overdue"], tree.ids["pending"]))
    assert [i["result"] for i in out["approvals"]["items"]] == [
        f"{tree.ids['overdue']} is expired, not pending", "would reject"]
    assert snapshot(tree.root) == before


def test_one_id_keeps_the_single_item_answer(tree):
    out = cli.run(args(tree, "reject", tree.ids["pending"]))
    assert out["approval"]["status"] == "rejected" and "approvals" not in out
    assert "batch" not in audit(tree, tree.ids["pending"])[0]


def test_the_filters_and_extra_ids_belong_to_approve_and_reject_only(tree):
    for argv in (["queue", "--playbook", "x"], ["unblock", "198.51.100.7", "198.51.100.8"],
                 ["queue", "--source", "198.51.100.7"], ["enforce", "198.51.100.7", "x", "y"]):
        with pytest.raises(SystemExit):
            cli.run(args(tree, *argv))


def test_an_unexpected_error_in_one_item_never_stops_the_rest(tree, monkeypatch):
    first, second = tree.ids["pending"], queue(tree, "ftp", "export_blocklist")
    real = respond.reject

    def flaky(aid, *a, **kw):
        if aid == first:
            raise OSError("disk full")
        return real(aid, *a, **kw)

    monkeypatch.setattr(respond, "reject", flaky)
    out = cli.run(args(tree, "reject", first, second))["approvals"]
    assert [i["result"] for i in out["items"]] == ["error: OSError", "rejected"]
    assert status(tree, second) == "rejected" and "error" in out
