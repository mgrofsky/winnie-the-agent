"""``agents.statefile``'s synced writes: the file, its folder and, for a folder the write
creates, that folder's parent are each synced to disk."""

from __future__ import annotations

import hashlib
import json
import os

from agents import statefile


def _synced(monkeypatch) -> list:
    """Patch ``os.fsync`` to record the (device, inode) of each synced descriptor."""
    seen = []
    real = os.fsync

    def fsync(fd):
        st = os.fstat(fd)
        seen.append((st.st_dev, st.st_ino))
        return real(fd)

    monkeypatch.setattr(statefile.os, "fsync", fsync)
    return seen


def _key(path) -> tuple:
    st = os.stat(path)
    return st.st_dev, st.st_ino


def test_a_new_audit_folder_is_synced_into_its_parent(tmp_path, monkeypatch):
    reports = tmp_path / "reports"
    reports.mkdir()
    seen = _synced(monkeypatch)
    record = reports / "response" / "20261120T120000Z-indicators-abc123.json"
    statefile.write_audit(record, {"indicators": {"change": "c-1"}})
    assert json.loads(record.read_text()) == {"indicators": {"change": "c-1"}}
    assert _key(record) in seen
    assert _key(reports / "response") in seen
    assert _key(reports) in seen
    assert _key(tmp_path) not in seen


def test_every_folder_a_write_creates_is_synced_into_its_parent(tmp_path, monkeypatch):
    seen = _synced(monkeypatch)
    record = tmp_path / "reports" / "response" / "r.json"
    statefile.write_audit(record, {})
    for folder in (record.parent, tmp_path / "reports", tmp_path):
        assert _key(folder) in seen


def test_an_existing_folder_syncs_only_itself(tmp_path, monkeypatch):
    (tmp_path / "reports" / "response").mkdir(parents=True)
    seen = _synced(monkeypatch)
    record = tmp_path / "reports" / "response" / "r.json"
    statefile.write_audit(record, {})
    assert _key(record.parent) in seen
    assert _key(tmp_path / "reports") not in seen


def test_a_file_over_the_cap_has_a_digest_that_follows_a_change_past_the_cap(tmp_path):
    path = tmp_path / "big.toml"
    path.write_bytes(b"a" * 64 + b"tail one")
    first = statefile.read(path, 16)
    assert first.over and len(first.raw) == 17
    path.write_bytes(b"a" * 64 + b"tail two!")
    second = statefile.read(path, 16)
    assert second.raw == first.raw and second.sha256 != first.sha256
    # A file within the cap is still the digest of its bytes.
    path.write_bytes(b"small")
    assert statefile.read(path, 16).sha256 == hashlib.sha256(b"small").hexdigest()
