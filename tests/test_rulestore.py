"""The rule store: reading rule files from a file, an archive or a folder under every check,
the store's layout and swap, the readers, and hostile archives.

Every rule here is a tiny synthetic Sigma, YARA or STIX example."""

from __future__ import annotations

import datetime
import gzip
import hashlib
import io
import json
import os
import stat
import struct
import tarfile
import zipfile
from pathlib import Path

import pytest

from agents import rulestore

NOW = datetime.datetime(2026, 11, 20, 12, 0, tzinfo=datetime.timezone.utc)
LATER = NOW + datetime.timedelta(hours=24)
MARKER = "RULE-TEXT-MARKER-c41f2e"

SIGMA = f"""\
title: Synthetic shell download
id: 00000000-0000-4000-8000-0000000000a1
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|contains: {MARKER}
  condition: selection
level: medium
"""
SIGMA_2 = SIGMA.replace("medium", "high")
YARA = f'rule synthetic_marker {{ strings: $a = "{MARKER}" condition: $a }}\n'
STIX = json.dumps({"type": "bundle", "id": "bundle--00000000-0000-4000-8000-0000000000e1",
                   "objects": [{"type": "indicator", "spec_version": "2.1",
                                "id": "indicator--00000000-0000-4000-8000-0000000000e2",
                                "pattern": f"[file:name = '{MARKER}']",
                                "pattern_type": "stix", "valid_from": "2026-01-01T00:00:00Z",
                                "created": "2026-01-01T00:00:00Z",
                                "modified": "2026-01-01T00:00:00Z"}]})


def name_of(text: str, ext: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:32] + ext


# ---- archive builders ----------------------------------------------------------------------

def make_zip(entries, compression=zipfile.ZIP_DEFLATED) -> bytes:
    """``entries``: (name, bytes or str) or a ZipInfo with its data."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as zf:
        for item in entries:
            if isinstance(item[0], zipfile.ZipInfo):
                zf.writestr(item[0], item[1])
            else:
                name, data = item
                zf.writestr(name, data)
    return buf.getvalue()


def make_tar(members, gz=True) -> bytes:
    """``members``: (TarInfo, bytes or None)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz" if gz else "w") as tf:
        for info, data in members:
            if data is not None:
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            else:
                tf.addfile(info)
    return buf.getvalue()


def reg(name: str, data: str | bytes):
    data = data.encode() if isinstance(data, str) else data
    return tarfile.TarInfo(name), data


def special(name: str, kind: bytes, linkname: str = ""):
    info = tarfile.TarInfo(name)
    info.type = kind
    info.linkname = linkname
    return info, None


def collect(kind, fmt, **kw):
    sink = {}
    tally = rulestore.collect(kind, fmt, sink=lambda n, d: sink.__setitem__(n, d), **kw)
    return tally, sink


# ---- what is kept --------------------------------------------------------------------------

@pytest.mark.parametrize("kind,text,ext", [("sigma", SIGMA, ".yml"), ("yara", YARA, ".yar"),
                                            ("stix", STIX, ".json")])
def test_a_single_file_is_kept_under_a_name_made_from_its_content(kind, text, ext):
    tally, sink = collect(kind, "file", body=text.encode())
    assert list(sink) == [name_of(text, ext)] and sink[name_of(text, ext)] == text.encode()
    assert tally.kept == {name_of(text, ext): len(text)} and not tally.left_out


def test_a_single_file_that_is_not_utf8_or_an_archive_is_left_out():
    tally, sink = collect("yara", "file", body=b"\xff\xfe rule x {}")
    assert not sink and tally.left_out == {rulestore.NOT_UTF8: 1}
    tally, sink = collect("sigma", "file", body=make_zip([("a.yml", SIGMA)]))
    assert not sink and tally.left_out == {rulestore.NESTED: 1}


def test_a_zip_keeps_its_kind_s_extensions_and_counts_the_rest():
    body = make_zip([("rules/linux/a.yml", SIGMA), ("rules/web/b.YAML", SIGMA_2),
                     ("README.md", "readme"), ("rules/c.yar", YARA), ("rules/", "")])
    tally, sink = collect("sigma", "archive", body=body)
    assert set(sink) == {name_of(SIGMA, ".yml"), name_of(SIGMA_2, ".yaml")}
    assert tally.left_out == {rulestore.EXTENSION: 2}


@pytest.mark.parametrize("kind,keep,drop", [
    ("yara", [("a.yar", YARA), ("b.yara", YARA + "\n")], [("a.yml", SIGMA), ("a.json", STIX)]),
    ("stix", [("bundle.json", STIX)], [("a.yml", SIGMA), ("a.yar", YARA)]),
])
def test_each_kind_keeps_only_its_extensions(kind, keep, drop):
    tally, sink = collect(kind, "archive", body=make_zip(keep + drop))
    assert len(sink) == len(keep) and tally.left_out == {rulestore.EXTENSION: len(drop)}


def test_a_tar_gz_and_a_plain_tar_are_read_by_content_not_name():
    members = [reg("rules/a.yml", SIGMA), reg("rules/b.yml", SIGMA_2), reg("notes.txt", "x")]
    for body in (make_tar(members), make_tar(members, gz=False)):
        tally, sink = collect("sigma", "archive", body=body)
        assert set(sink) == {name_of(SIGMA, ".yml"), name_of(SIGMA_2, ".yml")}
        assert tally.left_out == {rulestore.EXTENSION: 1}


def test_a_tar_gz_cut_after_a_whole_entry_is_refused():
    """A cut download can end on an entry boundary; the gzip stream still has to finish."""
    import os
    members = [reg("a.yml", SIGMA + os.urandom(900).hex()),
               reg("b.yml", SIGMA_2 + os.urandom(900).hex()),
               reg("c.yml", SIGMA + os.urandom(900).hex())]
    body = make_tar(members)
    refused = 0
    for cut in range(len(body) - 1, 20, -37):
        try:
            _, sink = collect("sigma", "archive", body=body[:cut])
        except rulestore.RuleSourceError:
            refused += 1
            continue
        raise AssertionError(f"a body cut at {cut} of {len(body)} kept {len(sink)} files")
    assert refused > 10


def test_a_download_that_is_not_an_archive_is_refused():
    with pytest.raises(rulestore.RuleSourceError, match="neither a zip nor a tar.gz"):
        rulestore.collect("sigma", "archive", body=SIGMA.encode())


def test_a_damaged_archive_is_refused_with_fixed_text():
    body = make_tar([reg("a.yml", SIGMA)])
    with pytest.raises(rulestore.RuleSourceError) as exc:
        rulestore.collect("sigma", "archive", body=body[:40])
    assert "a.yml" not in str(exc.value)
    with pytest.raises(rulestore.RuleSourceError, match="zip archive does not read"):
        rulestore.collect("sigma", "archive", body=b"PK\x03\x04" + b"\x00" * 30)


@pytest.mark.filterwarnings("ignore:Duplicate name")
def test_duplicate_content_and_duplicate_names_are_left_out():
    body = make_zip([("a.yml", SIGMA), ("b.yml", SIGMA), ("c.yml", SIGMA_2),
                     ("c.yml", SIGMA_2 + "\n"), ("./c.yml", "other: 1\n")])
    tally, sink = collect("sigma", "archive", body=body)
    assert set(sink) == {name_of(SIGMA, ".yml"), name_of(SIGMA_2, ".yml")}
    assert tally.left_out == {rulestore.DUPLICATE_CONTENT: 1, rulestore.DUPLICATE_NAME: 2}


# ---- hostile archives ----------------------------------------------------------------------

@pytest.mark.parametrize("name", ["/etc/rule.yml", "../rule.yml", "rules/../../rule.yml",
                                  "C:/rules/rule.yml", "..\\..\\rule.yml", "\\abs\\rule.yml"])
def test_absolute_paths_and_dot_dot_are_left_out_of_a_zip_and_a_tar(name):
    tally, sink = collect("sigma", "archive", body=make_zip([(name, SIGMA), ("ok.yml", SIGMA_2)]))
    assert list(sink) == [name_of(SIGMA_2, ".yml")]
    assert tally.left_out == {rulestore.UNSAFE_PATH: 1}
    tally, sink = collect("sigma", "archive",
                          body=make_tar([reg(name, SIGMA), reg("ok.yml", SIGMA_2)]))
    assert list(sink) == [name_of(SIGMA_2, ".yml")]
    assert tally.left_out == {rulestore.UNSAFE_PATH: 1}


@pytest.mark.parametrize("name", ["rules/a\nb.yml", "rules/\x1b[31m.yml", "rules/a\tb.yml",
                                  "rules/a\u202eb.yml", "rules/a\x7fb.yml"])
def test_names_with_control_characters_are_left_out(name):
    tally, sink = collect("sigma", "archive",
                          body=make_tar([reg(name, SIGMA), reg("ok.yml", SIGMA_2)]))
    assert list(sink) == [name_of(SIGMA_2, ".yml")]
    assert tally.left_out == {rulestore.CONTROL: 1}


def test_zip_names_with_control_characters_are_left_out():
    tally, sink = collect("sigma", "archive",
                          body=make_zip([("rules/a\x07.yml", SIGMA), ("ok.yml", SIGMA_2)]))
    assert list(sink) == [name_of(SIGMA_2, ".yml")]
    assert tally.left_out == {rulestore.CONTROL: 1}


def test_tar_links_and_device_entries_are_left_out_and_never_read():
    members = [special("link.yml", tarfile.SYMTYPE, "/etc/passwd"),
               special("hard.yml", tarfile.LNKTYPE, "ok.yml"),
               special("dev.yml", tarfile.CHRTYPE), special("blk.yml", tarfile.BLKTYPE),
               special("fifo.yml", tarfile.FIFOTYPE), reg("ok.yml", SIGMA)]
    tally, sink = collect("sigma", "archive", body=make_tar(members))
    assert list(sink) == [name_of(SIGMA, ".yml")]
    assert tally.left_out == {rulestore.LINK: 2, rulestore.SPECIAL: 3}


def test_a_zip_symlink_is_left_out():
    info = zipfile.ZipInfo("link.yml")
    info.create_system = 3
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    tally, sink = collect("sigma", "archive",
                          body=make_zip([(info, "/etc/passwd"), ("ok.yml", SIGMA)]))
    assert list(sink) == [name_of(SIGMA, ".yml")]
    assert tally.left_out == {rulestore.LINK: 1}


def test_an_archive_inside_the_archive_is_left_out_by_name_and_by_content():
    inner_zip = make_zip([("inner.yml", SIGMA_2)])
    inner_tgz = make_tar([reg("inner.yml", SIGMA_2)])
    body = make_zip([("nested.zip", inner_zip), ("nested.tar.gz", inner_tgz),
                     ("disguised.yml", inner_zip), ("disguised2.yaml", inner_tgz),
                     ("ok.yml", SIGMA)])
    tally, sink = collect("sigma", "archive", body=body)
    assert list(sink) == [name_of(SIGMA, ".yml")]
    assert tally.left_out == {rulestore.NESTED: 4}
    assert name_of(SIGMA_2, ".yml") not in sink


def test_the_entry_count_cap_refuses_the_archive(monkeypatch):
    monkeypatch.setattr(rulestore, "MAX_ENTRIES", 5)
    body = make_zip([(f"r{i}.yml", SIGMA + f"#{i}\n") for i in range(6)])
    with pytest.raises(rulestore.RuleSourceError, match="more than 5 entries"):
        rulestore.collect("sigma", "archive", body=body)
    body = make_tar([reg(f"r{i}.yml", SIGMA + f"#{i}\n") for i in range(6)])
    with pytest.raises(rulestore.RuleSourceError, match="more than 5 entries"):
        rulestore.collect("sigma", "archive", body=body)
    tally, _ = collect("sigma", "archive",
                       body=make_zip([(f"r{i}.yml", SIGMA + f"#{i}\n") for i in range(5)]))
    assert len(tally.kept) == 5


def test_the_per_file_cap_leaves_a_large_file_out(monkeypatch):
    monkeypatch.setattr(rulestore, "MAX_FILE_BYTES", 1000)
    big = SIGMA + "#" * 1000 + "\n"
    for body in (make_zip([("big.yml", big), ("ok.yml", SIGMA)]),
                 make_tar([reg("big.yml", big), reg("ok.yml", SIGMA)])):
        tally, sink = collect("sigma", "archive", body=body)
        assert list(sink) == [name_of(SIGMA, ".yml")]
        assert tally.left_out == {rulestore.TOO_LARGE: 1}
    tally, sink = collect("sigma", "file", body=big.encode())
    assert not sink and tally.left_out == {rulestore.TOO_LARGE: 1}


def test_the_total_cap_refuses_the_archive(monkeypatch):
    monkeypatch.setattr(rulestore, "MAX_TOTAL_BYTES", 4000)
    files = [(f"r{i}.yml", SIGMA + "#" * 900 + f"{i}\n") for i in range(4)]
    with pytest.raises(rulestore.RuleSourceError, match="more than 4000 bytes"):
        rulestore.collect("sigma", "archive", body=make_zip(files))
    with pytest.raises(rulestore.RuleSourceError, match="more than 4000 bytes"):
        rulestore.collect("sigma", "archive", body=make_tar([reg(n, d) for n, d in files]))


def test_the_total_cap_counts_left_out_tar_entries_too(monkeypatch):
    monkeypatch.setattr(rulestore, "MAX_TOTAL_BYTES", 100_000)
    body = make_tar([reg("filler.bin", os.urandom(150_000)), reg("ok.yml", SIGMA)])
    with pytest.raises(rulestore.RuleSourceError, match="once decompressed"):
        rulestore.collect("sigma", "archive", body=body)


def test_a_compression_bomb_is_refused_by_its_ratio(monkeypatch):
    monkeypatch.setattr(rulestore, "RATIO_FLOOR", 64 * 1024)
    zeros = b"\x00" * (4 * 1024 * 1024)
    with pytest.raises(rulestore.RuleSourceError, match="compression ratio"):
        rulestore.collect("sigma", "archive", body=make_zip([("bomb.yml", zeros)]))
    with pytest.raises(rulestore.RuleSourceError, match="compression ratio"):
        rulestore.collect("sigma", "archive", body=make_tar([reg("bomb.yml", zeros)]))


def test_a_plain_tar_is_not_held_to_the_ratio():
    tally, sink = collect("sigma", "archive",
                          body=make_tar([reg("a.yml", SIGMA + " " * 200_000)], gz=False))
    assert len(sink) == 1


def _zip_with_central_size(data: bytes, declared: int) -> bytes:
    body = bytearray(make_zip([("a.yml", data)], zipfile.ZIP_STORED))
    at = body.find(b"PK\x01\x02")
    struct.pack_into("<L", body, at + 24, declared)
    return bytes(body)


@pytest.mark.parametrize("delta", [-10, 10])
def test_a_zip_entry_whose_declared_size_differs_from_its_data_is_left_out(delta):
    body = _zip_with_central_size(SIGMA.encode(), len(SIGMA) + delta)
    tally, sink = collect("sigma", "archive", body=body)
    assert not sink and tally.left_out == {rulestore.SIZE_MISMATCH: 1}


def test_an_encrypted_zip_entry_is_left_out():
    body = bytearray(make_zip([("a.yml", SIGMA), ("b.yml", SIGMA_2)], zipfile.ZIP_STORED))
    for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        at = body.find(sig)
        flags = struct.unpack_from("<H", body, at + off)[0]
        struct.pack_into("<H", body, at + off, flags | 1)
    tally, sink = collect("sigma", "archive", body=bytes(body))
    assert list(sink) == [name_of(SIGMA_2, ".yml")]
    assert tally.left_out == {rulestore.ENCRYPTED: 1}


def test_a_hostile_archive_never_writes_outside_the_store(tmp_path):
    body = make_tar([reg("../../escape.yml", SIGMA), reg("/tmp/escape2.yml", SIGMA),
                     special("ln.yml", tarfile.SYMTYPE, str(tmp_path / "target")),
                     reg("ok.yml", SIGMA_2)])
    root = tmp_path / "state" / "rules"
    rulestore.build(root, "hostile", "sigma", "archive", body=body, fetched_at=NOW,
                    expires_at=LATER)
    assert not (tmp_path / "escape.yml").exists() and not (tmp_path / "target").exists()
    files = sorted(p.name for p in (root / "hostile").iterdir())
    assert files == sorted([name_of(SIGMA_2, ".yml"), "manifest.json"])


# ---- folders -------------------------------------------------------------------------------

def test_a_folder_is_read_without_following_links(tmp_path):
    src = tmp_path / "my-rules"
    (src / "linux").mkdir(parents=True)
    (src / "linux" / "a.yml").write_text(SIGMA)
    (src / "b.yaml").write_text(SIGMA_2)
    (src / "notes.txt").write_text("x")
    (src / ".git").mkdir()
    (src / ".git" / "c.yml").write_text("hidden: 1\n")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.yml").write_text("secret: 1\n")
    os.symlink(outside / "secret.yml", src / "link.yml")
    os.symlink(outside, src / "linked-dir")
    os.mkfifo(src / "pipe.yml")
    tally, sink = collect("sigma", "folder", folder=str(src))
    assert set(sink) == {name_of(SIGMA, ".yml"), name_of(SIGMA_2, ".yaml")}
    assert tally.left_out == {rulestore.EXTENSION: 1, rulestore.LINK: 2, rulestore.SPECIAL: 1}


def test_a_folder_that_is_a_link_or_not_a_folder_is_refused(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (real / "a.yml").write_text(SIGMA)
    os.symlink(real, tmp_path / "link")
    with pytest.raises(rulestore.RuleSourceError, match="cannot be opened"):
        rulestore.collect("sigma", "folder", folder=str(tmp_path / "link"))
    with pytest.raises(rulestore.RuleSourceError, match="cannot be opened"):
        rulestore.collect("sigma", "folder", folder=str(real / "a.yml"))
    with pytest.raises(rulestore.RuleSourceError, match="absolute"):
        rulestore.collect("sigma", "folder", folder="relative/rules")
    with pytest.raises(rulestore.RuleSourceError, match=r"\.\."):
        rulestore.collect("sigma", "folder", folder=str(real / ".." / "real"))


def test_a_folder_deeper_than_the_cap_is_left_out(tmp_path, monkeypatch):
    monkeypatch.setattr(rulestore, "MAX_DEPTH", 2)
    deep = tmp_path / "r" / "a" / "b" / "c"
    deep.mkdir(parents=True)
    (deep / "x.yml").write_text(SIGMA)
    (tmp_path / "r" / "a" / "y.yml").write_text(SIGMA_2)
    tally, sink = collect("sigma", "folder", folder=str(tmp_path / "r"))
    assert list(sink) == [name_of(SIGMA_2, ".yml")]
    assert tally.left_out == {rulestore.TOO_DEEP: 1}


# ---- the store -----------------------------------------------------------------------------

def build(root, body, sid="src", **kw):
    kw.setdefault("fetched_at", NOW)
    kw.setdefault("expires_at", LATER)
    return rulestore.build(root, sid, "sigma", "archive", body=body, **kw)


def test_the_store_layout_modes_and_manifest(tmp_path):
    state = tmp_path / "state"
    root = rulestore.root_of(state)
    build(root, make_zip([("a.yml", SIGMA), ("b.yml", SIGMA_2), ("c.md", "x")]))
    folder = root / "src"
    assert folder.is_symlink() and folder.is_dir()
    assert stat.S_IMODE(os.stat(folder).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(root).st_mode) == 0o700
    for p in folder.iterdir():
        assert stat.S_IMODE(os.lstat(p).st_mode) == 0o600
    doc = json.loads((folder / "manifest.json").read_text())
    names = sorted([name_of(SIGMA, ".yml"), name_of(SIGMA_2, ".yml")])
    assert doc["source_id"] == "src" and doc["kind"] == "sigma" and doc["format"] == "archive"
    assert doc["fetched_at"] == "2026-11-20T12:00:00Z"
    assert doc["expires_at"] == "2026-11-21T12:00:00Z"
    assert doc["file_count"] == 2 and doc["total_bytes"] == len(SIGMA) + len(SIGMA_2)
    assert doc["left_out"] == {rulestore.EXTENSION: 1}
    assert doc["digest"] == hashlib.sha256("\n".join(names).encode()).hexdigest()
    assert [n for n, _ in doc["files"]] == names
    assert MARKER not in (folder / "manifest.json").read_text()


def test_a_refresh_swaps_in_a_new_copy_over_an_existing_one(tmp_path):
    state = tmp_path / "state"
    root = rulestore.root_of(state)
    build(root, make_zip([("a.yml", SIGMA)]))
    first = os.readlink(root / "src")
    build(root, make_zip([("b.yml", SIGMA_2)]))
    second = os.readlink(root / "src")
    assert first != second
    # The copy it replaced stays until the next refresh, for a reader that started on it.
    assert (root / first).is_dir()
    assert [n for n, _ in rulestore.rule_files(state, "src", now=NOW)] == \
        [name_of(SIGMA_2, ".yml")]
    build(root, make_zip([("a.yml", SIGMA)]))
    assert not (root / first).exists() and (root / second).is_dir()
    versions = [p.name for p in root.iterdir() if p.name.startswith(".src.")]
    assert len(versions) == 2


def test_a_failed_clean_up_after_the_swap_keeps_the_new_copy(tmp_path, monkeypatch):
    state = tmp_path / "state"
    root = rulestore.root_of(state)
    build(root, make_zip([("a.yml", SIGMA)]))

    def broken(*a, **kw):
        raise OSError("clean-up failed")

    monkeypatch.setattr(rulestore, "_prune", broken)
    build(root, make_zip([("b.yml", SIGMA_2)]))
    assert [n for n, _ in rulestore.rule_files(state, "src", now=NOW)] == \
        [name_of(SIGMA_2, ".yml")]
    rulestore.record_error(root, "fresh", "sigma", "archive", "HTTP 500", NOW)
    assert rulestore.source_info(root, "fresh", NOW).last_error == "HTTP 500"


def test_a_failed_refresh_keeps_the_last_good_copy_and_its_error(tmp_path):
    state = tmp_path / "state"
    root = rulestore.root_of(state)
    build(root, make_zip([("a.yml", SIGMA)]))
    before = os.readlink(root / "src")
    with pytest.raises(rulestore.RuleSourceError):
        build(root, b"not an archive")
    with pytest.raises(rulestore.RuleSourceError, match="no rule file was kept"):
        build(root, make_zip([("readme.md", "x")]))
    assert os.readlink(root / "src") == before
    assert [p.name for p in root.iterdir() if p.name.startswith(".src.")] == [before]
    rulestore.record_error(root, "src", "sigma", "archive", "HTTP 500", NOW)
    info = rulestore.source_info(root, "src", NOW)
    assert info.last_error == "HTTP 500" and info.file_count == 1 and not info.stale
    assert [n for n, _ in rulestore.rule_files(state, "src", now=NOW)] == \
        [name_of(SIGMA, ".yml")]


def test_an_empty_archive_is_kept_only_with_allow_empty(tmp_path):
    root = rulestore.root_of(tmp_path)
    build(root, make_zip([("readme.md", "x")]), allow_empty=True)
    assert rulestore.source_info(root, "src", NOW).file_count == 0


def test_an_error_before_any_fetch_is_recorded_without_rules(tmp_path):
    root = rulestore.root_of(tmp_path)
    rulestore.record_error(root, "new-src", "yara", "file", "HTTP 404", NOW)
    info = rulestore.source_info(root, "new-src", NOW)
    assert info.last_error == "HTTP 404" and info.fetched_at is None and info.file_count == 0
    assert not info.stale
    assert list(rulestore.rule_files(tmp_path, "new-src", now=NOW)) == []
    rulestore.build(root, "new-src", "yara", "file", body=YARA.encode(), fetched_at=NOW,
                    expires_at=LATER)
    info = rulestore.source_info(root, "new-src", NOW)
    assert info.last_error is None and info.file_count == 1


def test_touch_renews_a_copy_and_refuses_without_one(tmp_path):
    root = rulestore.root_of(tmp_path)
    with pytest.raises(rulestore.RuleSourceError):
        rulestore.touch(root, "src", fetched_at=NOW, expires_at=LATER)
    build(root, make_zip([("a.yml", SIGMA)]), expires_at=NOW + datetime.timedelta(hours=1))
    later = NOW + datetime.timedelta(hours=5)
    assert rulestore.source_info(root, "src", later).stale
    rulestore.touch(root, "src", fetched_at=later, expires_at=later + datetime.timedelta(hours=9))
    assert not rulestore.source_info(root, "src", later).stale


def test_an_expired_source_reads_as_stale_and_yields_no_rules(tmp_path):
    root = rulestore.root_of(tmp_path)
    build(root, make_zip([("a.yml", SIGMA)]))
    after = LATER + datetime.timedelta(seconds=1)
    assert rulestore.source_info(root, "src", after).stale
    assert list(rulestore.rule_files(tmp_path, "src", now=after)) == []
    assert len(list(rulestore.rule_files(tmp_path, "src", now=NOW))) == 1


def test_readers_honour_only_and_kind(tmp_path):
    root = rulestore.root_of(tmp_path)
    build(root, make_zip([("a.yml", SIGMA)]), sid="sig")
    rulestore.build(root, "yar", "yara", "file", body=YARA.encode(), fetched_at=NOW,
                    expires_at=LATER)
    assert [s.source_id for s in rulestore.sources(tmp_path, "sigma", now=NOW)] == ["sig"]
    assert [s.source_id for s in rulestore.sources(tmp_path, now=NOW)] == ["sig", "yar"]
    assert rulestore.sources(tmp_path, "sigma", only=["yar"], now=NOW) == []
    assert list(rulestore.rule_files(tmp_path, "sig", only=["yar"], now=NOW)) == []
    assert [d for _, d in rulestore.rule_files(tmp_path, "yar", only=["yar"], now=NOW)] == \
        [YARA.encode()]


@pytest.mark.parametrize("sid", ["../x", "src/..", "", "Src", "a" * 49, ".src"])
def test_a_bad_source_id_reads_nothing_and_builds_nothing(tmp_path, sid):
    root = rulestore.root_of(tmp_path)
    build(root, make_zip([("a.yml", SIGMA)]))
    assert list(rulestore.rule_files(tmp_path, sid, now=NOW)) == []
    with pytest.raises(rulestore.RuleSourceError):
        build(root, make_zip([("a.yml", SIGMA)]), sid=sid)


def test_a_tampered_or_foreign_file_in_the_store_is_not_yielded(tmp_path):
    root = rulestore.root_of(tmp_path)
    build(root, make_zip([("a.yml", SIGMA), ("b.yml", SIGMA_2)]))
    folder = root / "src"
    target = folder / name_of(SIGMA, ".yml")
    os.chmod(target, 0o600)
    target.write_text(SIGMA.replace("medium", "lowww"))
    (folder / "extra.yml").write_text("extra: 1\n")
    got = [n for n, _ in rulestore.rule_files(tmp_path, "src", now=NOW)]
    assert got == [name_of(SIGMA_2, ".yml")]


def test_a_link_in_place_of_a_stored_file_is_not_followed(tmp_path):
    root = rulestore.root_of(tmp_path)
    build(root, make_zip([("a.yml", SIGMA)]))
    target = root / "src" / name_of(SIGMA, ".yml")
    outside = tmp_path / "outside.yml"
    outside.write_text(SIGMA)
    target.unlink()
    os.symlink(outside, target)
    assert list(rulestore.rule_files(tmp_path, "src", now=NOW)) == []


def test_a_link_pointing_outside_the_store_is_not_a_source(tmp_path):
    root = rulestore.root_of(tmp_path)
    root.mkdir(parents=True)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    os.symlink(elsewhere, root / "src")
    assert rulestore.source_info(root, "src", NOW) is None
    assert list(rulestore.rule_files(tmp_path, "src", now=NOW)) == []


def test_remove_source_takes_out_every_copy(tmp_path):
    root = rulestore.root_of(tmp_path)
    build(root, make_zip([("a.yml", SIGMA)]))
    build(root, make_zip([("b.yml", SIGMA_2)]))
    build(root, make_zip([("a.yml", SIGMA)]), sid="other")
    rulestore.remove_source(root, "src")
    assert rulestore.stored_ids(root) == ["other"]
    assert not [p for p in root.iterdir() if p.name.startswith(".src.")]


def test_a_store_folder_that_is_a_link_is_refused(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "state").mkdir()
    os.symlink(real, tmp_path / "state" / "rules")
    with pytest.raises(rulestore.RuleSourceError, match="is a link"):
        build(rulestore.root_of(tmp_path / "state"), make_zip([("a.yml", SIGMA)]))


def test_no_rule_text_or_entry_name_reaches_the_tally_or_manifest(tmp_path):
    secret_name = f"rules/{MARKER}.yml"
    body = make_zip([(secret_name, SIGMA), (f"{MARKER}.txt", MARKER),
                     (f"../{MARKER}.yml", SIGMA_2), (f"{MARKER}\x01.yml", SIGMA_2)])
    root = rulestore.root_of(tmp_path)
    tally = build(root, body)
    assert MARKER not in repr(tally.kept) + repr(dict(tally.left_out))
    manifest = (root / "src" / "manifest.json").read_text()
    assert MARKER not in manifest
    assert MARKER not in repr(rulestore.source_info(root, "src", NOW))
    with pytest.raises(rulestore.RuleSourceError) as exc:
        rulestore.collect("sigma", "archive", body=gzip.compress(MARKER.encode()))
    assert MARKER not in str(exc.value)


def test_the_store_files_are_never_named_from_the_archive(tmp_path):
    root = rulestore.root_of(tmp_path)
    build(root, make_zip([("rules/linux/my_rule.yml", SIGMA)]))
    names = {p.name for p in (root / "src").iterdir()}
    assert names == {name_of(SIGMA, ".yml"), "manifest.json"}
    assert not any("my_rule" in n for n in names)


def test_folder_paths_are_checked():
    for bad in ("", "rules", "/a/../b", " /a", "/a\n", "/" + "a" * 1100):
        with pytest.raises(ValueError):
            rulestore.check_folder_path(bad)
    assert rulestore.check_folder_path("/srv/winnie-rules/mine") == "/srv/winnie-rules/mine"


def test_the_store_path_is_beside_the_state(tmp_path):
    assert rulestore.root_of(tmp_path) == Path(tmp_path) / "rules"
