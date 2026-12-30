import hashlib
import os
from pathlib import Path

import pytest

from logsentinel.evidence import BLOCK, IngestionError, Limits, evidence, new_file


def test_digest_and_bounded_reads(tmp_path):
    path = tmp_path / "source"
    raw = b"a" * BLOCK + b"\x00\r\n"
    path.write_bytes(raw)
    with evidence(path, Limits(file_bytes=len(raw))) as source:
        assert source.sha256 == hashlib.sha256(raw).hexdigest()
        assert list(source.chunks) == [raw[:BLOCK], raw[BLOCK:]]
    assert path.read_bytes() == raw


@pytest.mark.parametrize("kind", ["link", "parent", "directory", "fifo", "missing", "escape"])
def test_reject_unsafe_paths(tmp_path, kind):
    path = tmp_path / "input"
    if kind == "link":
        path.symlink_to(tmp_path / "real")
    elif kind == "parent":
        path.symlink_to(tmp_path)
        path = path / "child"
    elif kind == "directory":
        path.mkdir()
    elif kind == "fifo":
        os.mkfifo(path)
    elif kind == "escape":
        path = tmp_path / ".." / "input"
    with pytest.raises(IngestionError), evidence(path, Limits()):
        pytest.fail("unsafe path accepted")


@pytest.mark.parametrize("change", ["rewrite", "grow", "truncate", "replace", "remove"])
def test_modifications_abort(tmp_path, change):
    path = tmp_path / "demo"
    path.write_bytes(b"abc")
    with pytest.raises(IngestionError, match="source_changed"), evidence(path, Limits()) as source:
        if change == "replace":
            other = tmp_path / "new"
            other.write_bytes(b"abc")
            other.replace(path)
        elif change == "remove":
            path.unlink()
        else:
            path.write_bytes({"rewrite": b"xyz", "grow": b"abcd", "truncate": b""}[change])
        list(source.chunks)


def test_limits_and_output(tmp_path):
    with pytest.raises(IngestionError, match="invalid_limits"):
        Limits(record_bytes=0)
    path = tmp_path / "data" / "file"
    with new_file(path) as out:
        out.write(b"abc")
    with pytest.raises(IngestionError, match="output_exists"), new_file(path):
        pytest.fail("overwritten")
    with (
        pytest.raises(IngestionError, match="file_too_large"),
        evidence(path, Limits(file_bytes=2)),
    ):
        pytest.fail("oversize file accepted")
    assert path.read_bytes() == b"abc"


def test_reject_uri_before_creating_directories(tmp_path, monkeypatch):

    monkeypatch.chdir(tmp_path)
    with pytest.raises(IngestionError, match="unsafe_path"), new_file(Path("file:///demo.jsonl")):
        pytest.fail("URI accepted")
    assert not list(tmp_path.iterdir())


def test_parent_replaced_after_read(tmp_path):
    directory = tmp_path / "original"
    directory.mkdir()
    path = directory / "demo"
    path.write_bytes(b"same")
    with pytest.raises(IngestionError, match="source_changed"), evidence(path, Limits()) as source:
        assert list(source.chunks) == [b"same"]
        directory.rename(tmp_path / "moved")
        directory.mkdir()
        path.write_bytes(b"same")


def test_substitution_at_open(tmp_path, monkeypatch):
    path = tmp_path / "source"
    path.write_bytes(b"demo")
    original_open = os.open

    def replace_at_open(name, flags, **kwargs):
        if name == "source":
            path.rename(tmp_path / "original")
            path.write_bytes(b"demo")
        return original_open(name, flags, **kwargs)

    monkeypatch.setattr(os, "open", replace_at_open)
    with pytest.raises(IngestionError, match="source_changed"), evidence(path, Limits()):
        pytest.fail("substituted source accepted")


def test_replacement_before_replay(tmp_path):
    path = tmp_path / "demo"
    path.write_bytes(b"demo")
    with evidence(path, Limits()) as source:
        assert list(source.chunks) == [b"demo"]
    replacement = tmp_path / "other"
    replacement.write_bytes(b"demo")
    replacement.replace(path)
    with (
        pytest.raises(IngestionError, match="source_changed"),
        evidence(path, Limits(), replay_of=source),
    ):
        pytest.fail("substitution accepted")


def test_missing_no_follow_fails_closed(tmp_path, monkeypatch):
    monkeypatch.delattr(os, "O_NOFOLLOW")
    with (
        pytest.raises(IngestionError, match="unsupported_platform"),
        evidence(tmp_path / "demo", Limits()),
    ):
        pytest.fail("unprotected open")


def test_incomplete_consumption_cannot_verify(tmp_path):
    path = tmp_path / "demo"
    path.write_bytes(b"a" * (BLOCK + 1))
    with pytest.raises(IngestionError, match="source_changed"), evidence(path, Limits()) as source:
        assert len(next(source.chunks)) == BLOCK
