import hashlib
import os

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
