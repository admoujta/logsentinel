import json

import pytest

from logsentinel.evidence import IngestionError
from logsentinel.framing import json_records, lines


@pytest.mark.parametrize("size", [1, 3, 256])
def test_split_lines(size):
    raw = b"abc\r\n\n" + b"x" * 1000 + b"\nend"
    chunks = (raw[i : i + size] for i in range(0, len(raw), size))
    assert list(lines(chunks, 3)) == [b"abc", b"", None, b"end"]


@pytest.mark.parametrize("single", [False, True])
def test_json_boundaries(single):
    obj = {"key": ['",]\\', {"inner": "ë"}]}
    raw = json.dumps(obj if single else [obj, obj], indent=2, ensure_ascii=False).encode()
    chunks = (raw[i : i + 1] for i in range(len(raw)))
    assert [json.loads(item) for item in json_records(chunks, 200)] == [obj] * (1 if single else 2)


@pytest.mark.parametrize("raw", [b"", b"  ", b"[]"])
def test_empty(raw):
    assert list(json_records([raw], 10)) == []


def test_json_limit_and_recovery():
    assert list(json_records([b'[{"x":1},{}]'], 2)) == [None, b"{}"]


@pytest.mark.parametrize("raw", [b"[", b"[1,]", b"[,]", b"{}{}", b"[{]", b"[]x", b"[" * 70, b"1"])
def test_invalid_framing(raw):
    with pytest.raises(IngestionError):
        list(json_records([raw], 10))
