import json
from ipaddress import ip_address, ip_network

import pytest

from logsentinel.evidence import IngestionError
from logsentinel.ingestion import ingest
from logsentinel.synthetic import MAX_ROWS, generate


@pytest.mark.parametrize("ext", ["csv", "json", "jsonl", "ndjson", "ssh", "firewall"])
def test_round_trip(tmp_path, ext):
    first, second, third = [tmp_path / f"{prefix}.{ext}" for prefix in "abc"]
    generate(first, 17)
    generate(second, 17, 42)
    generate(third, 17, 7)
    assert first.read_bytes() == second.read_bytes() != third.read_bytes()
    result = ingest(first)
    assert (result.accepted, result.rejected) == (17, 0)
    with pytest.raises(IngestionError, match="output_exists"):
        generate(first, 1)
    assert first.read_bytes() == second.read_bytes()


def test_scenarios(tmp_path):
    path = tmp_path / "data" / "test.jsonl"
    generate(path, 8)
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    assert {row["action"] for row in rows} == {
        "login",
        "ssh_password",
        "firewall_allow",
        "firewall_deny",
    }
    assert rows[0]["outcome"] == "success"
    assert {row["outcome"] for row in rows[1:4]} == {"failure"}
    assert len({row["user"] for row in rows[1:4]}) == 1
    for row in rows:
        assert ip_address(row["source_ip"]) in ip_network("192.0.2.0/24")
        assert row["user"] is None or row["user"].startswith("demo-user-")


@pytest.mark.parametrize("rows", [0, -1, MAX_ROWS + 1])
def test_row_limits(tmp_path, rows):
    path = tmp_path / "example.jsonl"
    with pytest.raises(IngestionError, match="invalid_rows"):
        generate(path, rows)
    assert not path.exists()


def test_refuse_output_symlink(tmp_path):
    link = tmp_path / "data"
    link.symlink_to(tmp_path)
    with pytest.raises(IngestionError):
        generate(link / "demo.csv", 1)
    assert not (tmp_path / "demo.csv").exists()
