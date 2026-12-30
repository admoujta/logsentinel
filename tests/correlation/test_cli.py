import json

import pytest
from typer.testing import CliRunner

from logsentinel.cli import app
from logsentinel.correlation.models import SecurityIncident
from logsentinel.synthetic import generate


def invoke(path, *args):
    return CliRunner().invoke(app, ["correlate", "--input", str(path), *args])


def test_cli_views(tmp_path):
    path = tmp_path / "demo.jsonl"
    generate(path, 200)
    path.write_text(path.read_text().replace("demo-user-", "private\\u202e"))
    human = invoke(path)
    assert human.exit_code == 0 and "Showing 20" in human.stdout
    assert "private" not in human.output and "demo-host" not in human.output
    assert "192.0.2." not in human.output and "records" in human.stdout
    assert "LC-005" in human.stdout and "Complete" in human.stdout
    result = invoke(path, "--input", str(path), "--config", "configs/correlation.toml", "--json")
    assert result.exit_code == 0 and "\u202e" not in result.output
    assert result.stdout.rstrip().endswith('"complete": true}')
    data = json.loads(result.stdout)
    assert data["verified_evidence"] == data["repeated_imports"] == 1
    assert data["events"] == 200 and data["duration_seconds"] > 0
    assert data["total_findings"] == 75 and data["uncorrelated_findings"] == 25
    assert len(data["incidents"]) == data["incident_count"] == 25
    assert data["incidents"][0]["usernames"][0].startswith("private\u202e")
    assert data["incidents"][0]["references"][0]["sha256"] == data["evidence_digests"][0]


def test_failure_has_no_report(tmp_path):
    path = tmp_path / "demo.jsonl"
    generate(path, 8)
    other = tmp_path / "invalid.jsonl"
    other.write_text("sensitive")
    for option, code in [("--config", 2), ("--input", 1)]:
        result = invoke(path, option, str(other), "--json")
        assert result.exit_code == code and not result.stdout
        assert not json.loads(result.stderr)["complete"] and "sensitive" not in result.output


@pytest.mark.parametrize("error", [KeyboardInterrupt, ValueError, MemoryError])
def test_truncated_output(tmp_path, monkeypatch, error):
    path = tmp_path / "demo.jsonl"
    generate(path, 16)
    original = SecurityIncident.model_dump

    def broken(self, **kw):
        if self.timeline[0].record_references[-1] > 8:
            raise error("sensitive")
        return original(self, **kw)

    monkeypatch.setattr(SecurityIncident, "model_dump", broken)
    result = invoke(path, "--json")
    assert result.exit_code == 2 and "incident_id" in result.stdout
    assert '"complete": true' not in result.stdout and "sensitive" not in result.output
    assert json.loads(result.stderr)["complete"] is False
    with pytest.raises(json.JSONDecodeError):
        json.loads(result.stdout)


def test_no_incidents(tmp_path):
    path = tmp_path / "demo.jsonl"
    generate(path, 1)
    assert json.loads(invoke(path, "--json").stdout)["incidents"] == []
    assert "Incidents 0" in invoke(path).stdout
