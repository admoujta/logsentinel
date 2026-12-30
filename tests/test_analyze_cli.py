import hashlib
import json

import pytest
from typer.testing import CliRunner

from logsentinel.cli import app
from logsentinel.synthetic import generate

runner = CliRunner()


def test_analyze_cli(tmp_path):
    path = tmp_path / "test.jsonl"
    generate(path, 80)
    original = path.read_bytes()
    args = ["analyze", "--input", str(path), "--format", "ndjson"]
    human = runner.invoke(app, args)
    assert human.exit_code == 0 and "Showing 20" in human.stdout
    assert "demo-user" not in human.stdout
    runs = []
    for _ in range(2):
        result = runner.invoke(app, [*args, "--json"])
        assert result.exit_code == 0
        report = json.loads(result.stdout)
        assert report.pop("duration_seconds") >= 0
        assert report["complete"] and report["accepted"] == 80
        assert report["finding_count"] == len(report["findings"]) == 30
        assert report["by_severity"] == {"high": 10, "low": 20}
        assert report["sha256"] == hashlib.sha256(original).hexdigest()
        runs.append(report)
    assert runs[0] == runs[1] and path.read_bytes() == original


def test_config_override(tmp_path):
    path = tmp_path / "test.json"
    generate(path, 8)
    config = tmp_path / "test.toml"
    config.write_text("[LS-004]\nenabled=false\n")
    result = runner.invoke(
        app, ["analyze", "--input", str(path), "--config", str(config), "--json"]
    )
    report = json.loads(result.stdout)
    assert "LS-004" not in report["enabled_rules"]
    assert report["finding_count"] == 1


@pytest.mark.parametrize(
    ("cfg", "error"),
    [
        ("max_events=1", "max_events"),
        ("max_findings=1", "max_findings"),
        ("max_groups=1", "max_groups"),
        ("secret-value", "invalid_config"),
    ],
)
def test_no_partial_output(tmp_path, cfg, error):
    path = tmp_path / "demo.jsonl"
    generate(path, 8)
    config = tmp_path / "test.toml"
    config.write_text(cfg)
    result = runner.invoke(
        app, ["analyze", "--input", str(path), "--config", str(config), "--json"]
    )
    assert result.exit_code == 2 and not result.stdout
    assert json.loads(result.stderr)["error"] == error
    assert "secret-value" not in result.output


def test_malformed_record_no_leads(tmp_path):
    path = tmp_path / "demo.jsonl"
    generate(path, 8)
    with path.open("ab") as f:
        f.write(b"private-value")
    result = runner.invoke(app, ["analyze", "--input", str(path)])
    assert result.exit_code == 1 and not result.stdout
    report = json.loads(result.stderr)
    assert not report["complete"] and report["accepted"] == 8 and report["rejected"] == 1
    assert "private-value" not in result.output


def test_zero_findings(tmp_path):
    path = tmp_path / "demo.firewall"
    generate(path, 2)
    result = runner.invoke(app, ["analyze", "--input", str(path), "--json"])
    assert json.loads(result.stdout)["findings"] == []


def test_human_summary_does_not_render_untrusted_fields(tmp_path):
    path = tmp_path / "test.jsonl"
    path.write_text(
        json.dumps(
            {
                "action": "login",
                "timestamp": "2026-02-01T02:00:00Z",
                "outcome": "success",
                "user": "[red]private-label",
            }
        )
    )
    result = runner.invoke(app, ["analyze", "--input", str(path)])
    assert result.exit_code == 0 and "LS-004" in result.stdout
    assert "private-label" not in result.stdout
