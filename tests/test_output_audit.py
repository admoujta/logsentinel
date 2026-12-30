import json

import pytest
from typer.testing import CliRunner

from logsentinel.cli import app
from logsentinel.detection.models import SecurityFinding
from logsentinel.detection.rules import Detector
from logsentinel.synthetic import generate


def invoke(path, *args):
    return CliRunner().invoke(app, ["analyze", "--input", str(path), *args])


def test_memory_failure_after_first_lead(tmp_path, monkeypatch):
    path = tmp_path / "demo.jsonl"
    generate(path, 8)
    process = Detector.process

    def fault(self, item):
        if self.findings:
            raise MemoryError("sensitive")
        process(self, item)

    monkeypatch.setattr(Detector, "process", fault)
    result = invoke(path, "--json")
    assert result.exit_code == 2 and not result.stdout
    assert json.loads(result.stderr)["error"] == "memory_exhausted"
    assert "sensitive" not in result.output


def test_interrupted_json_export_has_no_success_marker(tmp_path, monkeypatch):
    path = tmp_path / "demo.jsonl"
    generate(path, 8)
    dump = SecurityFinding.model_dump

    def interrupt(self, **kwargs):
        if self.record_references[-1] == 6:
            raise KeyboardInterrupt
        return dump(self, **kwargs)

    monkeypatch.setattr(SecurityFinding, "model_dump", interrupt)
    result = invoke(path, "--json")
    assert result.exit_code != 0
    assert "finding_id" in result.stdout and '"complete": true' not in result.stdout
    with pytest.raises(json.JSONDecodeError):
        json.loads(result.stdout)


@pytest.mark.parametrize("label", ["demo\x1b[31m", "demo\x9b31m", "demo\u202e", "demo\u2028"])
def test_control_sequences_and_sensitive_json(tmp_path, label):
    path = tmp_path / "demo.jsonl"
    path.write_text(
        json.dumps(
            dict(
                user=label,
                host="private-host",
                action="login",
                outcome="success",
                timestamp="2026-02-01T00:00:00Z",
            )
        )
    )
    human = invoke(path)
    machine = invoke(path, "--json")
    assert "private-host" not in human.output
    assert label not in human.output and label not in machine.output
    if "\x1b" in label or "\x9b" in label:
        assert not machine.stdout and machine.exit_code == 1
    else:
        assert json.loads(machine.stdout)["findings"][0]["usernames"] == [label]
