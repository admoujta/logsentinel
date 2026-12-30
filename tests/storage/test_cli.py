import json
from importlib.util import find_spec

import pytest
from benchmarks.ml_data import write
from typer.testing import CliRunner

from logsentinel.cli import app
from logsentinel.synthetic import generate


@pytest.fixture
def call(tmp_path):
    runner = CliRunner()
    path = tmp_path / "private.db"

    def invoke(*args, code=0, human=False):
        result = runner.invoke(app, [*args, "--db", str(path), *(() if human else ("--json",))])
        assert result.exit_code == code, (result.output, result.exception)
        if code:
            assert not result.stdout and "hidden" not in result.stderr
            return json.loads(result.stderr)["error"]
        if human:
            assert "hidden" not in result.stdout
            return result.stdout
        info = json.loads(result.stdout)
        assert info["complete"]
        return info["data"]

    assert invoke("db", "init")["cases"] == 0
    return invoke


def test_investigation_commands(call, tmp_path):
    cid = call("case", "create", "--title", "hidden", "--analyst", "hidden")["case_id"]
    assert call("db", "status")["cases"] == 1
    assert cid in call("case", "show", cid, human=True)
    assert call("case", "update", cid, "--title", "revised")["analyst"] == "hidden"
    assert call("case", "update", cid, "--analyst", "", "--priority", "HIGH")["analyst"] is None
    call("case", "status", cid, "--status", "IN_PROGRESS", "--actor", "reviewer")
    assert call("case", "list", "--status", "IN_PROGRESS")[0]["priority"] == "HIGH"
    src = tmp_path / "hidden.jsonl"
    generate(src, 8, 42)
    assert call("case", "import", cid, "--input", str(src))["accepted"] == 8
    policy = tmp_path / "risk.toml"
    policy.write_text("frequency_saturation = 10")
    rid = call("case", "analyze", cid, "--config", str(policy))["run_id"]
    assert "ordinal=1" in call("case", "events", cid, "--until", "2100-01-01T00:00:00Z", human=True)
    assert len(call("case", "findings", cid, "--run-id", rid, "--severity", "high")) >= 1
    assert "score=" in call("case", "risk", cid, human=True)
    assert call("case", "incidents", cid, "--limit", "1")[0]["run_id"] == rid
    summary = call("case", "export", cid, human=True)
    assert json.loads(summary)["data"]["events"] == 8
    assert call("case", "history", cid)[0]["action"] == "export"
    assert call("db", "backup", "--output", str(tmp_path / "copy.db"))["backup"] == "ok"


def test_safe_errors(call, tmp_path):
    cid = call("case", "create", "--title", "hidden")["case_id"]
    assert call("case", "show", "hidden", code=2) == "investigation_error"
    assert call("case", "analyze", cid, "--config", "hidden", code=2) == "invalid_risk_config"
    src = tmp_path / "hidden.jsonl"
    src.write_text("hidden\n")
    assert call("case", "import", cid, "--input", str(src), code=1) == "rejected_records"
    assert call("case", "events", cid, "--limit", "0", code=2) == "investigation_error"
    assert call("case", "findings", cid, "--level", "LOW", code=2) == "unsupported_filter"


def test_experimental_command(call, tmp_path):
    cid = call("case", "create", "--title", "test")["case_id"]
    a, b, c = [tmp_path / f"{role}.jsonl" for role in ("training", "calibration", "development")]
    for p in (a, b, c):
        write(p, p.stem)
    call("case", "import", cid, "--input", str(c))
    config = tmp_path / "policy.toml"
    config.write_text('algorithm = "behavior_svm"')
    args = (
        "case",
        "ml",
        cid,
        "--train-input",
        str(a),
        "--calibration-input",
        str(b),
        "--config",
        str(config),
    )
    if find_spec("sklearn") is None:
        assert call(*args, code=2) == "ml_dependencies_missing"
        assert call("case", "runs", cid)[0]["status"] == "FAILED"
        return
    result = call(*args)
    assert call("case", "models", cid)[0]["experimental"] == 1
    assert len(call("case", "anomalies", cid, "--limit", "100")) == result["anomalies"]
