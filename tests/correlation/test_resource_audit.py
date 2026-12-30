"""Case-wide accounting, confidentiality and high-density regressions."""

import json
import socket

import pytest
from typer.testing import CliRunner

from logsentinel.cli import app
from logsentinel.correlation import engine
from logsentinel.correlation.config import CorrelationConfig
from logsentinel.synthetic import generate

from .scenarios import row


def invoke(paths, policy):
    args = ["correlate", "--json", "--config", str(policy)]
    for path in paths:
        args.extend(["--input", str(path)])
    return CliRunner().invoke(app, args)


def incomplete(result, code, status=2):
    assert result.exit_code == status and not result.stdout
    error = json.loads(result.stderr)
    assert error["error"] == code and error["complete"] is False
    assert "private" not in result.output


def test_max_imports_and_exact_workload(tmp_path):
    path = tmp_path / "private.jsonl"
    generate(path, 8)
    policy = tmp_path / "settings.toml"
    policy.write_text(
        f"max_files=32\nmax_total_bytes={32 * path.stat().st_size}\n"
        "max_total_events=256\nmax_total_findings=96\n"
    )
    result = invoke([path] * 32, policy)
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["complete"] and data["repeated_imports"] == 31
    assert data["events"] == 8 and data["total_findings"] == 3
    incomplete(invoke([path] * 33, policy), "input_count")


@pytest.mark.parametrize(
    ("setting", "code"),
    [
        ("max_total_bytes", "file_too_large"),
        ("max_total_events", "max_events"),
        ("max_total_findings", "max_findings"),
        ("max_incidents", "max_incidents"),
        ("max_candidate_comparisons", "max_candidate_comparisons"),
        ("max_evidence_references", "max_evidence_references"),
    ],
)
def test_last_file_over_budget(tmp_path, setting, code):
    paths = [tmp_path / f"private-{seed}.jsonl" for seed in (42, 43)]
    for seed, path in enumerate(paths):
        generate(path, 8, seed)
    policy = tmp_path / "limited.toml"
    maximum = {
        "max_total_bytes": sum(p.stat().st_size for p in paths),
        "max_total_events": 16,
        "max_total_findings": 6,
        "max_incidents": 2,
        "max_candidate_comparisons": 2,
        "max_evidence_references": 5,
    }[setting]
    policy.write_text(f"{setting}={maximum}\n")
    assert invoke(paths, policy).exit_code == 0
    policy.write_text(f"{setting}={maximum - 1}\n")
    incomplete(invoke(paths, policy), code)


def test_dense_incompatible_candidates(tmp_path):
    # Four uncorroborated SSH bursts remain active for every success.
    a, b = tmp_path / "first.jsonl", tmp_path / "last.jsonl"
    a.write_text(
        "".join(
            json.dumps(row(start + i, action="ssh_password")) + "\n"
            for start in (0, 65, 130, 195)
            for i in range(5)
        )
    )
    b.write_text("".join(json.dumps(row(200 + i / 1000, "success")) + "\n" for i in range(2000)))
    result = engine.correlate([a, b], config=CorrelationConfig(max_candidate_comparisons=8000))
    assert result.comparisons == 8000 and len(result.uncorrelated_ids) == 2004
    policy = tmp_path / "budget.toml"
    policy.write_text("max_candidate_comparisons=7999")
    incomplete(invoke([a, b], policy), "max_candidate_comparisons")


@pytest.mark.parametrize("control", ["\x1b[31m", "\x9b31m", "\r", "\x00"])
def test_control_characters_and_safe_errors(tmp_path, control):
    path = tmp_path / "private.jsonl"
    path.write_text(json.dumps(row(1, "success", user="private" + control)))
    incomplete(invoke([path], "configs/correlation.toml"), "rejected_records", 1)


def test_offline_redaction_and_serialization(tmp_path, monkeypatch):
    path = tmp_path / "private.jsonl"
    label = 'private\u202e"complete": true'
    path.write_text(
        "".join(
            json.dumps(row(i, "success" if i == 5 else "failure", user=label)) + "\n"
            for i in range(6)
        )
    )
    original = path.read_bytes()

    def offline(*args, **kwargs):
        pytest.fail("network access")

    monkeypatch.setattr(socket, "getaddrinfo", offline)
    monkeypatch.setattr(socket.socket, "connect", offline)
    human = CliRunner().invoke(app, ["correlate", "--input", str(path)])
    assert (
        human.exit_code == 0 and "private" not in human.output and "192.0.2.7" not in human.output
    )
    result = invoke([path], "configs/correlation.toml")
    assert result.stdout.isascii() and result.stdout.count('"complete": true') == 1
    assert json.loads(result.stdout)["incidents"][0]["usernames"] == [label]
    assert original == path.read_bytes()
