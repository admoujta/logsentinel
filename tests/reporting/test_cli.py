from typer.testing import CliRunner

from logsentinel.cli import app
from logsentinel.reporting import service

runner = CliRunner()


def test_rejected(sample, tmp_path, monkeypatch):
    db, req, _ = sample
    args = [
        "report",
        "generate",
        "--db",
        str(db),
        "--case-id",
        req.case_id,
        "--run-id",
        req.run_id,
        "--type",
        "technical",
        "--output-dir",
        str(tmp_path),
    ]
    assert runner.invoke(app, [*args, "--profile", "detailed"]).exit_code == 2

    def missing(*args):
        raise ImportError("private")

    monkeypatch.setattr(service, "generate", missing)
    result = runner.invoke(app, args)
    assert result.exit_code == 2 and ".[reporting]" in result.output
    assert "private" not in result.output and runner.invoke(app, ["version"]).exit_code == 0


def test_generate_and_verify(sample, tmp_path):
    db, req, _ = sample
    args = [
        "report",
        "generate",
        "--db",
        str(db),
        "--case-id",
        req.case_id,
        "--run-id",
        req.run_id,
        "--type",
        "technical",
        "--output-dir",
        str(tmp_path),
    ]
    import importlib.util

    if not importlib.util.find_spec("reportlab"):
        assert ".[reporting]" in runner.invoke(app, args).output
        return
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    pdf = next(tmp_path.glob("*/report.pdf"))
    verify = [
        "report",
        "verify",
        "--pdf",
        str(pdf),
        "--manifest",
        str(pdf.with_suffix(".manifest.json")),
    ]
    assert "Verified size" in runner.invoke(app, verify).output
    pdf.write_bytes(b"broken")
    assert runner.invoke(app, verify).exit_code == 2
    assert runner.invoke(app, [*args, "--run-id", "0" * 32]).exit_code == 2
    assert runner.invoke(app, [*args, "--output-dir", str(tmp_path / "missing")]).exit_code == 2
