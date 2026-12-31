"""Command-line entry point."""

import json
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict
from importlib.metadata import version
from pathlib import Path
from time import perf_counter
from typing import Annotated, Never

import typer

from logsentinel.correlation.config import load_config as load_correlation_config
from logsentinel.correlation.engine import CorrelationResult, correlate
from logsentinel.dashboard.demo import demo
from logsentinel.dashboard.launcher import dashboard
from logsentinel.detection.config import load_config
from logsentinel.detection.engine import Analysis, analyze
from logsentinel.detection.windows import IncompleteAnalysis
from logsentinel.evidence import IngestionError, Limits
from logsentinel.ingestion import DEFAULT_LIMITS, ingest
from logsentinel.investigations.cli import case, database
from logsentinel.parsers import Format
from logsentinel.reporting.cli import report
from logsentinel.risk.config import load_config as load_risk_config
from logsentinel.risk.engine import RiskResult, assess
from logsentinel.synthetic import MAX_ROWS, generate

app = typer.Typer(no_args_is_help=True, add_completion=False)
app.command("dashboard")(dashboard)
app.command("dashboard-demo")(demo)
app.add_typer(database, name="db")
app.add_typer(case, name="case")
app.add_typer(report, name="report")


@app.callback()
def main() -> None:
    """LogSentinel offline security log forensics."""


@app.command("version")
def show_version() -> None:
    """Show the installed release."""
    typer.echo(f"LogSentinel {version('logsentinel')}")


Input = Annotated[Path, typer.Option("--input", help="Local evidence file.")]
FileLimit = Annotated[int, typer.Option("--max-file-bytes", min=1)]
RecordLimit = Annotated[int, typer.Option("--max-record-bytes", min=1)]
Parser = Annotated[
    str | None,
    typer.Option("--format", help="Override inference: csv, json, jsonl, ndjson, ssh, firewall."),
]


def _fail(error: IngestionError) -> Never:
    typer.echo(json.dumps({"complete": False, "error": str(error)}), err=True)
    raise typer.Exit(2)


@app.command("generate")
def generate_command(
    output: Annotated[Path, typer.Option("--output", help="New file with a supported extension.")],
    rows: Annotated[int, typer.Option(min=1, max=MAX_ROWS)] = 10000,
    seed: Annotated[int, typer.Option()] = 42,
) -> None:
    """Generate deterministic synthetic records without overwriting files."""
    try:
        generate(output, rows, seed)
    except IngestionError as exc:
        _fail(exc)
    typer.echo(json.dumps({"generated": rows, "seed": seed}))


def _format(name: str | None) -> Format | None:
    if name is None:
        return None
    try:
        return Format.JSONL if name == "ndjson" else Format(name)
    except ValueError:
        raise IngestionError("unsupported_format") from None


def _run(path: Path, name: str | None, limits: Limits, *, summarize: bool) -> None:
    try:
        fmt = _format(name)
        result = ingest(path, fmt=fmt, limits=limits)
    except IngestionError as exc:
        _fail(exc)
    report = asdict(result)
    report["complete"] = True
    if not summarize:
        del report["outcomes"]
    typer.echo(json.dumps(report))
    if result.rejected:
        raise typer.Exit(1)


@app.command("validate")
def validate_command(
    path: Input,
    fmt: Parser = None,
    max_file_bytes: FileLimit = DEFAULT_LIMITS.file_bytes,
    max_record_bytes: RecordLimit = DEFAULT_LIMITS.record_bytes,
) -> None:
    """Verify integrity and validate records without retaining events."""
    _run(path, fmt, Limits(max_file_bytes, max_record_bytes), summarize=False)


@app.command("ingest")
def ingest_command(
    path: Input,
    fmt: Parser = None,
    max_file_bytes: FileLimit = DEFAULT_LIMITS.file_bytes,
    max_record_bytes: RecordLimit = DEFAULT_LIMITS.record_bytes,
) -> None:
    """Stream normalized events into an in-memory outcome summary."""
    _run(path, fmt, Limits(max_file_bytes, max_record_bytes), summarize=True)


def _show_analysis(result: Analysis, elapsed: float, machine: bool) -> None:
    counts = dict(sorted(Counter(f.severity for f in result.findings).items()))
    total = len(result.findings)
    if machine:
        report = dict(
            sha256=result.sha256,
            format=result.format,
            accepted=result.accepted,
            rejected=result.rejected,
            duplicates=result.duplicates,
            enabled_rules=result.enabled_rules,
            finding_count=total,
            by_severity=counts,
            duration_seconds=round(elapsed, 6),
        )
        # All findings are final. Encode individually to avoid a second large result tree.
        typer.echo(json.dumps(report)[:-1] + ', "findings": [', nl=False)
        for index, finding in enumerate(result.findings):
            encoded = json.dumps(finding.model_dump(mode="json"), ensure_ascii=True)
            typer.echo((", " if index else "") + encoded, nl=False)
        # Never mark a truncated stream complete before its final finding.
        typer.echo('], "complete": true}')
        return

    typer.echo(f"Complete  |  {elapsed:.3f} s  |  {result.format.value}")
    typer.echo(f"Evidence SHA-256  {result.sha256}")
    typer.echo(
        f"Accepted {result.accepted}  Rejected {result.rejected}  Duplicates {result.duplicates}"
    )
    typer.echo("Enabled rules  " + (", ".join(result.enabled_rules) or "none"))
    breakdown = ", ".join(f"{key} {value}" for key, value in counts.items())
    typer.echo(f"Investigation leads  {total}  {breakdown}")
    for finding in result.findings[:20]:
        typer.echo(f"  {finding.rule_id} [{finding.severity}] {finding.title}")
        typer.echo(f"    {finding.explanation} Records {finding.record_references}")
    if total > 20:
        typer.echo(f"Showing 20 of {total}. Use --json for all leads.")


@app.command("analyze")
def analyze_command(
    path: Input,
    config: Annotated[
        Path | None, typer.Option("--config", help="Local TOML rule settings.")
    ] = None,
    fmt: Parser = None,
    machine: Annotated[
        bool, typer.Option("--json", help="Emit all findings including identifiers.")
    ] = False,
    max_file_bytes: FileLimit = DEFAULT_LIMITS.file_bytes,
    max_record_bytes: RecordLimit = DEFAULT_LIMITS.record_bytes,
) -> None:
    """Review verified evidence for explainable investigation leads."""
    start = perf_counter()
    try:
        result = analyze(
            path,
            config=load_config(config) if config else None,
            fmt=_format(fmt),
            limits=Limits(max_file_bytes, max_record_bytes),
        )
    except (IngestionError, IncompleteAnalysis) as exc:
        error = {
            "complete": False,
            "error": str(exc),
            "duration_seconds": round(perf_counter() - start, 6),
        }
        if isinstance(exc, IncompleteAnalysis) and exc.accepted is not None:
            error.update(accepted=exc.accepted, rejected=exc.rejected)
        typer.echo(json.dumps(error), err=True)
        raise typer.Exit(1 if str(exc) == "rejected_records" else 2) from None
    _show_analysis(result, perf_counter() - start, machine)


def _show_correlation(result: CorrelationResult, elapsed: float, machine: bool) -> None:
    summary = dict(
        verified_evidence=len(result.evidence_digests),
        evidence_digests=result.evidence_digests,
        repeated_imports=result.repeated_imports,
        events=result.events,
        total_findings=result.total_findings,
        incident_count=len(result.incidents),
        uncorrelated_findings=len(result.uncorrelated_ids),
        candidate_comparisons=result.comparisons,
        duration_seconds=round(elapsed, 6),
    )
    if machine:
        summary["uncorrelated_ids"] = result.uncorrelated_ids
        typer.echo(json.dumps(summary)[:-1] + ', "incidents": [', nl=False)
        for index, incident in enumerate(result.incidents):
            encoded = json.dumps(incident.model_dump(mode="json"), ensure_ascii=True)
            typer.echo((", " if index else "") + encoded, nl=False)
        typer.echo('], "complete": true}')
        return

    typer.echo(
        f"Verified evidence {len(result.evidence_digests)}  "
        f"Repeated imports {result.repeated_imports}"
    )
    for digest in result.evidence_digests:
        typer.echo(f"Evidence SHA-256  {digest}")
    typer.echo(
        f"Events {result.events}  Findings {result.total_findings}  "
        f"Incidents {len(result.incidents)}  Uncorrelated {len(result.uncorrelated_ids)}  "
        f"Comparisons {result.comparisons}"
    )
    for item in result.incidents[:20]:
        typer.echo(f"Review {item.incident_id}  {item.title}")
        rules = {}
        for finding in item.timeline:
            rules[finding.finding_id] = finding.rule_id
            typer.echo(
                f"  {finding.last_observed.isoformat()} {finding.rule_id}  "
                f"{finding.evidence_sha256} records {finding.record_references}"
            )
        for edge in item.links:
            typer.echo(
                f"  {rules[edge.left]} -> {rules[edge.right]} "
                f"[{', '.join(edge.strategies)}] {edge.reason}"
            )
    if len(result.incidents) > 20:
        typer.echo("Showing 20 incidents. Use --json for all investigation leads.")
    typer.echo(f"Complete  |  {elapsed:.3f} s  |  Human review required")


@app.command("correlate")
def correlate_command(
    paths: Annotated[list[Path], typer.Option("--input", help="Repeat for each local file.")],
    config: Annotated[
        Path | None, typer.Option("--config", help="Correlation TOML settings.")
    ] = None,
    machine: Annotated[
        bool, typer.Option("--json", help="Include all incidents and sensitive identifiers.")
    ] = False,
) -> None:
    """Group verified authentication leads for human review."""
    start = perf_counter()
    with _case_errors(start, "correlation_output_error"):
        result = correlate(paths, config=load_correlation_config(config) if config else None)
        _show_correlation(result, perf_counter() - start, machine)


@contextmanager
def _case_errors(start: float, fallback: str) -> Iterator[None]:
    try:
        yield
    except (
        IngestionError,
        IncompleteAnalysis,
        MemoryError,
        KeyboardInterrupt,
        ValueError,
        TypeError,
        OSError,
    ) as exc:
        if isinstance(exc, (IngestionError, IncompleteAnalysis)):
            code = str(exc)
        elif isinstance(exc, MemoryError):
            code = "memory_exhausted"
        elif isinstance(exc, KeyboardInterrupt):
            code = "interrupted"
        else:
            code = fallback
        typer.echo(
            json.dumps(
                {
                    "complete": False,
                    "error": code,
                    "duration_seconds": round(perf_counter() - start, 6),
                }
            ),
            err=True,
        )
        raise typer.Exit(1 if code == "rejected_records" else 2) from None


def _show_risk(result: RiskResult, elapsed: float, machine: bool) -> None:
    items = result.assessments
    distribution = dict.fromkeys(("LOW", "MEDIUM", "HIGH", "CRITICAL"), 0)
    for item in items:
        distribution[item.classification] += 1
    count = len(result.evidence_digests)
    if machine:
        summary = dict(
            verified_evidence=count,
            evidence_digests=result.evidence_digests,
            formats=result.formats,
            repeated_imports=result.repeated_imports,
            events=result.events,
            total_findings=result.total_findings,
            incident_count=result.incident_count,
            uncorrelated_findings=result.uncorrelated_findings,
            policy_id=result.policy_id,
            total_assessments=len(items),
            risk_distribution=distribution,
            duration_seconds=round(elapsed, 6),
        )
        typer.echo(json.dumps(summary)[:-1] + ', "assessments": [', nl=False)
        for index, item in enumerate(items):
            encoded = json.dumps(item.model_dump(mode="json"), ensure_ascii=True)
            typer.echo((", " if index else "") + encoded, nl=False)
        typer.echo('], "complete": true}')
        return

    sources = {digest: i for i, digest in enumerate(result.evidence_digests, 1)}
    typer.echo(f"Verified evidence {count}  Repeated imports {result.repeated_imports}")
    typer.echo(
        f"Events {result.events}  Findings {result.total_findings}  "
        f"Incidents {result.incident_count}  Uncorrelated {result.uncorrelated_findings}"
    )
    typer.echo(
        f"Assessments {len(items)}  " + "  ".join(f"{k} {v}" for k, v in distribution.items())
    )
    visible = list(enumerate(items[:20], 1))
    urgent = [
        (rank, item)
        for rank, item in enumerate(items, 1)
        if item.subject_type == "finding" and item.severities[0] in ("high", "critical")
    ]
    if urgent:
        typer.echo(f"Uncorrelated high or critical severity findings {len(urgent)}")
        if urgent[0][0] > 20:
            visible.append(urgent[0])
    for index, item in visible:
        typer.echo(
            f"{index}. {item.classification} {item.score}/100  {item.subject_type}  "
            + ", ".join(item.rule_ids)
        )
        for name, factor in item.factors:
            typer.echo(f"  {name} +{factor.points}/{factor.maximum}  {factor.explanation}")
        records = " ".join(f"S{sources[r.sha256]}#{r.ordinal}" for r in item.references)
        typer.echo(f"  Records {records}")
        typer.echo("  Review  " + " ".join(item.recommendations))
    if len(items) > len(visible):
        typer.echo(f"Showing {len(visible)} of {len(items)}. Use --json for all assessments.")
    typer.echo(f"Complete  |  {elapsed:.3f} s  |  Human review required")


@app.command("risk")
def risk_command(
    paths: Annotated[list[Path], typer.Option("--input", help="Repeat for each local file.")],
    config: Annotated[Path | None, typer.Option("--config", help="Risk TOML settings.")] = None,
    machine: Annotated[
        bool, typer.Option("--json", help="Emit all assessments and evidence references.")
    ] = False,
) -> None:
    """Prioritize incidents and unmatched findings for investigation."""
    start = perf_counter()
    with _case_errors(start, "risk_output_error"):
        result = assess(paths, config=load_risk_config(config) if config else None)
        _show_risk(result, perf_counter() - start, machine)


ml_app = typer.Typer(no_args_is_help=True)
app.add_typer(ml_app, name="ml", help="Offline behavioral anomaly analysis.")


@ml_app.command("analyze")
def ml_analyze_command(
    train: Annotated[list[Path], typer.Option("--train-input", help="Earlier baseline file.")],
    paths: Annotated[list[Path], typer.Option("--input", help="Investigation file.")],
    calibration: Annotated[
        list[Path] | None, typer.Option("--calibration-input", help="Later baseline file.")
    ] = None,
    config: Annotated[Path | None, typer.Option("--config", help="ML TOML settings.")] = None,
    machine: Annotated[
        bool, typer.Option("--json", help="Emit all windows and sensitive finding details.")
    ] = False,
) -> None:
    """Fit on history, calibrate on later history and review separate evidence."""
    from logsentinel.ml import config as settings
    from logsentinel.ml import hybrid, output

    start = perf_counter()
    with _case_errors(start, "ml_analysis_error"):
        try:
            result = hybrid.analyze(
                train,
                paths,
                calibration=calibration or (),
                config=settings.load_config(config) if config else None,
            )
            output.show(result, perf_counter() - start, machine)
        except (RuntimeError, ArithmeticError) as exc:
            raise IngestionError("ml_analysis_error") from exc
