"""Explicit report commands. Keep errors independent of analyst input."""

from pathlib import Path
from typing import Annotated

import typer

from logsentinel.reporting import integrity, service
from logsentinel.reporting.models import ReportError, Request

report = typer.Typer(no_args_is_help=True, help="Create or verify a confidential offline report.")


@report.command()
def generate(
    db: Annotated[Path, typer.Option()],
    case_id: Annotated[str, typer.Option()],
    run_id: Annotated[str, typer.Option()],
    kind: Annotated[str, typer.Option("--type", help="executive, technical or forensic")],
    output_dir: Annotated[Path, typer.Option(help="Existing private directory (0700).")],
    profile: Annotated[str, typer.Option(help="redacted or detailed")] = "redacted",
    authorize_detailed: Annotated[
        bool,
        typer.Option(
            "--authorize-detailed", help="Permit detailed identifiers and investigation title."
        ),
    ] = False,
    summary: Annotated[
        bool, typer.Option("--summary", help="Limit detail tables to ten rows.")
    ] = False,
    verify_evidence: Annotated[
        bool,
        typer.Option(
            "--verify-evidence", help="Recheck registered evidence copies and disclose mismatches."
        ),
    ] = False,
):
    """Generate a new private report directory for a complete run."""
    try:
        req = Request(
            case_id=case_id,
            run_id=run_id,
            type=kind,
            profile=profile,
            authorize_detailed=authorize_detailed,
            summary=summary,
            verify_evidence=verify_evidence,
        )
        info = service.generate(db, req, output_dir).info
    except ImportError:
        message = "Install reporting dependencies with python -m pip install '.[reporting]'"
    except ReportError as exc:
        message = str(exc)
    except ValueError:
        message = "Check identifiers, type, profile and --authorize-detailed."
    except (Exception, KeyboardInterrupt):
        message = "Check database, private output directory, space and audit history."
    else:
        typer.echo(f"Report directory  {info.report_id}\nSHA-256  {info.pdf_sha256}")
        typer.echo(
            f"Scope  {info.scope}  |  Evidence  " + ", ".join(sorted(set(info.evidence.values())))
        )
        return
    typer.echo("Report incomplete. " + message, err=True)
    raise typer.Exit(2)


@report.command()
def verify(pdf: Annotated[Path, typer.Option()], manifest: Annotated[Path, typer.Option()]):
    """Compare report.pdf with its adjacent trusted report.manifest.json."""
    try:
        info = integrity.verify(pdf, manifest)
    except (Exception, KeyboardInterrupt):
        typer.echo("Verification failed. Check filenames, reference and PDF bytes.", err=True)
        raise typer.Exit(2) from None
    typer.echo(f"Verified size and SHA-256  {info.pdf_sha256}\nReport  {info.report_id}")
    typer.echo("Requires a trusted manifest. Authorship and original evidence are unverified.")
