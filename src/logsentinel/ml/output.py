"""Bound human previews and finish a JSON stream only after the last record."""

import json
from collections import Counter

import typer

from logsentinel.ml.hybrid import Report
from logsentinel.ml.models import BehaviorCard


def show(report: Report, elapsed: float, machine: bool) -> None:
    card = report.model
    cfg = card.config
    counts = Counter(w.signal for w in report.windows)
    linked = sum(len(w.finding_ids) for w in report.windows if w.signal == "corroborated")
    anomalies = counts["corroborated"] + counts["ml_only"]
    if machine:
        header = dict(
            model=card.model_dump(mode="json"),
            investigation=[s.model_dump(mode="json") for s in report.investigation],
            repeated_imports=report.repeated_imports,
            feature_count=len(card.features),
            window_count=len(report.windows),
            anomaly_count=anomalies,
            finding_count=len(report.findings),
            corroborated_findings=linked,
            rule_only_findings=len(report.findings) - linked,
            by_window={k: counts[k] for k in ("rule_only", "corroborated", "ml_only", "neither")},
            duration_seconds=elapsed,
            feature_seconds=report.feature_seconds,
            training_seconds=report.training_seconds,
            inference_seconds=report.inference_seconds,
        )
        typer.echo(json.dumps(header, allow_nan=False)[:-1], nl=False)
        for key, items in (
            ("findings", report.findings),
            ("risk_assessments", report.risk.assessments),
            ("windows", report.windows),
        ):
            typer.echo(f', "{key}": [', nl=False)
            for i, item in enumerate(items):
                encoded = json.dumps(
                    item.model_dump(mode="json"), ensure_ascii=True, allow_nan=False
                )
                typer.echo((", " if i else "") + encoded, nl=False)
            typer.echo("]", nl=False)
        typer.echo(', "complete": true}')
        return

    for name, sources in (
        ("Training", card.training),
        ("Calibration", card.calibration),
        ("Investigation", report.investigation),
    ):
        if sources:
            typer.echo(
                f"{name}  {len(sources)} verified files  {sum(s.records for s in sources)} records"
            )
        else:
            typer.echo("Calibration  Later training buckets")
    if isinstance(card, BehaviorCard):
        typer.echo(
            f"Experimental One-Class SVM  support vectors {card.support_vectors}  "
            f"threshold {card.threshold:.6f}"
        )
    else:
        typer.echo(
            f"Isolation Forest  {cfg.trees} trees  seed {cfg.seed}  "
            f"samples {card.effective_samples}  "
            f"threshold {card.threshold:.6f}"
        )
    typer.echo(
        f"Features {len(card.features)}  Window {cfg.window_minutes} min  "
        f"Fit {card.fit_windows}  Calibration {card.calibration_windows}"
        f"  Scored {len(report.windows)}"
    )
    typer.echo(
        f"Rule findings {len(report.findings)}  Rule only {len(report.findings) - linked}  "
        f"Corroborated findings {linked}"
    )
    typer.echo(
        f"Anomalies {anomalies}  ML only {counts['ml_only']}"
        f"  Corroborated windows {counts['corroborated']}"
    )
    for name, n in sorted(Counter(f.rule_id for f in report.findings).items()):
        typer.echo(f"  {name}  {n}")
    sources = {s.sha256: i for i, s in enumerate(report.investigation, 1)}
    preview = sorted((w for w in report.windows if w.score > w.threshold), key=lambda w: -w.score)
    for item in preview[:20]:
        typer.echo(
            f"  {item.signal}  {item.score:.6f}  {item.subject_scope}  "
            f"S{sources[item.sha256]}#{item.ordinals[0]}  Records {len(item.ordinals)}"
        )
        for d in item.deviations:
            typer.echo(f"    {d.feature} {d.observed:.3g}  Training median {d.training_median:.3g}")
    if anomalies > 20:
        typer.echo("Showing 20 anomalies. Use --json for all windows.")
    typer.echo("Deviations describe observations. Check maintenance and account ownership.")
    typer.echo(
        f"Stage seconds  features {report.feature_seconds:.6f}  "
        f"training {report.training_seconds:.6f}  inference {report.inference_seconds:.6f}"
    )
    typer.echo(f"Complete  |  {elapsed:.3f} s  |  Human review required")
