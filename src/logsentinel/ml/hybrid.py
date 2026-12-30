"""Run both pipelines on immutable copies and link findings to their trigger windows."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from platform import python_version
from time import perf_counter

from logsentinel.correlation.engine import CorrelationResult, _verified_case
from logsentinel.detection.engine import Analysis
from logsentinel.detection.models import SecurityFinding
from logsentinel.detection.windows import IncompleteAnalysis
from logsentinel.evidence import IngestionError
from logsentinel.ml.config import BehaviorConfig, MLConfig
from logsentinel.ml.features import Profiles, behavior, extract
from logsentinel.ml.models import BehaviorCard, ModelCard, ScoredWindow, Source
from logsentinel.ml.sources import verified
from logsentinel.risk.config import RiskConfig
from logsentinel.risk.engine import RiskResult, _prioritize


@dataclass(frozen=True, slots=True)
class Report:
    model: ModelCard
    investigation: tuple[Source, ...]
    repeated_imports: int
    findings: tuple[SecurityFinding, ...]
    risk: RiskResult
    windows: tuple[ScoredWindow, ...]
    feature_seconds: float
    training_seconds: float
    inference_seconds: float


def _rules(
    paths: tuple[Path, ...], sources: tuple[Source, ...]
) -> tuple[RiskResult, tuple[SecurityFinding, ...]]:
    def collect(case: CorrelationResult, analyses: Mapping[str, Analysis]):
        risk = _prioritize(case, analyses, RiskConfig())
        if sources != tuple(
            Source(
                sha256=d,
                format=analyses[d].format.value,
                records=analyses[d].accepted,
                duplicates=analyses[d].duplicates,
            )
            for d in risk.evidence_digests
        ):
            raise IngestionError("source_changed")
        unique = {f.finding_id: f for a in analyses.values() for f in a.findings}
        return risk, tuple(unique[k] for k in sorted(unique))

    return _verified_case(paths, None, collect)


def analyze(
    train: Iterable[Path],
    paths: Iterable[Path],
    *,
    calibration: Iterable[Path] = (),
    config: MLConfig | None = None,
) -> Report:
    """Return only after every original descriptor and path passes the final checks."""
    try:
        import numpy
        import scipy
        import sklearn

        from logsentinel.ml.inference import infer
        from logsentinel.ml.training import calibrate, fit, fit_boundary
    except ImportError:
        raise IncompleteAnalysis("ml_dependencies_missing") from None
    cfg = config or MLConfig()
    try:
        with verified(train, calibration, paths, cfg) as (
            training,
            development,
            case,
            inputs,
            repeats,
        ):
            start = perf_counter()
            profiles: Profiles = {}
            learn = extract(training.rows, cfg, profiles, fit=True)
            valid = extract(development.rows, cfg, profiles, fit=False)
            test = extract(case.rows, cfg, profiles, fit=False)
            for part in (training, development, case):
                part.rows.clear()
            if isinstance(cfg, BehaviorConfig):
                for partition in (learn, valid, test):
                    for i, w in enumerate(partition):
                        partition[i] = replace(w, values=behavior(w.values))
                del partition
            feature_seconds = perf_counter() - start

            start = perf_counter()
            if isinstance(cfg, BehaviorConfig):
                model = fit_boundary(learn)
                card_type = BehaviorCard
                details = dict(
                    effective_samples=len(learn), support_vectors=len(model.estimator.support_)
                )
            else:
                model = fit(learn, cfg)
                card_type = ModelCard
                details = dict(effective_samples=model.forest.max_samples_)
            threshold, statistical = calibrate(model, valid, cfg)
            card = card_type(
                config=cfg,
                python=python_version(),
                numpy=numpy.__version__,
                sklearn=sklearn.__version__,
                scipy=scipy.__version__,
                training=training.sources,
                calibration=development.sources,
                last_fit_bucket=learn[-1].start,
                first_calibration_bucket=valid[0].start,
                last_calibration_bucket=valid[-1].start,
                fit_windows=len(learn),
                calibration_windows=len(valid),
                profiles=len(profiles),
                **details,
                threshold=threshold,
                statistical_threshold=statistical,
            )
            training_seconds = perf_counter() - start
            del learn, valid, profiles
            risk, findings = _rules(inputs, case.sources)
            start = perf_counter()
            windows = infer(model, card, test, findings, case.sources)
            result = Report(
                card,
                case.sources,
                repeats,
                findings,
                risk,
                windows,
                feature_seconds,
                training_seconds,
                perf_counter() - start,
            )
        return result
    except MemoryError:
        raise IncompleteAnalysis("memory_exhausted") from None
