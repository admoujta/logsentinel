"""Score the frozen investigation partition without updating any learned state."""

import hashlib
from collections import defaultdict

from logsentinel.detection.models import SecurityFinding
from logsentinel.detection.windows import IncompleteAnalysis
from logsentinel.ml.explainability import describe
from logsentinel.ml.features import Window
from logsentinel.ml.models import BehaviorWindow, ModelCard, ScoredWindow, Source
from logsentinel.ml.training import Boundary, Fitted


def infer(
    model: Fitted | Boundary,
    card: ModelCard,
    windows: list[Window],
    findings: tuple[SecurityFinding, ...],
    sources: tuple[Source, ...],
) -> tuple[ScoredWindow, ...]:
    triggers: dict[tuple[str, int], list[str]] = defaultdict(list)
    for f in findings:
        triggers[f.evidence_sha256, f.record_references[-1]].append(f.finding_id)
    if not windows and not triggers:
        return ()
    scores, scaled = model.scores(windows)
    if (scores > card.threshold).sum() > card.config.max_anomalies:
        raise IncompleteAnalysis("max_anomalies")
    window_type = BehaviorWindow if isinstance(model, Boundary) else ScoredWindow
    result = []
    model_id = card.model_id
    population = "/".join(f"{s.sha256}/{s.format}" for s in sources)
    population_id = hashlib.sha256(population.encode()).hexdigest()
    for window, score, delta in zip(windows, scores, scaled, strict=True):
        links = tuple(
            sorted(uid for n in window.ordinals for uid in triggers.pop((window.digest, n), ()))
        )
        result.append(
            window_type(
                model_id=model_id,
                population_id=population_id,
                subject_scope=window.scope,
                start=window.start,
                minutes=card.config.window_minutes,
                sha256=window.digest,
                ordinals=window.ordinals,
                values=window.values,
                missing_context=window.missing,
                established_profiles=window.established,
                score=float(score),
                threshold=card.threshold,
                statistical_score=float(abs(delta).max()),
                deviations=describe(window, model.scaling.median, delta, card.features)
                if score > card.threshold
                else (),
                finding_ids=links,
            )
        )
    if triggers:
        raise IncompleteAnalysis("unmatched_rule_trigger")
    return tuple(result)
