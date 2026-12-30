"""Controlled observations independent of detector execution."""

from datetime import UTC, datetime, timedelta

from logsentinel.detection.models import SecurityFinding


def finding(rule="LS-001", second=0, ordinal=1, digest="a", **changes):
    stamp = datetime(2026, 1, 5, tzinfo=UTC) + timedelta(seconds=second)
    return SecurityFinding.model_validate(
        dict(
            rule_id=rule,
            title="Synthetic lead",
            description="Review authentication",
            severity="medium",
            first_observed=stamp,
            last_observed=stamp,
            source_ips=["192.0.2.7"],
            usernames=["demo"],
            hosts=["lab"],
            evidence_sha256=digest * 64,
            record_references=[ordinal],
            observed_count=1,
            threshold=1,
            window_seconds=None,
            explanation="Synthetic trigger",
            mitre=["T1110"],
            recommendations=["Review session"],
            limitations=["Maintenance"],
        )
        | changes
    )
