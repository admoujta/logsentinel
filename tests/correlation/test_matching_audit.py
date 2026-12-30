import json

import pytest

from logsentinel.correlation.config import CorrelationConfig
from logsentinel.correlation.engine import correlate
from logsentinel.correlation.strategies import _group

from .fixtures import finding
from .scenarios import row


def test_recovery_starts_after_previous_sequence_in_same_tick(tmp_path):
    # The second daytime success consumes two failures, below LS-003's threshold.
    # Its preceding burst has no relationship to the later SSH recovery.
    daytime = 36000
    rows = [
        row(
            daytime + i,
            "success" if i in (3, 6, 10) else "failure",
            action="ssh_password" if i >= 7 else "login",
        )
        for i in range(11)
    ]
    rows[6]["timestamp"] = rows[7]["timestamp"] = rows[5]["timestamp"]
    path = tmp_path / "clock.jsonl"
    path.write_text("".join(json.dumps(item) + "\n" for item in rows))
    result = correlate([path])
    assert result.total_findings == 3
    assert not result.incidents and len(result.uncorrelated_ids) == 3


@pytest.mark.parametrize("gap", [299.999999, 300, 300.000001])
def test_exact_gap_and_duration(gap):
    burst = finding()
    success = finding("LS-004", gap, 2)
    for policy in (
        CorrelationConfig(),
        CorrelationConfig(window_seconds=400, max_duration_seconds=300),
    ):
        result = _group([success, burst], policy)
        if gap > 300:
            assert not result.incidents
        else:
            reason = result.incidents[0].links[0].reason
            assert f"{gap}s" in reason


def test_optional_ip_and_ssh_explanations():
    ssh = finding("LS-005")
    recovery = finding(
        "LS-003",
        5,
        2,
        first_observed=ssh.first_observed,
        observed_count=2,
        record_references=[1, 2],
    )
    (incident,) = _group([ssh, recovery], CorrelationConfig(required_context="user_host")).incidents
    reason = incident.links[0].reason
    assert "optional" in reason and "LS-003" in reason
