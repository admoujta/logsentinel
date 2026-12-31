from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from logsentinel.detection.windows import IncompleteAnalysis, Observation
from logsentinel.evidence import IngestionError
from logsentinel.ml.config import MLConfig, load_config
from logsentinel.ml.features import NAMES, extract

START = datetime(2025, 1, 6, 7, 55, tzinfo=UTC)


def event(
    second, ordinal, *, user="u", host="lab", ip="192.0.2.1", outcome="failure", action="login"
):
    return "a" * 64, Observation(
        ordinal, START + timedelta(seconds=second), action, outcome, ip, user, host
    )


def test_exact_windows_and_rates():
    rows = [
        event(300, 5),
        event(10, 2, outcome="success"),
        event(0, 1),
        event(20, 3, user="v"),
        event(21, 4, action="firewall_deny"),
        event(8, 6, ip="192.0.2.2"),
    ]
    first, peer, last = extract(rows, MLConfig(), {}, fit=False)
    assert first.values == (2, 1, 1, 2, 2, 0.6, 10, 3, 0.2, 0, 0, 0, 0)
    assert first.ordinals == (1, 2, 3, 4)
    assert peer.ordinals == (6,) and last.ordinals == (5,)
    assert last.values[NAMES.index("off_hours_auth")] == 0
    assert last.start == START + timedelta(minutes=5)


def test_history_only_uses_past_and_freezes():
    history = {}
    rows = [event(i * 300, i + 1) for i in range(4)]
    first = extract(rows[:3], MLConfig(), history, fit=True)
    all_windows = extract(rows, MLConfig(), {}, fit=True)
    assert first == all_windows[:3] and not first[-1].established
    assert all_windows[-1].established == ("account", "host", "source")
    before = history.copy()
    known, cold = extract(
        [event(87000, 1), event(87300, 2, host="other")], MLConfig(), history, fit=False
    )
    assert known.values[-1] == 1 and cold.established == ("source",) and before == history


def test_missing_subjects_and_limits():
    rows = [
        event(0, 1, ip=None),
        event(1, 2, user=None, ip=None),
        event(2, 3, user=None, host=None, ip=None),
    ]
    windows = extract(rows, MLConfig(), {}, fit=False)
    assert [w.scope for w in windows] == ["account", "host", "unknown"]
    assert windows[-1].missing == ("host", "user", "source_ip")
    for limit in ("max_profiles", "max_windows"):
        with pytest.raises(IncompleteAnalysis, match=limit):
            extract(rows, MLConfig(**{limit: 1}), {}, fit=True)
    with pytest.raises(IncompleteAnalysis, match="max_profiles"):
        extract([event(0, 1), event(300, 2, user="new")], MLConfig(max_profiles=3), {}, fit=True)


@pytest.mark.parametrize(
    "setting",
    [
        "seed=-1",
        "trees=true",
        "window_minutes=7",
        "threshold=nan",
        "threshold=inf",
        "percentile=100",
        "path='private'",
        "max_events=0",
        "sample_size=9999",
        "#" * 65537,
    ],
)
def test_config(tmp_path, setting):
    assert load_config(Path("configs/ml.toml")) == MLConfig()
    p = tmp_path / "policy.toml"
    p.write_text(setting)
    with pytest.raises(IngestionError, match="^invalid_ml_config$"):
        load_config(p)
