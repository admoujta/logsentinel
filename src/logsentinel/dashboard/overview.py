"""Snapshot of one completed analysis."""

import streamlit as st

from logsentinel.dashboard import charts, queries
from logsentinel.dashboard.components import (
    COLORS,
    CYAN,
    VIOLET,
    View,
    heading,
    panel,
    short,
    table,
    tiles,
    utc,
)
from logsentinel.detection.rules import GUIDANCE


def overview(v: View):
    data = queries.overview(v.work.db, v.scope)
    run = data["run"]
    bands = data["bands"]
    ml = f"{run['anomalies']:,} ML anomalies" if run["kind"] == "ml" else "ML not run"
    tiles(
        ("Accepted events", f"{run['events']:,}", f"{data['rejected']} rejected records", CYAN),
        ("Verified sources", data["files"], "At analysis", COLORS[0]),
        ("Findings", f"{run['findings']:,}", f"{data['unmatched']:,} uncorrelated", COLORS[1]),
        ("Incidents", f"{run['incidents']:,}", ml, VIOLET),
        (
            "Assessments",
            f"{run['assessments']:,}",
            f"{bands['HIGH']} high · {bands['CRITICAL']} critical",
            COLORS[2],
        ),
    )
    a, b = st.columns([1.95, 1])
    with a, panel("activity"):
        heading("Activity timeline", "UTC · event volume and incident observations")
        charts.activity(data["timeline"])
    with b, panel("severity"):
        heading("Finding severity", "Count by assigned severity")
        charts.ring(data["severity"], "Findings by severity")
    left, right = st.columns(2)
    with left, panel("rules"):
        heading("Detection rules", "Findings by rule ID")
        charts.bars({key: data["rules"][key] for key in GUIDANCE}, "Findings by rule")
    with right, panel("scores"):
        heading("Risk distribution", "Assessments by priority score · 0–100")
        charts.bars(dict(sorted(data["scores"].items())), "Priority scores", VIOLET)
    with left, panel("recent"):
        heading("Recent findings", "Last observed · UTC")
        table(
            ["Time", "Rule", "Severity", "ID"],
            [(utc(t), r, s, short(i)) for t, r, s, i in data["recent"]],
        )
    with right, panel("incidents"):
        heading("Recent incidents", "Last observed · UTC")
        table(["Time", "Incident ID"], [(utc(t), short(i)) for t, i in data["incidents"]])
