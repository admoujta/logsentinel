"""Investigation drill-downs. Only immutable stored results drive the views."""

from datetime import UTC, datetime, time

import plotly.graph_objects as go
import streamlit as st

from logsentinel.dashboard import charts, queries
from logsentinel.dashboard.components import (
    BANDS,
    CYAN,
    VIOLET,
    View,
    heading,
    jump,
    panel,
    select,
    short,
    table,
    utc,
)
from logsentinel.detection.rules import GUIDANCE


def notes(item):
    for label, key in (("Recommendations", "recommendations"), ("Limitations", "limitations")):
        heading(label)
        st.text("\n".join(item[key]))


def detail(rows, key, label):
    selected = select(rows, key, label)
    return next(r for r in rows if r[key] == selected)


def identifier(column, label, name):
    return column.text_input(label, key=name + st.session_state.scope_key, max_chars=64) or None


def threats(v: View):
    heading(
        "Suspicious patterns", "Findings require review. Filters use the last observation in UTC."
    )
    a, b, c = st.columns(3)
    severity = a.selectbox(
        "Severity", [s.lower() for s in BANDS], index=None, key="sev" + st.session_state.scope_key
    )
    rule = b.selectbox(
        "Detection rule", list(GUIDANCE), index=None, key="rule" + st.session_state.scope_key
    )
    digest = identifier(c, "Evidence SHA-256", "digest")
    fid = identifier(a, "Finding ID", "fid")
    start = b.date_input("From UTC", None, key="start" + st.session_state.scope_key)
    until = c.date_input("Before UTC", None, key="end" + st.session_state.scope_key)
    rows = v.browse(
        "findings",
        severity=severity,
        rule_id=rule,
        digest=digest,
        finding_id=fid,
        since=datetime.combine(start, time.min, UTC) if start else None,
        until=datetime.combine(until, time.min, UTC) if until else None,
    )
    with panel("leads"):
        table(
            ["Finding", "Observed UTC", "Rule", "Pattern", "Severity", "Events"],
            [
                (
                    short(r["finding_id"]),
                    utc(r["last_observed"]),
                    r["rule_id"],
                    r["title"],
                    r["severity"],
                    r["observed_count"],
                )
                for r in rows
            ],
        )
    if rows:
        with panel("finding"):
            f = detail(rows, "finding_id", "Inspect finding")
            heading(f["title"], f"{f['rule_id']} v{f['rule_version']} · {f['severity'].upper()}")
            st.text(
                f"{f['finding_id']}\n"
                f"{f['first_observed']} → {f['last_observed']}\n"
                f"{f['description']} {f['explanation']}"
            )
            heading("Physical provenance", "References may be sampled")
            st.text(
                f"SHA-256  {f['evidence_sha256']}\n"
                f"Records  {f['record_references']}\n"
                f"ATT&CK  {', '.join(f['mitre']) or 'No supported mapping'}"
            )
            notes(f)


def link(v, label, page, field, value):
    if st.button(label):
        key = field + ".".join((*v.scope.keys, page))
        jump(page=page, **{key: value})


def graph(item):
    # One row per member, one node per physical reference (bounded sample).
    fig = go.Figure()
    x, y, labels, colors = [0], [0], ["Incident"], [VIOLET]
    for i, f in enumerate(item["timeline"][:3]):
        pos = 1 - i
        refs = f["record_references"][:4]
        for j, n in enumerate(refs):
            at = pos + 0.2 * (j - (len(refs) - 1) / 2)
            fig.add_scatter(
                x=[0, 1, 2], y=[0, pos, at], mode="lines", line_color="#446580", hoverinfo="skip"
            )
            x.append(2)
            y.append(at)
            labels.append(f"{int(f['evidence_sha256'], 16):064x}"[:10] + " / " + str(int(n)))
            colors.append("#f6bc5b")
        x.append(1)
        y.append(pos)
        labels.append(f["rule_id"] if f["rule_id"] in GUIDANCE else "Finding")
        colors.append(CYAN)
    fig.add_scatter(
        x=x,
        y=y,
        text=labels,
        mode="markers+text",
        marker=dict(color=colors, size=10),
        textposition="middle right",
        hoverinfo="skip",
    )
    fig.update_layout(
        xaxis=dict(visible=False, range=[-0.1, 2.9]), yaxis_visible=False, showlegend=False
    )
    charts.plot(fig, "Incident, rule and sampled SHA-256 / physical ordinal", 300)


def incidents(v: View):
    heading("Correlation hypotheses", "Timing and shared labels do not establish causality.")
    iid = identifier(st, "Incident ID", "iid")
    rows = v.browse("incidents", incident_id=iid)
    table(
        ["ID", "Hypothesis", "First UTC", "Last UTC", "Members"],
        [
            (
                short(i["incident_id"]),
                i["title"],
                utc(i["first_observed"]),
                utc(i["last_observed"]),
                len(i["finding_ids"]),
            )
            for i in rows
        ],
    )
    if not rows:
        return
    with panel("incident"):
        item = detail(rows, "incident_id", "Inspect incident")
        st.text(item["incident_id"])
        heading("Observation sequence", "UTC · up to four sampled references per member in graph")
        table(
            ["First", "Last", "Finding", "Rule", "Severity"],
            [
                (
                    utc(f["first_observed"]),
                    utc(f["last_observed"]),
                    short(f["finding_id"]),
                    f["rule_id"],
                    f["severity"],
                )
                for f in item["timeline"]
            ],
        )
        graph(item)
        for relation in item["links"]:
            st.text(" · ".join(relation["strategies"]) + "\n" + relation["reason"])
        with st.expander("Physical references"):
            table(["SHA-256", "Ordinal"], [(r["sha256"], r["ordinal"]) for r in item["references"]])
        fid = st.selectbox("Member finding", item["finding_ids"])
        with st.container(horizontal=True):
            link(v, "Inspect finding", "Threat Detection", "fid", fid)
            link(v, "Related assessment", "Risk Analytics", "iid", item["incident_id"])
        notes(item)


def risk(v: View):
    heading(
        "Investigation priority",
        "Scores are not probabilities. Overlapping assessments cannot be summed.",
    )
    result = queries.overview(v.work.db, v.scope)
    left, right = st.columns([1.6, 1])
    with left, panel("distribution"):
        heading("Risk distribution", "Entire run · score from 0 to 100")
        charts.bars(dict(sorted(result["scores"].items())), "Assessments by score", VIOLET, 235)
    with right, panel("classification"):
        heading("Classification", "Entire run · assessment count")
        charts.ring(result["bands"], "Risk bands")
    a, b, c = st.columns(3)
    level = a.selectbox(
        "Classification", BANDS, index=None, key="level" + st.session_state.scope_key
    )
    lo, hi = b.slider("Score range", 0, 100, (0, 100), key="range" + st.session_state.scope_key)
    incident = identifier(c, "Incident ID", "iid")
    rows = v.browse("risk", level=level, min_score=lo, max_score=hi, incident_id=incident)
    table(
        ["Priority", "Class", "Subject", "Subject ID", "Rules", "Assessment"],
        [
            (
                r["score"],
                r["classification"],
                r["subject_type"],
                short(r["subject_id"]),
                ", ".join(r["rule_ids"]),
                short(r["assessment_id"]),
            )
            for r in rows
        ],
    )
    if rows:
        with panel("factors"):
            item = detail(rows, "assessment_id", "Inspect assessment")
            heading(f"{item['score']} / 100  ·  {item['classification']}", "Points by factor")
            factors = item["factors"]
            keys = ["severity", "correlation", "frequency", "context"]
            charts.bars({k.title(): factors[k]["points"] for k in keys}, "Points by factor")
            table(
                ["Factor", "Points", "Budget", "Reason"],
                [
                    (k, factors[k]["points"], factors[k]["maximum"], factors[k]["explanation"])
                    for k in keys
                ],
            )
            st.text(
                f"{item['subject_type']}  {item['subject_id']}\n"
                f"Assessment  {item['assessment_id']}\n"
                f"Policy  {item['policy_id']}\n"
                f"Missing context  {', '.join(item['missing_context']) or 'None'}"
            )
            notes(item)
