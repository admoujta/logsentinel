"""Optional stored model inspection and local technique references."""

import streamlit as st

from logsentinel.dashboard import charts, queries
from logsentinel.dashboard.components import (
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
from logsentinel.dashboard.intelligence import detail, link, notes
from logsentinel.dashboard.launcher import available
from logsentinel.detection.rules import GUIDANCE

TECHNIQUES = {"T1110": "Brute Force", "T1110.003": "Password Spraying", "T1078": "Valid Accounts"}


def mitre(v: View):
    heading("Local technique references", "Rule v1.0 hypotheses · partial coverage, no attribution")
    technique = st.selectbox(
        "Technique", list(TECHNIQUES), format_func=lambda k: k + " · " + TECHNIQUES[k]
    )
    rules = {key: guide for key, guide in GUIDANCE.items() if technique in guide.mitre}
    findings, incidents = queries.mapping(v.work.db, v.scope, technique)
    tiles(
        ("Findings", findings, "All mapped rules", CYAN),
        ("Incidents", incidents, "Distinct hypotheses", VIOLET),
    )
    with panel("mapping"):
        rule = st.selectbox("Mapped rule", list(rules))
        guide = rules[rule]
        heading(guide.title, guide.description)
        st.text(guide.limitation)
        rows = v.browse("findings", rule_id=rule)
        related = queries.memberships(v.work.db, v.scope, rows)
        table(
            ["Finding", "Incident", "Last UTC", "Severity"],
            [
                (
                    short(f["finding_id"]),
                    short(related.get(f["finding_id"])),
                    utc(f["last_observed"]),
                    f["severity"],
                )
                for f in rows
            ],
        )
        if rows:
            fid = st.selectbox("Finding", [r["finding_id"] for r in rows])
            link(v, "Inspect finding", "Threat Detection", "fid", fid)
            if fid in related:
                link(v, "Inspect incident", "Incident Intelligence", "iid", related[fid])


def ml(v: View):
    st.warning(
        "Experimental · synthetic evaluation only. Final hybrid Precision@5 was 20%. "
        "Distribution shift produced a 99.17% anomaly rate on the historical benchmark. "
        "Production effectiveness is unproven. Rule findings and priorities are unchanged."
    )
    if not available("sklearn", "numpy"):
        st.info("ML execution disabled. Stored results remain readable.")
    models = v.rows("models")
    if not models:
        st.info("No model in this run. Opt in through Investigation Center.")
        return
    model = models[0]["result"]
    count, bins = queries.signals(v.work.db, v.scope)
    with panel("model"):
        heading(model["algorithm"], model["schema_id"])
        st.text("Model  " + model["model_id"])
        tiles(
            ("Threshold", f"{model['threshold']:.5g}", "Strictly above", VIOLET),
            ("Anomalies", v.run["anomalies"], "Flagged windows", VIOLET),
            ("Corroborated", count, "Linked findings", CYAN),
            ("Rule only", v.run["findings"] - count, "Other findings", CYAN),
        )
        with st.expander("Training, calibration and feature configuration"):
            st.text(f"Fit  {model['fit_windows']} windows through {model['last_fit_bucket']}")
            st.text(
                f"Calibration  {model['calibration_windows']} windows "
                f"from {model['first_calibration_bucket']} to {model['last_calibration_bucket']}"
            )
            table(
                ["Role", "SHA-256", "Records"],
                [
                    (role, s["sha256"], s["records"])
                    for role in ("training", "calibration")
                    for s in model[role]
                ],
            )
            if not model["calibration"]:
                st.caption("Chronological split of training inputs.")
            st.text(" · ".join(model["features"]))
            st.text(str(model["config"]))
            st.text("\n".join(model["limitations"]))
    if not bins:
        st.info("No stored anomalies above threshold.")
        return
    left, right = st.columns(2)
    with left, panel("windows"):
        heading("Flagged windows", "UTC · flagged windows only")
        charts.activity(queries.overview(v.work.db, v.scope)["timeline"], ml=True)
    with right, panel("scores"):
        heading("Anomaly scores", "Count by bin start · flagged windows only")
        charts.bars(bins, "Anomaly score distribution", VIOLET, 235)
    rows = v.browse("anomalies")
    if not rows:
        st.info("No flagged windows on this page. Go back a page or refresh the run.")
        return
    table(
        ["Window UTC", "Anomaly", "Score", "Threshold", "Signal"],
        [
            (
                utc(r["start"]),
                short(r["anomaly_id"]),
                f"{r['score']:.6g}",
                f"{r['threshold']:.6g}",
                r["signal"],
            )
            for r in rows
        ],
    )
    item = detail(rows, "anomaly_id", "Inspect flagged window")
    with panel("deviations"):
        heading("Feature deviations", "Descriptive differences from training medians")
        table(
            ["Feature", "Observed", "Median", "Scaled delta"],
            [
                (d["feature"], d["observed"], d["training_median"], round(d["scaled_delta"], 4))
                for d in item["deviations"]
            ],
        )
        st.text(f"{item['anomaly_id']}\nSHA-256  {item['sha256']}\nRecords  {item['ordinals']}")
        if item["finding_ids"]:
            fid = st.selectbox("Corroborating finding", item["finding_ids"])
            link(v, "Inspect finding", "Threat Detection", "fid", fid)
        notes(item)
