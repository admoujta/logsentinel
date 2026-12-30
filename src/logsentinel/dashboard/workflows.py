"""Confirmed, one-shot writes and read-only evidence projections."""

from importlib.metadata import version
from platform import python_version
from sqlite3 import sqlite_version
from uuid import uuid4

import streamlit as st

from logsentinel.dashboard.components import (
    BANDS,
    View,
    confirm,
    heading,
    jump,
    panel,
    select,
    short,
    table,
    utc,
)
from logsentinel.dashboard.launcher import available
from logsentinel.investigations.models import TRANSITIONS, Details
from logsentinel.storage.connection import MAX_BYTES, backup, status
from logsentinel.storage.migrations import SCRIPTS
from logsentinel.storage.repositories import MAX_IMPORT_EVENTS


def metadata(v: View, create: bool):
    item = None if create else v.case
    with st.form("new" if create else "edit_" + item.modified, clear_on_submit=True):
        title = st.text_input("Title", item.title if item else "", max_chars=160)
        description = st.text_area("Description", item.description if item else "", max_chars=2048)
        analyst = st.text_input("Analyst", (item.analyst or "") if item else "", max_chars=64)
        priority = st.selectbox("Priority", BANDS, index=BANDS.index(item.priority) if item else 1)
        if confirm("Create investigation" if create else "Save metadata"):
            details = Details(
                title=title, description=description, analyst=analyst or None, priority=priority
            )
            if create:
                jump(active=v.svc.create(details).case_id, notice="Investigation created.")
            v.svc.update(item.case_id, **details.model_dump())
            jump(notice="Metadata saved.")


def execute(v: View):
    if not v.work.root:
        st.info("Launch with --evidence-root to enable analysis and imports.")
        return
    cid = v.case.case_id
    with st.form("rules" + cid, clear_on_submit=True):
        heading(
            "Deterministic analysis", "Reverify every registered source and apply default policies."
        )
        if confirm("Run analysis"):
            with st.spinner("Verifying evidence and analyzing…"):
                result = v.svc.analyze(cid)
            jump(**{"run_" + cid: result["run_id"]}, notice="Analysis committed.")
    if not available("sklearn", "numpy"):
        st.info("Experimental ML execution requires the ml extra.")
        return
    with st.form("ml" + cid, clear_on_submit=True):
        heading(
            "Experimental ML · opt in",
            "Isolation Forest with deterministic rules. Use earlier history only.",
        )
        history = st.text_input("Training path relative to root", max_chars=512)
        calibration = st.text_input(
            "Calibration path (blank for chronological split)", max_chars=512
        )
        st.caption(
            "Synthetic evaluation · 20% hybrid Precision@5 · 99.17% anomaly rate under shift."
        )
        if confirm("Authorize experimental ML"):
            with st.spinner("Verifying inputs, fitting and analyzing…"):
                result = v.svc.analyze_ml(
                    cid,
                    (v.work.source(history),),
                    (v.work.source(calibration),) if calibration else (),
                )
            jump(**{"run_" + cid: result["run_id"]}, notice="Experimental analysis committed.")


def runs(v, digest=None, state=None):
    rows = v.browse("runs", digest=digest, run_state=state)
    table(
        [
            "Run",
            "Finished UTC",
            "Type",
            "Status",
            "Events",
            "Findings",
            "Incidents",
            "Risk",
            "Anomalies",
        ],
        [
            (
                short(r["run_id"]),
                utc(r["finished"]),
                r["kind"],
                r["status"],
                r["events"],
                r["findings"],
                r["incidents"],
                r["assessments"],
                r["anomalies"],
            )
            for r in rows
        ],
    )
    if rows:
        rid = select(rows, "run_id", "Inspect attempt")
        r = next(row for row in rows if row["run_id"] == rid)
        st.text(f"Run {rid}\nEngine {r['engine']} · Configuration {r['config_id']}")
        if st.button("Open run"):
            jump(page="Security Overview", **{"run_" + v.case.case_id: rid})


def investigations(v: View):
    with st.expander("Create investigation", expanded=not v.case):
        metadata(v, True)
    with st.expander("Investigation directory", expanded=not v.case):
        a, b = st.columns(2)
        title = a.text_input("Search titles", max_chars=160)
        state = b.selectbox("Case status", list(TRANSITIONS), index=None)
        rows = v.browse("cases", title_search=title or None, status=state)
        table(
            ["ID", "Title", "Status", "Priority", "Opened UTC"],
            [
                (short(r["case_id"]), r["title"], r["status"], r["priority"], utc(r["created"]))
                for r in rows
            ],
        )
        if rows:
            cid = select(rows, "case_id", "Case ID")
            if st.button("Activate case"):
                jump(active=cid)
    c = v.case
    if not c:
        return
    sources = v.rows("sources", limit=32)
    with panel("case"):
        heading(c.title, "Case totals · all registered sources")
        table(
            ["Status", "Priority", "Sources", "Events", "Modified UTC"],
            [
                (
                    c.status,
                    c.priority,
                    len(sources),
                    sum(r["accepted"] for r in sources),
                    utc(c.modified),
                )
            ],
        )
        st.text(f"{c.case_id}  ·  {c.analyst or 'Unassigned'}\n{c.description}")
        if st.button("Inspect evidence"):
            jump(page="Evidence Explorer")
    active = c.status in ("OPEN", "IN_PROGRESS")
    with st.expander("Lifecycle and metadata"):
        with st.form("transition" + c.modified, clear_on_submit=True):
            target = st.selectbox("Change status", sorted(TRANSITIONS[c.status]))
            if confirm("Apply transition"):
                v.svc.transition(c.case_id, target)
                jump(notice="Investigation state updated.")
        if active:
            metadata(v, False)
    if active:
        with st.expander("Start analysis"):
            execute(v)
    with panel("history"):
        heading("Analysis attempts", "Case history · select a run to open its results")
        runs(v)


def evidence(v: View):
    c = v.case
    if v.work.root and c.status in ("OPEN", "IN_PROGRESS"):
        with (
            st.expander("Register original evidence"),
            st.form("register" + c.case_id, clear_on_submit=True),
        ):
            name = st.text_input("Local path relative to evidence root", max_chars=512)
            if confirm("Import source"):
                result = v.svc.import_source(c.case_id, v.work.source(name))
                jump(
                    notice="Existing digest verified."
                    if result["duplicate"]
                    else "Source verified and registered."
                )
    else:
        st.caption("Imports need an active case and an authorized evidence root.")
    with panel("files"):
        heading(
            "Evidence inventory",
            "Case scope · verified at import. Completed runs recheck their own source manifests.",
        )
        rows = v.rows("sources", limit=32)
        table(
            ["Source", "Format", "Bytes", "Imported UTC", "Accepted", "Import"],
            [
                (
                    short(r["digest"]),
                    r["format"],
                    f"{r['bytes']:,}",
                    utc(r["imported"]),
                    r["accepted"],
                    "Verified" if r["verified"] else "Unknown",
                )
                for r in rows
            ],
        )
        if not rows:
            return
        digest = select(rows, "digest", "Evidence identifier")
        st.text(f"SHA-256  {digest}\nInvestigation  {c.case_id}")
    with panel("events"):
        heading("Normalized records", "Physical ordinals · host, account, IP and path withheld")
        events = v.browse("events", digest=digest)
        table(
            ["Record", "UTC", "Action", "Outcome"],
            [(e["ordinal"], utc(e["occurred"]), e["action"], e["outcome"]) for e in events],
        )
    with st.expander("Associated runs"):
        runs(v, digest)


def audit(v: View):
    heading("Analysis attempts", "Case history · failed attempts publish no analysis results")
    state = st.radio("Attempt status", ["COMPLETE", "FAILED"], horizontal=True)
    runs(v, state=state)
    with panel("audit"):
        heading(
            "Application history",
            "Case scope · append-only API. Local database history is not tamper-proof.",
        )
        a, b = st.columns(2)
        outcome = a.selectbox("Outcome", ["OK", "FAILED", "DUPLICATE"], index=None)
        digest = b.text_input("Evidence SHA-256", max_chars=64)
        chosen = st.checkbox("Active run only", disabled=v.run is None)
        rows = v.browse(
            "history",
            outcome=outcome,
            digest=digest or None,
            run_id=v.run["run_id"] if chosen and v.run else None,
        )
        table(
            ["UTC", "Action", "Actor", "Outcome", "Case", "Run", "Evidence digest"],
            [
                (
                    utc(r["at"]),
                    r["action"],
                    r["actor"],
                    r["outcome"],
                    r["case_id"],
                    r["run_id"] or "—",
                    r["digest"] or "—",
                )
                for r in rows
            ],
        )


def settings(v: View):
    db = v.work.db
    ready = db.exists()
    with panel("system"):
        heading(
            "Local workstation", "127.0.0.1 · telemetry off · network isolation is not enforced"
        )
        table(
            ["Component", "Runtime"],
            [
                ("LogSentinel", version("logsentinel")),
                ("Python", python_version()),
                ("Linked SQLite", sqlite_version),
                ("Streamlit", version("streamlit")),
                ("Plotly", version("plotly")),
                ("ML packages", "Available" if available("sklearn", "numpy") else "Absent"),
                ("Evidence root", "Configured" if v.work.root else "Disabled"),
                ("Schema", len(SCRIPTS) if ready else "Not initialized"),
                ("Database bytes", f"{db.stat().st_size:,} / {MAX_BYTES:,}" if ready else "—"),
                ("Import limit", f"{MAX_IMPORT_EVENTS:,} events per file · 32 files per case"),
            ],
        )
    st.warning(
        "Trusted private workstation only. Loopback provides no authentication. "
        "Database and backups are plaintext. Prefer maintained SQLite 3.54.1+ "
        "with security updates. Never open untrusted databases."
    )
    with st.form("storage", clear_on_submit=True):
        if ready:
            st.caption("Create a verified, exclusive snapshot under backups beside the database.")
            if confirm("Create backup"):
                name = uuid4().hex + ".backup"
                backup(db, db.parent / "backups" / name)
                jump(notice="Verified backup created · " + name)
        elif confirm("Initialize database"):
            status(db, initialize=True)
            jump(notice="Private database initialized.")
