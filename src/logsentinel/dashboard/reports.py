"""One confidential bundle per active view. No shared HTTP download URL."""

from base64 import b64encode

import streamlit as st

from logsentinel.dashboard.components import CYAN, VIOLET, View, confirm, heading, panel, tiles
from logsentinel.dashboard.launcher import available
from logsentinel.reporting.integrity import Bundle
from logsentinel.reporting.models import Request
from logsentinel.reporting.service import generate

# Only constant code and filenames. Bytes travel as data over the existing session.
_downloads = st.components.v2.component(
    "local_report_pair",
    html='<a download="report.pdf">Download PDF</a>'
    '<a download="report.manifest.json">Download manifest</a>',
    css="""a{display:inline-block;color:#41e5fa;border:1px solid #19788c;padding:9px 16px;
        margin:2px 10px 4px 0;font:600 14px system-ui;border-radius:9px;cursor:pointer}
        a:hover{background:#153448}""",
    js="""
    export default function({data,parentElement}) {
        const links = parentElement.querySelectorAll('a');
        const urls = data.map((encoded, i) => {
            const bytes = Uint8Array.from(atob(encoded), c => c.charCodeAt(0));
            const type = i === 0 ? 'application/pdf' : 'application/json';
            const url = URL.createObjectURL(new Blob([bytes], {type}));
            links[i].href = url;
            return url;
        });
        return () => urls.forEach(url => URL.revokeObjectURL(url));
    }
    """,
)


def prepare(bundle: Bundle) -> list[str]:
    return [b64encode(b).decode("ascii") for b in (bundle.pdf, bundle.reference)]


def reports(v: View):
    ss = st.session_state
    if not available("reportlab"):
        st.info("Install LogSentinel with .[dashboard,reporting] to generate PDFs.")
        return
    run = v.run
    tiles(
        ("Events", run["events"], "Selected run", CYAN),
        ("Findings", run["findings"], "Deterministic", CYAN),
        ("Incidents", run["incidents"], "Correlated", CYAN),
        ("Anomalies", run["anomalies"], "Experimental ML", VIOLET),
    )
    with panel("reports"):
        heading("Confidential PDF", "Stored results only · no replay or new analysis")
        left, right = st.columns(2)
        kind = left.selectbox("Report type", ["executive", "technical", "forensic"])
        profile = right.selectbox("Disclosure", ["redacted", "detailed"])
        summary = kind != "executive" and st.checkbox("Short summary · 10 rows per detail section")
        limit = 10 if summary else 120
        st.caption(
            "Top three incident and standalone priorities each."
            if kind == "executive"
            else f"Up to {limit} rows per detail section. Omissions are listed."
        )
        st.caption(
            "Stored evidence digests only. No fresh source check. "
            "Use the CLI for verification against registered copies."
        )
        ss.scope_key += f".{kind}.{profile}.{summary}"
        with st.form("report_" + ss.scope_key):
            if profile == "detailed":
                authorized = st.checkbox(
                    "I authorize disclosure of the case title and identifiers."
                )
            else:
                authorized = False
                st.caption("Redacted aliases can still be linked through identifiers and times.")
            submitted = confirm("Generate report")
    req = (
        Request(
            case_id=v.case.case_id,
            run_id=run["run_id"],
            type=kind,
            profile=profile,
            authorize_detailed=authorized,
            summary=summary,
        )
        if (profile == "redacted" or authorized)
        else None
    )
    if submitted and not req:
        ss.failure = "Detailed disclosure requires separate authorization."
        st.rerun()
    if req and submitted:
        ss.pop("report_pair", None)
        ss.report_pair = generate(v.work.db, req)
        st.rerun()
    if "report_pair" in ss:
        bundle = ss.report_pair
        info = bundle.info
        if (info.options.type, info.options.profile, info.options.summary) != (
            kind,
            profile,
            summary,
        ):
            del ss.report_pair
            return
        st.success(f"Verified PDF and manifest · {info.pages} pages · {info.scope}")
        st.code(f"Report  {info.report_id}\nSHA-256 {info.pdf_sha256}", language=None)
        _downloads(data=prepare(bundle), key=info.report_id)
        st.caption(
            "Keep both files together in a new private folder. The digest cannot "
            "authenticate authorship. Browser downloads persist after navigation."
        )
