"""Explicit case/run selection. All state is private to this browser session."""

import os
from base64 import b64encode
from html import escape
from importlib.metadata import version

import streamlit as st

from logsentinel.dashboard import intelligence, queries, signals, workflows
from logsentinel.dashboard.components import View, short, utc
from logsentinel.dashboard.launcher import PACKAGE, Workspace
from logsentinel.dashboard.overview import overview
from logsentinel.dashboard.reports import reports
from logsentinel.investigations.service import Cases
from logsentinel.storage.connection import StoreError
from logsentinel.storage.queries import Query

PAGES = {
    "Security Overview": ("space_dashboard", overview),
    "Investigation Center": ("folder_open", workflows.investigations),
    "Evidence Explorer": ("fingerprint", workflows.evidence),
    "Threat Detection": ("radar", intelligence.threats),
    "Incident Intelligence": ("hub", intelligence.incidents),
    "Risk Analytics": ("monitoring", intelligence.risk),
    "ML Intelligence": ("neurology", signals.ml),
    "MITRE ATT&CK": ("grid_view", signals.mitre),
    "Audit & History": ("history", workflows.audit),
    "Reports & Exports": ("picture_as_pdf", reports),
    "System Settings": ("settings", workflows.settings),
}


def choose(work, svc):
    ss = st.session_state
    rows = svc.search(Query(view="cases", limit=50))
    options = {r["case_id"]: r["title"] + " · " + short(r["case_id"]) for r in rows}
    initial = work.demo and "opened" not in ss
    ss.opened = True
    if initial:
        ss.active = queries.demo_case(work.db)
    if ss.get("active") and ss.active not in options:
        try:
            options[ss.active] = svc.show(ss.active).title + " · " + short(ss.active)
        except StoreError as exc:
            if str(exc) != "case_not_found":
                raise
            ss.active = None
            st.warning("The selected investigation is no longer available.")
    cid = st.selectbox(
        "Investigation",
        list(options),
        index=None,
        key="active",
        format_func=options.get,
        placeholder="Choose a case",
    )
    case = svc.show(cid) if cid else None
    run = None
    if case:
        key = "run_" + cid
        runs = svc.search(Query(view="runs", case_id=cid, limit=50))
        choices = {r["run_id"]: r for r in runs}
        if initial and runs:
            ss[key] = runs[0]["run_id"]
        if ss.get(key) and ss[key] not in choices:
            matches = svc.search(Query(view="runs", case_id=cid, run_id=ss[key]))
            if matches:
                choices[ss[key]] = matches[0]
            else:
                ss[key] = None
                st.warning("The selected run is no longer available in this investigation.")
        rid = st.selectbox(
            "Analysis run",
            list(choices),
            key=key,
            index=None,
            format_func=lambda k: (
                choices[k]["kind"].upper() + " · " + short(k) + " · " + choices[k]["status"]
            ),
            placeholder="Choose a run",
        )
        run = choices.get(rid)
    return View(work, svc, case, run)


def render(work: Workspace):
    ss = st.session_state
    pair = ss.pop("report_pair", None)
    if (
        work.port is not None
        and st.context.headers.get("Origin") != f"http://127.0.0.1:{work.port}"
    ):
        st.error("Use the exact loopback URL printed by the launcher.")
        return
    ss.update(ss.pop("pending", {}))
    st.html(PACKAGE / "assets/styles.css")
    ready = os.path.lexists(work.db)
    if ready:
        info = work.db.lstat()
        identity = (info.st_dev, info.st_ino)
        if ss.setdefault("identity", identity) != identity:
            st.error("Database replaced. Close this tab and verify the workspace before reopening.")
            return
    elif "identity" in ss:
        st.error("Database unavailable. Verify the workspace and reopen the session.")
        return
    svc = Cases(work.db, "dashboard", root=work.root)
    with st.sidebar:
        data = b64encode((PACKAGE / "assets/logo.svg").read_bytes()).decode()
        logo = f'<img width="38" alt="" src="data:image/svg+xml;base64,{data}">'
        st.html(f'<div class="ls-brand">{logo}<div>Log<span>Sentinel</span></div></div>')
        v = choose(work, svc) if ready else View(work, svc, None, None)
        st.html('<div class="ls-kicker">WORKSPACE</div>')
        with st.container(key="rail"):
            for name, (icon, _) in PAGES.items():
                st.button(
                    name,
                    key="nav_" + icon,
                    icon=f":material/{icon}:",
                    width="stretch",
                    type="primary" if name == ss.get("page", "Security Overview") else "secondary",
                    on_click=set_page,
                    args=(name,),
                )
        db = "Connected" if ready else "Uninitialized"
        st.html(
            f'<div class="ls-kicker"><b>●</b> SQLite · {db}</div>'
            f'<div class="ls-note">Loopback only · Local processing<br>'
            f"LogSentinel {version('logsentinel')}</div>"
        )
    page = ss.get("page", "Security Overview")
    demo = v.case and queries.synthetic(work.db, v.case.case_id)
    badge = '<span class="ls-badge ls-demo">Synthetic data</span>' if demo else ""
    title = escape(v.case.title) if v.case else "No active case"
    if v.run:
        title += (
            "  ·  "
            + escape(v.run["kind"].upper())
            + "  /  "
            + short(v.run["run_id"])
            + "  ·  "
            + utc(v.run["finished"])
            + " UTC"
        )
    with st.container(horizontal=True, vertical_alignment="center"):
        st.html(
            f'<div class="ls-row"><div class="ls-title" role="heading" aria-level="1">'
            f'{escape(page)}</div>{badge}</div><div class="ls-note">{title}</div>'
        )
        st.button("Refresh", icon=":material/refresh:")
    ss.scope_key = ".".join(
        (v.case.case_id if v.case else "", v.run["run_id"] if v.run else "", page)
    )
    if "failure" in ss:
        st.error(ss.pop("failure"))
    if "notice" in ss:
        st.success(ss.pop("notice"))
    if page != "System Settings":
        if not ready:
            st.info("Initialize the configured database in System Settings.")
            return
        if page != "Investigation Center" and not v.case:
            st.info("Choose an investigation or create one in Investigation Center.")
            return
        if page not in ("Investigation Center", "Evidence Explorer", "Audit & History"):
            if not v.run:
                st.info("Select a completed run or start analysis in Investigation Center.")
                return
            if v.run["status"] != "COMPLETE":
                st.warning("Failed attempt. No results published. Review Audit & History.")
                return
    if (
        page == "Reports & Exports"
        and pair
        and (pair.info.case_id, pair.info.run_id) == (v.case.case_id, v.run["run_id"])
    ):
        ss.report_pair = pair
    PAGES[page][1](v)


def set_page(name):
    st.session_state.page = name
