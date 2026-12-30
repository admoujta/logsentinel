"""Safe, bounded presentation and session-local controls."""

from dataclasses import dataclass
from html import escape
from typing import Any

import streamlit as st

from logsentinel.dashboard.launcher import Workspace
from logsentinel.dashboard.queries import Scope
from logsentinel.investigations.models import Investigation
from logsentinel.investigations.service import Cases
from logsentinel.storage.queries import Query

BANDS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
COLORS = ["#45d6bb", "#f6bc5b", "#ff8754", "#ff607c"]
CYAN = "#39d8ee"
VIOLET = "#ad96ff"
TAGS = {
    *BANDS,
    "OK",
    "COMPLETE",
    "FAILED",
    "OPEN",
    "CLOSED",
    "IN_PROGRESS",
    "RESOLVED",
    "DUPLICATE",
}
SIZE = 15


def short(value):
    return str(value)[:10] if value else "—"


def utc(value):
    return value[:19].replace("T", " ")


def cell(value):
    text = str(value)
    if text.upper() in TAGS:
        return f'<span class="ls-badge ls-{text.lower()}">{escape(text)}</span>'
    return escape(text)


def table(headers, rows):
    head = "".join(f"<th>{escape(title)}</th>" for title in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell(v)}</td>" for v in row) + "</tr>" for row in rows)
    if body:
        st.html(
            f'<div class="ls-table" tabindex="0"><table><thead><tr>{head}</tr></thead>'
            f"<tbody>{body}</tbody></table></div>"
        )
    else:
        st.caption("No records in this selection.")


def tiles(*items):
    html = ""
    for label, value, detail, color in items:
        html += f'<div class="ls-tile"><div class="ls-muted"><i style="background:{color}"></i>'
        html += f"{escape(label)}</div><strong>{escape(str(value))}</strong>"
        html += f'<div class="ls-note">{escape(detail)}</div></div>'
    st.html(f'<div class="ls-grid">{html}</div>')


def heading(title, detail=""):
    st.html(
        f'<div class="ls-heading">{escape(title)}</div><div class="ls-muted">{escape(detail)}</div>'
    )


def panel(key):
    return st.container(key="panel_" + key, gap="small")


def jump(**updates):
    st.session_state["pending"] = updates
    st.rerun()


def confirm(label):
    ss = st.session_state
    nonce = ss.get("nonce", 0)
    suffix = label + ss.scope_key + str(nonce)
    agreed = st.checkbox("Confirm this action", key="confirm_" + suffix)
    if st.form_submit_button(label, type="primary", key="submit_" + suffix):
        if agreed:
            ss.nonce = nonce + 1
            return True
        st.warning("Confirm the action before submitting.")
    return False


def select(rows, column, label):
    return st.selectbox(label, [r[column] for r in rows], format_func=lambda key: key[:16] + "…")


@dataclass(frozen=True)
class View:
    work: Workspace
    svc: Cases
    case: Investigation | None
    run: dict | None

    @property
    def scope(self):
        return Scope(case_id=self.case.case_id, run_id=self.run["run_id"])

    def rows(self, view: str, **filters: Any):
        params = {"case_id": self.case.case_id} if view != "cases" else {}
        if view in ("findings", "incidents", "risk", "anomalies", "models"):
            params.update(self.scope.model_dump())
        return self.svc.search(Query(view=view, **params, **filters))

    def browse(self, view, **filters):
        ss = st.session_state
        state = (view, self.case and self.case.case_id, self.run and self.run["run_id"], filters)
        key = "offset_" + view
        previous, offset = ss.get(key, (None, 0))
        if previous != state:
            offset = 0
        rows = self.rows(view, limit=SIZE + 1, offset=offset, **filters)
        if offset or len(rows) > SIZE:
            with st.container(horizontal=True, vertical_alignment="center"):
                back = st.button("Previous", key="prev_" + view, disabled=not offset)
                more = st.button("Next", key="next_" + view, disabled=len(rows) <= SIZE)
                st.caption(f"Page {offset // SIZE + 1}  ·  {SIZE} per page")
            ss[key] = (state, offset + SIZE * (more - back))
            if back or more:
                st.rerun()
        else:
            ss.pop(key, None)
        return [r.get("result", r) for r in rows[:SIZE]]
