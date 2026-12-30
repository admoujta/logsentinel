"""Streamlit script. Never echo an exception or its input to the browser."""

import os

import streamlit as st

from logsentinel.dashboard.launcher import SETTINGS, Workspace
from logsentinel.dashboard.navigation import render

st.set_page_config(page_title="LogSentinel", layout="wide", initial_sidebar_state="expanded")
before = st.session_state.get("nonce", 0)
try:
    render(Workspace.model_validate_json(os.environ[SETTINGS]))
except ValueError:
    message = "Check field formats, identifiers and the UTC date range."
except Exception:
    message = (
        "Operation unavailable. Check database access, locks, evidence and limits. "
        "Refresh and review history before retrying."
    )
else:
    message = None
if message:
    if before != st.session_state.get("nonce", 0):
        st.session_state.failure = message
        st.rerun()
    st.error(message)
