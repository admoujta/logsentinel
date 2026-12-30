"""Streamlit script. Never echo an exception or its input to the browser."""

import os

import streamlit as st

from logsentinel.dashboard.launcher import SETTINGS, Workspace
from logsentinel.dashboard.navigation import render

st.set_page_config(page_title="LogSentinel", layout="wide", initial_sidebar_state="expanded")
try:
    render(Workspace.model_validate_json(os.environ[SETTINGS]))
except ValueError:
    st.error("Check field formats, identifiers and the UTC date range.")
except Exception:
    st.error(
        "Operation unavailable. Check database access, locks, evidence and limits. "
        "Refresh and review history before retrying."
    )
