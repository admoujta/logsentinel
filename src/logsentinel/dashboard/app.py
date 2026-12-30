"""Streamlit entry point for the isolated launcher."""

import os

import streamlit as st

from logsentinel.dashboard.launcher import SETTINGS, Workspace

st.set_page_config(page_title="LogSentinel", layout="wide", initial_sidebar_state="expanded")
work = Workspace.model_validate_json(os.environ[SETTINGS])
st.title("LogSentinel")
