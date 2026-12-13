"""Streamlit acquisition controls for the local WinTrace workstation."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
from subprocess import SubprocessError
from tempfile import TemporaryDirectory
from xml.etree.ElementTree import ParseError

import streamlit as st

from src import windows_tools as tools

ERRORS = (OSError, ValueError, SubprocessError, sqlite3.Error, ParseError)


def _show_import(result):
    st.success(f"{result['event_count']:,} records read. {result['inserted']:,} added to CASE03.")
    st.text(result["evtx"])
    st.code(result["sha256"], language=None)


def _numbers(text):
    return tuple(dict.fromkeys(int(item.strip()) for item in text.split(",") if item.strip()))


def render_windows_tools(open_timeline):
    st.subheader("Windows Tools")
    st.caption("Collect local Windows Event Logs or import EVTX into the CASE03 Timeline.")
    if st.button("Check Event Log channels"):
        try:
            st.session_state["windows_channels"] = tools.channel_status()
        except ERRORS as exc:
            st.error(str(exc))
    if "windows_channels" in st.session_state:
        st.dataframe(st.session_state["windows_channels"], hide_index=True)

    operation = st.radio("Operation", ["Collect Event Logs", "Verify SHA-256", "Import EVTX"],
                         horizontal=True, key="windows_operation")
    if operation == "Collect Event Logs":
        with st.form("windows_collect"):
            channel = st.selectbox("Event Log channel", tools.CHANNELS)
            minutes = st.number_input("Lookback in minutes", min_value=1, max_value=1440, value=15)
            event_ids = st.text_input("Event IDs (optional, comma-separated)")
            process_ids = st.text_input("Execution process IDs (optional, comma-separated)")
            collect = st.form_submit_button("Collect and export EVTX")
        if collect:
            end = datetime.now(timezone.utc)
            start = end - timedelta(minutes=minutes)
            try:
                ids, pids = _numbers(event_ids), _numbers(process_ids)
                path = tools.new_collection() / "capture.evtx"
                tools.export_log(channel, path, start, end, event_ids=ids, process_ids=pids)
                digest, _ = tools.file_hash(path)
                st.session_state["windows_capture"] = tools.ingest_evtx(path, expected=digest, origin={
                    "channel": channel, "start_utc": start.isoformat(), "end_utc": end.isoformat(),
                    "event_ids": ids, "execution_process_ids": pids,
                })
            except ERRORS as exc:
                st.session_state.pop("windows_capture", None)
                st.error(str(exc))
        if result := st.session_state.get("windows_capture"):
            _show_import(result)

    if operation == "Verify SHA-256":
        with st.form("windows_hash"):
            path = st.text_input("Local file path")
            expected = st.text_input("Expected SHA-256 (optional)", key="windows_hash_expected")
            check = st.form_submit_button("Calculate and verify SHA-256")
        if check:
            try:
                digest, matches = tools.file_hash(path.strip(), expected.strip() or None)
            except ERRORS as exc:
                st.error(str(exc))
            else:
                st.code(digest, language=None)
                if matches is True:
                    st.success("SHA-256 matches the expected digest.")
                elif matches is False:
                    st.error("SHA-256 differs from the expected digest.")
                else:
                    st.info("SHA-256 calculated. Supply a baseline digest to verify it.")

    if operation == "Import EVTX":
        with st.form("windows_import"):
            uploaded = st.file_uploader("EVTX file", type=["evtx"], help="Maximum size: 100 MiB.")
            expected = st.text_input("Expected SHA-256 (optional)", key="windows_import_expected")
            do_import = st.form_submit_button("Import into CASE03")
        if do_import:
            st.session_state.pop("windows_import_result", None)
            if uploaded is None:
                st.error("Select an EVTX file.")
            elif uploaded.size > tools.MAX_EVTX_BYTES:
                st.error("EVTX exceeds 100 MiB. Export a narrower interval.")
            else:
                try:
                    with TemporaryDirectory(prefix="wintrace-upload-") as tmp:
                        path = Path(tmp) / Path(uploaded.name).name
                        path.write_bytes(uploaded.getbuffer())
                        st.session_state["windows_import_result"] = tools.retain_import(
                            path, expected=expected.strip() or None
                        )
                except ERRORS as exc:
                    st.error(str(exc))
        if result := st.session_state.get("windows_import_result"):
            _show_import(result)

    st.button("Open CASE03 Timeline", disabled=not tools.DATABASE.is_file(), on_click=open_timeline)
