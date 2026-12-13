"""Read-only investigation assistant for the Streamlit dashboard."""

import hashlib
import json
import os
import sqlite3
from time import perf_counter

import streamlit as st

from src.ai_analysis import SECTIONS, messages, validate
from src.ai_context import DETAIL_FIELDS, build_context
from src.foundry_local import FoundryError, FoundryLocal
from src.storage import TimelineStore
from src.ui_manual_review import load_manual_candidates

LABEL = "AI-generated – Requires human review"
MAX_ATTEMPTS = 2


def render_ai(database, case_id, findings, cross_report):
    st.subheader("AI Assistant")
    st.markdown(f"**{LABEL}**")
    if not case_id:
        st.info("Select one named case in the sidebar.")
        return
    st.text(f"Case: {case_id}")
    try:
        manual = load_manual_candidates(case_id)
        backend = FoundryLocal.from_environment()
    except (OSError, ValueError) as exc:
        st.error(str(exc))
        return
    st.text(f"Foundry Local runtime: {backend.host}, port {backend.port}")
    st.text(f"Configured model ID: {backend.model_id or 'Not configured'}")
    st.text(f"Runtime version: {os.getenv('WINTRACE_FOUNDRY_VERSION') or 'Not recorded'}")
    if st.button("Check runtime and model"):
        try:
            backend.check()
        except FoundryError as exc:
            st.warning(str(exc))
        else:
            st.success("Foundry Local is reachable and the configured model is loaded.")

    options = {"Finding": "finding", "Manual candidate": "manual",
               "Cross-validation": "cross_validation"}
    if case_id == "CASE03":
        options["Windows event"] = "windows_event"
    elif st.session_state.get("ai_kind") == "Windows event":
        st.session_state.pop("ai_kind")
    handoff = st.session_state.pop("ai_finding_handoff", None)
    if handoff:
        st.session_state["ai_kind"] = "Finding"
        st.session_state["ai_finding_query"] = handoff
    manual_handoff = st.session_state.pop("ai_manual_handoff", None)
    if manual_handoff and manual_handoff[:2] == (database, case_id):
        st.session_state["ai_kind"] = "Manual candidate"
        st.session_state["ai_record_manual"] = next(
            (i for i, row in enumerate(manual) if row["candidate_id"] == manual_handoff[2]), 0
        )
        st.session_state["ai_extended_context"] = manual_handoff
    kind = options[st.radio("Evidence selection", list(options), horizontal=True, key="ai_kind")]
    detail = None
    if kind == "cross_validation":
        if not cross_report:
            st.info("No cross-validation results are available for this case.")
            return
        checks = cross_report["checks"]
        name = st.selectbox("Hypothesis", list(checks), format_func=lambda key: checks[key]["hypothesis"])
        selection = {**checks[name], "case_id": case_id}
        choices = [(field, i, item) for field in DETAIL_FIELDS
                   for i, item in enumerate(selection.get(field, []))]
        if choices:
            index = st.selectbox("Evidence detail", range(len(choices)),
                                 format_func=lambda i: f"{choices[i][0]} #{choices[i][1] + 1}")
            detail = choices[index][2]
    elif kind == "windows_event":
        event_id = st.text_input("Exact Windows event ID (optional)").strip()
        try:
            with TimelineStore(database, read_only=True) as store:
                events = (store.events_by_id([event_id], case_id=case_id) if event_id else
                          store.query(case_id=case_id, artifact="EVTX", limit=250))
        except (OSError, sqlite3.Error, ValueError) as exc:
            st.warning(str(exc))
            return
        available = {event.event_id: event.message for event in events if event.parser == "Get-WinEvent"}
        if not available:
            st.info("No Windows event matches this selection.")
            return
        identifier = st.selectbox("Windows event to analyze", list(available),
                                  format_func=lambda key: f"{available[key]} | {key}")
        selection = {"case_id": case_id, "event_id": identifier}
    else:
        id_key = "finding_id" if kind == "finding" else "candidate_id"
        records = findings if kind == "finding" else manual
        available = [record for record in records if record.get("case_id") == case_id and record.get(id_key)]
        if kind == "finding":
            query = st.text_input("Filter by finding ID", key="ai_finding_query").strip().casefold()
            available = [record for record in available if query in record[id_key].casefold()]
        if not available:
            st.info("No records match this selection.")
            return
        index = st.selectbox("Record to analyze", range(len(available)),
                             format_func=lambda i: available[i][id_key], key=f"ai_record_{kind}")
        selection = available[index]
    language = st.selectbox("Analysis language", ["Tiếng Việt", "English"])
    extended = ()
    linked = st.session_state.get("ai_extended_context")
    if kind == "manual" and linked and linked[:3] == (database, case_id, selection["candidate_id"]):
        if st.checkbox("Include selected Extended evidence from Manual Review", value=True,
                       key=f"ai_include_extended_{case_id}_{selection['candidate_id']}"):
            extended = linked[3]
    try:
        context = build_context(database, case_id, kind, selection, detail=detail, extended=extended)
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError) as exc:
        st.warning(f"Cannot build AI context: {exc}")
        return
    source = context["stored_analysis"]
    score, level, status = st.columns(3)
    for column, title, key in (
        (score, "Confidence Score", "confidence_score"),
        (level, "Confidence Level", "confidence_level"),
        (status, "Validation Status", "validation_status"),
    ):
        value = source.get(key)
        column.metric(title, str(value) if value is not None and value != "" else "—")
    if source.get("confidence_level") == "HIGH":
        st.caption("HIGH is a rule-based confidence level. Verification requires evidence review.")
    rules = source.get("matched_rules") or []
    st.text("Matched rules: " + (", ".join(rules) if rules else "—"))
    if context["missing_event_ids"]:
        st.warning("Some selected event records are unavailable in the active case.")
    st.text("Source events: " + (", ".join(context["event_ids"]) or "—"))
    with st.expander("Context supplied to the model"):
        st.json(context)

    scope = json.dumps([database, context, language, backend.host, backend.port, backend.model_id],
                       sort_keys=True, ensure_ascii=False)
    fingerprint = hashlib.sha256(scope.encode("utf-8")).hexdigest()
    state = st.session_state.get("ai_analysis")
    if state is None or state["fingerprint"] != fingerprint:
        state = {"fingerprint": fingerprint, "attempts": 0}
        st.session_state["ai_analysis"] = state
    exhausted = state["attempts"] >= MAX_ATTEMPTS or bool(state.get("analysis"))
    label = "Analyze finding" if kind == "finding" else "Analyze selection"
    if st.button(label, disabled=exhausted or not backend.model_id):
        state["attempts"] += 1
        start = perf_counter()
        with st.spinner("Running local analysis"):
            try:
                completion = backend.complete(messages(
                    context, language, retry_errors=state.get("validator_errors", ())
                ))
                result = validate(completion.content, context, finish_reason=completion.finish_reason)
                state.update(seconds=completion.seconds, model=completion.model_id,
                             errors=result.citation_errors, analysis=result.output,
                             validator_errors=result.citation_errors,
                             citations=(result.valid_citations, result.cited))
            except FoundryError as exc:
                state.update(seconds=perf_counter() - start, model=backend.model_id,
                             errors=(str(exc),), analysis=None, citations=None)
    if not state["attempts"]:
        return
    st.text(f"Model: {state['model']} | Response time: {state['seconds']:.2f} s")
    if state.get("citations") is not None:
        valid, total = state["citations"]
        st.text(f"Citation validation: {valid}/{total} distinct cited IDs matched source records.")
    st.caption("A source match checks traceability. Human review must assess each claim.")
    if state["errors"]:
        for error in state["errors"]:
            st.warning(error)
        if state["attempts"] >= MAX_ATTEMPTS:
            st.info("Attempt limit reached for this selection.")
        return
    analysis = state["analysis"]
    st.success("Citation and source metadata checks passed.")
    for key, title in SECTIONS.items():
        st.markdown(f"**{title}**")
        for claim in analysis[key]:
            st.text(claim["text"])
            if claim["event_ids"]:
                st.text(", ".join(claim["event_ids"]))
    st.markdown("**Evidence references**")
    st.json(analysis["evidence_references"])
    export = {
        "label": LABEL, "model_id": state["model"], "language": language,
        "runtime_version": os.getenv("WINTRACE_FOUNDRY_VERSION") or None,
        "inference_seconds": state["seconds"], "citation_validation": {"valid": valid, "total": total},
        "context": context, "analysis": analysis,
    }
    st.download_button("Download AI Analysis JSON", json.dumps(export, ensure_ascii=False, indent=2),
                       file_name="wintrace-ai-analysis.json", mime="application/json")
