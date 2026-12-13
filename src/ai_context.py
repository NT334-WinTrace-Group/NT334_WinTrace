"""Build the evidence packet for exactly one case and selection."""

import json

from src import ui_evidence
from src.storage import TimelineStore

MAX_EVENTS = 16
MAX_CONTEXT_BYTES = 18000
DETAIL_FIELDS = ("details", "temporal_anomalies", "unresolved", "contradictions")
EVENT_FIELDS = ("folder_event", "file_event", "lnk_event", "prefetch_event",
                "deletion_event", "prior_event")


def split_ids(value):
    return [item.strip() for item in (value or "").split(";") if item.strip()]


def build_context(database, case_id, kind, selection, *, detail=None, extended=()):
    if not case_id or selection.get("case_id") != case_id:
        raise ValueError("Select a record from the active named case.")
    analysis = {}
    if kind == "finding":
        identifier = selection["finding_id"]
        ids = selection["event_ids"]
        fields = ("matched_rules", "confidence_score", "confidence_level",
                  "validation_status", "explanation", "investigation_note")
        analysis = {key: selection.get(key) for key in fields}
    elif kind == "manual":
        identifier = selection["candidate_id"]
        ids = split_ids(selection.get("primary_event_ids"))
        supporting = split_ids(selection.get("context_event_ids"))
        analysis = {
            "primary_event_ids": ids, "supporting_event_ids": supporting,
            "matched_rules": split_ids(selection.get("candidate_rules")),
            "validation_status": selection.get("validation_status"),
            "review_status": selection.get("status"),
            "review_notes": {key: selection.get(key) for key in (
                "supported_observation", "safe_interpretation", "not_proven", "caveat",
                "source_references",
            )},
        }
        ids = ids + supporting
    elif kind == "cross_validation":
        identifier = selection["hypothesis"]
        if detail is None and any(selection.get(field) for field in DETAIL_FIELDS):
            raise ValueError("Select one evidence detail for the hypothesis.")
        if detail is not None and not any(detail in selection.get(field, [])
                                          for field in DETAIL_FIELDS):
            raise ValueError("Evidence detail is outside the selected hypothesis.")
        if detail and detail.get("case_id", case_id) != case_id:
            raise ValueError("Evidence detail is outside the active case.")
        ids = [detail[key] for key in EVENT_FIELDS if detail and detail.get(key)]
        analysis = {"validation_status": selection["status"], "selected_detail": detail}
    elif kind == "windows_event" and case_id == "CASE03":
        identifier = selection["event_id"]
        ids = [identifier]
    else:
        raise ValueError("Unknown evidence selection.")
    if not isinstance(ids, list) or any(not isinstance(item, str) or not item for item in ids):
        raise ValueError("Invalid event IDs in source selection.")
    ids = list(dict.fromkeys(ids))
    if len(ids) > MAX_EVENTS:
        raise ValueError(f"Selection exceeds the limit of {MAX_EVENTS} event IDs.")
    with TimelineStore(database, read_only=True) as store:
        events = store.events_by_id(ids, case_id=case_id)
    by_id = {}
    for event in events:
        if event.event_id in by_id:
            raise ValueError("The selected case contains ambiguous event IDs.")
        by_id[event.event_id] = {
            "event_id": event.event_id,
            "timeline_layer": "Canonical",
            "artifact_source": event.artifact_source,
            "timestamp": event.dt.isoformat(),
            "timestamp_type": event.timestamp_type,
            "event_description": event.message,
            "target_path": event.target_path,
            "artifact_path": ui_evidence.source_path(event),
            "validation_status": event.validation_status,
            "evidence_reference": event.evidence_reference,
            "interpretation_limits": [
                ui_evidence.evidence_basis(event).explanation,
                *ui_evidence.warnings(event), *ui_evidence.limitations(event),
            ],
        }
        if kind == "windows_event":
            if event.artifact_source != "EVTX" or event.parser != "Get-WinEvent":
                raise ValueError("Select a Windows Event Log record imported into CASE03.")
            extra = event.extra_attributes
            by_id[event.event_id]["windows_event"] = {
                key: extra.get(key) for key in ("channel", "provider", "event_code", "record_id")
            }
            fields = {"Image", "ProcessId", "TargetFilename", "User", "Hashes", "UtcTime"}
            by_id[event.event_id]["windows_event"]["event_data"] = {
                item["name"]: item["value"][:500] for item in extra.get("event_data", [])
                if item["name"] in fields
            }
            analysis["validation_status"] = event.validation_status
    if kind == "windows_event" and not by_id:
        raise ValueError("The selected Windows Event Log record is unavailable.")
    supplemental = {}
    for record in extended:
        event_id = record["event_id"]
        if (kind != "manual" or record["anchor_event_id"] not in by_id
                or not event_id.startswith(case_id + "-PLASO-") or event_id in by_id
                or event_id in supplemental or not record.get("evidence_reference")):
            raise ValueError("Extended evidence is outside the selected case or anchor scope.")
        supplemental[event_id] = {**record, "timeline_layer": "Extended"}
    if len(by_id) + len(supplemental) > MAX_EVENTS:
        raise ValueError(f"Selection exceeds the limit of {MAX_EVENTS} event records.")
    context = {
        "case_id": case_id, "selection_type": kind, "selection_id": identifier,
        "event_ids": [*by_id, *supplemental], "missing_event_ids": [item for item in ids if item not in by_id],
        "artifact_records": list(by_id.values()), "stored_analysis": analysis,
    }
    if supplemental:
        context["extended_records"] = list(supplemental.values())
    if len(json.dumps(context, ensure_ascii=False).encode("utf-8")) > MAX_CONTEXT_BYTES:
        raise ValueError("Selected evidence exceeds the AI context size limit.")
    return context
