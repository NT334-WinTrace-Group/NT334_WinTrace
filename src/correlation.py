"""
WinTrace - Forensic Event Correlation Engine (v2)
Implements rules R01 - R05 to discover meaningful forensic relationships between events.

Changelog (Week 2):
- CorrelationFinding now populates event_ids, evidence_references, investigation_note
- Added BagMRU path awareness via extract_drive_path_from_bagmru()
- path_relation() now handles ShellBags BagMRU paths
- Added timestamp_type-aware window adjustment
"""

from itertools import combinations
from pathlib import PureWindowsPath
from typing import List, Optional
import csv
import hashlib
import json
from urllib.parse import quote

from src.schema import (
    ForensicEvent,
    CorrelationFinding,
    normalize_windows_path,
    extract_drive_path_from_bagmru,
)


# Timestamp types with lower precision (FAT = ±2 seconds)
LOW_PRECISION_TIMESTAMP_TYPES = {
    "ShellItem_FolderCreated",
    "ShellItem_FolderModified",
    "ShellItem_FolderAccessed",
}


def normalize_case_id(case_id: Optional[str]) -> Optional[str]:
    """Treat absent, empty, and whitespace-only case IDs as the same missing value."""
    if case_id is None:
        return None
    normalized = case_id.strip()
    return normalized or None


def validate_unique_event_ids(events: List[ForensicEvent]) -> None:
    """Reject duplicate event IDs within the same normalized case."""
    seen_event_ids = set()
    for event in events:
        case_id = normalize_case_id(event.case_id)
        identity = (case_id, event.event_id)
        if identity in seen_event_ids:
            case_label = case_id if case_id is not None else "Unspecified"
            raise ValueError(
                f"Duplicate event_id {event.event_id!r} in case {case_label!r}"
            )
        seen_event_ids.add(identity)


def _is_bagmru_path(path: str) -> bool:
    """Check if a path looks like a BagMRU absolute path (starts with Desktop\\)."""
    if not path:
        return False
    normalized = normalize_windows_path(path)
    return normalized.lower().startswith("desktop\\")


def _extract_comparable_path(path: str) -> str:
    """Extract a filesystem-comparable path, handling BagMRU paths if needed."""
    if _is_bagmru_path(path):
        drive, relative = extract_drive_path_from_bagmru(path)
        return f"{drive}\\{relative}" if drive else ""
    return path


def path_relation(path1: str, path2: str) -> Optional[str]:
    """
    Evaluate the relationship between two Windows paths.
    Handles both standard Windows paths and BagMRU paths.
    Returns: 'Same path', 'Parent-child path', or None.
    """
    if not path1 or not path2:
        return None

    # Convert BagMRU paths to filesystem paths for comparison
    comparable1 = _extract_comparable_path(path1)
    comparable2 = _extract_comparable_path(path2)

    if not comparable1 or not comparable2:
        return None

    p1 = PureWindowsPath(normalize_windows_path(comparable1))
    p2 = PureWindowsPath(normalize_windows_path(comparable2))

    if not p1.is_absolute() or not p2.is_absolute() or ".." in p1.parts or ".." in p2.parts:
        return None

    a = tuple(p.casefold() for p in p1.parts)
    b = tuple(p.casefold() for p in p2.parts)

    if a == b:
        return "Same path"

    # Parent-child check
    if len(a) < len(b) and b[:len(a)] == a:
        return "Parent-child path"
    if len(b) < len(a) and a[:len(b)] == b:
        return "Parent-child path"

    return None



def is_program_file_pair(
    event_prog: ForensicEvent,
    event_file: ForensicEvent,
    *,
    require_reference: bool = False,
) -> bool:
    """Identify program/file association using direct file references."""

    prog_artifacts = {"Prefetch", "Amcache", "EVTX"}
    file_artifacts = {
        "LNK", "ShellBags", "RecycleBin",
        "NTFS_MFT", "JumpLists"
    }

    is_prog = (
        event_prog.artifact_source in prog_artifacts
        or "execute" in event_prog.message.lower()
        or event_prog.target_path.lower().endswith(".exe")
    )

    is_file = (
        event_file.artifact_source in file_artifacts
        or any(
            event_file.target_path.lower().endswith(ext)
            for ext in [".docx", ".pdf", ".xlsx", ".txt", ".zip"]
        )
    )

    if not (is_prog and is_file):
        return False

    # Existing explicit references
    referenced_files = event_prog.extra_attributes.get(
        "referenced_files", []
    )

    if not isinstance(referenced_files, (list, tuple)):
        referenced_files = []

    # CASE01 Prefetch: supporting events from Phuc
    if (
        event_prog.artifact_source == "Prefetch"
        and event_prog.timestamp_type == "Prefetch_LastRun"
    ):
        files_loaded = event_prog.extra_attributes.get(
            "files_loaded_user", []
        )

        if isinstance(files_loaded, (list, tuple)):
            referenced_files = (
                list(referenced_files) + list(files_loaded)
            )

    # Require an explicit match to the same file
    if any(
        isinstance(ref, str)
        and path_relation(ref, event_file.target_path) == "Same path"
        for ref in referenced_files
    ):
        return True

    if require_reference:
        return False

    # Legacy heuristic retained for compatibility.
    # CorrelationEngine R04 uses require_reference=True.
    exec_name = PureWindowsPath(
        event_prog.target_path
    ).name.lower()

    doc_ext = PureWindowsPath(
        event_file.target_path
    ).suffix.lower()

    office_exts = {".docx", ".doc", ".dotx"}

    if "winword" in exec_name and doc_ext in office_exts:
        return True

    if "excel" in exec_name and doc_ext in {
        ".xlsx", ".xls", ".csv"
    }:
        return True

    if "notepad" in exec_name and doc_ext in {
        ".txt", ".log", ".ini"
    }:
        return True

    return False


def _matches_timestamp(event: ForensicEvent, types: set[str], legacy_descs: set[str]) -> bool:
    """Use the typed timestamp when available and support legacy event rows."""
    if event.timestamp_type and event.timestamp_type != "Generic":
        return event.timestamp_type in types
    return event.timestamp_desc.strip().casefold() in legacy_descs


def _is_deletion_timestamp(event: ForensicEvent) -> bool:
    return event.artifact_source == "RecycleBin" and _matches_timestamp(
        event, {"RecycleBin_DeletionTime"}, {"deletion timestamp", "file deletion time"}
    )


def _is_interaction_timestamp(event: ForensicEvent) -> bool:
    if event.artifact_source == "LNK":
        return _matches_timestamp(
            event, {"LNK_TargetAccessed"},
            {"lnk target accessed", "lnk target file accessed", "file last access time"},
        )
    if event.artifact_source == "ShellBags":
        return _matches_timestamp(
            event, {"ShellBag_FirstInteracted", "ShellBag_LastInteracted"},
            {"bagmru first interacted", "bagmru last interacted", "last time visited"},
        )
    return False


def _get_effective_window(event_a: ForensicEvent, event_b: ForensicEvent,
                          base_window: float) -> float:
    """Adjust correlation time window based on timestamp precision.

    FAT timestamps (ShellItem_Folder*) have ±2 second precision,
    so a slightly wider window may be appropriate.
    """
    a_type = event_a.timestamp_type or ""
    b_type = event_b.timestamp_type or ""

    if a_type in LOW_PRECISION_TIMESTAMP_TYPES or b_type in LOW_PRECISION_TIMESTAMP_TYPES:
        # Add a small buffer for FAT precision but don't exceed 2x the base window
        return min(base_window + 0.1, base_window * 2)

    return base_window


class CorrelationEngine:
    """Core correlation engine implementing forensic rules R01 - R05."""

    def __init__(self, window_minutes: float = 5.0, *, cap_metadata_confidence: bool = False):
        self.window_minutes = window_minutes
        self.cap_metadata_confidence = cap_metadata_confidence

    @staticmethod
    def _finding_id(event_a: ForensicEvent, event_b: ForensicEvent) -> str:
        case_id = normalize_case_id(event_a.case_id)
        event_ids = sorted((event_a.event_id, event_b.event_id))
        identity = json.dumps((case_id, event_ids), ensure_ascii=True, separators=(",", ":"))
        digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:16]
        return f"FIND-{quote(case_id or 'UNSPECIFIED', safe='')}-{digest}"

    def correlate(self, events: List[ForensicEvent]) -> List[CorrelationFinding]:
        findings: List[CorrelationFinding] = []
        validate_unique_event_ids(events)

        # Sort events chronologically
        sorted_events = sorted(events, key=lambda e: e.dt)

        for event_a, event_b in combinations(sorted_events, 2):
            case_id = normalize_case_id(event_a.case_id)
            if case_id != normalize_case_id(event_b.case_id):
                continue

            delta_seconds = abs((event_a.dt - event_b.dt).total_seconds())
            delta_minutes = round(delta_seconds / 60.0, 2)

            # Adjust window based on timestamp precision
            effective_window = _get_effective_window(event_a, event_b, self.window_minutes)

            matched_rules: List[str] = []
            score = 0
            explanations: List[str] = []
            investigation_notes: List[str] = []

            # Rule R01: Temporal Proximity
            if delta_minutes <= effective_window:
                matched_rules.append("R01")
                score += 20
                explanations.append(f"Events occurred within {delta_minutes:.1f}m (threshold {effective_window}m)")

            # Rule R02: Object Association
            relation = path_relation(event_a.target_path, event_b.target_path)
            if relation:
                matched_rules.append("R02")
                score += 30
                explanations.append(f"Target object relationship: {relation}")

            direct_file_reference = (
                is_program_file_pair(event_a, event_b, require_reference=True)
                or is_program_file_pair(event_b, event_a, require_reference=True)
            )

            # Rule R03: Cross-Artifact Support
            if event_a.artifact_source != event_b.artifact_source and (relation or direct_file_reference):
                matched_rules.append("R03")
                score += 30
                link = relation or "explicit file reference"
                explanations.append(f"Cross-artifact link ({link}): {event_a.artifact_source} <-> {event_b.artifact_source}")

            # Rule R04: Program-File Association
            if direct_file_reference and delta_minutes <= effective_window:
                matched_rules.append("R04")
                score += 20
                explanations.append("Program artifact references the file path within the time window")

            # Rule R05: Deletion Context
            if (
                relation == "Same path"
                and event_a.dt < event_b.dt
                and _is_interaction_timestamp(event_a)
                and _is_deletion_timestamp(event_b)
            ):
                matched_rules.append("R05")
                score += 20
                explanations.append("Recorded access or navigation timestamp predates the Recycle Bin deletion timestamp for the same path")

            # Bonus: User attribution match
            if event_a.username and event_b.username and event_a.username.lower() == event_b.username.lower():
                score += 10
                explanations.append(f"Consistent user attribution: {event_a.username}")

            # Week 2: Note if either event uses low-precision timestamp
            a_type = event_a.timestamp_type or ""
            b_type = event_b.timestamp_type or ""
            if a_type in LOW_PRECISION_TIMESTAMP_TYPES or b_type in LOW_PRECISION_TIMESTAMP_TYPES:
                investigation_notes.append("One or more events use FAT timestamps (±2s precision)")

            # Week 2: Note if either event is unverified
            a_status = event_a.validation_status or "unverified"
            b_status = event_b.validation_status or "unverified"
            if a_status != "verified" or b_status != "verified":
                investigation_notes.append(f"Validation status: {event_a.event_id}={a_status}, {event_b.event_id}={b_status}")

            # Filter candidates that matched at least 2 rules or high confidence
            if len(matched_rules) >= 2 or score >= 40:
                # Clamp score to 100
                score = min(score, 100)
                if score >= 80:
                    conf_level = "HIGH"
                elif score >= 50:
                    conf_level = "MEDIUM"
                else:
                    conf_level = "LOW"

                cap_reason = None
                if self.cap_metadata_confidence and conf_level == "HIGH" and "R04" not in matched_rules:
                    metadata_classes = {"target_metadata", "registry_write_unattributed"}
                    if any(event.extra_attributes.get("semantic_class") in metadata_classes
                           for event in (event_a, event_b)):
                        conf_level = "MEDIUM"
                        cap_reason = "Metadata or unattributed registry write present and R04 absent"

                # Collect evidence references
                evidence_refs = []
                if event_a.evidence_reference:
                    evidence_refs.append(event_a.evidence_reference)
                if event_b.evidence_reference:
                    evidence_refs.append(event_b.evidence_reference)

                findings.append(CorrelationFinding(
                    finding_id=self._finding_id(event_a, event_b),
                    event_a_id=event_a.event_id,
                    event_b_id=event_b.event_id,
                    event_a_desc=f"[{event_a.artifact_source}] {event_a.message}",
                    event_b_desc=f"[{event_b.artifact_source}] {event_b.message}",
                    time_delta_seconds=round(delta_seconds, 2),
                    time_delta_minutes=delta_minutes,
                    matched_rules=matched_rules,
                    confidence_score=score,
                    confidence_level=conf_level,
                    confidence_cap_reason=cap_reason,
                    explanation=" | ".join(explanations),
                    event_ids=[event_a.event_id, event_b.event_id],
                    investigation_note=" | ".join(investigation_notes) if investigation_notes else None,
                    evidence_references=evidence_refs,
                    validation_status="unverified",
                    case_id=case_id,
                ))

        return findings

    @staticmethod
    def export_findings_json(findings: List[CorrelationFinding], output_path: str) -> None:
        """Export findings to a JSON file."""
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump([f.to_dict() for f in findings], f, ensure_ascii=False, indent=2)

    @staticmethod
    def export_findings_csv(findings: List[CorrelationFinding], output_path: str) -> None:
        """Export findings to a CSV file."""
        if not findings:
            return
        fieldnames = [
            "finding_id", "case_id", "event_a_id", "event_b_id", "event_ids",
            "time_delta_minutes", "matched_rules", "confidence_score",
            "confidence_level", "event_a_desc", "event_b_desc",
            "explanation", "investigation_note", "evidence_references", "validation_status",
        ]
        if any(finding.confidence_cap_reason for finding in findings):
            fieldnames.append("confidence_cap_reason")
        with open(output_path, "w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for finding in findings:
                row = finding.to_dict()
                row["matched_rules"] = ";".join(row["matched_rules"])
                row["event_ids"] = ";".join(row["event_ids"])
                row["evidence_references"] = ";".join(row.get("evidence_references", []))
                # Remove fields not in fieldnames
                row = {k: v for k, v in row.items() if k in fieldnames}
                writer.writerow(row)
