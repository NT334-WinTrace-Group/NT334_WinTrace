
"""Adapter for case-scoped psort CSV records after timestamp validation."""

import re

from src.schema import ForensicEvent, parse_evidence_timestamp, parse_iso_utc


LNK_TYPES = {
    "Creation Time": "LNK_TargetCreated",
    "Content Modification Time": "LNK_TargetModified",
    "Last Access Time": "LNK_TargetAccessed",
    "File Creation Time": "LNK_TargetCreated",
    "File Last Modification Time": "LNK_TargetModified",
    "File Last Access Time": "LNK_TargetAccessed",
}

PREFETCH_TYPES = {
    "Last Time Executed": "Prefetch_LastRun",
    "Previous Last Time Executed": "Prefetch_PreviousRun",
}


def classify_artifact(data_type, parser):
    if data_type == "windows:prefetch:execution":
        return "Prefetch"

    if data_type == "windows:lnk:link":
        return "LNK"

    if data_type == "olecf:dest_list:entry":
        return "JumpLists"

    if data_type == "windows:registry:bagmru":
        return "ShellBags"

    if data_type == "windows:registry:userassist":
        return "UserAssist"

    if data_type.startswith("windows:registry:"):
        return "Registry"

    return "Generic"


def classify_timestamp(data_type, description):
    if data_type == "windows:lnk:link":
        return LNK_TYPES.get(description, "Generic")

    if data_type == "windows:prefetch:execution":
        return PREFETCH_TYPES.get(description, "Generic")

    if data_type == "olecf:dest_list:entry":
        if description == "Content Modification Time":
            return "JumpList_TargetModified"

    return "Generic"


def extract_target(data_type, message):
    if data_type == "windows:lnk:link":
        pattern = (
            r"\b(?:Local path|Network path):\s*"
            r"(.*?)(?=\s+(?:Link target|Arguments|"
            r"Working directory|Network path):|$)"
        )

    elif data_type == "olecf:dest_list:entry":
        pattern = (
            r"\bPath:\s*(.*?)"
            r"(?=\s+(?:Droid volume identifier|"
            r"Droid file identifier|Birth droid):|$)"
        )

    else:
        return ""

    match = re.search(pattern, message, re.IGNORECASE)

    if not match:
        return ""

    path = match.group(1).strip()

    if re.match(r"^[A-Za-z]:\\", path):
        return path

    if path.startswith("\\\\"):
        return path

    return ""


def normalize_plaso_export_record(row, case_id=None):
    row_case = (row.get("case_id") or "").strip()
    if case_id and row_case and case_id != row_case:
        raise ValueError("Conflicting case IDs in Plaso record")
    case_id = case_id or row_case or "CASE01"

    source_csv = row.get("source_csv") or f"{case_id}_plaso_full.csv"
    if case_id != "CASE01" and not row.get("source_csv"):
        raise ValueError("Non-CASE01 Plaso record requires explicit source_csv provenance")
    source_sha = (row.get("source_csv_sha256") or "").lower()
    if case_id != "CASE01":
        if not re.fullmatch(r"[0-9a-f]{64}", source_sha):
            raise ValueError("Non-CASE01 Plaso record requires source CSV SHA-256")
        if re.search(r"(?:^|[\\/])CASE01[_-]", source_csv, re.IGNORECASE):
            raise ValueError("Conflicting CASE01 export provenance")

    source_record = int(row["source_record"])

    if source_record <= 0:
        raise ValueError("Invalid source record")

    timestamp = (parse_iso_utc if case_id == "CASE01" else parse_evidence_timestamp)(
        row["datetime"]
    )
    data_type = row["data_type"]
    description = row["timestamp_desc"]
    parser = row["parser"]
    message = row.get("message", "")
    display_name = row.get("display_name", "")
    if case_id != "CASE01" and not display_name.strip():
        raise ValueError("Non-CASE01 Plaso record requires raw artifact display_name")

    artifact = classify_artifact(data_type, parser)

    timestamp_type = classify_timestamp(
        data_type, description
    )

    target_path = extract_target(data_type, message)

    extra = {
        "source_record": source_record,
        "source_csv": source_csv,
        **(
            {"source_csv_sha256": row["source_csv_sha256"]}
            if row.get("source_csv_sha256") else {}
        ),
        "raw_display_name": display_name,
        "raw_timestamp": row["datetime"],
        "raw_timestamp_desc": description,
        "raw_data_type": data_type,
        "raw_source": row.get("source", ""),
        "raw_source_long": row.get("source_long", ""),
        "raw_tag": row.get("tag", ""),
        "origin": "plaso_raw_artifact_export",
        "raw_path": target_path,
        "actor_basis": "unattributed",
    }

    if data_type == "olecf:dest_list:entry":
        extra["timestamp_semantics"] = (
            "DestList entry modification time, "
            "not target file content modification"
        )
    if case_id == "CASE02":
        extra["source_csv_path"] = row.get("source_csv_path") or source_csv
        extra["raw_artifact_path"] = row.get("raw_artifact_path") or display_name
        extra["raw_artifact_sha256"] = row.get("raw_artifact_sha256") or None
        extra["plaso_version"] = row.get("plaso_version") or None
        extra["semantic_class"] = {
            "Prefetch_LastRun": "program_execution",
            "Prefetch_PreviousRun": "program_execution",
            "JumpList_TargetModified": "destlist_entry_metadata",
        }.get(timestamp_type, "target_metadata" if artifact == "LNK" else "unclassified")

    if timestamp.year == 1980:
        extra["timestamp_quality"] = "requires_review"

    if artifact == "Prefetch":
        patterns = {
            "executable": r"Prefetch \[([^\]]+)\]",
            "prefetch_hash": r"\bhash:\s*(0x[0-9a-f]+)",
            "run_count": r"\brun count\s+(\d+)",
            "path_hint": r"path hints:\s*(.*?)(?=\s+hash:|$)",
        }

        for name, pattern in patterns.items():
            match = re.search(pattern, message, re.IGNORECASE)

            if match:
                value = match.group(1).strip()

                extra[name] = (
                    int(value) if name == "run_count" else value
                )

    if artifact == "LNK":
        match = re.search(
            r"Drive serial number:\s*(0x[0-9a-f]+)",
            message,
            re.IGNORECASE,
        )

        if match:
            extra["volume_serial"] = (
                match.group(1)[2:].upper()
            )

    return ForensicEvent(
        event_id=(
            f"{case_id}-PLASO-{source_record:06d}" if case_id == "CASE01"
            else f"{case_id}-PLASO-{source_sha}-{source_record:06d}"
        ),
        timestamp=timestamp.isoformat(),
        timestamp_desc=description,
        artifact_source=artifact,
        source_file=display_name,
        target_path=target_path,
        message=message,
        data_type=data_type,
        parser=parser,
        username=None,
        user_sid=None,
        confidence_level="MEDIUM",
        timestamp_type=timestamp_type,
        validation_status="unverified",
        case_id=case_id,
        evidence_reference=(
            f"{source_csv}:record={source_record}"
            f" | parser={parser}"
            f" | display_name={display_name}"
            + (f" | sha256={source_sha}" if case_id != "CASE01" else "")
        ),
        extra_attributes=extra,
    )
