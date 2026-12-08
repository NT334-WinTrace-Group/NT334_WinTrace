"""Read-only Windows log acquisition and CASE03 timeline ingestion."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from xml.etree import ElementTree

from src.schema import ForensicEvent
from src.storage import TimelineStore

REPO = Path(__file__).resolve().parents[1]
CASE_ROOT = REPO / "results" / "CASE03"
DATABASE = CASE_ROOT / "timeline.db"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
CHANNELS = (SYSMON, "Windows PowerShell", "Microsoft-Windows-PowerShell/Operational",
            "Application", "System", "Security")
MAX_EVENTS = 5000
MAX_EVTX_BYTES = 100 * 1024 * 1024
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
SYSMON_NAMES = {1: "Process creation", 3: "Network connection", 5: "Process termination",
                11: "File creation", 22: "DNS query", 23: "File deletion (archived)",
                26: "File deletion detected"}
POWERSHELL_NAMES = {400: "PowerShell engine started", 403: "PowerShell engine stopped",
                    600: "PowerShell provider lifecycle",
                    4103: "PowerShell module logging", 4104: "PowerShell script block logged"}


def _system_executable(path):
    if os.name != "nt":
        raise OSError("Windows Event Log tools require a Windows host.")
    return str(Path(os.environ["SystemRoot"]) / "System32" / path)


def _run(args, request=None):
    proc = subprocess.run(
        args, input=json.dumps(request) if request is not None else "",
        capture_output=True, encoding="utf-8", errors="replace", timeout=120,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if proc.returncode:
        raise OSError(proc.stderr.strip() or proc.stdout.strip() or f"Tool exited {proc.returncode}.")
    return proc.stdout


def _powershell(operation, **params):
    exe = _system_executable("WindowsPowerShell/v1.0/powershell.exe")
    return _run([exe, "-NoProfile", "-NonInteractive", "-File",
                 str(REPO / "scripts" / "read_windows_evidence.ps1")],
                {"operation": operation, **params})


def channel_status():
    return [json.loads(line) for line in _powershell("channels", channels=CHANNELS).splitlines()]


def _digest(value):
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise ValueError("Expected a SHA-256 digest with 64 hexadecimal characters.")
    return value.lower()


def file_hash(path, expected=None):
    """Return the observed SHA-256 and whether it matches a supplied baseline."""
    if expected is not None:
        expected = _digest(expected.strip())
    path = Path(path).resolve(strict=True)
    if not path.is_file():
        raise ValueError("Select a file to hash.")
    actual = _digest(_powershell("hash", path=str(path)).strip())
    return actual, None if expected is None else actual == expected


def export_log(channel, destination, start, end, *, event_ids=(), process_ids=()):
    if channel not in CHANNELS:
        raise ValueError("Select a supported Windows event channel.")
    if start.utcoffset() is None or end.utcoffset() is None or start >= end:
        raise ValueError("Supply an increasing, timezone-aware capture interval.")
    destination = Path(destination).resolve()
    if destination.suffix.lower() != ".evtx" or destination.exists():
        raise ValueError("Supply a new .evtx destination.")
    start, end = (dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
                  for dt in (start, end))
    conditions = [f"TimeCreated[@SystemTime >= '{start}' and @SystemTime <= '{end}']"]
    for values, field in ((event_ids, "EventID"), (process_ids, "Execution/@ProcessID")):
        if values:
            if any(type(value) is not int or value < 0 for value in values):
                raise ValueError("Event and process filters must be nonnegative integers.")
            conditions.append("(" + " or ".join(f"{field}={value}" for value in values) + ")")
    query = "*[System[" + " and ".join(conditions) + "]]"
    _run([_system_executable("wevtutil.exe"), "epl", channel, str(destination),
          "/q:" + query, "/ow:false"])
    return destination


def normalize_event(xml, source):
    root = ElementTree.fromstring(xml)
    system = root.find("e:System", NS)
    if system is None:
        raise ValueError("Event XML has no System element.")

    def value(name):
        return system.findtext(f"e:{name}", default="", namespaces=NS)

    def attribute(name, key):
        element = system.find(f"e:{name}", NS)
        return element.get(key, "") if element is not None else ""

    timestamp = attribute("TimeCreated", "SystemTime")
    channel, computer, record_id = value("Channel"), value("Computer"), value("EventRecordID")
    provider = attribute("Provider", "Name")
    code = int(value("EventID"))
    if not timestamp or not channel or not record_id or not provider:
        raise ValueError("Event XML is missing timestamp, channel, record ID or provider.")
    identity = json.dumps([computer, channel, provider, record_id, code, timestamp])
    event_id = "CASE03-EVTX-" + hashlib.sha256(identity.encode()).hexdigest()[:24]
    payload = [{"name": node.get("Name"), "value": node.text or ""}
               for node in root.findall("e:EventData/e:Data", NS)]
    data = {item["name"]: item["value"] for item in payload if item["name"]}
    names = SYSMON_NAMES if channel == SYSMON else (
        POWERSHELL_NAMES if provider in {"PowerShell", "Microsoft-Windows-PowerShell"} else {}
    )
    reference = f"{source} | {channel} | EventRecordID={record_id}"
    return ForensicEvent(
        event_id=event_id, timestamp=timestamp, timestamp_type="EVTX_EventGenerated",
        timestamp_desc="Windows Event Log SystemTime", artifact_source="EVTX",
        source_file=str(source), target_path=next((data[key] for key in (
            "TargetFilename", "Image", "NewProcessName", "ObjectName", "Path"
        ) if data.get(key)), ""),
        message=f"{names.get(code, provider)} (Event ID {code})",
        data_type="windows:evtx:record", parser="Get-WinEvent", case_id="CASE03",
        user_sid=attribute("Security", "UserID") or None,
        username=data.get("User"), validation_status="unverified",
        evidence_reference=reference,
        extra_attributes={
            "channel": channel, "provider": provider, "computer": computer, "event_code": code,
            "record_id": record_id, "execution_pid": attribute("Execution", "ProcessID"),
            "level": value("Level"), "event_data": payload,
        },
    )


def new_collection(root=CASE_ROOT, prefix="acquisition-"):
    root.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=prefix, dir=root))


def ingest_evtx(path, *, expected=None, database=DATABASE, origin=None):
    """Read and import a retained EVTX, with SHA-256 checks around parsing."""
    path = Path(path).resolve(strict=True)
    if path.suffix.lower() != ".evtx" or not path.is_file():
        raise ValueError("Select an .evtx file.")
    if path.stat().st_size > MAX_EVTX_BYTES:
        raise ValueError("EVTX exceeds 100 MiB. Export a narrower interval.")
    digest, matches = file_hash(path, expected)
    if matches is False:
        raise ValueError("SHA-256 mismatch. Import stopped.")
    lines = _powershell("read", path=str(path), limit=MAX_EVENTS + 1).splitlines()
    if len(lines) > MAX_EVENTS:
        raise ValueError(f"EVTX exceeds {MAX_EVENTS:,} events. Export a narrower interval.")
    xml_records = [json.loads(line) for line in lines]
    events = [normalize_event(xml, path) for xml in xml_records]
    if not file_hash(path, digest)[1]:
        raise ValueError("EVTX changed during parsing. Import stopped.")
    path.with_name(path.stem + ".xml.jsonl").write_text(
        "".join(json.dumps(xml, ensure_ascii=False) + "\n" for xml in xml_records), encoding="utf-8"
    )
    path.with_name(path.stem + ".events.json").write_text(
        json.dumps([event.to_dict() for event in events], ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    with TimelineStore(str(database)) as store:
        # Serialize the lookup and insert so overlapping snapshots cannot add duplicates.
        store.connection.execute("BEGIN IMMEDIATE")
        candidates = {event.event_id: event for event in events}
        for existing in store.events_by_id(list(candidates), case_id="CASE03"):
            candidates.pop(existing.event_id, None)
        inserted = store.insert_events(candidates.values())
    result = {"case_id": "CASE03", "evtx": str(path), "sha256": digest,
              "expected_sha256_matched": matches, "event_count": len(events),
              "inserted": inserted, "origin": origin,
              "imported_at_utc": datetime.now(timezone.utc).isoformat()}
    path.with_name(path.stem + ".manifest.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )
    return result


def retain_import(source, *, expected=None, root=CASE_ROOT, database=DATABASE):
    source = Path(source).resolve(strict=True)
    if source.suffix.lower() != ".evtx" or not source.is_file():
        raise ValueError("Select an .evtx file.")
    if source.stat().st_size > MAX_EVTX_BYTES:
        raise ValueError("EVTX exceeds 100 MiB. Export a narrower interval.")
    digest, matches = file_hash(source, expected)
    if matches is False:
        raise ValueError("SHA-256 mismatch. Import stopped.")
    path = new_collection(root, prefix="import-") / "evidence.evtx"
    shutil.copyfile(source, path)
    return ingest_evtx(path, expected=digest, database=database, origin={
        "file": source.name, "supplied_sha256_matched": matches,
    })
