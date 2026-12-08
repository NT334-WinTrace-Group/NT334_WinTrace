"""Run a controlled CASE03 activity and independently collect Windows telemetry."""

import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.windows_tools import CASE_ROOT, SYSMON, _system_executable, export_log, file_hash, ingest_evtx


def now():
    return datetime.now(timezone.utc)


def save(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def activity():
    prefix = "CASE03-" + now().strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex[:6]
    folder = CASE_ROOT / prefix
    folder.mkdir(parents=True)
    start = now()
    child = subprocess.Popen(
        [_system_executable("WindowsPowerShell/v1.0/powershell.exe"), "-NoProfile",
         "-NonInteractive", "-Command", f"Write-Output '{prefix}'"],
        stdout=subprocess.PIPE, text=True,
    )
    started = now()
    output, _ = child.communicate(timeout=30)
    if child.returncode != 0 or output.strip() != prefix:
        raise RuntimeError("The controlled PowerShell process did not complete.")
    process_end = now()
    target = folder / f"{prefix}.txt"
    with target.open("x", encoding="utf-8") as stream:
        stream.write(prefix + "\n")
    created = now()
    payload_hash, _ = file_hash(target)
    target.unlink()
    deleted = now()
    if target.exists():
        raise RuntimeError("The controlled file still exists after deletion.")
    truth = {
        "case_id": "CASE03", "run_id": prefix, "start_utc": start.isoformat(),
        "end_utc": deleted.isoformat(), "file_operator_pid": os.getpid(),
        "actions": [
            {"action": "process_created", "observed_utc": started.isoformat(), "pid": child.pid,
             "image": child.args[0], "command": child.args, "output": output.strip(),
             "exit_code": child.returncode, "exit_observed_utc": process_end.isoformat()},
            {"action": "file_created", "observed_utc": created.isoformat(), "path": str(target),
             "sha256": payload_hash},
            {"action": "file_deleted", "observed_utc": deleted.isoformat(), "path": str(target),
             "exists_after": False},
        ],
    }
    save(folder / "ground-truth.json", truth)
    print(folder, flush=True)
    return folder


def capture(folder, *, include_sysmon):
    folder = folder.resolve(strict=True)
    if folder.parent != CASE_ROOT.resolve() or not folder.name.startswith("CASE03-"):
        raise ValueError("Select a run directory under results/CASE03.")
    truth = json.loads((folder / "ground-truth.json").read_text(encoding="utf-8"))
    process, created, deleted = truth["actions"]
    start = datetime.fromisoformat(truth["start_utc"])
    end = datetime.fromisoformat(truth["end_utc"]) + timedelta(seconds=2)
    time.sleep(max((end - now()).total_seconds(), 0))
    sources = [
        ("powershell", "Windows PowerShell", (400, 403), (process["pid"],)),
    ]
    if include_sysmon:
        sources.insert(0, ("sysmon", SYSMON, (1, 11, 23, 26), ()))
    result = {"run_id": truth["run_id"], "sources": {}, "matches": {}}
    for name, channel, ids, pids in sources:
        path = folder / f"{name}.evtx"
        if path.exists():
            raise FileExistsError(f"Capture already exists: {path}")
        try:
            export_log(channel, path, start, end, event_ids=ids, process_ids=pids)
            digest, _ = file_hash(path)
            imported = ingest_evtx(path, expected=digest, origin={
                "channel": channel, "start_utc": start.isoformat(), "end_utc": end.isoformat(),
                "event_ids": ids, "execution_process_ids": pids,
            })
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            result["sources"][name] = {"error": str(exc)}
            continue
        events = json.loads(path.with_suffix(".events.json").read_text(encoding="utf-8"))
        counts = Counter(event["extra_attributes"]["event_code"] for event in events)
        result["sources"][name] = {**imported, "event_ids": dict(sorted(counts.items()))}
        for event in events:
            attributes = event["extra_attributes"]
            code = attributes["event_code"]
            items = attributes["event_data"]
            fields = {item["name"]: item["value"] for item in items if item["name"]}
            match = None
            if name == "sysmon":
                if (code == 1 and fields.get("ProcessId") == str(process["pid"])
                        and truth["run_id"] in fields.get("CommandLine", "")):
                    match = process["action"]
                if (code in {11, 23, 26} and fields.get("ProcessId") == str(truth["file_operator_pid"])
                        and fields.get("TargetFilename", "").casefold() == created["path"].casefold()):
                    match = created["action"] if code == 11 else deleted["action"]
            elif any(truth["run_id"] in item["value"] for item in items):
                match = f"powershell_engine_{code}"
            if match:
                result["matches"].setdefault(match, []).append({
                    "event_id": event["event_id"], "record_id": attributes["record_id"],
                    "event_code": code, "event_time_utc": event["timestamp"],
                })
    save(folder / "validation.json", result)
    print(json.dumps(result, indent=2))
    return all("error" not in source and source["event_count"] > 0
               for source in result["sources"].values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--activity", action="store_true")
    mode.add_argument("--capture", type=Path)
    parser.add_argument("--include-sysmon", action="store_true")
    args = parser.parse_args()
    if args.activity:
        activity()
        return 0
    return 0 if capture(args.capture, include_sysmon=args.include_sysmon) else 1


if __name__ == "__main__":
    sys.exit(main())
