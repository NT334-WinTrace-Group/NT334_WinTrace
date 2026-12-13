"""Regression checks against the actual CASE03 acquisition."""

from collections import Counter
import json
import os
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from src import windows_tools as tools
from src.ai_context import build_context
from src.storage import TimelineStore
from src.ui_evidence import source_records


@pytest.fixture(scope="module")
def case03_run():
    runs = sorted(path.parent for path in tools.CASE_ROOT.glob("CASE03-*/validation.json")
                  if path.with_name("sysmon.evtx").is_file())
    if not runs:
        pytest.skip("Requires a locally retained CASE03 Sysmon acquisition.")
    return runs[-1]


def test_normalization_and_ground_truth(case03_run):
    truth = json.loads((case03_run / "ground-truth.json").read_text(encoding="utf-8"))
    validation = json.loads((case03_run / "validation.json").read_text(encoding="utf-8"))
    raw = case03_run / "sysmon.xml.jsonl"
    events = [tools.normalize_event(json.loads(line), case03_run / "sysmon.evtx")
              for line in raw.read_text(encoding="utf-8").splitlines()]
    assert all(event.case_id == "CASE03" and event.dt.utcoffset().total_seconds() == 0 for event in events)
    assert Counter(event.extra_attributes["event_code"] for event in events) == {
        int(code): count for code, count in validation["sources"]["sysmon"]["event_ids"].items()
    }
    for action, code in (("process_created", 1), ("file_created", 11), ("file_deleted", 26)):
        match = validation["matches"][action][0]
        assert match["event_code"] == code
        record = next(event for event in events if event.event_id == match["event_id"])
        assert source_records(record) == [f"EventRecordID={match['record_id']}"]
        if action.startswith("file_"):
            assert record.target_path == truth["actions"][1]["path"]


@pytest.mark.skipif(os.name != "nt", reason="Windows Event Log tools require Windows")
def test_hash_and_real_evtx_import(case03_run, tmp_path):
    source = case03_run / "sysmon.evtx"
    manifest = json.loads(source.with_suffix(".manifest.json").read_text(encoding="utf-8"))
    digest = manifest["sha256"]
    assert tools.file_hash(source, digest.upper()) == (digest, True)
    wrong_digest = ("0" if digest[0] != "0" else "1") + digest[1:]
    assert tools.file_hash(source, wrong_digest) == (digest, False)
    database = tmp_path / "timeline.db"
    with pytest.raises(ValueError, match="mismatch"):
        tools.retain_import(source, expected=wrong_digest, root=tmp_path, database=database)
    assert not database.exists()
    assert tools.retain_import(source, expected=digest, root=tmp_path, database=database)[
        "inserted"] == manifest["event_count"]
    assert tools.retain_import(source, expected=digest, root=tmp_path, database=database)["inserted"] == 0
    with TimelineStore(str(database), read_only=True) as store:
        events = store.query(case_id="CASE03", artifact="EVTX")
    assert len(events) == manifest["event_count"]
    process = next(event for event in events if event.extra_attributes["event_code"] == 1)
    context = build_context(str(database), "CASE03", "windows_event", {
        "case_id": "CASE03", "event_id": process.event_id,
    })
    assert context["event_ids"] == [process.event_id]
    assert context["artifact_records"][0]["windows_event"]["event_code"] == 1


def test_windows_tab_available_without_a_timeline(tmp_path):
    app = AppTest.from_file(str(Path(tools.REPO, "src", "app.py")))
    app.session_state["database"] = str(tmp_path / "missing.db")
    app.run()
    assert not app.exception
    assert [tab.label for tab in app.tabs] == ["Windows Tools"]
    assert app.radio(key="windows_operation").value == "Collect Event Logs"
    app.radio(key="windows_operation").set_value("Verify SHA-256").run()
    assert not app.exception
    assert any(widget.label == "Local file path" for widget in app.text_input)
