from src.correlation import CorrelationEngine
from src.schema import ForensicEvent
import pytest


@pytest.mark.parametrize("direct_reference", [False, True])
def test_metadata_confidence_cap_changes_priority_only(direct_reference):
    path = r"C:\\Documents\\sample.txt"
    first = ForensicEvent(
        event_id="e1", timestamp="2020-01-01T00:00:00+00:00",
        timestamp_desc="LastRun", artifact_source="Prefetch", source_file="sample.pf",
        target_path=path, message="execution", data_type="test", parser="test",
        extra_attributes={"referenced_files": [path] if direct_reference else []},
    )
    second = ForensicEvent(
        event_id="e2", timestamp="2020-01-01T00:00:01+00:00",
        timestamp_desc="TargetModified", artifact_source="LNK", source_file="sample.lnk",
        target_path=path, message="metadata", data_type="test", parser="test",
        extra_attributes={"semantic_class": "target_metadata"},
    )
    baseline, = CorrelationEngine().correlate([first, second])
    experiment, = CorrelationEngine(cap_metadata_confidence=True).correlate([first, second])
    assert baseline.confidence_level == "HIGH"
    assert ("R04" in baseline.matched_rules) == direct_reference
    assert "confidence_cap_reason" not in baseline.to_dict()
    if direct_reference:
        assert experiment.to_dict() == baseline.to_dict()
    else:
        result = experiment.to_dict()
        assert result.pop("confidence_cap_reason")
        assert result["confidence_level"] == "MEDIUM"
        result["confidence_level"] = "HIGH"
        assert result == baseline.to_dict()
