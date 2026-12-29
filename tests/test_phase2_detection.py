"""Phase 2 detection engine — comprehensive test suite.

Covers:
- Stage A: Model validation (all 9 model classes)
- Stage B: Engine — every operator, AND/OR logic, missing fields,
           null handling, threshold (event-timestamp based), grouping,
           duplicate events, finding ID uniqueness, error isolation
- Stage C: Rule loading (YAML/JSON), schema validation, rejection of
           Python files, malformed rules
- Stage D: Windows detection rules (10 rules loaded from configs/rules/)
- Stage E: Offline adapter
- Stage F: Live adapter behavior with mocks
- Stage H: JSONL and CSV export
- Regression: Phase 1 test count verification
"""

from __future__ import annotations

import csv
import io
import json
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import patch, MagicMock

import pytest

from src.detections.models import (
    Confidence,
    ConditionOperator,
    DetectionCondition,
    DetectionExecutionResult,
    DetectionFinding,
    DetectionRule,
    DetectionStatus,
    EvidenceReference,
    EventReference,
    MITREMapping,
    RuleMetadata,
    Severity,
    SourceMode,
    ThresholdConfig,
)
from src.detections.engine import (
    _check_threshold_against_events,
    _evaluate_condition_node,
    _make_finding_id,
    _match_condition_pair,
    _parse_event_timestamp,
    evaluate_rule,
    load_rule_from_file,
    load_rules_from_directory,
    register_rules,
)
from src.detections.offline_adapter import (
    _validate_event_contract,
    run_offline_detection,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

RULES_DIR = str(Path(__file__).parent.parent / "configs" / "rules")

NOW = datetime.now(timezone.utc)
EARLIER = NOW - timedelta(minutes=5)
MUCH_EARLIER = NOW - timedelta(hours=2)


def _make_rule(
    rule_id: str = "test-rule-001",
    conditions: Dict[str, Any] = None,
    severity: Severity = Severity.MEDIUM,
    confidence: Confidence = Confidence.LIKELY,
    threshold: ThresholdConfig = None,
    is_active: bool = True,
) -> DetectionRule:
    """Build a minimal valid DetectionRule for testing."""
    if conditions is None:
        conditions = {
            "and": [{"field": "event_id", "operator": "==", "value": "4625"}]
        }
    meta = RuleMetadata(
        name="Test Rule",
        description="Unit test rule",
        author="Test Suite",
        severity=severity,
        confidence=confidence,
    )
    return DetectionRule(
        id=rule_id,
        title="Test Detection Rule",
        description="A rule used in unit tests",
        rule_class="test",
        severity=severity,
        confidence=confidence,
        source_mode=SourceMode.OFFLINE_EVTX,
        rule_metadata=meta,
        conditions=conditions,
        threshold=threshold,
        is_active=is_active,
    )


def _make_event(
    event_id: str = "4625",
    record_id: str = "1001",
    computer: str = "WORKSTATION01",
    timestamp_utc: str = None,
    extra: Dict[str, Any] = None,
) -> Dict[str, Any]:
    """Build a minimal Phase 1 normalized event dict for testing."""
    ts = timestamp_utc or NOW.isoformat()
    ev: Dict[str, Any] = {
        "event_id": event_id,
        "record_id": record_id,
        "timestamp": ts,
        "timestamp_utc": ts,
        "provider": "Microsoft-Windows-Security-Auditing",
        "channel": "Security",
        "computer": computer,
        "host": computer.lower(),
        "user_sid": "S-1-5-18",
        "user_name": "testuser",
        "domain": "TESTDOMAIN",
        "process_name": None,
        "process_path": None,
        "process_id": None,
        "parent_process_id": None,
        "command_line": None,
        "event_data": {"TargetUserName": "testuser", "TargetDomainName": "TESTDOMAIN"},
        "user_data": None,
        "source_file": "Security.evtx",
        "source_sha256": "caa066f5a20177b29dbca57e87bc58eaf492b1b220c3a154970a42dc6f8f4e7d",
    }
    if extra:
        ev.update(extra)
    return ev


# ===========================================================================
# STAGE A: Model tests
# ===========================================================================


class TestSeverityEnum:
    def test_all_values(self):
        assert {s.value for s in Severity} == {
            "critical", "high", "medium", "low", "informational"
        }

    def test_str_mixin(self):
        # str(member) returns "Severity.critical" with str mixin — value via .value
        assert Severity.HIGH.value == "high"
        assert Severity.CRITICAL.value == "critical"


class TestConfidenceEnum:
    def test_all_values(self):
        assert {c.value for c in Confidence} == {
            "definite", "likely", "possible", "unlikely"
        }


class TestSourceModeEnum:
    def test_values(self):
        assert SourceMode.OFFLINE_EVTX.value == "offline_evtx"
        assert SourceMode.LIVE_WINDOWS_EVENT.value == "live_windows_event"


class TestDetectionStatusEnum:
    def test_values(self):
        assert DetectionStatus.ACTIVE.value == "active"
        assert DetectionStatus.RESOLVED.value == "resolved"
        assert DetectionStatus.FALSE_POSITIVE.value == "false_positive"


class TestConditionOperatorEnum:
    def test_all_values(self):
        expected = {"==", "!=", ">", "<", ">=", "<=", "contains", "startswith", "endswith"}
        assert {o.value for o in ConditionOperator} == expected


class TestDetectionCondition:
    def test_valid_construction(self):
        cond = DetectionCondition(field="event_id", operator=ConditionOperator.EQ, value="4625")
        assert cond.field == "event_id"
        assert cond.operator == ConditionOperator.EQ
        assert cond.value == "4625"

    def test_coerce_string_operator(self):
        cond = DetectionCondition(field="event_id", operator="==", value="4625")
        assert cond.operator == ConditionOperator.EQ

    def test_invalid_operator_raises(self):
        with pytest.raises(ValueError, match="Unsupported operator"):
            DetectionCondition(field="event_id", operator="LIKE", value="4625")

    def test_empty_field_raises(self):
        with pytest.raises(ValueError, match="non-empty string"):
            DetectionCondition(field="", operator=ConditionOperator.EQ, value="x")

    def test_none_value_raises(self):
        with pytest.raises(ValueError, match="must not be None"):
            DetectionCondition(field="event_id", operator=ConditionOperator.EQ, value=None)

    def test_to_dict(self):
        cond = DetectionCondition(field="event_id", operator=ConditionOperator.EQ, value="4625")
        d = cond.to_dict()
        assert d == {"field": "event_id", "operator": "==", "value": "4625"}


class TestEventReference:
    def test_defaults(self):
        er = EventReference()
        assert er.contributing_fields == []

    def test_none_fields_normalized(self):
        er = EventReference(contributing_fields=None)
        assert er.contributing_fields == []

    def test_to_dict(self):
        er = EventReference(event_id="4688", record_id="10", source_file="test.evtx",
                            source_sha256="abc123", contributing_fields=["event_id"])
        d = er.to_dict()
        assert d["event_id"] == "4688"
        assert d["contributing_fields"] == ["event_id"]


class TestMITREMapping:
    def test_valid_technique_id(self):
        m = MITREMapping(technique_id="T1110")
        assert m.technique_id == "T1110"

    def test_valid_sub_technique_id(self):
        m = MITREMapping(technique_id="T1059.001")
        assert m.technique_id == "T1059.001"

    def test_invalid_technique_id_raises(self):
        with pytest.raises(ValueError, match="technique_id"):
            MITREMapping(technique_id="1110")

    def test_invalid_technique_prefix_raises(self):
        with pytest.raises(ValueError, match="technique_id"):
            MITREMapping(technique_id="AXXX")

    def test_auto_set_mapped_at(self):
        m = MITREMapping()
        assert m.mapped_at is not None
        assert m.mapped_at.tzinfo is not None

    def test_to_dict_has_all_keys(self):
        m = MITREMapping(technique_id="T1078", tactic="Credential Access")
        d = m.to_dict()
        assert "tactic" in d
        assert "technique_id" in d
        assert "mapped_at" in d


class TestEvidenceReference:
    def test_valid_construction(self):
        ev = EvidenceReference(
            source_file="Security.evtx",
            source_sha256="a" * 64,
            record_ids=["1"],
            event_ids=["4625"],
            matched_fields=["event_id"],
            detected_at=NOW,
        )
        assert ev.source_file == "Security.evtx"

    def test_empty_source_file_raises(self):
        with pytest.raises(ValueError, match="source_file"):
            EvidenceReference(
                source_file="",
                source_sha256="a" * 64,
                record_ids=["1"],
                event_ids=["4625"],
                matched_fields=["event_id"],
                detected_at=NOW,
            )

    def test_empty_record_ids_raises(self):
        with pytest.raises(ValueError, match="record_ids"):
            EvidenceReference(
                source_file="f",
                source_sha256="a" * 64,
                record_ids=[],
                event_ids=["4625"],
                matched_fields=["event_id"],
                detected_at=NOW,
            )

    def test_to_dict(self):
        ev = EvidenceReference(
            source_file="Security.evtx",
            source_sha256="a" * 64,
            record_ids=["1"],
            event_ids=["4625"],
            matched_fields=["event_id"],
            detected_at=NOW,
            detection_timestamp=NOW,
        )
        d = ev.to_dict()
        assert d["source_file"] == "Security.evtx"
        assert d["record_ids"] == ["1"]
        assert d["detected_at"] is not None


class TestRuleMetadata:
    def test_valid_construction(self):
        m = RuleMetadata(name="Test", description="desc", author="Author",
                         severity=Severity.HIGH, confidence=Confidence.DEFINITE)
        assert m.name == "Test"

    def test_empty_name_raises(self):
        with pytest.raises(ValueError, match="name"):
            RuleMetadata(name="", description="d", author="a",
                         severity=Severity.HIGH, confidence=Confidence.DEFINITE)

    def test_invalid_version_raises(self):
        with pytest.raises(ValueError, match="version"):
            RuleMetadata(name="n", description="d", author="a",
                         severity=Severity.HIGH, confidence=Confidence.DEFINITE,
                         version="v1.alpha")

    def test_to_dict(self):
        m = RuleMetadata(name="n", description="d", author="a",
                         severity=Severity.HIGH, confidence=Confidence.DEFINITE)
        d = m.to_dict()
        assert d["name"] == "n"
        assert d["severity"] == "high"


class TestThresholdConfig:
    def test_valid(self):
        t = ThresholdConfig(count=5, time_window_minutes=10, group_by=["computer"])
        assert t.count == 5

    def test_zero_count_raises(self):
        with pytest.raises(ValueError, match="count"):
            ThresholdConfig(count=0, time_window_minutes=10, group_by=["computer"])

    def test_zero_window_raises(self):
        with pytest.raises(ValueError, match="time_window_minutes"):
            ThresholdConfig(count=5, time_window_minutes=0, group_by=["computer"])

    def test_empty_group_by_raises(self):
        with pytest.raises(ValueError, match="group_by"):
            ThresholdConfig(count=5, time_window_minutes=10, group_by=[])

    def test_to_dict(self):
        t = ThresholdConfig(count=3, time_window_minutes=5, group_by=["computer", "event_id"])
        d = t.to_dict()
        assert d == {"count": 3, "time_window_minutes": 5, "group_by": ["computer", "event_id"]}


class TestDetectionRule:
    def test_valid_construction(self):
        rule = _make_rule()
        assert rule.id == "test-rule-001"
        assert rule.is_active is True

    def test_empty_id_raises(self):
        with pytest.raises(ValueError, match="Rule ID"):
            _make_rule(rule_id="")

    def test_id_with_spaces_raises(self):
        with pytest.raises(ValueError, match="spaces"):
            _make_rule(rule_id="bad id")

    def test_to_dict_has_expected_keys(self):
        rule = _make_rule()
        d = rule.to_dict()
        for key in ("id", "title", "description", "severity", "confidence",
                    "source_mode", "conditions", "is_active"):
            assert key in d, f"Missing key: {key}"

    def test_deterministic_serialization(self):
        rule = _make_rule()
        d1 = rule.to_dict()
        d2 = rule.to_dict()
        assert d1 == d2


class TestDetectionFinding:
    def _make_finding(self, finding_id="f-001") -> DetectionFinding:
        ev = EvidenceReference(
            source_file="Security.evtx",
            source_sha256="a" * 64,
            record_ids=["1"],
            event_ids=["4625"],
            matched_fields=["event_id"],
            detected_at=NOW,
        )
        return DetectionFinding(
            id=finding_id,
            rule_id="rule-001",
            title="Test Finding",
            description="A test finding",
            severity=Severity.HIGH,
            confidence=Confidence.LIKELY,
            source_mode=SourceMode.OFFLINE_EVTX,
            evidence=ev,
            detected_at=NOW,
        )

    def test_valid_construction(self):
        f = self._make_finding()
        assert f.id == "f-001"
        assert f.status == DetectionStatus.ACTIVE

    def test_empty_id_raises(self):
        with pytest.raises(ValueError, match="Finding ID"):
            DetectionFinding(
                id="", rule_id="r", title="t", description="d",
                severity=Severity.HIGH, confidence=Confidence.LIKELY,
                source_mode=SourceMode.OFFLINE_EVTX,
            )

    def test_is_active_property(self):
        f = self._make_finding()
        assert f.is_active is True
        f.is_active = False
        assert f.status == DetectionStatus.RESOLVED
        f.is_active = True
        assert f.status == DetectionStatus.ACTIVE

    def test_to_dict(self):
        f = self._make_finding()
        d = f.to_dict()
        assert d["id"] == "f-001"
        assert d["severity"] == "high"
        assert d["status"] == "active"


class TestDetectionExecutionResult:
    def test_valid_construction(self):
        r = DetectionExecutionResult(
            rule_id="rule-001", rule_title="Test", events_evaluated=10
        )
        assert r.events_evaluated == 10
        assert r.finished_at is not None

    def test_negative_events_raises(self):
        with pytest.raises(ValueError, match="events_evaluated"):
            DetectionExecutionResult(
                rule_id="rule-001", rule_title="Test", events_evaluated=-1
            )

    def test_negative_events_processed_raises(self):
        with pytest.raises(ValueError, match="events_processed"):
            DetectionExecutionResult(
                rule_id="rule-001", rule_title="Test", events_evaluated=10,
                events_processed=-1,
            )

    def test_to_dict(self):
        r = DetectionExecutionResult(
            rule_id="rule-001", rule_title="Test", events_evaluated=5,
            events_processed=5, finished_at=NOW,
        )
        d = r.to_dict()
        assert d["rule_id"] == "rule-001"
        assert d["events_evaluated"] == 5


# ===========================================================================
# STAGE B: Engine tests
# ===========================================================================


class TestMatchConditionPair:
    """Test _match_condition_pair for every supported operator."""

    # == (equality)
    def test_eq_string_match(self):
        assert _match_condition_pair("4625", "==", "4625") is True

    def test_eq_string_no_match(self):
        assert _match_condition_pair("4624", "==", "4625") is False

    def test_eq_none_field_no_match(self):
        assert _match_condition_pair(None, "==", "4625") is False

    def test_eq_numeric_target(self):
        assert _match_condition_pair(42, "==", 42) is True

    def test_eq_numeric_mismatch(self):
        assert _match_condition_pair(41, "==", 42) is False

    # != (inequality)
    def test_ne_match(self):
        assert _match_condition_pair("4625", "!=", "4624") is True

    def test_ne_no_match(self):
        assert _match_condition_pair("4625", "!=", "4625") is False

    def test_ne_none_field(self):
        # None != "4625" is True (field absent)
        assert _match_condition_pair(None, "!=", "4625") is True

    # > (greater than)
    def test_gt_match(self):
        assert _match_condition_pair("10", ">", "5") is True

    def test_gt_no_match(self):
        assert _match_condition_pair("3", ">", "5") is False

    def test_gt_equal_no_match(self):
        assert _match_condition_pair("5", ">", "5") is False

    def test_gt_non_numeric_no_match(self):
        assert _match_condition_pair("abc", ">", "5") is False

    def test_gt_none_no_match(self):
        assert _match_condition_pair(None, ">", "5") is False

    # < (less than)
    def test_lt_match(self):
        assert _match_condition_pair("3", "<", "5") is True

    def test_lt_no_match(self):
        assert _match_condition_pair("7", "<", "5") is False

    def test_lt_equal_no_match(self):
        assert _match_condition_pair("5", "<", "5") is False

    # >= (greater-than-or-equal)
    def test_gte_equal(self):
        assert _match_condition_pair("5", ">=", "5") is True

    def test_gte_greater(self):
        assert _match_condition_pair("6", ">=", "5") is True

    def test_gte_less(self):
        assert _match_condition_pair("4", ">=", "5") is False

    # <= (less-than-or-equal)
    def test_lte_equal(self):
        assert _match_condition_pair("5", "<=", "5") is True

    def test_lte_less(self):
        assert _match_condition_pair("4", "<=", "5") is True

    def test_lte_greater(self):
        assert _match_condition_pair("6", "<=", "5") is False

    # contains
    def test_contains_match(self):
        assert _match_condition_pair("Invoke-Expression blah", "contains", "Invoke-Expression") is True

    def test_contains_case_insensitive(self):
        assert _match_condition_pair("INVOKE-EXPRESSION", "contains", "invoke-expression") is True

    def test_contains_no_match(self):
        assert _match_condition_pair("clean script", "contains", "Invoke-Expression") is False

    def test_contains_none_no_match(self):
        assert _match_condition_pair(None, "contains", "text") is False

    # startswith
    def test_startswith_match(self):
        assert _match_condition_pair(r"C:\Windows\System32\cmd.exe", "startswith", r"C:\Windows") is True

    def test_startswith_no_match(self):
        assert _match_condition_pair(r"D:\tools\nc.exe", "startswith", r"C:\Windows") is False

    # endswith
    def test_endswith_match(self):
        assert _match_condition_pair(r"C:\Windows\System32\cmd.exe", "endswith", r"\cmd.exe") is True

    def test_endswith_no_match(self):
        assert _match_condition_pair(r"C:\Windows\powershell.exe", "endswith", r"\cmd.exe") is False

    # Unsupported operator
    def test_unsupported_operator_raises(self):
        with pytest.raises(ValueError, match="Unsupported operator"):
            _match_condition_pair("value", "LIKE", "pattern")

    def test_unsupported_operator_not_treated_as_eq(self):
        """Engine must never silently fall back to equality for unknown operators."""
        with pytest.raises(ValueError):
            _match_condition_pair("4625", "REGEX", "^4625$")


class TestConditionNodeEvaluation:
    """Test _evaluate_condition_node for AND/OR logic and missing fields."""

    def test_simple_leaf_match(self):
        event = _make_event(event_id="4625")
        node = {"field": "event_id", "operator": "==", "value": "4625"}
        ok, fields = _evaluate_condition_node(event, node)
        assert ok is True
        assert "event_id" in fields

    def test_simple_leaf_no_match(self):
        event = _make_event(event_id="4624")
        node = {"field": "event_id", "operator": "==", "value": "4625"}
        ok, _ = _evaluate_condition_node(event, node)
        assert ok is False

    def test_missing_field_eq_no_match(self):
        event = _make_event()
        node = {"field": "nonexistent_field", "operator": "==", "value": "something"}
        ok, _ = _evaluate_condition_node(event, node)
        assert ok is False

    def test_missing_field_ne_matches(self):
        event = _make_event()
        # None != "something" → True
        node = {"field": "nonexistent_field", "operator": "!=", "value": "something"}
        ok, _ = _evaluate_condition_node(event, node)
        assert ok is True

    def test_null_field_value(self):
        event = _make_event(extra={"process_name": None})
        node = {"field": "process_name", "operator": "==", "value": "cmd.exe"}
        ok, _ = _evaluate_condition_node(event, node)
        assert ok is False

    def test_and_all_match(self):
        event = _make_event(event_id="4625", computer="DC01")
        node = {
            "and": [
                {"field": "event_id", "operator": "==", "value": "4625"},
                {"field": "computer", "operator": "==", "value": "DC01"},
            ]
        }
        ok, fields = _evaluate_condition_node(event, node)
        assert ok is True
        assert "event_id" in fields
        assert "computer" in fields

    def test_and_one_fails(self):
        event = _make_event(event_id="4625", computer="WORKSTATION01")
        node = {
            "and": [
                {"field": "event_id", "operator": "==", "value": "4625"},
                {"field": "computer", "operator": "==", "value": "DC01"},
            ]
        }
        ok, _ = _evaluate_condition_node(event, node)
        assert ok is False

    def test_or_first_matches(self):
        event = _make_event(event_id="4624")
        node = {
            "or": [
                {"field": "event_id", "operator": "==", "value": "4624"},
                {"field": "event_id", "operator": "==", "value": "4625"},
            ]
        }
        ok, _ = _evaluate_condition_node(event, node)
        assert ok is True

    def test_or_second_matches(self):
        event = _make_event(event_id="4625")
        node = {
            "or": [
                {"field": "event_id", "operator": "==", "value": "4624"},
                {"field": "event_id", "operator": "==", "value": "4625"},
            ]
        }
        ok, _ = _evaluate_condition_node(event, node)
        assert ok is True

    def test_or_none_matches(self):
        event = _make_event(event_id="4688")
        node = {
            "or": [
                {"field": "event_id", "operator": "==", "value": "4624"},
                {"field": "event_id", "operator": "==", "value": "4625"},
            ]
        }
        ok, _ = _evaluate_condition_node(event, node)
        assert ok is False

    def test_nested_and_inside_or(self):
        event = _make_event(event_id="4624", computer="DC01")
        node = {
            "or": [
                {
                    "and": [
                        {"field": "event_id", "operator": "==", "value": "4624"},
                        {"field": "computer", "operator": "==", "value": "DC01"},
                    ]
                },
                {"field": "event_id", "operator": "==", "value": "4625"},
            ]
        }
        ok, _ = _evaluate_condition_node(event, node)
        assert ok is True

    def test_nested_or_inside_and_fails(self):
        event = _make_event(event_id="9999", computer="OTHER")
        node = {
            "and": [
                {
                    "or": [
                        {"field": "event_id", "operator": "==", "value": "4624"},
                        {"field": "event_id", "operator": "==", "value": "4625"},
                    ]
                },
                {"field": "computer", "operator": "==", "value": "DC01"},
            ]
        }
        ok, _ = _evaluate_condition_node(event, node)
        assert ok is False

    def test_dot_notation_event_data(self):
        event = _make_event()
        event["event_data"]["SubjectUserName"] = "attacker"
        node = {"field": "event_data.SubjectUserName", "operator": "==", "value": "attacker"}
        ok, fields = _evaluate_condition_node(event, node)
        assert ok is True
        assert "event_data.SubjectUserName" in fields


class TestEvaluateRule:
    def test_matching_events_produce_findings(self):
        rule = _make_rule()
        events = [_make_event(event_id="4625"), _make_event(event_id="4624", record_id="2")]
        result = evaluate_rule(rule, events)
        assert result.events_evaluated == 2
        assert len(result.findings) == 1
        assert result.findings[0].rule_id == "test-rule-001"

    def test_no_matching_events(self):
        rule = _make_rule()
        events = [_make_event(event_id="4624")]
        result = evaluate_rule(rule, events)
        assert len(result.findings) == 0
        assert result.events_evaluated == 1

    def test_inactive_rule_produces_no_findings(self):
        rule = _make_rule(is_active=False)
        events = [_make_event(event_id="4625")]
        result = evaluate_rule(rule, events)
        assert len(result.findings) == 0
        assert len(result.errors) == 1
        assert "inactive" in result.errors[0].lower()

    def test_empty_event_list(self):
        rule = _make_rule()
        result = evaluate_rule(rule, [])
        assert result.events_evaluated == 0
        assert len(result.findings) == 0

    def test_unsupported_operator_records_error_not_match(self):
        rule = _make_rule(conditions={
            "and": [{"field": "event_id", "operator": "REGEX", "value": "^46"}]
        })
        events = [_make_event(event_id="4625")]
        result = evaluate_rule(rule, events)
        assert len(result.findings) == 0
        assert len(result.errors) >= 1
        assert "Operator error" in result.errors[0] or "Unsupported" in result.errors[0]

    def test_one_bad_event_does_not_stop_others(self):
        rule = _make_rule()
        good_event = _make_event(event_id="4625", record_id="1")
        bad_event = "not a dict"  # Will cause AttributeError in .get()
        good_event2 = _make_event(event_id="4625", record_id="3")
        events = [good_event, bad_event, good_event2]
        result = evaluate_rule(rule, events)
        # At least the two good events should produce findings
        assert len(result.findings) >= 2
        # bad_event will cause an error but not crash the engine
        assert len(result.errors) >= 1

    def test_finding_id_stable(self):
        rule = _make_rule()
        event = _make_event(event_id="4625", record_id="42")
        result = evaluate_rule(rule, [event])
        assert len(result.findings) == 1
        # Run again — same input → same finding ID
        result2 = evaluate_rule(rule, [event])
        assert result.findings[0].id == result2.findings[0].id

    def test_finding_ids_unique_across_records(self):
        rule = _make_rule()
        events = [
            _make_event(event_id="4625", record_id="1"),
            _make_event(event_id="4625", record_id="2"),
            _make_event(event_id="4625", record_id="3"),
        ]
        result = evaluate_rule(rule, events)
        ids = [f.id for f in result.findings]
        assert len(ids) == len(set(ids)), "Finding IDs must be unique across records"

    def test_finding_ids_unique_across_source_files(self):
        rule = _make_rule()
        event1 = _make_event(event_id="4625", record_id="1")
        event2 = _make_event(event_id="4625", record_id="1",
                             extra={"source_file": "OtherFile.evtx",
                                    "source_sha256": "b" * 64})
        result = evaluate_rule(rule, [event1, event2])
        ids = [f.id for f in result.findings]
        assert len(ids) == 2
        assert ids[0] != ids[1], "Same record_id in different files must produce different finding IDs"

    def test_duplicate_events_produce_one_finding(self):
        rule = _make_rule()
        event = _make_event(event_id="4625", record_id="99")
        result = evaluate_rule(rule, [event, event])  # Exact duplicate
        assert len(result.findings) == 1
        assert result.findings[0].evidence.record_ids == ["99"]


class TestTimestampParsing:
    def test_iso_utc_z_suffix(self):
        event = {"timestamp_utc": "2024-01-15T10:30:00Z"}
        dt = _parse_event_timestamp(event)
        assert dt is not None
        assert dt.tzinfo is not None

    def test_iso_offset(self):
        event = {"timestamp_utc": "2024-01-15T10:30:00+05:30"}
        dt = _parse_event_timestamp(event)
        assert dt is not None

    def test_fallback_to_timestamp(self):
        event = {"timestamp": "2024-01-15T10:30:00+00:00"}
        dt = _parse_event_timestamp(event)
        assert dt is not None

    def test_missing_timestamp_returns_none(self):
        event = {}
        dt = _parse_event_timestamp(event)
        assert dt is None

    def test_malformed_timestamp_returns_none(self):
        event = {"timestamp_utc": "not-a-date"}
        dt = _parse_event_timestamp(event)
        assert dt is None


class TestThreshold:
    def _make_ts(self, offset_minutes: int = 0) -> str:
        # offset_minutes = 0 means the most recent event (NOW)
        # offset_minutes = 4 means 4 minutes ago (older)
        t = NOW - timedelta(minutes=offset_minutes)
        return t.isoformat()

    def test_threshold_met_same_group(self):
        """5 events within 10-minute window for same user → threshold met."""
        threshold = ThresholdConfig(count=5, time_window_minutes=10, group_by=["event_data.TargetUserName"])
        # Events at 4,3,2,1,0 minutes ago (all within 10-minute window)
        # candidate = events[-1] = most recent (0 minutes ago)
        events = [
            _make_event(event_id="4625", record_id=str(i),
                        timestamp_utc=self._make_ts(4 - i))  # 4,3,2,1,0 minutes ago
            for i in range(5)
        ]
        # Candidate is the most recent event (0 minutes ago)
        candidate = events[-1]  # timestamp at NOW (0 minutes offset)
        result = _check_threshold_against_events(candidate, events, threshold)
        assert result is True

    def test_threshold_not_met_too_few_events(self):
        threshold = ThresholdConfig(count=5, time_window_minutes=10, group_by=["event_data.TargetUserName"])
        events = [
            _make_event(event_id="4625", record_id=str(i),
                        timestamp_utc=self._make_ts(i))
            for i in range(3)
        ]
        candidate = events[-1]
        result = _check_threshold_against_events(candidate, events, threshold)
        assert result is False

    def test_threshold_uses_event_timestamps_not_wallclock(self):
        """Events outside the window must NOT count toward the threshold."""
        threshold = ThresholdConfig(count=3, time_window_minutes=5, group_by=["event_data.TargetUserName"])
        # 2 recent events + 1 old event (60 minutes ago)
        old_ts = (NOW - timedelta(minutes=60)).isoformat()
        events = [
            _make_event(record_id="1", timestamp_utc=self._make_ts(1)),
            _make_event(record_id="2", timestamp_utc=self._make_ts(2)),
            _make_event(record_id="3", timestamp_utc=old_ts),
        ]
        candidate = events[0]  # Most recent
        result = _check_threshold_against_events(candidate, events, threshold)
        # Only 2 events within window; threshold is 3 → not met
        assert result is False

    def test_threshold_groups_by_field(self):
        """Events for different users should not count in the same group."""
        threshold = ThresholdConfig(count=3, time_window_minutes=10,
                                    group_by=["event_data.TargetUserName"])
        events = []
        # 2 events for "user_a", 2 events for "user_b"
        for i, uname in enumerate(["user_a", "user_a", "user_b", "user_b"]):
            ev = _make_event(record_id=str(i), timestamp_utc=self._make_ts(i))
            ev["event_data"]["TargetUserName"] = uname
            events.append(ev)

        candidate_a = events[0]  # user_a
        candidate_b = events[2]  # user_b
        # Neither user has >= 3 events
        assert _check_threshold_against_events(candidate_a, events, threshold) is False
        assert _check_threshold_against_events(candidate_b, events, threshold) is False

    def test_evaluate_rule_with_threshold(self):
        threshold = ThresholdConfig(count=3, time_window_minutes=10, group_by=["computer"])
        rule = _make_rule(threshold=threshold)
        # Only 2 matching events → threshold not met
        events = [
            _make_event(event_id="4625", record_id="1", timestamp_utc=self._make_ts(1)),
            _make_event(event_id="4625", record_id="2", timestamp_utc=self._make_ts(2)),
        ]
        result = evaluate_rule(rule, events)
        assert len(result.findings) == 0

    def test_evaluate_rule_threshold_met(self):
        threshold = ThresholdConfig(count=3, time_window_minutes=10, group_by=["computer"])
        rule = _make_rule(threshold=threshold)
        events = [
            _make_event(event_id="4625", record_id=str(i), timestamp_utc=self._make_ts(i))
            for i in range(3)
        ]
        result = evaluate_rule(rule, events)
        assert len(result.findings) == 3  # Every event that meets threshold generates a finding

    def test_no_timestamp_event_skipped_in_threshold(self):
        threshold = ThresholdConfig(count=2, time_window_minutes=10, group_by=["computer"])
        rule = _make_rule(threshold=threshold)
        event_no_ts = _make_event(event_id="4625", record_id="ts_missing")
        event_no_ts.pop("timestamp_utc", None)
        event_no_ts["timestamp_utc"] = None
        result = evaluate_rule(rule, [event_no_ts])
        # Cannot evaluate threshold without timestamp; no findings
        assert len(result.findings) == 0


class TestFindingIdentifier:
    def test_same_inputs_same_id(self):
        id1 = _make_finding_id("rule-001", "Security.evtx", "abc" * 21 + "d", "42")
        id2 = _make_finding_id("rule-001", "Security.evtx", "abc" * 21 + "d", "42")
        assert id1 == id2

    def test_different_rule_different_id(self):
        id1 = _make_finding_id("rule-001", "Security.evtx", "abc", "42")
        id2 = _make_finding_id("rule-002", "Security.evtx", "abc", "42")
        assert id1 != id2

    def test_different_source_file_different_id(self):
        id1 = _make_finding_id("rule-001", "Security.evtx", "abc", "42")
        id2 = _make_finding_id("rule-001", "PowerShell.evtx", "abc", "42")
        assert id1 != id2

    def test_different_sha256_different_id(self):
        id1 = _make_finding_id("rule-001", "Security.evtx", "aaa", "42")
        id2 = _make_finding_id("rule-001", "Security.evtx", "bbb", "42")
        assert id1 != id2

    def test_different_record_different_id(self):
        id1 = _make_finding_id("rule-001", "Security.evtx", "abc", "42")
        id2 = _make_finding_id("rule-001", "Security.evtx", "abc", "43")
        assert id1 != id2


# ===========================================================================
# STAGE C: Rule loading tests
# ===========================================================================


class TestRuleLoading:
    def test_load_valid_yaml_rule(self, tmp_path):
        rule_file = tmp_path / "test-rule.yaml"
        rule_file.write_text("""
id: test-load-001
title: Test Load Rule
description: Tests that YAML rule loading works
rule_class: test
severity: medium
confidence: likely
source_mode: offline_evtx
conditions:
  and:
    - field: event_id
      operator: "=="
      value: "4625"
""", encoding="utf-8")
        rule = load_rule_from_file(str(rule_file))
        assert rule is not None
        assert rule.id == "test-load-001"
        assert rule.severity == Severity.MEDIUM

    def test_load_valid_json_rule(self, tmp_path):
        rule_file = tmp_path / "test-rule.json"
        rule_file.write_text(json.dumps({
            "id": "test-json-001",
            "title": "Test JSON Rule",
            "description": "JSON rule test",
            "rule_class": "test",
            "severity": "high",
            "confidence": "definite",
            "source_mode": "offline_evtx",
            "conditions": {
                "and": [{"field": "event_id", "operator": "==", "value": "4688"}]
            }
        }), encoding="utf-8")
        rule = load_rule_from_file(str(rule_file))
        assert rule is not None
        assert rule.id == "test-json-001"

    def test_python_file_rejected(self, tmp_path):
        """Python .py files must NEVER be loaded as rules."""
        py_file = tmp_path / "malicious_rule.py"
        py_file.write_text("# This should not be executed\nrule = None\n")
        result = load_rule_from_file(str(py_file))
        assert result is None

    def test_missing_required_key_rejected(self, tmp_path):
        rule_file = tmp_path / "bad-rule.yaml"
        rule_file.write_text("""
id: bad-rule
title: Missing Fields
# description missing
rule_class: test
severity: medium
confidence: likely
source_mode: offline_evtx
conditions: {}
""", encoding="utf-8")
        result = load_rule_from_file(str(rule_file))
        assert result is None

    def test_invalid_severity_rejected(self, tmp_path):
        rule_file = tmp_path / "bad-severity.yaml"
        rule_file.write_text("""
id: bad-sev-001
title: Bad Severity Rule
description: Has invalid severity
rule_class: test
severity: super_critical
confidence: likely
source_mode: offline_evtx
conditions: {}
""", encoding="utf-8")
        result = load_rule_from_file(str(rule_file))
        assert result is None

    def test_invalid_confidence_rejected(self, tmp_path):
        rule_file = tmp_path / "bad-conf.yaml"
        rule_file.write_text("""
id: bad-conf-001
title: Bad Confidence Rule
description: Has invalid confidence
rule_class: test
severity: medium
confidence: extremely_confident
source_mode: offline_evtx
conditions: {}
""", encoding="utf-8")
        result = load_rule_from_file(str(rule_file))
        assert result is None

    def test_malformed_yaml_rejected(self, tmp_path):
        rule_file = tmp_path / "bad-yaml.yaml"
        rule_file.write_text("{{{{ this is not valid yaml", encoding="utf-8")
        result = load_rule_from_file(str(rule_file))
        assert result is None

    def test_malformed_json_rejected(self, tmp_path):
        rule_file = tmp_path / "bad-json.json"
        rule_file.write_text("{this is not valid json}", encoding="utf-8")
        result = load_rule_from_file(str(rule_file))
        assert result is None

    def test_inactive_rule_not_loaded(self, tmp_path):
        rule_file = tmp_path / "inactive.yaml"
        rule_file.write_text("""
id: inactive-rule-001
title: Inactive Rule
description: This rule is disabled
rule_class: test
severity: medium
confidence: likely
source_mode: offline_evtx
is_active: false
conditions: {}
""", encoding="utf-8")
        result = load_rule_from_file(str(rule_file))
        assert result is None

    def test_rule_id_with_spaces_rejected(self, tmp_path):
        rule_file = tmp_path / "bad-id.yaml"
        rule_file.write_text("""
id: "bad rule id"
title: Bad ID Rule
description: ID has spaces
rule_class: test
severity: medium
confidence: likely
source_mode: offline_evtx
conditions: {}
""", encoding="utf-8")
        result = load_rule_from_file(str(rule_file))
        assert result is None

    def test_load_rules_from_directory(self, tmp_path):
        for i in range(3):
            rule_file = tmp_path / f"rule-{i:03d}.yaml"
            rule_file.write_text(f"""
id: dir-rule-{i:03d}
title: Directory Rule {i}
description: Rule {i} from directory
rule_class: test
severity: medium
confidence: likely
source_mode: offline_evtx
conditions:
  and:
    - field: event_id
      operator: "=="
      value: "4625"
""", encoding="utf-8")
        # Also add a non-rule file — should be silently ignored
        (tmp_path / "README.md").write_text("not a rule")
        (tmp_path / "script.py").write_text("rule = None")

        rules = load_rules_from_directory(str(tmp_path))
        assert len(rules) == 3
        ids = {r.id for r in rules}
        assert ids == {"dir-rule-000", "dir-rule-001", "dir-rule-002"}

    def test_load_from_nonexistent_directory(self):
        rules = load_rules_from_directory("/nonexistent/path/that/does/not/exist")
        assert rules == []

    def test_duplicate_ids_in_registry(self, tmp_path):
        for i in range(2):
            rule_file = tmp_path / f"dup-{i}.yaml"
            rule_file.write_text("""
id: dup-rule-001
title: Duplicate Rule
description: This ID appears twice
rule_class: test
severity: medium
confidence: likely
source_mode: offline_evtx
conditions: {}
""", encoding="utf-8")
        rules = load_rules_from_directory(str(tmp_path))
        # Both files load successfully (same ID)
        registry = register_rules(rules)
        # Only one entry in registry (second is discarded with warning)
        assert len(registry) == 1

    def test_threshold_in_yaml_rule(self, tmp_path):
        rule_file = tmp_path / "threshold-rule.yaml"
        rule_file.write_text("""
id: thresh-rule-001
title: Threshold Rule
description: Tests threshold loading
rule_class: brute_force
severity: high
confidence: likely
source_mode: offline_evtx
conditions:
  and:
    - field: event_id
      operator: "=="
      value: "4625"
threshold:
  count: 5
  time_window_minutes: 10
  group_by:
    - event_data.TargetUserName
    - computer
""", encoding="utf-8")
        rule = load_rule_from_file(str(rule_file))
        assert rule is not None
        assert rule.threshold is not None
        assert rule.threshold.count == 5
        assert rule.threshold.time_window_minutes == 10
        assert "computer" in rule.threshold.group_by

    def test_mitre_in_yaml_rule(self, tmp_path):
        rule_file = tmp_path / "mitre-rule.yaml"
        rule_file.write_text("""
id: mitre-rule-001
title: MITRE Rule
description: Tests MITRE loading
rule_class: test
severity: high
confidence: likely
source_mode: offline_evtx
conditions: {}
mitre:
  tactic: Credential Access
  technique_id: T1110
  technique_name: Brute Force
""", encoding="utf-8")
        rule = load_rule_from_file(str(rule_file))
        assert rule is not None
        assert rule.mitre is not None
        assert rule.mitre.technique_id == "T1110"
        assert rule.mitre.tactic == "Credential Access"

    def test_invalid_mitre_technique_id_rejected(self, tmp_path):
        rule_file = tmp_path / "bad-mitre.yaml"
        rule_file.write_text("""
id: bad-mitre-001
title: Bad MITRE
description: Tests invalid MITRE rejection
rule_class: test
severity: medium
confidence: likely
source_mode: offline_evtx
conditions: {}
mitre:
  technique_id: INVALID
""", encoding="utf-8")
        result = load_rule_from_file(str(rule_file))
        assert result is None


# ===========================================================================
# STAGE D: Windows detection rules
# ===========================================================================


class TestWindowsDetectionRules:
    """Verify that all 14 production Windows detection rules load correctly."""

    def test_all_14_rules_load(self):
        rules = load_rules_from_directory(RULES_DIR)
        # Exclude RULE_FORMAT.md (not a rule) — it won't be loaded
        rule_ids = {r.id for r in rules}
        expected_ids = {
            "win-sec-0001", "win-sec-0002", "win-sec-0003", "win-sec-0004",
            "win-sec-0005", "win-sec-0006", "win-sec-0007", "win-sec-0008",
            "win-sec-0009", "win-sec-0010", "win-sec-0011", "win-sec-0012",
            "win-sec-0013", "win-sec-0014",
        }
        assert expected_ids == rule_ids, (
            f"Expected {expected_ids}, got {rule_ids}. "
            f"Missing: {expected_ids - rule_ids}"
        )

    def test_all_rules_active(self):
        rules = load_rules_from_directory(RULES_DIR)
        for rule in rules:
            assert rule.is_active, f"Rule {rule.id} should be active"

    def test_all_rules_have_descriptions(self):
        rules = load_rules_from_directory(RULES_DIR)
        for rule in rules:
            assert rule.description, f"Rule {rule.id} has no description"

    def test_all_rules_have_mitre(self):
        rules = load_rules_from_directory(RULES_DIR)
        for rule in rules:
            assert rule.mitre is not None, f"Rule {rule.id} has no MITRE mapping"
            assert rule.mitre.technique_id, f"Rule {rule.id} has no technique_id"

    def test_failed_logon_rule_matches_4625(self):
        rules = {r.id: r for r in load_rules_from_directory(RULES_DIR)}
        rule = rules["win-sec-0001"]
        event = _make_event(event_id="4625")
        ok, _ = _evaluate_condition_node(event, rule.conditions)
        assert ok is True

    def test_failed_logon_rule_does_not_match_4624(self):
        """4624 = successful logon; must NOT trigger the failed logon rule."""
        rules = {r.id: r for r in load_rules_from_directory(RULES_DIR)}
        rule = rules["win-sec-0001"]
        event = _make_event(event_id="4624")
        ok, _ = _evaluate_condition_node(event, rule.conditions)
        assert ok is False

    def test_successful_logon_rule_matches_4624(self):
        """4624 = successful logon; win-sec-0002 condition matches it."""
        rules = {r.id: r for r in load_rules_from_directory(RULES_DIR)}
        rule = rules["win-sec-0002"]
        event = _make_event(event_id="4624")
        ok, _ = _evaluate_condition_node(event, rule.conditions)
        assert ok is True

    def test_successful_logon_rule_matches_4625_for_threshold(self):
        """4625 = failed logon; win-sec-0002 condition now matches it too (for threshold grouping)."""
        rules = {r.id: r for r in load_rules_from_directory(RULES_DIR)}
        rule = rules["win-sec-0002"]
        event = _make_event(event_id="4625")
        ok, _ = _evaluate_condition_node(event, rule.conditions)
        assert ok is True, "Rule now matches both 4624 and 4625 for threshold correlation"

    def test_suspicious_process_rule_matches_known_tools(self):
        rules = {r.id: r for r in load_rules_from_directory(RULES_DIR)}
        rule = rules["win-sec-0003"]
        for tool in [r"C:\Windows\System32\mshta.exe", r"D:\tools\mimikatz.exe",
                     r"C:\Windows\certutil.exe"]:
            event = _make_event(event_id="4688",
                                extra={"event_data": {"NewProcessName": tool}})
            ok, _ = _evaluate_condition_node(event, rule.conditions)
            assert ok is True, f"Rule should match {tool}"

    def test_suspicious_process_rule_does_not_match_legitimate(self):
        rules = {r.id: r for r in load_rules_from_directory(RULES_DIR)}
        rule = rules["win-sec-0003"]
        event = _make_event(event_id="4688",
                            extra={"event_data": {"NewProcessName": r"C:\Windows\System32\notepad.exe"}})
        ok, _ = _evaluate_condition_node(event, rule.conditions)
        assert ok is False

    def test_powershell_rule_matches_suspicious_keywords(self):
        rules = {r.id: r for r in load_rules_from_directory(RULES_DIR)}
        rule = rules["win-sec-0004"]
        for keyword in ["Invoke-Expression", "FromBase64String", "AmsiUtils"]:
            event = _make_event(
                event_id="4104",
                extra={"event_data": {"ScriptBlockText": f"$x = {keyword}('Get-Process')"}}
            )
            ok, _ = _evaluate_condition_node(event, rule.conditions)
            assert ok is True, f"Rule should match keyword: {keyword}"

    def test_powershell_rule_does_not_match_clean_script(self):
        rules = {r.id: r for r in load_rules_from_directory(RULES_DIR)}
        rule = rules["win-sec-0004"]
        event = _make_event(
            event_id="4104",
            extra={"event_data": {"ScriptBlockText": "Write-Host 'Hello World'"}}
        )
        ok, _ = _evaluate_condition_node(event, rule.conditions)
        assert ok is False

    def test_brute_force_threshold_config(self):
        rules = {r.id: r for r in load_rules_from_directory(RULES_DIR)}
        rule = rules["win-sec-0001"]
        assert rule.threshold is not None
        assert rule.threshold.count == 5
        assert rule.threshold.time_window_minutes == 10

    def test_powershell_module_logging_rule_matches_4103(self):
        """4103 = PowerShell module logging; win-sec-0011 must match it."""
        rules = {r.id: r for r in load_rules_from_directory(RULES_DIR)}
        rule = rules["win-sec-0011"]
        event = _make_event(event_id="4103")
        ok, _ = _evaluate_condition_node(event, rule.conditions)
        assert ok is True

    def test_powershell_module_logging_rule_does_not_match_4104(self):
        """4104 = script block logging; win-sec-0011 must NOT match it."""
        rules = {r.id: r for r in load_rules_from_directory(RULES_DIR)}
        rule = rules["win-sec-0011"]
        event = _make_event(event_id="4104")
        ok, _ = _evaluate_condition_node(event, rule.conditions)
        assert ok is False

    def test_audit_log_cleared_rule_matches_1102(self):
        """1102 = audit log cleared; win-sec-0012 must match it."""
        rules = {r.id: r for r in load_rules_from_directory(RULES_DIR)}
        rule = rules["win-sec-0012"]
        event = _make_event(event_id="1102")
        ok, _ = _evaluate_condition_node(event, rule.conditions)
        assert ok is True

    def test_audit_log_cleared_rule_does_not_match_4719(self):
        """4719 = audit policy modified; win-sec-0012 must NOT match it."""
        rules = {r.id: r for r in load_rules_from_directory(RULES_DIR)}
        rule = rules["win-sec-0012"]
        event = _make_event(event_id="4719")
        ok, _ = _evaluate_condition_node(event, rule.conditions)
        assert ok is False


# ===========================================================================
# STAGE E: Offline adapter tests
# ===========================================================================


class TestEventContractValidation:
    def test_valid_event_passes(self):
        event = _make_event()
        errors = _validate_event_contract(event)
        assert errors == []

    def test_missing_event_id_fails(self):
        event = _make_event()
        del event["event_id"]
        errors = _validate_event_contract(event)
        assert any("event_id" in e for e in errors)

    def test_missing_source_sha256_fails(self):
        event = _make_event()
        del event["source_sha256"]
        errors = _validate_event_contract(event)
        assert any("source_sha256" in e for e in errors)

    def test_non_dict_event_data_fails(self):
        event = _make_event()
        event["event_data"] = "not a dict"
        errors = _validate_event_contract(event)
        assert any("event_data" in e for e in errors)


class TestOfflineAdapter:
    def test_run_with_no_rules(self, tmp_path):
        """When no rules are loaded, adapter runs without error."""
        empty_rules_dir = tmp_path / "rules"
        empty_rules_dir.mkdir()

        jsonl_file = tmp_path / "events.jsonl"
        event = _make_event(event_id="4625")
        jsonl_file.write_text(
            json.dumps(event, default=str) + "\n", encoding="utf-8"
        )

        summary = run_offline_detection(
            jsonl_path=str(jsonl_file),
            rules_dir=str(empty_rules_dir),
        )
        assert summary["rules_loaded"] == 0
        assert summary["total_findings"] == 0
        assert summary["events_valid"] == 1

    def test_run_with_matching_rule(self, tmp_path):
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        rule_file = rules_dir / "test.yaml"
        rule_file.write_text("""
id: offline-test-rule
title: Offline Test Rule
description: Tests offline adapter
rule_class: test
severity: medium
confidence: likely
source_mode: offline_evtx
conditions:
  and:
    - field: event_id
      operator: "=="
      value: "4625"
""", encoding="utf-8")

        events = [_make_event(event_id="4625", record_id=str(i)) for i in range(3)]
        events.append(_make_event(event_id="4624", record_id="99"))  # Non-matching

        jsonl_file = tmp_path / "events.jsonl"
        jsonl_file.write_text(
            "\n".join(json.dumps(e, default=str) for e in events) + "\n",
            encoding="utf-8"
        )

        summary = run_offline_detection(
            jsonl_path=str(jsonl_file),
            rules_dir=str(rules_dir),
        )
        assert summary["rules_loaded"] == 1
        assert summary["events_valid"] == 4
        assert summary["total_findings"] == 3

    def test_malformed_json_line_counted(self, tmp_path):
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()

        jsonl_file = tmp_path / "events.jsonl"
        jsonl_file.write_text(
            json.dumps(_make_event(), default=str) + "\n"
            + "this is not json\n"
            + json.dumps(_make_event(record_id="2"), default=str) + "\n",
            encoding="utf-8"
        )

        summary = run_offline_detection(
            jsonl_path=str(jsonl_file),
            rules_dir=str(rules_dir),
        )
        assert summary["events_malformed"] >= 1

    def test_contract_violation_counted(self, tmp_path):
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()

        event = _make_event()
        del event["source_sha256"]  # Violate contract

        jsonl_file = tmp_path / "events.jsonl"
        jsonl_file.write_text(json.dumps(event, default=str) + "\n", encoding="utf-8")

        summary = run_offline_detection(
            jsonl_path=str(jsonl_file),
            rules_dir=str(rules_dir),
        )
        assert summary["events_malformed"] >= 1
        assert summary["events_valid"] == 0

    def test_jsonl_output_written(self, tmp_path):
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        rule_file = rules_dir / "r.yaml"
        rule_file.write_text("""
id: out-test-001
title: Output Test
description: Tests JSONL output
rule_class: test
severity: low
confidence: possible
source_mode: offline_evtx
conditions:
  and:
    - field: event_id
      operator: "=="
      value: "4625"
""", encoding="utf-8")

        events = [_make_event(event_id="4625", record_id="1")]
        jsonl_file = tmp_path / "events.jsonl"
        jsonl_file.write_text(json.dumps(events[0], default=str) + "\n", encoding="utf-8")

        output_jsonl = tmp_path / "findings.jsonl"
        run_offline_detection(
            jsonl_path=str(jsonl_file),
            rules_dir=str(rules_dir),
            output_jsonl=str(output_jsonl),
        )
        assert output_jsonl.exists()
        lines = [l for l in output_jsonl.read_text().splitlines() if l.strip()]
        assert len(lines) == 1
        finding = json.loads(lines[0])
        assert finding["rule_id"] == "out-test-001"

    def test_csv_output_written(self, tmp_path):
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        rule_file = rules_dir / "r.yaml"
        rule_file.write_text("""
id: csv-test-001
title: CSV Test
description: Tests CSV output
rule_class: test
severity: low
confidence: possible
source_mode: offline_evtx
conditions:
  and:
    - field: event_id
      operator: "=="
      value: "4625"
""", encoding="utf-8")

        events = [_make_event(event_id="4625", record_id="1")]
        jsonl_file = tmp_path / "events.jsonl"
        jsonl_file.write_text(json.dumps(events[0], default=str) + "\n", encoding="utf-8")

        output_csv = tmp_path / "findings.csv"
        run_offline_detection(
            jsonl_path=str(jsonl_file),
            rules_dir=str(rules_dir),
            output_csv=str(output_csv),
        )
        assert output_csv.exists()
        rows = list(csv.DictReader(output_csv.open(encoding="utf-8")))
        assert len(rows) == 1
        assert rows[0]["rule_id"] == "csv-test-001"

    def test_summary_output_written(self, tmp_path):
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()

        events = [_make_event()]
        jsonl_file = tmp_path / "events.jsonl"
        jsonl_file.write_text(json.dumps(events[0], default=str) + "\n", encoding="utf-8")

        output_summary = tmp_path / "summary.json"
        run_offline_detection(
            jsonl_path=str(jsonl_file),
            rules_dir=str(rules_dir),
            output_summary=str(output_summary),
        )
        assert output_summary.exists()
        summary = json.loads(output_summary.read_text())
        assert summary["adapter"] == "offline_evtx"

    def test_nonexistent_jsonl_raises(self, tmp_path):
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        with pytest.raises(FileNotFoundError):
            run_offline_detection(
                jsonl_path=str(tmp_path / "nonexistent.jsonl"),
                rules_dir=str(rules_dir),
            )

    def test_max_events_limits_processing(self, tmp_path):
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()

        events = [_make_event(record_id=str(i)) for i in range(100)]
        jsonl_file = tmp_path / "events.jsonl"
        jsonl_file.write_text(
            "\n".join(json.dumps(e, default=str) for e in events) + "\n",
            encoding="utf-8"
        )

        summary = run_offline_detection(
            jsonl_path=str(jsonl_file),
            rules_dir=str(rules_dir),
            max_events=10,
        )
        assert summary["events_valid"] <= 10

    def test_evidence_provenance_preserved(self, tmp_path):
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        rule_file = rules_dir / "prov.yaml"
        rule_file.write_text("""
id: prov-test-001
title: Provenance Test
description: Tests provenance preservation
rule_class: test
severity: low
confidence: possible
source_mode: offline_evtx
conditions:
  and:
    - field: event_id
      operator: "=="
      value: "4625"
""", encoding="utf-8")

        event = _make_event(event_id="4625")
        jsonl_file = tmp_path / "events.jsonl"
        output_jsonl = tmp_path / "findings.jsonl"
        jsonl_file.write_text(json.dumps(event, default=str) + "\n", encoding="utf-8")

        run_offline_detection(
            jsonl_path=str(jsonl_file),
            rules_dir=str(rules_dir),
            output_jsonl=str(output_jsonl),
        )
        lines = [l for l in output_jsonl.read_text().splitlines() if l.strip()]
        assert len(lines) == 1
        finding = json.loads(lines[0])
        assert finding["evidence"]["source_file"] == "Security.evtx"
        assert finding["evidence"]["source_sha256"] == "caa066f5a20177b29dbca57e87bc58eaf492b1b220c3a154970a42dc6f8f4e7d"


# ===========================================================================
# STAGE F: Live adapter — mock-based tests
# ===========================================================================


class TestLiveAdapterMocked:
    """Test live adapter behavior using mocks — no real event log access."""

    @pytest.mark.skipif(sys.platform != "win32", reason="Windows-only test")
    def test_live_adapter_imports_on_windows(self):
        """Verify the module imports on Windows (may still fail without pywin32)."""
        try:
            from src.detections import live_adapter  # noqa: F401
        except ImportError as exc:
            # Acceptable: pywin32 not installed
            assert "pywin32" in str(exc) or "win32evtlog" in str(exc)

    def test_live_adapter_import_fails_on_non_windows(self):
        """Live adapter must raise ImportError on non-Windows platforms."""
        with patch("sys.platform", "linux"):
            with pytest.raises(ImportError, match="Windows-only"):
                import importlib
                import src.detections.live_adapter as lam
                importlib.reload(lam)

    @pytest.mark.skipif(sys.platform != "win32", reason="Windows-only")
    def test_normalize_live_event_valid_xml(self):
        from src.detections.live_adapter import (
            _normalize_live_event,
            _make_live_collection_sha256,
        )
        xml = """<?xml version="1.0"?>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing"/>
    <EventID>4625</EventID>
    <EventRecordID>12345</EventRecordID>
    <TimeCreated SystemTime="2024-01-15T10:30:00.000Z"/>
    <Channel>Security</Channel>
    <Computer>DC01.corp.local</Computer>
    <Security UserID="S-1-5-18"/>
  </System>
  <EventData>
    <Data Name="TargetUserName">baduser</Data>
    <Data Name="TargetDomainName">CORP</Data>
  </EventData>
</Event>"""
        collection_sha256 = _make_live_collection_sha256("Security", "2024-01-15T10:30:00+00:00")
        result = _normalize_live_event(xml, "Security", collection_sha256)
        assert result is not None
        assert result["event_id"] == "4625"
        assert result["record_id"] == "12345"
        assert result["computer"] == "DC01.corp.local"
        assert result["event_data"]["TargetUserName"] == "baduser"
        assert result["source_file"] == "Security"
        assert result["source_sha256"] == collection_sha256
        # Verify it's a valid SHA-256 hex string
        assert len(result["source_sha256"]) == 64
        assert all(c in "0123456789abcdef" for c in result["source_sha256"].lower())

    @pytest.mark.skipif(sys.platform != "win32", reason="Windows-only")
    def test_normalize_live_event_malformed_xml(self):
        from src.detections.live_adapter import (
            _normalize_live_event,
            _make_live_collection_sha256,
        )
        collection_sha256 = _make_live_collection_sha256("Security", "2024-01-15T10:30:00+00:00")
        result = _normalize_live_event("<not valid xml<<<", "Security", collection_sha256)
        assert result is None


# ===========================================================================
# STAGE H: Export tests
# ===========================================================================


class TestExport:
    def _make_finding_with_evidence(self, finding_id: str = "f-001") -> DetectionFinding:
        ev = EvidenceReference(
            source_file="Security.evtx",
            source_sha256="caa066f5a20177b29dbca57e87bc58eaf492b1b220c3a154970a42dc6f8f4e7d",
            record_ids=["42"],
            event_ids=["4625"],
            matched_fields=["event_id"],
            detected_at=NOW,
        )
        mitre = MITREMapping(technique_id="T1110", tactic="Credential Access")
        return DetectionFinding(
            id=finding_id,
            rule_id="test-rule",
            title="Test Finding",
            description="A test",
            severity=Severity.HIGH,
            confidence=Confidence.LIKELY,
            source_mode=SourceMode.OFFLINE_EVTX,
            source_computer="DC01",
            evidence=ev,
            mitre=mitre,
            detected_at=NOW,
        )

    def test_finding_to_dict_has_all_expected_fields(self):
        f = self._make_finding_with_evidence()
        d = f.to_dict()
        for key in ("id", "rule_id", "title", "description", "severity",
                    "confidence", "source_mode", "evidence", "mitre",
                    "detected_at", "status", "event_references"):
            assert key in d, f"Missing key: {key}"

    def test_finding_evidence_serialized(self):
        f = self._make_finding_with_evidence()
        d = f.to_dict()
        assert d["evidence"]["source_file"] == "Security.evtx"
        assert d["evidence"]["record_ids"] == ["42"]

    def test_finding_mitre_serialized(self):
        f = self._make_finding_with_evidence()
        d = f.to_dict()
        assert d["mitre"]["technique_id"] == "T1110"
        assert d["mitre"]["tactic"] == "Credential Access"

    def test_jsonl_round_trip(self):
        f = self._make_finding_with_evidence()
        d = f.to_dict()
        # Serialize to JSONL and back
        jsonl = json.dumps(d, default=str)
        restored = json.loads(jsonl)
        assert restored["id"] == f.id
        assert restored["severity"] == "high"

    def test_csv_output_format(self, tmp_path):
        from src.detections.offline_adapter import _write_findings_csv
        findings = [
            self._make_finding_with_evidence("f-001"),
            self._make_finding_with_evidence("f-002"),
        ]
        out = tmp_path / "findings.csv"
        _write_findings_csv(findings, out)
        assert out.exists()
        rows = list(csv.DictReader(out.open(encoding="utf-8")))
        assert len(rows) == 2
        assert rows[0]["finding_id"] == "f-001"
        assert rows[1]["finding_id"] == "f-002"
        assert rows[0]["severity"] == "high"
        assert rows[0]["mitre_technique_id"] == "T1110"

    def test_jsonl_output_one_object_per_line(self, tmp_path):
        from src.detections.offline_adapter import _write_findings_jsonl
        findings = [self._make_finding_with_evidence(f"f-{i:03d}") for i in range(5)]
        out = tmp_path / "findings.jsonl"
        _write_findings_jsonl(findings, out)
        lines = [l for l in out.read_text().splitlines() if l.strip()]
        assert len(lines) == 5
        for line in lines:
            parsed = json.loads(line)
            assert "id" in parsed

    def test_execution_result_to_dict(self):
        result = DetectionExecutionResult(
            rule_id="r-001",
            rule_title="Test Rule",
            events_evaluated=100,
            events_processed=100,
            findings=[],
            errors=["err1"],
            warnings=["warn1"],
            execution_time_seconds=0.5,
            finished_at=NOW,
        )
        d = result.to_dict()
        assert d["events_evaluated"] == 100
        assert d["errors"] == ["err1"]
        assert d["execution_time_seconds"] == 0.5


# ===========================================================================
# Phase 1 Regression Guard
# ===========================================================================


class TestPhase1Regression:
    """Regression guard: Phase 1 modules must remain importable and functional."""

    def test_evtx_reader_importable(self):
        from src.ingestion import evtx_reader  # noqa: F401

    def test_normalizer_importable(self):
        from src.normalization import normalizer  # noqa: F401

    def test_pipeline_importable(self):
        from src.normalization import pipeline  # noqa: F401

    def test_normalized_event_schema_exists(self):
        schema_path = Path(__file__).parent.parent / "schemas" / "normalized_event.schema.json"
        assert schema_path.exists()
        schema = json.loads(schema_path.read_text())
        assert "properties" in schema
        assert "event_id" in schema["properties"]

    def test_evidence_files_exist(self):
        evidence_dir = Path(__file__).parent.parent / "evidence"
        assert (evidence_dir / "Security.evtx").exists()
        assert (evidence_dir / "PowerShell-Operational.evtx").exists()
