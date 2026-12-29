"""Focused tests for Phase 2 detection engine models.

These tests exercise the detection model contracts directly,
as required by Stage 5 of the Phase 2 audit.
"""

from datetime import datetime, timezone, timedelta
import pytest

from src.detections.models import (
    Severity, Confidence, SourceMode, DetectionStatus,
    EventReference, MITREMapping, EvidenceReference, RuleMetadata,
    DetectionRule, ThresholdConfig, DetectionFinding, DetectionExecutionResult
)


# ---------------------------------------------------------------------------
# Severity & Confidence
# ---------------------------------------------------------------------------

class TestSeverity:
    def test_all_severity_values(self):
        for s in Severity:
            assert isinstance(s, Severity)
            assert isinstance(str(s), str)

    def test_severity_value(self):
        assert Severity.CRITICAL.value == "critical"
        assert Severity.HIGH.value == "high"
        assert Severity.MEDIUM.value == "medium"
        assert Severity.LOW.value == "low"
        assert Severity.INFORMATIONAL.value == "informational"


class TestConfidence:
    def test_all_confidence_values(self):
        for c in Confidence:
            assert isinstance(c, Confidence)
            assert isinstance(str(c), str)

    def test_confidence_value(self):
        assert Confidence.DEFINITE.value == "definite"
        assert Confidence.LIKELY.value == "likely"
        assert Confidence.POSSIBLE.value == "possible"
        assert Confidence.UNLIKELY.value == "unlikely"


# ---------------------------------------------------------------------------
# SourceMode
# ---------------------------------------------------------------------------

class TestSourceMode:
    def test_source_mode_values(self):
        assert SourceMode.OFFLINE_EVTX.value == "offline_evtx"
        assert SourceMode.LIVE_WINDOWS_EVENT.value == "live_windows_event"


# ---------------------------------------------------------------------------
# DetectionStatus
# ---------------------------------------------------------------------------

class TestDetectionStatus:
    def test_detection_status_values(self):
        assert DetectionStatus.ACTIVE.value == "active"
        assert DetectionStatus.RESOLVED.value == "resolved"
        assert DetectionStatus.FALSE_POSITIVE.value == "false_positive"


# ---------------------------------------------------------------------------
# EventReference
# ---------------------------------------------------------------------------

class TestEventReference:
    def test_construction_with_all_fields(self):
        er = EventReference(
            event_id="4688",
            record_id="123",
            source_file="Security.evtx",
            source_sha256="caa066f5a20177b29dbca57e87bc58eaf492b1b220c3a154970a42dc6f8f4e7d",
            contributing_fields=["event_id", "process_name"],
        )
        assert er.event_id == "4688"
        assert er.record_id == "123"
        assert er.source_file == "Security.evtx"
        assert er.source_sha256 == "caa066f5a20177b29dbca57e87bc58eaf492b1b220c3a154970a42dc6f8f4e7d"
        assert er.contributing_fields == ["event_id", "process_name"]

    def test_construction_with_defaults(self):
        er = EventReference()
        assert er.event_id is None
        assert er.record_id is None
        assert er.source_file is None
        assert er.source_sha256 is None
        assert er.contributing_fields == []

    def test_construction_with_contributing_fields_none(self):
        er = EventReference(contributing_fields=None)
        assert er.contributing_fields == []

    def test_to_dict(self):
        er = EventReference(event_id="4688", source_file="Security.evtx")
        d = er.to_dict()
        assert d["event_id"] == "4688"
        assert d["source_file"] == "Security.evtx"
        assert d["source_sha256"] is None
        assert d["contributing_fields"] == []

    def test_to_dict_with_all_fields(self):
        er = EventReference(
            event_id="4688",
            record_id="123",
            source_file="Security.evtx",
            source_sha256="abc123",
            contributing_fields=["field1", "field2"],
        )
        d = er.to_dict()
        assert d == {
            "event_id": "4688",
            "record_id": "123",
            "source_file": "Security.evtx",
            "source_sha256": "abc123",
            "contributing_fields": ["field1", "field2"],
        }


# ---------------------------------------------------------------------------
# MITREMapping
# ---------------------------------------------------------------------------

class TestMITREMapping:
    def test_construction_with_valid_technique_id(self):
        mitre = MITREMapping(
            tactic="Credential Access",
            technique_id="T1588",
            technique_name="Password Spraying",
        )
        assert mitre.technique_id == "T1588"
        assert mitre.tactic == "Credential Access"

    def test_construction_without_technique_id(self):
        mitre = MITREMapping()
        assert mitre.technique_id is None

    def test_technique_id_validates_t_prefix(self):
        with pytest.raises(ValueError, match="must match pattern T#### or T####.###"):
            MITREMapping(technique_id="1588")

        with pytest.raises(ValueError, match="must match pattern T#### or T####.###"):
            MITREMapping(technique_id="A123")

    def test_technique_id_none_is_ok(self):
        mitre = MITREMapping(technique_id=None)
        assert mitre.technique_id is None

    def test_mapped_at_defaults_to_now_utc(self):
        mitre = MITREMapping(technique_id="T1234")
        assert mitre.mapped_at is not None
        assert mitre.mapped_at.tzinfo is timezone.utc

    def test_to_dict(self):
        mitre = MITREMapping(
            tactic="Execution",
            technique_id="T1059",
            technique_name="Command and Scripting Interpreters",
            sub_technique_id="T1059.001",
            source="project-maintainer",
        )
        d = mitre.to_dict()
        assert d["tactic"] == "Execution"
        assert d["technique_id"] == "T1059"
        assert d["technique_name"] == "Command and Scripting Interpreters"
        assert d["sub_technique_id"] == "T1059.001"
        assert d["source"] == "project-maintainer"
        assert isinstance(d["mapped_at"], str)


# ---------------------------------------------------------------------------
# EvidenceReference
# ---------------------------------------------------------------------------

class TestEvidenceReference:
    def test_construction_with_required_fields(self):
        er = EvidenceReference(
            source_file="Security.evtx",
            source_sha256="caa066f5a20177b29dbca57e87bc58eaf492b1b220c3a154970a42dc6f8f4e7d",
            record_ids=["123", "456"],
            event_ids=["4688", "4624"],
            matched_fields=["event_id", "process_name"],
            detected_at=datetime.now(timezone.utc),
        )
        assert er.source_file == "Security.evtx"
        assert er.source_sha256 == "caa066f5a20177b29dbca57e87bc58eaf492b1b220c3a154970a42dc6f8f4e7d"
        assert er.record_ids == ["123", "456"]
        assert er.event_ids == ["4688", "4624"]
        assert er.matched_fields == ["event_id", "process_name"]
        assert er.detected_at.tzinfo is timezone.utc

    def test_construction_without_detection_timestamp(self):
        er = EvidenceReference(
            source_file="Security.evtx",
            source_sha256="abc123",
            record_ids=["123"],
            event_ids=["4688"],
            matched_fields=["event_id"],
            detected_at=datetime.now(timezone.utc),
        )
        assert er.detection_timestamp is None

    def test_construction_with_detection_timestamp(self):
        dt = datetime.now(timezone.utc)
        er = EvidenceReference(
            source_file="Security.evtx",
            source_sha256="abc123",
            record_ids=["123"],
            event_ids=["4688"],
            matched_fields=["event_id"],
            detected_at=dt,
            detection_timestamp=dt,
        )
        assert er.detection_timestamp == dt

    def test_validation_source_file_required(self):
        with pytest.raises(ValueError, match="source_file must not be empty"):
            EvidenceReference(
                source_file="",
                source_sha256="abc123",
                record_ids=["123"],
                event_ids=["4688"],
                matched_fields=["event_id"],
                detected_at=datetime.now(timezone.utc),
            )

    def test_validation_source_sha256_required(self):
        with pytest.raises(ValueError, match="source_sha256 must not be empty"):
            EvidenceReference(
                source_file="Security.evtx",
                source_sha256="",
                record_ids=["123"],
                event_ids=["4688"],
                matched_fields=["event_id"],
                detected_at=datetime.now(timezone.utc),
            )

    def test_validation_record_ids_required(self):
        with pytest.raises(ValueError, match="record_ids must not be empty"):
            EvidenceReference(
                source_file="Security.evtx",
                source_sha256="abc123",
                record_ids=[],
                event_ids=["4688"],
                matched_fields=["event_id"],
                detected_at=datetime.now(timezone.utc),
            )

    def test_validation_event_ids_required(self):
        with pytest.raises(ValueError, match="event_ids must not be empty"):
            EvidenceReference(
                source_file="Security.evtx",
                source_sha256="abc123",
                record_ids=["123"],
                event_ids=[],
                matched_fields=["event_id"],
                detected_at=datetime.now(timezone.utc),
            )

    def test_validation_matched_fields_required(self):
        with pytest.raises(ValueError, match="matched_fields must not be empty"):
            EvidenceReference(
                source_file="Security.evtx",
                source_sha256="abc123",
                record_ids=["123"],
                event_ids=["4688"],
                matched_fields=[],
                detected_at=datetime.now(timezone.utc),
            )

    def test_to_dict(self):
        dt = datetime.now(timezone.utc)
        er = EvidenceReference(
            source_file="Security.evtx",
            source_sha256="abc123",
            record_ids=["123"],
            event_ids=["4688"],
            matched_fields=["event_id"],
            detected_at=dt,
            detection_timestamp=dt,
        )
        d = er.to_dict()
        assert d["source_file"] == "Security.evtx"
        assert d["source_sha256"] == "abc123"
        assert d["record_ids"] == ["123"]
        assert d["event_ids"] == ["4688"]
        assert d["matched_fields"] == ["event_id"]
        assert d["detected_at"] == dt.isoformat()
        assert d["detection_timestamp"] == dt.isoformat()

    def test_to_dict_without_detection_timestamp(self):
        er = EvidenceReference(
            source_file="Security.evtx",
            source_sha256="abc123",
            record_ids=["123"],
            event_ids=["4688"],
            matched_fields=["event_id"],
            detected_at=datetime.now(timezone.utc),
        )
        d = er.to_dict()
        assert d["detection_timestamp"] is None


# ---------------------------------------------------------------------------
# RuleMetadata
# ---------------------------------------------------------------------------

class TestRuleMetadata:
    def test_construction_with_all_fields(self):
        rm = RuleMetadata(
            name="Process Creation Rule",
            description="Detects suspicious process creation",
            author="Test Organization",
            severity=Severity.HIGH,
            confidence=Confidence.DEFINITE,
            supported_sources=[SourceMode.OFFLINE_EVTX],
        )
        assert rm.name == "Process Creation Rule"
        assert rm.description == "Detects suspicious process creation"
        assert rm.author == "Test Organization"
        assert rm.severity == Severity.HIGH
        assert rm.confidence == Confidence.DEFINITE
        assert SourceMode.OFFLINE_EVTX in rm.supported_sources

    def test_construction_with_minimal_required(self):
        rm = RuleMetadata(
            name="Rule Name",
            description="Rule description",
            author="Author",
            severity=Severity.HIGH,
            confidence=Confidence.DEFINITE,
        )
        assert rm.version == "1.0.0"

    def test_validation_name_required(self):
        with pytest.raises(ValueError, match="rule name must not be empty"):
            RuleMetadata(
                name="",
                description="desc",
                author="Author",
                severity=Severity.HIGH,
                confidence=Confidence.DEFINITE,
            )

    def test_validation_description_required(self):
        with pytest.raises(ValueError, match="rule description must not be empty"):
            RuleMetadata(
                name="Name",
                description="",
                author="Author",
                severity=Severity.HIGH,
                confidence=Confidence.DEFINITE,
            )

    def test_validation_author_required(self):
        with pytest.raises(ValueError, match="rule author must not be empty"):
            RuleMetadata(
                name="Name",
                description="desc",
                author="",
                severity=Severity.HIGH,
                confidence=Confidence.DEFINITE,
            )

    def test_validation_version_format(self):
        # Valid version
        rm = RuleMetadata(
            name="Name", description="desc", author="Author",
            severity=Severity.HIGH, confidence=Confidence.DEFINITE,
            version="2.0.0",
        )
        assert rm.version == "2.0.0"

        # Invalid version - too few parts
        with pytest.raises(ValueError):
            RuleMetadata(
                name="Name", description="desc", author="Author",
                severity=Severity.HIGH, confidence=Confidence.DEFINITE,
                version="1",
            )

    def test_to_dict(self):
        rm = RuleMetadata(
            name="Process Creation Rule",
            description="Detects suspicious process creation",
            author="Test Organization",
            severity=Severity.HIGH,
            confidence=Confidence.DEFINITE,
            supported_sources=[SourceMode.OFFLINE_EVTX, SourceMode.LIVE_WINDOWS_EVENT],
            tags=["tag1", "tag2"],
            references=["https://example.com"],
            log_source="Microsoft-Windows-Security-Auditing",
            event_id=[4688, 4624],
        )
        d = rm.to_dict()
        assert d["name"] == "Process Creation Rule"
        assert d["description"] == "Detects suspicious process creation"
        assert d["author"] == "Test Organization"
        assert d["severity"] == "high"
        assert d["confidence"] == "definite"
        assert d["supported_sources"] == ["offline_evtx", "live_windows_event"]
        assert d["tags"] == ["tag1", "tag2"]
        assert d["references"] == ["https://example.com"]
        assert d["log_source"] == "Microsoft-Windows-Security-Auditing"
        assert d["event_id"] == [4688, 4624]
        assert d["version"] == "1.0.0"


# ---------------------------------------------------------------------------
# DetectionRule
# ---------------------------------------------------------------------------

class TestDetectionRule:
    def test_construction_with_all_fields(self):
        rm = RuleMetadata(
            name="Process Creation Rule",
            description="Detects suspicious process creation",
            author="Test Organization",
            severity=Severity.HIGH,
            confidence=Confidence.DEFINITE,
        )
        rule = DetectionRule(
            id="rule-001",
            title="Suspicious Process Creation",
            description="Detects creation of suspicious processes",
            rule_class="lateral_movement",
            severity=Severity.HIGH,
            confidence=Confidence.DEFINITE,
            source_mode=SourceMode.OFFLINE_EVTX,
            rule_metadata=rm,
            conditions={"event_id": {"operator": "==", "value": 4688}},
        )
        assert rule.id == "rule-001"
        assert rule.title == "Suspicious Process Creation"
        assert rule.description == "Detects creation of suspicious processes"
        assert rule.rule_class == "lateral_movement"
        assert rule.severity == Severity.HIGH
        assert rule.confidence == Confidence.DEFINITE
        assert rule.source_mode == SourceMode.OFFLINE_EVTX
        assert rule.is_active is True

    def test_validation_empty_id(self):
        rm = RuleMetadata(
            name="Name", description="desc", author="Author",
            severity=Severity.HIGH, confidence=Confidence.DEFINITE,
        )
        with pytest.raises(ValueError, match="Rule ID must not be empty"):
            DetectionRule(
                id="", title="Test", description="Test", rule_class="test",
                severity=Severity.HIGH, confidence=Confidence.DEFINITE,
                source_mode=SourceMode.OFFLINE_EVTX, rule_metadata=rm,
                conditions={},
            )

    def test_validation_id_contains_spaces(self):
        rm = RuleMetadata(
            name="Name", description="desc", author="Author",
            severity=Severity.HIGH, confidence=Confidence.DEFINITE,
        )
        with pytest.raises(ValueError, match="Rule ID must not contain spaces"):
            DetectionRule(
                id="rule with spaces", title="Test", description="Test", rule_class="test",
                severity=Severity.HIGH, confidence=Confidence.DEFINITE,
                source_mode=SourceMode.OFFLINE_EVTX, rule_metadata=rm,
                conditions={},
            )

    def test_validation_empty_title(self):
        rm = RuleMetadata(
            name="Name", description="desc", author="Author",
            severity=Severity.HIGH, confidence=Confidence.DEFINITE,
        )
        with pytest.raises(ValueError, match="Rule title must not be empty"):
            DetectionRule(
                id="rule-001", title="", description="Test", rule_class="test",
                severity=Severity.HIGH, confidence=Confidence.DEFINITE,
                source_mode=SourceMode.OFFLINE_EVTX, rule_metadata=rm,
                conditions={},
            )

    def test_validation_empty_description(self):
        rm = RuleMetadata(
            name="Name", description="desc", author="Author",
            severity=Severity.HIGH, confidence=Confidence.DEFINITE,
        )
        with pytest.raises(ValueError, match="Rule description must not be empty"):
            DetectionRule(
                id="rule-001", title="Test", description="", rule_class="test",
                severity=Severity.HIGH, confidence=Confidence.DEFINITE,
                source_mode=SourceMode.OFFLINE_EVTX, rule_metadata=rm,
                conditions={},
            )

    def test_validation_empty_rule_class(self):
        rm = RuleMetadata(
            name="Name", description="desc", author="Author",
            severity=Severity.HIGH, confidence=Confidence.DEFINITE,
        )
        with pytest.raises(ValueError, match="Rule class must not be empty"):
            DetectionRule(
                id="rule-001", title="Test", description="Test", rule_class="",
                severity=Severity.HIGH, confidence=Confidence.DEFINITE,
                source_mode=SourceMode.OFFLINE_EVTX, rule_metadata=rm,
                conditions={},
            )

    def test_to_dict(self):
        rm = RuleMetadata(
            name="Process Creation Rule",
            description="Detects suspicious process creation",
            author="Test Organization",
            severity=Severity.HIGH,
            confidence=Confidence.DEFINITE,
        )
        rule = DetectionRule(
            id="rule-001",
            title="Suspicious Process Creation",
            description="Detects creation of suspicious processes",
            rule_class="lateral_movement",
            severity=Severity.HIGH,
            confidence=Confidence.DEFINITE,
            source_mode=SourceMode.OFFLINE_EVTX,
            rule_metadata=rm,
            conditions={"event_id": {"operator": "==", "value": 4688}},
            mitre=MITREMapping(tactic="Execution", technique_id="T1059"),
            references=["https://example.com"],
            threshold=ThresholdConfig(count=5, time_window_minutes=10, group_by=["computer"]),
            created_at=datetime(2024, 1, 15, tzinfo=timezone.utc),
            updated_at=datetime(2024, 3, 20, tzinfo=timezone.utc),
        )
        d = rule.to_dict()
        assert d["id"] == "rule-001"
        assert d["title"] == "Suspicious Process Creation"
        assert d["description"] == "Detects creation of suspicious processes"
        assert d["rule_class"] == "lateral_movement"
        assert d["severity"] == "high"
        assert d["confidence"] == "definite"
        assert d["source_mode"] == "offline_evtx"
        assert d["is_active"] is True
        assert "mitre" in d
        assert d["mitre"]["technique_id"] == "T1059"
        assert "references" in d
        assert d["references"] == ["https://example.com"]
        assert "threshold" in d
        assert d["threshold"]["count"] == 5
        assert d["threshold"]["time_window_minutes"] == 10
        assert d["threshold"]["group_by"] == ["computer"]
        assert d["created_at"] == "2024-01-15T00:00:00+00:00"
        assert d["updated_at"] == "2024-03-20T00:00:00+00:00"


# ---------------------------------------------------------------------------
# ThresholdConfig
# ---------------------------------------------------------------------------

class TestThresholdConfig:
    def test_construction_with_valid_values(self):
        tc = ThresholdConfig(count=5, time_window_minutes=10, group_by=["computer", "user_sid"])
        assert tc.count == 5
        assert tc.time_window_minutes == 10
        assert tc.group_by == ["computer", "user_sid"]

    def test_validation_count_must_be_ge_1(self):
        with pytest.raises(ValueError, match="threshold count must be >= 1"):
            ThresholdConfig(count=0, time_window_minutes=10, group_by=["computer"])

        with pytest.raises(ValueError, match="threshold count must be >= 1"):
            ThresholdConfig(count=-1, time_window_minutes=10, group_by=["computer"])

    def test_validation_time_window_must_be_ge_1(self):
        with pytest.raises(ValueError, match="threshold time_window_minutes must be >= 1"):
            ThresholdConfig(count=5, time_window_minutes=0, group_by=["computer"])

        with pytest.raises(ValueError, match="threshold time_window_minutes must be >= 1"):
            ThresholdConfig(count=5, time_window_minutes=-5, group_by=["computer"])

    def test_validation_group_by_must_not_be_empty(self):
        with pytest.raises(ValueError, match="threshold group_by must not be empty"):
            ThresholdConfig(count=5, time_window_minutes=10, group_by=[])

    def test_to_dict(self):
        tc = ThresholdConfig(count=5, time_window_minutes=10, group_by=["computer"])
        d = tc.to_dict()
        assert d == {"count": 5, "time_window_minutes": 10, "group_by": ["computer"]}


# ---------------------------------------------------------------------------
# DetectionFinding
# ---------------------------------------------------------------------------

class TestDetectionFinding:
    def test_construction_with_required_fields(self):
        rm = RuleMetadata(
            name="Process Creation Rule",
            description="Detects suspicious process creation",
            author="Test Organization",
            severity=Severity.HIGH,
            confidence=Confidence.DEFINITE,
        )
        rule = DetectionRule(
            id="rule-001", title="Test Rule", description="Test description",
            rule_class="lateral_movement",
            severity=Severity.HIGH, confidence=Confidence.DEFINITE,
            source_mode=SourceMode.OFFLINE_EVTX, rule_metadata=rm,
            conditions={},
        )
        er = EventReference(event_id="4688", record_id="123", source_file="Security.evtx")
        finding = DetectionFinding(
            id="finding-001",
            rule_id="rule-001",
            title="Suspicious Process Creation",
            description="A suspicious process was created",
            severity=Severity.HIGH,
            confidence=Confidence.DEFINITE,
            source_mode=SourceMode.OFFLINE_EVTX,
            evidence=er,
            status=DetectionStatus.ACTIVE,
        )
        assert finding.id == "finding-001"
        assert finding.rule_id == "rule-001"
        assert finding.title == "Suspicious Process Creation"
        assert finding.severity == Severity.HIGH
        assert finding.confidence == Confidence.DEFINITE
        assert finding.source_mode == SourceMode.OFFLINE_EVTX
        assert finding.status == DetectionStatus.ACTIVE
        assert finding.evidence is er
        assert finding.validation_errors == []
        assert finding.warnings == []

    def test_validation_empty_id(self):
        with pytest.raises(ValueError, match="Finding ID must not be empty"):
            DetectionFinding(
                id="", rule_id="rule-001", title="Test", description="Test",
                severity=Severity.HIGH, confidence=Confidence.DEFINITE,
                source_mode=SourceMode.OFFLINE_EVTX,
            )

    def test_validation_empty_rule_id(self):
        with pytest.raises(ValueError, match="Rule ID must not be empty"):
            DetectionFinding(
                id="finding-001", rule_id="", title="Test", description="Test",
                severity=Severity.HIGH, confidence=Confidence.DEFINITE,
                source_mode=SourceMode.OFFLINE_EVTX,
            )

    def test_validation_empty_title(self):
        with pytest.raises(ValueError, match="Finding title must not be empty"):
            DetectionFinding(
                id="finding-001", rule_id="rule-001", title="", description="Test",
                severity=Severity.HIGH, confidence=Confidence.DEFINITE,
                source_mode=SourceMode.OFFLINE_EVTX,
            )

    def test_validation_empty_description(self):
        with pytest.raises(ValueError, match="Finding description must not be empty"):
            DetectionFinding(
                id="finding-001", rule_id="rule-001", title="Test", description="",
                severity=Severity.HIGH, confidence=Confidence.DEFINITE,
                source_mode=SourceMode.OFFLINE_EVTX,
            )

    def test_to_dict_full(self):
        rm = RuleMetadata(
            name="Process Creation Rule",
            description="Detects suspicious process creation",
            author="Test Organization",
            severity=Severity.HIGH,
            confidence=Confidence.DEFINITE,
        )
        rule = DetectionRule(
            id="rule-001", title="Test Rule", description="Test description",
            rule_class="lateral_movement",
            severity=Severity.HIGH, confidence=Confidence.DEFINITE,
            source_mode=SourceMode.OFFLINE_EVTX, rule_metadata=rm,
            conditions={},
        )
        er = EventReference(event_id="4688", record_id="123", source_file="Security.evtx")
        dt = datetime.now(timezone.utc)
        finding = DetectionFinding(
            id="finding-001",
            rule_id="rule-001",
            title="Suspicious Process Creation",
            description="A suspicious process was created",
            severity=Severity.HIGH,
            confidence=Confidence.DEFINITE,
            source_mode=SourceMode.OFFLINE_EVTX,
            source_computer="host-01",
            evidence=er,
            mitre=MITREMapping(tactic="Execution", technique_id="T1059"),
            detected_at=dt,
            first_seen=dt - timedelta(hours=1),
            last_seen=dt + timedelta(hours=1),
            status=DetectionStatus.ACTIVE,
            validation_errors=["some error"],
            warnings=["some warning"],
        )
        d = finding.to_dict()
        assert d["id"] == "finding-001"
        assert d["rule_id"] == "rule-001"
        assert d["title"] == "Suspicious Process Creation"
        assert d["severity"] == "high"
        assert d["confidence"] == "definite"
        assert d["source_mode"] == "offline_evtx"
        assert d["source_computer"] == "host-01"
        assert d["evidence"] is not None
        assert d["mitre"] is not None
        assert d["mitre"]["technique_id"] == "T1059"
        assert d["detected_at"] == dt.isoformat()
        assert d["first_seen"] == (dt - timedelta(hours=1)).isoformat()
        assert d["last_seen"] == (dt + timedelta(hours=1)).isoformat()
        assert d["status"] == "active"
        assert d["validation_errors"] == ["some error"]
        assert d["warnings"] == ["some warning"]

    def test_to_dict_minimal(self):
        rm = RuleMetadata(
            name="Name", description="desc", author="Author",
            severity=Severity.HIGH, confidence=Confidence.DEFINITE,
        )
        rule = DetectionRule(
            id="rule-001", title="Test", description="Test", rule_class="test",
            severity=Severity.HIGH, confidence=Confidence.DEFINITE,
            source_mode=SourceMode.OFFLINE_EVTX, rule_metadata=rm,
            conditions={},
        )
        finding = DetectionFinding(
            id="finding-001",
            rule_id="rule-001",
            title="Test Finding",
            description="A test finding",
            severity=Severity.HIGH,
            confidence=Confidence.DEFINITE,
            source_mode=SourceMode.OFFLINE_EVTX,
            status=DetectionStatus.ACTIVE,
        )
        d = finding.to_dict()
        assert d["id"] == "finding-001"
        assert d["rule_id"] == "rule-001"
        assert d["title"] == "Test Finding"
        assert d["severity"] == "high"
        assert d["confidence"] == "definite"
        assert d["source_mode"] == "offline_evtx"
        assert d["evidence"] is None
        assert d["mitre"] is None
        assert d["detected_at"] is None
        assert d["first_seen"] is None
        assert d["last_seen"] is None


# ---------------------------------------------------------------------------
# DetectionExecutionResult
# ---------------------------------------------------------------------------

class TestDetectionExecutionResult:
    def test_construction_with_required_fields(self):
        result = DetectionExecutionResult(
            rule_id="rule-001",
            rule_title="Test Rule",
            events_evaluated=100,
            events_processed=98,
        )
        assert result.rule_id == "rule-001"
        assert result.rule_title == "Test Rule"
        assert result.events_evaluated == 100
        assert result.events_processed == 98
        assert result.execution_time_seconds == 0.0
        assert result.findings == []
        assert result.errors == []
        assert result.warnings == []
        assert result.finished_at is not None
        assert result.finished_at.tzinfo is timezone.utc

    def test_validation_negative_events_evaluated(self):
        with pytest.raises(ValueError, match="events_evaluated must be >= 0"):
            DetectionExecutionResult(
                rule_id="rule-001", rule_title="Test Rule", events_evaluated=-1,
                events_processed=0,
            )

    def test_validation_negative_events_processed(self):
        with pytest.raises(ValueError, match="events_processed must be >= 0"):
            DetectionExecutionResult(
                rule_id="rule-001", rule_title="Test Rule", events_evaluated=0,
                events_processed=-1,
            )

    def test_validation_empty_rule_id(self):
        with pytest.raises(ValueError, match="Rule ID must not be empty"):
            DetectionExecutionResult(
                rule_id="", rule_title="Test Rule", events_evaluated=0,
                events_processed=0,
            )

    def test_to_dict(self):
        dt = datetime.now(timezone.utc)
        rm = RuleMetadata(
            name="Name", description="desc", author="Author",
            severity=Severity.HIGH, confidence=Confidence.DEFINITE,
        )
        rule = DetectionRule(
            id="rule-001", title="Test Rule", description="Test description",
            rule_class="lateral_movement",
            severity=Severity.HIGH, confidence=Confidence.DEFINITE,
            source_mode=SourceMode.OFFLINE_EVTX, rule_metadata=rm,
            conditions={},
        )
        er = EventReference(event_id="4688", source_file="Security.evtx")
        finding = DetectionFinding(
            id="finding-001", rule_id="rule-001", title="Test Finding",
            description="A test finding",
            severity=Severity.HIGH, confidence=Confidence.DEFINITE,
            source_mode=SourceMode.OFFLINE_EVTX,
            evidence=er,
            detected_at=dt,
            status=DetectionStatus.ACTIVE,
        )
        result = DetectionExecutionResult(
            rule_id="rule-001",
            rule_title="Test Rule",
            events_evaluated=50,
            events_processed=48,
            findings=[finding],
            errors=["error1"],
            warnings=["warn1"],
            finished_at=dt,
        )
        d = result.to_dict()
        assert d["rule_id"] == "rule-001"
        assert d["rule_title"] == "Test Rule"
        assert d["events_evaluated"] == 50
        assert d["events_processed"] == 48
        assert d["execution_time_seconds"] == 0.0
        assert len(d["findings"]) == 1
        assert d["findings"][0]["id"] == "finding-001"
        assert d["errors"] == ["error1"]
        assert d["warnings"] == ["warn1"]
        assert d["finished_at"] == dt.isoformat()


# ---------------------------------------------------------------------------
# Deterministic serialization cross-model
# ---------------------------------------------------------------------------

class TestDeterministicSerialization:
    def test_rule_to_dict_deterministic(self):
        rm = RuleMetadata(
            name="Process Creation Rule",
            description="Detects suspicious process creation",
            author="Test Organization",
            severity=Severity.HIGH,
            confidence=Confidence.DEFINITE,
        )
        rule = DetectionRule(
            id="rule-001",
            title="Suspicious Process Creation",
            description="Detects creation of suspicious processes",
            rule_class="lateral_movement",
            severity=Severity.HIGH,
            confidence=Confidence.DEFINITE,
            source_mode=SourceMode.OFFLINE_EVTX,
            rule_metadata=rm,
            conditions={"event_id": {"operator": "==", "value": 4688}},
        )
        d1 = rule.to_dict()
        d2 = rule.to_dict()
        assert d1 == d2  # Same output on repeated calls

    def test_finding_to_dict_deterministic(self):
        rm = RuleMetadata(
            name="Name", description="desc", author="Author",
            severity=Severity.HIGH, confidence=Confidence.DEFINITE,
        )
        rule = DetectionRule(
            id="rule-001", title="Test", description="Test", rule_class="test",
            severity=Severity.HIGH, confidence=Confidence.DEFINITE,
            source_mode=SourceMode.OFFLINE_EVTX, rule_metadata=rm,
            conditions={},
        )
        er = EventReference(event_id="4688", source_file="Security.evtx")
        dt = datetime.now(timezone.utc)
        finding = DetectionFinding(
            id="finding-001",
            rule_id="rule-001",
            title="Test Finding",
            description="A test finding",
            severity=Severity.HIGH,
            confidence=Confidence.DEFINITE,
            source_mode=SourceMode.OFFLINE_EVTX,
            evidence=er,
            detected_at=dt,
            status=DetectionStatus.ACTIVE,
        )
        d1 = finding.to_dict()
        d2 = finding.to_dict()
        assert d1 == d2  # Same output on repeated calls

    def test_execution_result_to_dict_deterministic(self):
        dt = datetime.now(timezone.utc)
        result = DetectionExecutionResult(
            rule_id="rule-001", rule_title="Test Rule", events_evaluated=10,
            events_processed=8,
            finished_at=dt,
        )
        d1 = result.to_dict()
        d2 = result.to_dict()
        assert d1 == d2  # Same output on repeated calls