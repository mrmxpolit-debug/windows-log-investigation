"""Data models for the Phase 2 detection engine.

These models define the contracts for detection rules and findings,
reusing the Phase 1 normalized event structure where applicable and
extending it with detection-specific fields.

All models use Python standard-library :class:`dataclass` with
explicit validation in ``__post_init__``.  No third-party dependency
is required beyond the standard library.

Design decisions:
- Pydantic is intentionally NOT used.  The .venv for this project does not
  have Pydantic installed (it was declared but never installed).  Dataclasses
  with explicit ``__post_init__`` validation are the chosen implementation.
- All enum fields carry ``str`` mixin so that ``str(member)`` returns the
  value string rather than "ClassName.MEMBER".
- ``to_dict()`` on every model produces deterministic output suitable for
  JSONL serialization.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

_MITRE_TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
_VERSION_RE = re.compile(r"^\d+\.\d+(\.\d+)*$")


class Severity(str, Enum):
    """Detection severity levels (ordered low to high)."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class Confidence(str, Enum):
    """Detection confidence levels."""

    DEFINITE = "definite"
    LIKELY = "likely"
    POSSIBLE = "possible"
    UNLIKELY = "unlikely"


class SourceMode(str, Enum):
    """Declares which collection mode produced events for this rule."""

    OFFLINE_EVTX = "offline_evtx"
    LIVE_WINDOWS_EVENT = "live_windows_event"


class DetectionStatus(str, Enum):
    """Lifecycle state of a detection finding."""

    ACTIVE = "active"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class ConditionOperator(str, Enum):
    """Comparison operators supported by DetectionCondition."""

    EQ = "=="
    NE = "!="
    GT = ">"
    LT = "<"
    GTE = ">="
    LTE = "<="
    CONTAINS = "contains"
    STARTSWITH = "startswith"
    ENDSWITH = "endswith"


# ---------------------------------------------------------------------------
# DetectionCondition
# ---------------------------------------------------------------------------


@dataclass
class DetectionCondition:
    """A single field-level condition in a detection rule.

    Attributes:
        field: The normalized event field name to test.
        operator: One of the :class:`ConditionOperator` values.
        value: The reference value.  Must be str, int, float, or bool.
    """

    field: str
    operator: ConditionOperator
    value: Any

    def __post_init__(self) -> None:
        if not self.field or not isinstance(self.field, str):
            raise ValueError("DetectionCondition.field must be a non-empty string")
        if not isinstance(self.operator, ConditionOperator):
            # Accept raw string — coerce to enum
            try:
                self.operator = ConditionOperator(self.operator)
            except ValueError:
                raise ValueError(
                    f"Unsupported operator {self.operator!r}. "
                    f"Supported: {[o.value for o in ConditionOperator]}"
                )
        if self.value is None:
            raise ValueError("DetectionCondition.value must not be None")

    def to_dict(self) -> Dict[str, Any]:
        """Deterministic serialization."""
        return {
            "field": self.field,
            "operator": self.operator.value,
            "value": self.value,
        }


# ---------------------------------------------------------------------------
# EventReference
# ---------------------------------------------------------------------------


@dataclass
class EventReference:
    """Reference to a source event that contributed to a detection finding."""

    event_id: Optional[str] = None
    record_id: Optional[str] = None
    source_file: Optional[str] = None
    source_sha256: Optional[str] = None
    contributing_fields: Optional[List[str]] = None

    def __post_init__(self) -> None:
        if self.contributing_fields is None:
            self.contributing_fields = []

    def to_dict(self) -> Dict[str, Any]:
        """Deterministic serialization to dictionary."""
        return {
            "event_id": self.event_id,
            "record_id": self.record_id,
            "source_file": self.source_file,
            "source_sha256": self.source_sha256,
            "contributing_fields": list(self.contributing_fields),
        }


# ---------------------------------------------------------------------------
# MITREMapping
# ---------------------------------------------------------------------------


@dataclass
class MITREMapping:
    """MITRE ATT&CK technique mapping for a detection finding.

    ``technique_id`` must match the pattern ``T####`` or ``T####.###``.
    For example ``T1078`` (Valid Accounts) or ``T1059.001`` (PowerShell).
    """

    tactic: Optional[str] = None
    technique_id: Optional[str] = None
    technique_name: Optional[str] = None
    sub_technique_id: Optional[str] = None
    source: Optional[str] = None
    mapped_at: Optional[datetime] = None

    def __post_init__(self) -> None:
        if self.mapped_at is None:
            self.mapped_at = datetime.now(timezone.utc)
        if self.technique_id is not None:
            if not _MITRE_TECHNIQUE_RE.match(self.technique_id):
                raise ValueError(
                    f"MITRE technique_id {self.technique_id!r} must match "
                    "pattern T#### or T####.### (e.g. T1078 or T1059.001)"
                )
        if self.sub_technique_id is not None and not self.sub_technique_id.startswith(
            "T"
        ):
            raise ValueError("MITRE sub_technique_id must start with 'T'")

    def to_dict(self) -> Dict[str, Any]:
        """Deterministic serialization to dictionary."""
        return {
            "tactic": self.tactic,
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "sub_technique_id": self.sub_technique_id,
            "source": self.source,
            "mapped_at": self.mapped_at.isoformat() if self.mapped_at else None,
        }


# ---------------------------------------------------------------------------
# EvidenceReference
# ---------------------------------------------------------------------------


@dataclass
class EvidenceReference:
    """Provenance reference linking a finding to source evidence.

    All fields except ``detection_timestamp`` are required and must be
    non-empty.  ``detection_timestamp`` is the wall-clock time the engine
    ran; ``detected_at`` is derived from event timestamps.
    """

    source_file: str
    source_sha256: str
    record_ids: List[str]
    event_ids: List[str]
    matched_fields: List[str]
    detected_at: datetime
    detection_timestamp: Optional[datetime] = None

    def __post_init__(self) -> None:
        if not self.source_file:
            raise ValueError("source_file must not be empty")
        if not self.source_sha256:
            raise ValueError("source_sha256 must not be empty")
        if not self.record_ids:
            raise ValueError("record_ids must not be empty")
        if not self.event_ids:
            raise ValueError("event_ids must not be empty")
        if not self.matched_fields:
            raise ValueError("matched_fields must not be empty")

    def to_dict(self) -> Dict[str, Any]:
        """Deterministic serialization to dictionary."""
        return {
            "source_file": self.source_file,
            "source_sha256": self.source_sha256,
            "record_ids": list(self.record_ids),
            "event_ids": list(self.event_ids),
            "matched_fields": list(self.matched_fields),
            "detected_at": self.detected_at.isoformat() if self.detected_at else None,
            "detection_timestamp": (
                self.detection_timestamp.isoformat()
                if self.detection_timestamp
                else None
            ),
        }


# ---------------------------------------------------------------------------
# RuleMetadata
# ---------------------------------------------------------------------------


@dataclass
class RuleMetadata:
    """Metadata describing a detection rule."""

    name: str
    description: str
    author: str
    created: Optional[datetime] = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    version: str = "1.0.0"
    severity: Severity = Severity.MEDIUM
    confidence: Confidence = Confidence.POSSIBLE
    supported_sources: List[SourceMode] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    log_source: Optional[str] = None
    event_id: Optional[List[int]] = None

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("rule name must not be empty")
        if not self.description:
            raise ValueError("rule description must not be empty")
        if not self.author:
            raise ValueError("rule author must not be empty")
        if self.version:
            if not _VERSION_RE.match(self.version):
                raise ValueError(
                    f"rule version {self.version!r} must be in format "
                    "major.minor or major.minor.patch (e.g. 1.0 or 1.0.0)"
                )

    def to_dict(self) -> Dict[str, Any]:
        """Deterministic serialization to dictionary."""
        return {
            "name": self.name,
            "description": self.description,
            "author": self.author,
            "created": self.created.isoformat() if self.created else None,
            "version": self.version,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "supported_sources": [s.value for s in self.supported_sources],
            "tags": list(self.tags),
            "references": list(self.references),
            "log_source": self.log_source,
            "event_id": list(self.event_id) if self.event_id else None,
        }


# ---------------------------------------------------------------------------
# ThresholdConfig
# ---------------------------------------------------------------------------


@dataclass
class ThresholdConfig:
    """Configuration for threshold-based detection.

    Attributes:
        count: Minimum number of matching events to trigger a finding.
            Must be >= 1.
        time_window_minutes: Sliding time window in minutes measured
            using event timestamps (not wall-clock time).  Must be >= 1.
        group_by: Normalized event fields to group events by before
            counting.  Must not be empty.
    """

    count: int
    time_window_minutes: int
    group_by: List[str]

    def __post_init__(self) -> None:
        if self.count < 1:
            raise ValueError("threshold count must be >= 1")
        if self.time_window_minutes < 1:
            raise ValueError("threshold time_window_minutes must be >= 1")
        if not self.group_by:
            raise ValueError("threshold group_by must not be empty")

    def to_dict(self) -> Dict[str, Any]:
        """Deterministic serialization to dictionary."""
        return {
            "count": self.count,
            "time_window_minutes": self.time_window_minutes,
            "group_by": list(self.group_by),
        }


# ---------------------------------------------------------------------------
# DetectionRule
# ---------------------------------------------------------------------------


@dataclass
class DetectionRule:
    """A detection rule for Windows event log analysis.

    ``conditions`` is a structured dict describing the match logic.
    Use the helper functions in :mod:`src.detections.engine` to build
    and evaluate condition dicts rather than constructing them manually.

    Supported condition structure::

        {
            "and": [
                {"field": "event_id", "operator": "==", "value": "4625"},
                {"field": "computer",  "operator": "==", "value": "DC01"},
            ],
            "or": [
                {"field": "event_id", "operator": "==", "value": "4624"},
                {"field": "event_id", "operator": "==", "value": "4625"},
            ],
        }

    A flat dict of ``{field_name: condition_spec}`` is also accepted for
    simple single-condition rules (all fields are ANDed implicitly).
    """

    id: str
    title: str
    description: str
    rule_class: str
    severity: Severity
    confidence: Confidence
    source_mode: SourceMode
    rule_metadata: RuleMetadata
    conditions: Dict[str, Any]
    mitre: Optional[MITREMapping] = None
    references: List[str] = field(default_factory=list)
    threshold: Optional[ThresholdConfig] = None
    created_at: Optional[datetime] = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    updated_at: Optional[datetime] = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    is_active: bool = True

    def __post_init__(self) -> None:
        if not self.id:
            raise ValueError("Rule ID must not be empty")
        if " " in self.id:
            raise ValueError("Rule ID must not contain spaces")
        if not self.title:
            raise ValueError("Rule title must not be empty")
        if not self.description:
            raise ValueError("Rule description must not be empty")
        if not self.rule_class:
            raise ValueError("Rule class must not be empty")
        if not isinstance(self.conditions, dict):
            raise ValueError("Rule conditions must be a dict")

    def to_dict(self) -> Dict[str, Any]:
        """Deterministic serialization to dictionary."""
        base: Dict[str, Any] = {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "rule_class": self.rule_class,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "source_mode": self.source_mode.value,
            "rule_metadata": self.rule_metadata.to_dict(),
            "conditions": self.conditions,
            "is_active": self.is_active,
        }
        if self.mitre is not None:
            base["mitre"] = self.mitre.to_dict()
        if self.references:
            base["references"] = list(self.references)
        if self.threshold is not None:
            base["threshold"] = self.threshold.to_dict()
        if self.created_at is not None:
            base["created_at"] = self.created_at.isoformat()
        if self.updated_at is not None:
            base["updated_at"] = self.updated_at.isoformat()
        return base


# ---------------------------------------------------------------------------
# DetectionFinding
# ---------------------------------------------------------------------------


@dataclass
class DetectionFinding:
    """A detection finding resulting from rule evaluation.

    ``evidence`` carries the structured :class:`EvidenceReference` with
    provenance back to the source EVTX or live event log channel.
    ``event_references`` is a list of individual :class:`EventReference`
    objects, one per contributing event.
    """

    id: str
    rule_id: str
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    source_mode: SourceMode
    source_computer: Optional[str] = None
    evidence: Optional[EvidenceReference] = None
    mitre: Optional[MITREMapping] = None
    detected_at: Optional[datetime] = None
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    event_references: List[EventReference] = field(default_factory=list)
    status: DetectionStatus = field(default_factory=lambda: DetectionStatus.ACTIVE)
    validation_errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    # Transient identity keys, excluded from to_dict and exported evidence.
    entity_keys: Dict[str, str] = field(default_factory=dict, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not self.id:
            raise ValueError("Finding ID must not be empty")
        if not self.rule_id:
            raise ValueError("Rule ID must not be empty")
        if not self.title:
            raise ValueError("Finding title must not be empty")
        if not self.description:
            raise ValueError("Finding description must not be empty")
        if self.event_references is None:
            self.event_references = []

    def to_dict(self) -> Dict[str, Any]:
        """Deterministic serialization to dictionary."""
        return {
            "id": self.id,
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "source_mode": self.source_mode.value,
            "source_computer": self.source_computer,
            "evidence": self.evidence.to_dict() if self.evidence else None,
            "mitre": self.mitre.to_dict() if self.mitre else None,
            "detected_at": self.detected_at.isoformat() if self.detected_at else None,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "event_references": [er.to_dict() for er in self.event_references],
            "status": self.status.value,
            "validation_errors": list(self.validation_errors),
            "warnings": list(self.warnings),
        }

    @property
    def is_active(self) -> bool:
        return self.status == DetectionStatus.ACTIVE

    @is_active.setter
    def is_active(self, value: bool) -> None:
        if value:
            self.status = DetectionStatus.ACTIVE
        else:
            self.status = DetectionStatus.RESOLVED


# ---------------------------------------------------------------------------
# DetectionExecutionResult
# ---------------------------------------------------------------------------


@dataclass
class DetectionExecutionResult:
    """Result of running a detection rule engine over a collection of events."""

    rule_id: str
    rule_title: str
    events_evaluated: int
    findings: List[DetectionFinding] = field(default_factory=list)
    execution_time_seconds: float = 0.0
    events_processed: int = 0
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    finished_at: Optional[datetime] = None

    def __post_init__(self) -> None:
        if not self.rule_id:
            raise ValueError("Rule ID must not be empty")
        if self.events_evaluated < 0:
            raise ValueError("events_evaluated must be >= 0")
        if self.events_processed < 0:
            raise ValueError("events_processed must be >= 0")
        if self.finished_at is None:
            self.finished_at = datetime.now(timezone.utc)

    def to_dict(self) -> Dict[str, Any]:
        """Deterministic serialization to dictionary."""
        return {
            "rule_id": self.rule_id,
            "rule_title": self.rule_title,
            "events_evaluated": self.events_evaluated,
            "events_processed": self.events_processed,
            "execution_time_seconds": self.execution_time_seconds,
            "findings": [f.to_dict() for f in self.findings],
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "finished_at": (
                self.finished_at.isoformat() if self.finished_at else None
            ),
        }
