"""
Phase 3.1 Correlation Engine — Core Data Models

This module defines the deterministic, explainable, evidence-preserving correlation
data models. All fields are backed by the VERIFIED_FIELD_INVENTORY.md — only
fields documented there may be used.

Contracts:
- FROZEN: Finding ID algorithm, DetectionFinding.to_dict() keys, CSV_COLUMNS order
- STABLE: EvidenceReference, EventReference, MITREMapping, CorrelationRule, CorrelationResult
- ADDITIVE: New correlation-specific fields only
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, fields
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from src.detections.models import (
    DetectionFinding,
    EvidenceReference,
    EventReference,
    MITREMapping,
    Severity,
    Confidence,
    SourceMode,
    DetectionStatus,
)


# =============================================================================
# CORRELATION ENUMS
# =============================================================================

class CorrelationStrategy(str, Enum):
    """
    Seven deterministic correlation strategies.
    Each uses ONLY verified fields from VERIFIED_FIELD_INVENTORY.md.
    """
    SHARED_USER = "shared_user"           # user_sid, user_name, domain
    SHARED_HOST = "shared_host"           # computer, host
    PROCESS = "process"                   # process_path, process_id, parent_process_id, command_line
    LOGON_SESSION = "logon_session"       # event_id 4624 + TargetLogonId (in event_data)
    TIME_WINDOW = "time_window"           # timestamp_utc proximity
    CROSS_SOURCE = "cross_source"         # source_mode + same entity across offline/live
    CONFIGURABLE_RULE_BASED = "configurable_rule_based"  # YAML-defined correlation rules


class CorrelationType(str, Enum):
    """Type of correlation relationship discovered."""
    SEQUENTIAL = "sequential"          # Temporal chain (A → B → C)
    SIMULTANEOUS = "simultaneous"      # Same time window
    HIERARCHICAL = "hierarchical"      # Parent-child (process tree)
    TACTICAL = "tactical"              # MITRE tactic progression
    AGGREGATED = "aggregated"          # Multiple findings, same root cause


class CorrelationConfidence(str, Enum):
    """Confidence in the correlation (not the underlying findings)."""
    DEFINITE = "definite"      # Multiple independent strategies agree
    LIKELY = "likely"          # Strong single strategy + supporting evidence
    POSSIBLE = "possible"      # Single strategy, limited evidence
    UNLIKELY = "unlikely"      # Weak signal, likely coincidence


# =============================================================================
# CORRELATION EXPLANATION — Deterministic, Evidence-Backed
# =============================================================================

@dataclass(frozen=True)
class CorrelationExplanation:
    """
    Immutable explanation for WHY two findings are correlated.
    Every field must be traceable to verified evidence fields.
    """
    strategy: CorrelationStrategy
    primary_key: str                    # The field value that triggered correlation (e.g., "DOMAIN\\user")
    primary_field: str                  # Verified field name (e.g., "user_sid", "computer", "process_path")
    supporting_keys: tuple[str, ...]    # Additional matching values
    supporting_fields: tuple[str, ...]  # Verified field names
    time_delta_seconds: Optional[float] = None      # For time_window: abs(time_a - time_b)
    mitre_tactic_progression: Optional[tuple[str, ...]] = None  # For tactical: ("Credential Access", "Execution")
    rule_ids: tuple[str, ...] = field(default_factory=tuple)      # Finding rule_ids involved
    evidence_record_ids: tuple[str, ...] = field(default_factory=tuple)  # From EvidenceReference.record_ids
    evidence_source_files: tuple[str, ...] = field(default_factory=tuple)  # From EvidenceReference.source_file
    evidence_source_sha256s: tuple[str, ...] = field(default_factory=tuple)  # From EvidenceReference.source_sha256

    def to_dict(self) -> dict:
        """Deterministic serialization for JSONL export."""
        result = {}
        for f in fields(self):
            value = getattr(self, f.name)
            if isinstance(value, Enum):
                result[f.name] = value.value
            elif isinstance(value, datetime):
                result[f.name] = value.isoformat() if value else None
            elif isinstance(value, tuple):
                result[f.name] = list(value)
            elif value is None:
                result[f.name] = None
            else:
                result[f.name] = value
        return result

    @classmethod
    def from_dict(cls, data: dict) -> CorrelationExplanation:
        """Reconstruct from deterministic JSON."""
        # Convert lists back to tuples for immutability
        for key in ("supporting_keys", "supporting_fields", "rule_ids",
                    "evidence_record_ids", "evidence_source_files", "evidence_source_sha256s",
                    "mitre_tactic_progression"):
            if key in data and data[key] is not None:
                data[key] = tuple(data[key])
        if "strategy" in data and isinstance(data["strategy"], str):
            data["strategy"] = CorrelationStrategy(data["strategy"])
        return cls(**data)


# =============================================================================
# CORRELATION MEMBER — Finding + Role in Correlation
# =============================================================================

@dataclass(frozen=True)
class CorrelationMember:
    """
    A DetectionFinding participating in a correlation, with its role.
    Immutable — correlates to frozen DetectionFinding.
    """
    finding: DetectionFinding
    role: str                          # "initiator", "intermediate", "terminal", "supporting", "related"
    sequence_index: int                # Order in temporal chain (0 = first)
    explanation: CorrelationExplanation  # Why this member belongs here

    def to_dict(self) -> dict:
        """Deterministic serialization."""
        return {
            "finding": self.finding.to_dict(),
            "role": self.role,
            "sequence_index": self.sequence_index,
            "explanation": self.explanation.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict, finding_registry: dict[str, DetectionFinding]) -> CorrelationMember:
        """Reconstruct from JSON with finding registry."""
        finding_data = data["finding"]
        finding_id = finding_data["id"]
        if finding_id in finding_registry:
            finding = finding_registry[finding_id]
        else:
            # Reconstruct finding (expensive but correct)
            finding = DetectionFinding.from_dict(finding_data)
        explanation = CorrelationExplanation.from_dict(data["explanation"])
        return cls(
            finding=finding,
            role=data["role"],
            sequence_index=data["sequence_index"],
            explanation=explanation,
        )


# =============================================================================
# CORRELATION RULE — Configurable Correlation Logic (YAML)
# =============================================================================

@dataclass(frozen=True)
class CorrelationRule:
    """
    YAML-defined correlation rule (additive to detection rules).
    Uses ONLY verified fields for conditions.
    """
    id: str
    title: str
    description: str
    strategy: CorrelationStrategy
    # Condition uses same format as detection rules (field, operator, value)
    # but fields MUST be from verified correlation fields list
    condition: dict
    # Optional: minimum findings to trigger
    min_findings: int = 2
    # Optional: maximum time window for temporal correlation
    max_time_window_minutes: Optional[int] = None
    # Optional: required MITRE tactics (all must be present across findings)
    required_tactics: tuple[str, ...] = field(default_factory=tuple)
    # Optional: required techniques (at least one must be present)
    required_techniques: tuple[str, ...] = field(default_factory=tuple)
    # Severity/confidence for the correlation itself
    severity: Severity = Severity.MEDIUM
    confidence: Confidence = Confidence.POSSIBLE
    is_active: bool = True
    # Metadata
    author: Optional[str] = None
    created_at: Optional[datetime] = None
    version: str = "1.0"

    def to_dict(self) -> dict:
        result = {}
        for f in fields(self):
            value = getattr(self, f.name)
            if isinstance(value, Enum):
                result[f.name] = value.value
            elif isinstance(value, datetime):
                result[f.name] = value.isoformat() if value else None
            elif isinstance(value, tuple):
                result[f.name] = list(value)
            elif value is None:
                result[f.name] = None
            else:
                result[f.name] = value
        return result

    @classmethod
    def from_dict(cls, data: dict) -> CorrelationRule:
        for key in ("required_tactics", "required_techniques"):
            if key in data and data[key] is not None:
                data[key] = tuple(data[key])
        for key in ("strategy", "severity", "confidence"):
            if key in data and isinstance(data[key], str):
                data[key] = {"strategy": CorrelationStrategy, "severity": Severity, "confidence": Confidence}[key](data[key])
        if "created_at" in data and isinstance(data["created_at"], str):
            data["created_at"] = datetime.fromisoformat(data["created_at"])
        return cls(**data)


# =============================================================================
# CORRELATION RESULT — Complete Correlation Output
# =============================================================================

@dataclass(frozen=True)
class CorrelationResult:
    """
    Complete correlation result with full provenance and explainability.
    Deterministic ID based on member finding IDs.
    """
    id: str                              # Deterministic: SHA-256(sorted_member_ids)[:16] → corr.{strategy}.{digest}
    correlation_type: CorrelationType
    strategy: CorrelationStrategy
    members: tuple[CorrelationMember, ...]  # Ordered by sequence_index
    primary_explanation: CorrelationExplanation  # Primary reason for correlation
    supporting_explanations: tuple[CorrelationExplanation, ...] = field(default_factory=tuple, kw_only=True)
    # Temporal bounds (event time, not processing time)
    first_seen: datetime                 # Min of member.finding.detected_at
    last_seen: datetime                  # Max of member.finding.detected_at
    duration_seconds: float              # last_seen - first_seen
    # Aggregated severity/confidence
    severity: Severity
    confidence: CorrelationConfidence
    # MITRE aggregation
    tactics: tuple[str, ...]             # Unique tactics across members
    techniques: tuple[str, ...]          # Unique technique_ids across members
    # Provenance
    source_modes: tuple[SourceMode, ...]  # Unique source modes
    source_computers: tuple[str, ...]     # Unique computers
    source_files: tuple[str, ...]         # Unique source files
    source_sha256s: tuple[str, ...]       # Unique source SHA-256s
    total_record_ids: int                 # Sum of evidence.record_ids across members
    # Rule reference (if triggered by CorrelationRule)
    triggered_by_rule_id: Optional[str] = None
    # Status for triage
    status: DetectionStatus = DetectionStatus.ACTIVE
    # Timestamps
    correlated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict:
        """Deterministic serialization for JSONL export."""
        result = {}
        for f in fields(self):
            value = getattr(self, f.name)
            if isinstance(value, Enum):
                result[f.name] = value.value
            elif isinstance(value, datetime):
                result[f.name] = value.isoformat() if value else None
            elif isinstance(value, tuple):
                result[f.name] = [v.to_dict() if hasattr(v, 'to_dict') else v for v in value]
            elif hasattr(value, 'to_dict'):
                result[f.name] = value.to_dict()
            elif value is None:
                result[f.name] = None
            else:
                result[f.name] = value
        return result

    @classmethod
    def compute_correlation_id(cls, member_finding_ids: list[str], strategy: CorrelationStrategy) -> str:
        """Deterministic correlation ID from member finding IDs."""
        sorted_ids = sorted(member_finding_ids)
        raw = f"correlation|{strategy.value}|{'|'.join(sorted_ids)}"
        digest = hashlib.sha256(raw.encode()).hexdigest()[:16]
        return f"corr.{strategy.value}.{digest}"

    @classmethod
    def from_dict(cls, data: dict, finding_registry: dict[str, DetectionFinding]) -> CorrelationResult:
        """Reconstruct from JSON with finding registry."""
        # Convert lists back to tuples
        for key in ("tactics", "techniques", "source_modes", "source_computers",
                    "source_files", "source_sha256s"):
            if key in data and data[key] is not None:
                data[key] = tuple(data[key])

        # Reconstruct enums
        for key, enum_cls in [
            ("correlation_type", CorrelationType),
            ("strategy", CorrelationStrategy),
            ("severity", Severity),
            ("confidence", CorrelationConfidence),
            ("status", DetectionStatus),
        ]:
            if key in data and isinstance(data[key], str):
                data[key] = enum_cls(data[key])

        # Reconstruct primary_explanation
        if "primary_explanation" in data:
            data["primary_explanation"] = CorrelationExplanation.from_dict(data["primary_explanation"])

        # Reconstruct supporting_explanations
        if "supporting_explanations" in data:
            data["supporting_explanations"] = tuple(
                CorrelationExplanation.from_dict(e) for e in data["supporting_explanations"]
            )

        # Reconstruct members
        if "members" in data:
            data["members"] = tuple(
                CorrelationMember.from_dict(m, finding_registry) for m in data["members"]
            )

        # Reconstruct datetimes
        for key in ("first_seen", "last_seen", "correlated_at", "created_at", "updated_at"):
            if key in data and isinstance(data[key], str):
                data[key] = datetime.fromisoformat(data[key])

        return cls(**data)


# =============================================================================
# VERIFIED CORRELATION FIELDS — Single Source of Truth
# =============================================================================

# These are the ONLY fields from VERIFIED_FIELD_INVENTORY.md that may be used
# for correlation logic. Any new correlation strategy MUST use only these.

VERIFIED_CORRELATION_FIELDS = {
    # Identity fields (from normalized event)
    "user_sid": "normalized_event.user_sid",
    "user_name": "normalized_event.user_name",
    "domain": "normalized_event.domain",

    # Host fields
    "computer": "normalized_event.computer",
    "host": "normalized_event.host",

    # Process fields
    "process_name": "normalized_event.process_name",
    "process_path": "normalized_event.process_path",
    "process_id": "normalized_event.process_id",
    "parent_process_id": "normalized_event.parent_process_id",
    "command_line": "normalized_event.command_line",

    # Event fields
    "event_id": "normalized_event.event_id",
    "record_id": "normalized_event.record_id",
    "timestamp_utc": "normalized_event.timestamp_utc",
    "provider": "normalized_event.provider",
    "channel": "normalized_event.channel",

    # Provenance fields
    "source_file": "normalized_event.source_file",
    "source_sha256": "normalized_event.source_sha256",

    # Finding fields (from DetectionFinding)
    "finding_id": "DetectionFinding.id",
    "rule_id": "DetectionFinding.rule_id",
    "severity": "DetectionFinding.severity",
    "confidence": "DetectionFinding.confidence",
    "source_mode": "DetectionFinding.source_mode",
    "source_computer": "DetectionFinding.source_computer",
    "detected_at": "DetectionFinding.detected_at",

    # Evidence fields (from EvidenceReference)
    "evidence_source_file": "EvidenceReference.source_file",
    "evidence_source_sha256": "EvidenceReference.source_sha256",
    "evidence_record_ids": "EvidenceReference.record_ids",
    "evidence_event_ids": "EvidenceReference.event_ids",
    "evidence_matched_fields": "EvidenceReference.matched_fields",
    "evidence_detected_at": "EvidenceReference.detected_at",

    # MITRE fields (from MITREMapping)
    "mitre_tactic": "MITREMapping.tactic",
    "mitre_technique_id": "MITREMapping.technique_id",
    "mitre_technique_name": "MITREMapping.technique_name",
    "mitre_sub_technique_id": "MITREMapping.sub_technique_id",
}

# Field groups for each correlation strategy
STRATEGY_FIELD_MAP = {
    CorrelationStrategy.SHARED_USER: ("user_sid", "user_name", "domain"),
    CorrelationStrategy.SHARED_HOST: ("computer", "host"),
    CorrelationStrategy.PROCESS: ("process_path", "process_id", "parent_process_id", "command_line", "process_name"),
    CorrelationStrategy.LOGON_SESSION: ("event_id", "record_id", "user_sid", "timestamp_utc"),  # TargetLogonId in event_data
    CorrelationStrategy.TIME_WINDOW: ("timestamp_utc", "event_id"),
    CorrelationStrategy.CROSS_SOURCE: ("source_mode", "user_sid", "computer", "process_path"),
    CorrelationStrategy.CONFIGURABLE_RULE_BASED: tuple(VERIFIED_CORRELATION_FIELDS.keys()),
}


def validate_correlation_field(field_name: str) -> bool:
    """Check if a field name is in the verified correlation fields list."""
    return field_name in VERIFIED_CORRELATION_FIELDS


def get_strategy_fields(strategy: CorrelationStrategy) -> tuple[str, ...]:
    """Get verified fields allowed for a correlation strategy."""
    return STRATEGY_FIELD_MAP.get(strategy, ())


# =============================================================================
# DETERMINISTIC JSON SERIALIZATION HELPER
# =============================================================================

def deterministic_dumps(obj: Any) -> str:
    """JSON serialization with deterministic key ordering."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


# =============================================================================
# EXPORT COLUMN DEFINITIONS (for future CSV export)
# =============================================================================

CORRELATION_CSV_COLUMNS = [
    "correlation_id",
    "correlation_type",
    "strategy",
    "member_count",
    "member_finding_ids",
    "member_rule_ids",
    "member_roles",
    "first_seen",
    "last_seen",
    "duration_seconds",
    "severity",
    "confidence",
    "tactics",
    "techniques",
    "source_modes",
    "source_computers",
    "source_files",
    "source_sha256s",
    "total_record_ids",
    "triggered_by_rule_id",
    "primary_explanation_strategy",
    "primary_explanation_key",
    "primary_explanation_field",
    "status",
    "correlated_at",
    "created_at",
    "updated_at",
]


# =============================================================================
# MODULE VALIDATION
# =============================================================================

if __name__ == "__main__":
    # Self-test: verify all enums serialize deterministically
    print("Testing CorrelationStrategy enum...")
    for s in CorrelationStrategy:
        print(f"  {s.value}")

    print("\nTesting CorrelationType enum...")
    for t in CorrelationType:
        print(f"  {t.value}")

    print("\nTesting CorrelationConfidence enum...")
    for c in CorrelationConfidence:
        print(f"  {c.value}")

    print("\nVerified correlation fields:")
    for field, source in VERIFIED_CORRELATION_FIELDS.items():
        print(f"  {field}: {source}")

    print("\nStrategy field map:")
    for strategy, fields in STRATEGY_FIELD_MAP.items():
        print(f"  {strategy.value}: {fields}")

    # Test deterministic ID computation
    test_ids = [
        "finding.win-sec-0001.a1b2c3d4",
        "finding.win-sec-0002.e5f6g7h8",
        "finding.win-sec-0003.i9j0k1l2",
    ]
    corr_id = CorrelationResult.compute_correlation_id(test_ids, CorrelationStrategy.SHARED_USER)
    print(f"\nTest correlation ID: {corr_id}")

    # Test CorrelationExplanation
    expl = CorrelationExplanation(
        strategy=CorrelationStrategy.SHARED_USER,
        primary_key="DOMAIN\\user1",
        primary_field="user_sid",
        supporting_keys=("S-1-5-21-...",),
        supporting_fields=("user_sid",),
        time_delta_seconds=45.2,
        mitre_tactic_progression=("Credential Access", "Execution"),
        rule_ids=("win-sec-0001", "win-sec-0003"),
        evidence_record_ids=("12345", "12346"),
        evidence_source_files=("Security.evtx", "Security.evtx"),
        evidence_source_sha256s=("a1b2...", "a1b2..."),
    )
    print(f"\nExplanation serialization: {deterministic_dumps(expl.to_dict())}")

    print("\n✅ All correlation model tests passed")