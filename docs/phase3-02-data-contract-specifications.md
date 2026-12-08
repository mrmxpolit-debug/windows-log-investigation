# Phase 3.0 Data Contract Specifications

## Overview

This document provides a field-by-field contract inventory for all data models in the Windows Log Investigation project as of Phase 2 completion. These contracts are the authoritative definitions for Phase 3 (Correlation Engine) implementation.

---

## 1. Normalized Event Contract (Phase 1)

**Source**: `schemas/normalized_event.schema.json` (JSON Schema 2020-12)
**Producer**: `src/normalization/normalizer.py` → `normalize_event()` / `normalize_raw_event()`
**Consumer**: Phase 2 detection engine, offline/live adapters, future correlation engine
**Validation**: `validate_event()` raises `SchemaValidationError` with all violation paths

### Field Inventory (20 Required Fields)

| # | Field | Type | Nullable | Description | Source/Rule |
|---|-------|------|----------|-------------|-------------|
| 1 | `event_id` | string | No | Windows Event ID from `System/EventID` | Preserved as source text |
| 2 | `record_id` | string | No | Windows Event Record ID from `System/EventRecordID` | Preserved as source text |
| 3 | `timestamp` | string | No | Original `System/TimeCreated/@SystemTime` verbatim | Never modified |
| 4 | `timestamp_utc` | string | **Yes** | ISO 8601 UTC conversion; `null` if source has no explicit TZ | Only when explicit offset/Z |
| 5 | `provider` | string | No | `System/Provider/@Name` | e.g., "Microsoft-Windows-Security-Auditing" |
| 6 | `channel` | string | No | `System/Channel` | e.g., "Security", "Microsoft-Windows-PowerShell/Operational" |
| 7 | `computer` | string | No | `System/Computer` — authoritative host, original case | Retained for provenance |
| 8 | `host` | string | No | Lowercase canonical form of `computer` | For joining/comparison |
| 9 | `user_sid` | string | **Yes** | Event-specific SID field → `System/Security/@UserID` fallback | Unresolved SIDs preserved |
| 10 | `user_name` | string | **Yes** | Event-specific account name only; **never derived from SID** | `TargetUserName` preferred for auth |
| 11 | `domain` | string | **Yes** | Event-specific account domain only | `TargetDomainName` preferred |
| 12 | `process_name` | string | **Yes** | Basename of `process_path` when available | Derived, not independent |
| 13 | `process_path` | string | **Yes** | Actual process image/path field | From `NewProcessName`, `ProcessPath`, `Image` |
| 14 | `process_id` | string | **Yes** | Process identifier as source text (hex preserved) | `NewProcessId` for 4688 |
| 15 | `parent_process_id` | string | **Yes** | Parent/creator PID as source text | `ParentProcessId` or creator `ProcessId` |
| 16 | `command_line` | string | **Yes** | Command line from actual event field | `CommandLine` (legacy `ProcessCommandLine` accepted) |
| 17 | `event_data` | object | No | All `EventData/Data` values; duplicate names → ordered arrays | Single values = string, duplicates = array |
| 18 | `user_data` | object | **Yes** | Extracted `UserData` tree or `null` | Recursive structure |
| 19 | `source_file` | string | No | Provenance: source EVTX filename | Supplied by caller |
| 20 | `source_sha256` | string | No | Provenance: 64-char hex SHA-256 of source file | Pattern: `^[0-9a-fA-F]{64}$` |

### Event Data Field Rules

- **Duplicate `EventData/Data` names**: Become ordered arrays in source document order
- **Single values**: Remain plain strings (not wrapped in arrays)
- **Missing values**: Represented as `null` — never guessed or fabricated
- **Nested structures**: `user_data` uses recursive definition allowing objects/arrays/strings

### Timestamp Handling Contract

| Source Timestamp Format | `timestamp` (preserved) | `timestamp_utc` |
|------------------------|------------------------|-----------------|
| `2024-01-15T10:30:00.1234567Z` | Same | `2024-01-15T10:30:00.1234567+00:00` |
| `2024-01-15T10:30:00+05:30` | Same | `2024-01-15T05:00:00+00:00` |
| `2024-01-15T10:30:00` (naive) | Same | `null` |
| Missing | `null` | `null` |
| Malformed non-empty | `NormalizationError` raised | N/A |

### JSON Schema Constraints (from `normalized_event.schema.json`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": [all 20 fields listed above],
  "properties": {
    "source_sha256": { "type": "string", "pattern": "^[0-9a-fA-F]{64}$" },
    "event_data": {
      "type": "object",
      "additionalProperties": { "type": ["string", "array"] }
    },
    "user_data": { "type": ["object", "null"] }
  }
}
```

---

## 2. Detection Engine Data Models (Phase 2)

**Source**: `src/detections/models.py`
**Pattern**: Python `dataclass` with validation in `__post_init__`, deterministic `to_dict()`
**Serialization**: `sort_keys=True, separators=(",", ":")` for deterministic JSON

### 2.1 Enumerations (5 Enums)

#### `Severity` (str, Enum)
| Value | Use Case |
|-------|----------|
| `critical` | Immediate threat, active compromise |
| `high` | High-confidence attack indicator |
| `medium` | Suspicious activity, investigation warranted |
| `low` | Anomalous but likely benign |
| `informational` | Contextual, no direct threat implication |

#### `Confidence` (str, Enum)
| Value | Meaning |
|-------|---------|
| `definite` | Near-certain match (e.g., known-bad hash) |
| `likely` | Strong indicator, low false positive rate |
| `possible` | Plausible but needs corroboration |
| `unlikely` | Weak signal, high false positive rate |

#### `SourceMode` (str, Enum)
| Value | Description |
|-------|-------------|
| `offline_evtx` | Processed from EVTX file via offline adapter |
| `live_windows_event` | Collected live from Windows Event Log |

#### `DetectionStatus` (str, Enum)
| Value | Meaning |
|-------|---------|
| `active` | Finding is open, under investigation |
| `resolved` | Finding investigated and closed |
| `false_positive` | Finding determined to be benign |

#### `ConditionOperator` (str, Enum)
| Value | Operator | Applicable Types |
|-------|----------|------------------|
| `eq` | `==` | string, number |
| `ne` | `!=` | string, number |
| `gt` | `>` | number (string→numeric attempted) |
| `lt` | `<` | number |
| `gte` | `>=` | number |
| `lte` | `<=` | number |
| `contains` | `contains` | string (case-insensitive) |
| `startswith` | `startswith` | string |
| `endswith` | `endswith` | string |

### 2.2 Dataclass Models (9 Models)

---

#### `EventReference`
**Purpose**: Lightweight reference to a contributing event in a finding

| Field | Type | Required | Default | Validation |
|-------|------|----------|---------|------------|
| `event_id` | `Optional[str]` | No | `None` | — |
| `record_id` | `Optional[str]` | No | `None` | — |
| `source_file` | `Optional[str]` | No | `None` | — |
| `source_sha256` | `Optional[str]` | No | `None` | — |
| `contributing_fields` | `List[str]` | No | `[]` | `None` → `[]` |

**Methods**: `to_dict()` → dict with all fields

---

#### `MITREMapping`
**Purpose**: MITRE ATT&CK technique mapping attached to rules/findings

| Field | Type | Required | Default | Validation |
|-------|------|----------|---------|------------|
| `tactic` | `Optional[str]` | No | `None` | — |
| `technique_id` | `Optional[str]` | No | `None` | **Pattern**: `^T\d{4}(\.\d{3})?$` (e.g., `T1110`, `T1059.001`) |
| `technique_name` | `Optional[str]` | No | `None` | — |
| `sub_technique_id` | `Optional[str]` | No | `None` | Same pattern as technique_id |
| `source` | `str` | No | `"project-maintainer"` | — |
| `mapped_at` | `datetime` | No | `now(UTC)` | Must be timezone-aware UTC |

**Methods**: `to_dict()` → all fields + `mapped_at` as ISO string

---

#### `EvidenceReference`
**Purpose**: Full provenance linking finding to source evidence

| Field | Type | Required | Validation |
|-------|------|----------|------------|
| `source_file` | `str` | **Yes** | Non-empty string |
| `source_sha256` | `str` | **Yes** | Non-empty, 64-char hex |
| `record_ids` | `List[str]` | **Yes** | Non-empty list |
| `event_ids` | `List[str]` | **Yes** | Non-empty list |
| `matched_fields` | `List[str]` | **Yes** | Non-empty list |
| `detected_at` | `datetime` | **Yes** | Timezone-aware (UTC) |
| `detection_timestamp` | `Optional[datetime]` | No | `None` or timezone-aware |

**Methods**: `to_dict()` → all fields, datetimes as ISO strings

---

#### `RuleMetadata`
**Purpose**: Descriptive metadata for detection rules

| Field | Type | Required | Default | Validation |
|-------|------|----------|---------|------------|
| `name` | `str` | **Yes** | — | Non-empty |
| `description` | `str` | **Yes** | — | Non-empty |
| `author` | `str` | **Yes** | — | Non-empty |
| `severity` | `Severity` | **Yes** | — | Enum member |
| `confidence` | `Confidence` | **Yes** | — | Enum member |
| `version` | `str` | No | `"1.0.0"` | SemVer: `^\d+\.\d+\.\d+$` |
| `supported_sources` | `List[SourceMode]` | No | `[]` | Enum members |
| `tags` | `List[str]` | No | `[]` | — |
| `references` | `List[str]` | No | `[]` | URLs |
| `log_source` | `Optional[str]` | No | `None` | e.g., "Microsoft-Windows-Security-Auditing" |
| `event_id` | `Optional[List[int]]` | No | `None` | Event IDs this rule covers |

**Methods**: `to_dict()` → enums as values, lists preserved

---

#### `DetectionRule`
**Purpose**: Complete detection rule definition

| Field | Type | Required | Default | Validation |
|-------|------|----------|---------|------------|
| `id` | `str` | **Yes** | — | Non-empty, **no spaces** |
| `title` | `str` | **Yes** | — | Non-empty |
| `description` | `str` | **Yes** | — | Non-empty |
| `rule_class` | `str` | **Yes** | — | Non-empty (e.g., "brute_force", "lateral_movement") |
| `severity` | `Severity` | **Yes** | — | Enum member |
| `confidence` | `Confidence` | **Yes** | — | Enum member |
| `source_mode` | `SourceMode` | **Yes** | — | Enum member |
| `rule_metadata` | `RuleMetadata` | **Yes** | — | Instance |
| `conditions` | `Dict[str, Any]` | **Yes** | — | AND/OR/leaf condition tree |
| `threshold` | `Optional[ThresholdConfig]` | No | `None` | Instance if present |
| `mitre` | `Optional[MITREMapping]` | No | `None` | Instance if present |
| `references` | `List[str]` | No | `[]` | — |
| `is_active` | `bool` | No | `True` | — |
| `created_at` | `Optional[datetime]` | No | `None` | Timezone-aware if set |
| `updated_at` | `Optional[datetime]` | No | `None` | Timezone-aware if set |

**Methods**: `to_dict()` → deterministic, all nested objects serialized

**Condition Tree Structure**:
```python
# Leaf condition
{"field": "event_id", "operator": "==", "value": "4625"}

# AND group
{"and": [leaf1, leaf2, ...]}

# OR group
{"or": [leaf1, leaf2, ...]}

# Nested arbitrarily
{"and": [{"or": [leaf1, leaf2]}, leaf3]}
```

---

#### `ThresholdConfig`
**Purpose**: Threshold/time-window configuration for rules

| Field | Type | Required | Validation |
|-------|------|----------|------------|
| `count` | `int` | **Yes** | `>= 1` |
| `time_window_minutes` | `int` | **Yes** | `>= 1` |
| `group_by` | `List[str]` | **Yes** | Non-empty list of field paths (dot notation) |

**Methods**: `to_dict()` → `{"count": n, "time_window_minutes": m, "group_by": [...]}`

**Group-by Field Paths**: Support dot notation for nested fields:
- `"computer"` — top-level field
- `"event_data.TargetUserName"` — nested in event_data
- `"user_sid"` — top-level field

---

#### `DetectionFinding`
**Purpose**: Complete detection finding with full context

| Field | Type | Required | Default | Validation |
|-------|------|----------|---------|------------|
| `id` | `str` | **Yes** | — | Non-empty, **deterministic** (SHA-256 of rule\|file\|sha256\|record) |
| `rule_id` | `str` | **Yes** | — | Non-empty |
| `title` | `str` | **Yes** | — | Non-empty |
| `description` | `str` | **Yes** | — | Non-empty |
| `severity` | `Severity` | **Yes** | — | Enum member |
| `confidence` | `Confidence` | **Yes** | — | Enum member |
| `source_mode` | `SourceMode` | **Yes** | — | Enum member |
| `source_computer` | `Optional[str]` | No | `None` | — |
| `evidence` | `Optional[EvidenceReference]` | No | `None` | Instance if present |
| `mitre` | `Optional[MITREMapping]` | No | `None` | Instance if present |
| `detected_at` | `Optional[datetime]` | No | `None` | Timezone-aware if set |
| `first_seen` | `Optional[datetime]` | No | `None` | Timezone-aware if set |
| `last_seen` | `Optional[datetime]` | No | `None` | Timezone-aware if set |
| `status` | `DetectionStatus` | No | `ACTIVE` | Enum member |
| `event_references` | `List[EventReference]` | No | `[]` | — |
| `validation_errors` | `List[str]` | No | `[]` | — |
| `warnings` | `List[str]` | No | `[]` | — |

**Methods**: `to_dict()` → deterministic, all nested serialized, datetimes as ISO strings

**Property**: `is_active` (getter/setter) ↔ `status` (ACTIVE/RESOLVED)

---

#### `DetectionExecutionResult`
**Purpose**: Per-rule execution metrics and results

| Field | Type | Required | Default | Validation |
|-------|------|----------|---------|------------|
| `rule_id` | `str` | **Yes** | — | Non-empty |
| `rule_title` | `str` | **Yes** | — | Non-empty |
| `events_evaluated` | `int` | **Yes** | — | `>= 0` |
| `events_processed` | `int` | No | `0` | `>= 0` |
| `findings` | `List[DetectionFinding]` | No | `[]` | — |
| `errors` | `List[str]` | No | `[]` | — |
| `warnings` | `List[str]` | No | `[]` | — |
| `execution_time_seconds` | `float` | No | `0.0` | — |
| `finished_at` | `datetime` | No | `now(UTC)` | Timezone-aware UTC |

**Methods**: `to_dict()` → deterministic, findings serialized, datetimes as ISO strings

---

#### `DetectionCondition`
**Purpose**: Leaf condition node (used in condition trees)

| Field | Type | Required | Validation |
|-------|------|----------|------------|
| `field` | `str` | **Yes** | Non-empty string |
| `operator` | `ConditionOperator` | **Yes** | Enum member (coerced from string) |
| `value` | `Any` | **Yes** | Not `None` |

**Methods**: `to_dict()` → `{"field": ..., "operator": "==", "value": ...}`

---

## 3. Rule Schema Contract (YAML/JSON)

**Location**: `configs/rules/*.yaml` (12 production rules)
**Loader**: `src/detections/engine.py::load_rule_from_file()` / `load_rules_from_directory()`
**Format**: YAML or JSON only — `.py` files **rejected**

### Required Top-Level Keys

| Key | Type | Required | Notes |
|-----|------|----------|-------|
| `id` | string | **Yes** | Unique, no spaces, used as primary key |
| `title` | string | **Yes** | Human-readable |
| `description` | string | **Yes** | Detailed description |
| `rule_class` | string | **Yes** | Classification (e.g., "brute_force", "privilege_escalation") |
| `severity` | string | **Yes** | One of: critical, high, medium, low, informational |
| `confidence` | string | **Yes** | One of: definite, likely, possible, unlikely |
| `source_mode` | string | **Yes** | One of: offline_evtx, live_windows_event |
| `conditions` | object | **Yes** | AND/OR/leaf tree (see above) |
| `is_active` | boolean | No | Default: `true`; `false` → rule not loaded |

### Optional Top-Level Keys

| Key | Type | Notes |
|-----|------|-------|
| `threshold` | object | `{count: int, time_window_minutes: int, group_by: [string]}` |
| `mitre` | object | `{tactic: string, technique_id: string, technique_name: string, sub_technique_id?: string}` |
| `references` | array[string] | URLs, docs |
| `rule_metadata` | object | Additional metadata (merged into RuleMetadata) |

### Technique ID Validation

```regex
^T\d{4}(\.\d{3})?$
```

Valid: `T1110`, `T1059.001`, `T1556.002`
Invalid: `1110`, `T111`, `TAAAA`, `T1110.01`

---

## 4. Export Contracts

### 4.1 JSONL Export

**Module**: `src/detections/exports.py::write_findings_jsonl()`
**Format**: One JSON object per line (deterministic serialization)
**Content**: `DetectionFinding.to_dict()` output per line

### 4.2 CSV Export

**Module**: `src/detections/exports.py::write_findings_csv()`
**Columns** (17, canonical order `CSV_COLUMNS`):

| # | Column | Source |
|---|--------|--------|
| 1 | `finding_id` | `Finding.id` |
| 2 | `rule_id` | `Finding.rule_id` |
| 3 | `rule_title` | `Finding.title` |
| 4 | `severity` | `Finding.severity.value` |
| 5 | `confidence` | `Finding.confidence.value` |
| 6 | `source_mode` | `Finding.source_mode.value` |
| 7 | `source_computer` | `Finding.source_computer` |
| 8 | `evidence_source_file` | `Finding.evidence.source_file` |
| 9 | `evidence_source_sha256` | `Finding.evidence.source_sha256` |
| 10 | `evidence_record_ids` | `Finding.evidence.record_ids` (semicolon-joined) |
| 11 | `evidence_event_ids` | `Finding.evidence.event_ids` (semicolon-joined) |
| 12 | `evidence_matched_fields` | `Finding.evidence.matched_fields` (semicolon-joined) |
| 13 | `evidence_detected_at` | `Finding.evidence.detected_at` (ISO) |
| 14 | `mitre_tactic` | `Finding.mitre.tactic` |
| 15 | `mitre_technique_id` | `Finding.mitre.technique_id` |
| 16 | `mitre_technique_name` | `Finding.mitre.technique_name` |
| 17 | `detected_at` | `Finding.detected_at` (ISO) |

**Notes**:
- Missing optional fields → empty string in CSV
- List fields joined with `;`
- Datetimes in ISO 8601 UTC
- Atomic write: temp file + `os.replace`

---

## 5. Adapter Summary Contracts

### 5.1 Offline Adapter Summary

**Returned by**: `run_offline_detection()`
**Schema**:
```python
{
    "adapter": "offline_evtx",
    "rules_loaded": int,
    "events_valid": int,
    "events_malformed": int,
    "total_findings": int,
    "findings_by_rule": {rule_id: count},
    "execution_time_seconds": float,
}
```

### 5.2 Live Adapter Summary

**Returned by**: `run_live_detection()`
**Schema**:
```python
{
    "adapter": "live_windows_event",
    "rules_loaded": int,
    "channels_processed": [string],
    "events_collected": int,
    "events_normalized": int,
    "events_failed": int,
    "total_findings": int,
    "findings_by_rule": {rule_id: count},
    "channel_collection_hashes": {channel: sha256},
    "collection_start_timestamp": ISO_string,
    "execution_time_seconds": float,
}
```

---

## 6. Contract Stability Guarantees for Phase 3

### MUST NOT Change Without Migration

| Contract | Stability Level | Migration Required If Changed |
|----------|-----------------|-------------------------------|
| Normalized event 20 fields | **FROZEN** | Full pipeline re-run, schema version bump |
| `DetectionFinding.to_dict()` keys | **FROZEN** | Export consumers, correlation engine |
| `CSV_COLUMNS` order/names | **FROZEN** | CSV consumers, reporting tools |
| `EventReference` fields | **STABLE** | Correlation chaining logic |
| `EvidenceReference` fields | **STABLE** | Cross-finding correlation |
| Rule YAML top-level keys | **STABLE** | Rule loader, new rule authoring |
| Finding ID algorithm | **FROZEN** | Deduplication, correlation keys |

### MAY Extend (Additive Only)

| Contract | Extension Mechanism |
|----------|---------------------|
| `event_data` / `user_data` | Additional keys (schema allows) |
| `RuleMetadata` fields | New optional fields |
| `DetectionFinding` optional fields | New optional fields (validation_errors, warnings, etc.) |
| `ThresholdConfig.group_by` paths | New field paths supported by engine |

---

**Document Version**: 1.0
**Date**: 2026-11-20
**Status**: CONTRACT BASELINE — Phase 2 Verified Complete