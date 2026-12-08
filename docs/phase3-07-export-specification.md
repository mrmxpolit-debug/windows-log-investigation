# Phase 3.0 Export Specification

## Overview

This document specifies the complete export contracts for findings output (JSONL and CSV) and summary JSON, as the authoritative baseline for Phase 3 (Correlation Engine) implementation.

**Module**: `src/detections/exports.py`
**Entry Points**: `write_findings_jsonl()`, `write_findings_csv()`
**Shared By**: Offline adapter, Live adapter, future correlation engine

---

## 1. JSONL Export (`write_findings_jsonl`)

### 1.1 Signature

```python
def write_findings_jsonl(
    findings: List[DetectionFinding],
    output_path: str,
) -> None:
```

### 1.2 Format Specification

| Property | Value |
|----------|-------|
| **Format** | JSON Lines (RFC 7464 compatible) |
| **Line Terminator** | `\n` (LF) |
| **Encoding** | UTF-8 |
| **Per-Line Content** | `DetectionFinding.to_dict()` |
| **Serialization** | Deterministic: `sort_keys=True, separators=(",", ":")` |
| **Empty Findings** | Writes empty file (0 bytes) |

### 1.3 Deterministic Serialization

```python
json.dumps(finding.to_dict(), sort_keys=True, separators=(",", ":"))
```

**Guarantees**:
- Identical input → identical output (byte-for-byte)
- Key order fixed (alphabetical via `sort_keys`)
- No whitespace variation (compact via `separators`)
- Suitable for diff/hash comparison

### 1.4 Atomic Write

```python
tmp_path = output_path + ".tmp"
with open(tmp_path, "w", encoding="utf-8") as f:
    for finding in findings:
        f.write(json.dumps(finding.to_dict(), sort_keys=True, separators=(",", ":")))
        f.write("\n")
os.replace(tmp_path, output_path)  # Atomic on POSIX & Windows
```

**Properties**:
- No partial file visible on crash
- `os.replace` is atomic on Windows (since 3.3) and POSIX
- Temp file cleaned up on exception (no `.tmp` left behind)

---

## 2. CSV Export (`write_findings_csv`)

### 2.1 Signature

```python
def write_findings_csv(
    findings: List[DetectionFinding],
    output_path: str,
) -> None:
```

### 2.2 Column Definition (`CSV_COLUMNS`)

```python
CSV_COLUMNS = [
    "finding_id",
    "rule_id",
    "rule_title",
    "severity",
    "confidence",
    "source_mode",
    "source_computer",
    "evidence_source_file",
    "evidence_source_sha256",
    "evidence_record_ids",
    "evidence_event_ids",
    "evidence_matched_fields",
    "evidence_detected_at",
    "mitre_tactic",
    "mitre_technique_id",
    "mitre_technique_name",
    "detected_at",
]
```

**Total**: 17 columns, fixed order

### 2.3 Row Construction

| Column | Source | Transformation |
|--------|--------|----------------|
| `finding_id` | `finding.id` | As-is |
| `rule_id` | `finding.rule_id` | As-is |
| `rule_title` | `finding.title` | As-is |
| `severity` | `finding.severity.value` | Enum → string |
| `confidence` | `finding.confidence.value` | Enum → string |
| `source_mode` | `finding.source_mode.value` | Enum → string |
| `source_computer` | `finding.source_computer` | As-is (empty string if `None`) |
| `evidence_source_file` | `finding.evidence.source_file` | As-is |
| `evidence_source_sha256` | `finding.evidence.source_sha256` | As-is |
| `evidence_record_ids` | `finding.evidence.record_ids` | `"; ".join(list)` |
| `evidence_event_ids` | `finding.evidence.event_ids` | `"; ".join(list)` |
| `evidence_matched_fields` | `finding.evidence.matched_fields` | `"; ".join(list)` |
| `evidence_detected_at` | `finding.evidence.detected_at` | ISO 8601 UTC string |
| `mitre_tactic` | `finding.mitre.tactic` | As-is (empty if no MITRE) |
| `mitre_technique_id` | `finding.mitre.technique_id` | As-is (empty if no MITRE) |
| `mitre_technique_name` | `finding.mitre.technique_name` | As-is (empty if no MITRE) |
| `detected_at` | `finding.detected_at` | ISO 8601 UTC string |

### 2.4 Null/Empty Handling

| Case | CSV Output |
|------|------------|
| Optional string field is `None` | Empty string (`""`) |
| Optional list field is empty/None | Empty string (`""`) |
| Optional datetime is `None` | Empty string (`""`) |
| Optional `MITREMapping` is `None` | Three empty columns |

### 2.5 CSV Writer Configuration

```python
with open(tmp_path, "w", encoding="utf-8", newline="") as f:
    writer = csv.writer(f, quoting=csv.QUOTE_MINIMAL)
    writer.writerow(CSV_COLUMNS)
    for finding in findings:
        writer.writerow(row_values)
```

**Notes**:
- `quoting=csv.QUOTE_MINIMAL` — quotes only when needed (commas, quotes, newlines)
- `newline=""` — prevents universal newline translation (Python handles `\n` correctly)
- Header row always written (even for empty findings)

### 2.6 Atomic Write

Same pattern as JSONL:
```python
tmp_path = output_path + ".tmp"
# ... write ...
os.replace(tmp_path, output_path)
```

---

## 3. Summary JSON Contracts

### 3.1 Offline Adapter Summary

```python
{
    "adapter": "offline_evtx",
    "source": "path/to/normalized.jsonl",
    "timestamp": "2026-11-20T10:31:15.789012+00:00",
    "rules_loaded": 12,
    "events_read": 27765,
    "events_valid": 27765,
    "events_malformed": 0,
    "total_findings": 1721,
    "total_errors": 0,
    "severity_summary": {
        "critical": 2,
        "high": 156,
        "medium": 432,
        "low": 1131,
        "informational": 0
    },
    "elapsed_seconds": 2.34,
    "rule_stats": [
        {
            "rule_id": "win-sec-0001",
            "rule_title": "Repeated Failed Logon (Brute Force)",
            "events_evaluated": 27765,
            "findings": 0,
            "errors": 0,
            "execution_time_seconds": 0.12
        },
        ...
    ]
}
```

### 3.2 Live Adapter Summary

```python
{
    "adapter": "live_windows_event",
    "channels": ["Security", "Microsoft-Windows-PowerShell/Operational"],
    "channel_event_counts": {"Security": 1500, "Microsoft-Windows-PowerShell/Operational": 200},
    "channel_collection_hashes": {
        "Security": "a1b2c3d4e5f6...",
        "Microsoft-Windows-PowerShell/Operational": "d4e5f6a1b2c3..."
    },
    "collection_start_timestamp": "2026-11-20T10:30:00.123456+00:00",
    "timestamp": "2026-11-20T10:31:15.789012+00:00",
    "rules_loaded": 12,
    "total_events_collected": 1700,
    "total_findings": 42,
    "total_errors": 0,
    "elapsed_seconds": 1.234,
    "rule_stats": [
        {
            "rule_id": "win-sec-0001",
            "rule_title": "Repeated Failed Logon (Brute Force)",
            "findings": 0,
            "errors": 0
        },
        ...
    ]
}
```

### 3.3 Common Fields

| Field | Offline | Live | Description |
|-------|---------|------|-------------|
| `adapter` | ✅ | ✅ | Identifies adapter type |
| `timestamp` | ✅ | ✅ | ISO 8601 UTC, end of run |
| `rules_loaded` | ✅ | ✅ | Count of active rules loaded |
| `total_findings` | ✅ | ✅ | Sum across all rules |
| `total_errors` | ✅ | ✅ | Sum of errors across rules |
| `elapsed_seconds` | ✅ | ✅ | `time.monotonic()` delta |
| `rule_stats` | ✅ | ✅ | Per-rule breakdown |

### 3.4 Offline-Specific Fields

| Field | Description |
|-------|-------------|
| `source` | Input JSONL file path |
| `events_read` | Non-blank lines in JSONL |
| `events_valid` | Passed contract validation |
| `events_malformed` | Failed parse or validation |
| `severity_summary` | Count by severity enum value |

### 3.5 Live-Specific Fields

| Field | Description |
|-------|-------------|
| `channels` | List of channels processed |
| `channel_event_counts` | Events per channel |
| `channel_collection_hashes` | Per-channel session SHA-256 |
| `collection_start_timestamp` | Run start time (UTC) |

---

## 4. Finding ID Algorithm (Critical for Export Stability)

### 4.1 Algorithm

```python
def _make_finding_id(rule_id: str, source_file: str, source_sha256: str, record_id: str) -> str:
    raw = f"{rule_id}|{source_file}|{source_sha256}|{record_id}"
    digest = hashlib.sha256(raw.encode()).hexdigest()[:16]
    return f"finding.{rule_id}.{digest}"
```

### 4.2 Properties

| Property | Guarantee |
|----------|-----------|
| **Deterministic** | Same 4 inputs → identical ID |
| **Collision-resistant** | 64 bits (16 hex chars) |
| **Provenance-encoded** | Rule, file, hash, record all in input |
| **No randomness** | No UUID, no timestamp, no counter |
| **Stable across runs** | Identical evidence → identical finding IDs |

### 4.3 Export Impact

- JSONL: `finding.id` field
- CSV: `finding_id` column
- Used for deduplication in correlation engine
- **FROZEN** — any change requires migration

---

## 5. EvidenceReference in Exports

### 5.1 Structure

```python
EvidenceReference(
    source_file="Security.evtx",
    source_sha256="a1b2c3d4e5f6...",
    record_ids=["12345", "12346"],
    event_ids=["4625", "4625"],
    matched_fields=["event_id", "event_data.TargetUserName"],
    detected_at=datetime(2026, 11, 20, 10, 30, 0, tzinfo=timezone.utc),
    detection_timestamp=datetime(2026, 11, 20, 10, 31, 15, tzinfo=timezone.utc),
)
```

### 5.2 JSONL Representation

```json
{
  "evidence": {
    "source_file": "Security.evtx",
    "source_sha256": "a1b2c3d4e5f6...",
    "record_ids": ["12345", "12346"],
    "event_ids": ["4625", "4625"],
    "matched_fields": ["event_id", "event_data.TargetUserName"],
    "detected_at": "2026-11-20T10:30:00+00:00",
    "detection_timestamp": "2026-11-20T10:31:15.123456+00:00"
  }
}
```

### 5.3 CSV Representation (Flattened)

| Column | Value |
|--------|-------|
| `evidence_source_file` | `Security.evtx` |
| `evidence_source_sha256` | `a1b2c3d4e5f6...` |
| `evidence_record_ids` | `12345; 12346` |
| `evidence_event_ids` | `4625; 4625` |
| `evidence_matched_fields` | `event_id; event_data.TargetUserName` |
| `evidence_detected_at` | `2026-11-20T10:30:00+00:00` |

---

## 6. MITREMapping in Exports

### 6.1 JSONL Representation

```json
{
  "mitre": {
    "tactic": "Credential Access",
    "technique_id": "T1110",
    "technique_name": "Brute Force",
    "sub_technique_id": null,
    "source": "Phase 2 rule library",
    "mapped_at": "2026-11-20T10:31:15.123456+00:00"
  }
}
```

### 6.2 CSV Representation (Flattened)

| Column | Value |
|--------|-------|
| `mitre_tactic` | `Credential Access` |
| `mitre_technique_id` | `T1110` |
| `mitre_technique_name` | `Brute Force` |

**If no MITRE mapping**: All three columns empty strings

---

## 7. Phase 3 Extension Points

### 7.1 Additional Export Formats

| Format | Integration Point |
|--------|-------------------|
| Parquet | Add `write_findings_parquet()` with same finding input |
| STIX/TAXII | Transform `DetectionFinding` to STIX 2.1 Observables/Indicators |
| SIEM-native | Elastic Bulk API, Splunk HEC, Sentinel Data Connector |

### 7.2 Enrichment Pipeline

Current: Single-pass export
**Phase 3 Option**: Multi-stage enrichment
```python
def write_findings_enriched(findings, output_path, enrichers: List[Callable]):
    for enricher in enrichers:
        findings = enricher(findings)
    write_findings_jsonl(findings, output_path)
```

### 7.3 Partitioned/Chunked Output

For large finding sets:
- `write_findings_jsonl_partitioned(findings, output_dir, partition_by="date")`
- `write_findings_csv_chunked(findings, output_dir, max_rows=100000)`

---

## 8. Tested Behavior (Verified 2026-11-20)

| Test Scenario | Result |
|---------------|--------|
| JSONL deterministic (same input → same bytes) | ✅ |
| CSV column order matches `CSV_COLUMNS` | ✅ |
| Atomic write (crash mid-write → no partial file) | ✅ |
| Empty findings list → valid empty file | ✅ |
| Null optional fields → empty CSV cells | ✅ |
| List fields joined with `; ` | ✅ |
| Datetime ISO format with timezone | ✅ |
| MITRE fields populated when present | ✅ |
| Finding ID stable across runs | ✅ |

---

## 9. Contract Stability

| Contract | Level | Change Requires |
|----------|-------|-----------------|
| `CSV_COLUMNS` order/names | **FROZEN** | Migration + version bump |
| JSONL per-line format | **FROZEN** | Migration + version bump |
| Finding ID algorithm | **FROZEN** | Migration + version bump |
| Summary JSON top-level keys | **STABLE** | Additive only |
| `EvidenceReference` fields | **STABLE** | Additive only |

---

**Document Version**: 1.0
**Date**: 2026-11-20
**Status**: EXPORT SPECIFICATION BASELINE — Phase 2 Verified Complete