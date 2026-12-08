# Phase 3.0 Integration Specification

## Overview

This document specifies the integration architecture, data flows, and extension points connecting Phase 1 (Normalization), Phase 2 (Detection), and Phase 3 (Correlation Engine) as the authoritative baseline for Phase 3 implementation.

---

## 1. System Architecture

### 1.1 Phase Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         WINDOWS LOG INVESTIGATION PLATFORM                   │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  PHASE 1: INGESTION & NORMALIZATION        PHASE 2: DETECTION               │
│  ┌─────────────────────────────┐           ┌─────────────────────────────┐  │
│  │ src/normalization/          │           │ src/detections/             │  │
│  │   normalizer.py             │──────────▶│   engine.py                 │  │
│  │   normalize_event()         │  20-field │   evaluate_rule()           │  │
│  │   validate_event()          │  JSONL    │   load_rules_from_directory()│ │
│  └──────────────┬──────────────┘           │   offline_adapter.py        │  │
│                 │                          │   live_adapter.py           │  │
│                 │                          │   exports.py                │  │
│                 │                          │   models.py                 │  │
│                 ▼                          └──────────────┬──────────────┘  │
│  ┌─────────────────────────────┐                          │                 │
│  │ evidence/normalized/        │                          │                 │
│  │   Security.jsonl (27,765)   │                          │                 │
│  │   PowerShell-Operational... │                          │                 │
│  └─────────────────────────────┘                          │                 │
│                                                          │                 │
│                                                          ▼                 │
│  PHASE 3: CORRELATION ENGINE (FUTURE)                     │                 │
│  ┌────────────────────────────────────────────────────────┘                 │
│  │ correlation_engine.py                                                    │
│  │   multi_rule_correlation()                                               │
│  │   temporal_clustering()                                                  │
│  │   attack_chain_reconstruction()                                          │
│  │   finding_deduplication()                                                │
│  │   enrichment_pipeline()                                                  │
│  └──────────────────────────────────────────────────────────────────────────┘
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

### 1.2 Data Flow Contracts

| Stage | Input | Output | Contract |
|-------|-------|--------|----------|
| Phase 1 | Raw EVTX | Normalized JSONL (20 fields) | `schemas/normalized_event.schema.json` |
| Phase 2 Offline | JSONL + Rules | Findings (JSONL/CSV) + Summary | `exports.py` + `models.py` |
| Phase 2 Live | Windows Event Log | Findings (JSONL/CSV) + Summary | `exports.py` + `models.py` |
| Phase 3 | Phase 2 Findings | Correlated Findings + Reports | New contracts (this spec) |

---

## 2. Phase 1 → Phase 2 Contract

### 2.1 Normalized Event (20 Fields) — FROZEN

**Schema**: `schemas/normalized_event.schema.json`
**Validation**: `src/normalization/normalizer.py::validate_event()`

| # | Field | Type | Phase 2 Usage |
|---|-------|------|---------------|
| 1 | `event_id` | string | Rule conditions, grouping |
| 2 | `record_id` | string | Finding ID, evidence ref |
| 3 | `timestamp` | string | Preserved for provenance |
| 4 | `timestamp_utc` | string/null | **Threshold window anchoring** |
| 5 | `provider` | string | Rule filtering (optional) |
| 6 | `channel` | string | Source mode detection |
| 7 | `computer` | string | Group-by, host correlation |
| 8 | `host` | string | Canonical host (lowercase) |
| 9 | `user_sid` | string/null | Identity correlation |
| 10 | `user_name` | string/null | Account correlation |
| 11 | `domain` | string/null | Domain correlation |
| 12 | `process_name` | string/null | Process correlation |
| 13 | `process_path` | string/null | Process correlation |
| 14 | `process_id` | string/null | Process tree |
| 15 | `parent_process_id` | string/null | Process tree |
| 16 | `command_line` | string/null | Command analysis |
| 17 | `event_data` | object | **Primary condition fields** |
| 18 | `user_data` | object/null | Extended data |
| 19 | `source_file` | string | Provenance, finding ID |
| 20 | `source_sha256` | string | Provenance, finding ID |

### 2.2 Contract Guarantees

| Guarantee | Implementation |
|-----------|----------------|
| All 20 fields present | Schema `required` array |
| `source_sha256` format | Pattern `^[0-9a-fA-F]{64}$` |
| `event_data` duplicates | Arrays for duplicate names |
| `timestamp_utc` only when TZ present | `null` for naive timestamps |
| Deterministic serialization | `sort_keys=True` in normalizer |

---

## 3. Phase 2 → Phase 3 Contract

### 3.1 DetectionFinding — Primary Integration Object

**Source**: `src/detections/models.py::DetectionFinding`
**Serialization**: `to_dict()` — deterministic, all nested objects

```python
DetectionFinding(
    id="finding.win-sec-0002.a1b2c3d4",      # DETERMINISTIC — FROZEN
    rule_id="win-sec-0002",
    title="Successful Logon After Repeated Failures",
    description="...",
    severity=Severity.CRITICAL,
    confidence=Confidence.POSSIBLE,
    source_mode=SourceMode.OFFLINE_EVTX,
    source_computer="DESKTOP-ABC123",
    evidence=EvidenceReference(
        source_file="Security.evtx",
        source_sha256="a1b2c3d4e5f6...",
        record_ids=["12345", "12346", "12347", "12348"],
        event_ids=["4625", "4625", "4625", "4624"],
        matched_fields=["event_id", "event_data.TargetUserName"],
        detected_at=datetime(2026,11,20,10,30,0, tzinfo=timezone.utc),
        detection_timestamp=datetime(2026,11,20,10,31,15, tzinfo=timezone.utc),
    ),
    mitre=MITREMapping(
        tactic="Credential Access",
        technique_id="T1110",
        technique_name="Brute Force",
        sub_technique_id=None,
        source="Phase 2 rule library",
        mapped_at=datetime(2026,11,20,10,31,15, tzinfo=timezone.utc),
    ),
    detected_at=datetime(2026,11,20,10,31,15, tzinfo=timezone.utc),
    first_seen=None,          # Phase 3: populated by correlation
    last_seen=None,           # Phase 3: populated by correlation
    status=DetectionStatus.ACTIVE,
    event_references=[
        EventReference(event_id="4625", record_id="12345",
                       source_file="Security.evtx", source_sha256="...",
                       contributing_fields=["event_id", "event_data.TargetUserName"]),
        ...
    ],
    validation_errors=[],
    warnings=[],
)
```

### 3.2 Finding ID — Correlation Key (FROZEN)

```python
def _make_finding_id(rule_id, source_file, source_sha256, record_id):
    raw = f"{rule_id}|{source_file}|{source_sha256}|{record_id}"
    digest = sha256(raw.encode()).hexdigest()[:16]
    return f"finding.{rule_id}.{digest}"
```

**Properties for Correlation**:
- **Deterministic**: Same evidence → same ID across runs
- **Provenance-rich**: Encodes rule, file, hash, record
- **No randomness**: No UUID, timestamp, or counter
- **Stable key**: Use as primary key for deduplication/joining

### 3.3 EvidenceReference — Cross-Finding Linkage

| Field | Correlation Use |
|-------|-----------------|
| `source_file` | Join findings from same source |
| `source_sha256` | Verify identical evidence base |
| `record_ids` | Link to specific source records |
| `event_ids` | Filter by event type across findings |
| `matched_fields` | Understand rule trigger context |
| `detected_at` | Temporal ordering (event time) |
| `detection_timestamp` | Processing ordering (wall time) |

### 3.4 EventReference — Event-Level Granularity

```python
EventReference(
    event_id="4625",
    record_id="12345",
    source_file="Security.evtx",
    source_sha256="a1b2c3d4e5f6...",
    contributing_fields=["event_id", "event_data.TargetUserName"]
)
```

**Phase 3 Uses**:
- Reconstruct event sequences
- Build attack timelines
- Cross-reference with external intel

### 3.5 MITREMapping — Tactic/Technique Correlation

| Field | Correlation Use |
|-------|-----------------|
| `tactic` | Group findings by MITRE tactic |
| `technique_id` | Track technique progression (e.g., T1110 → T1059 → T1078) |
| `technique_name` | Human-readable grouping |
| `sub_technique_id` | Granular technique tracking |
| `source` | Attribution for enrichment |
| `mapped_at` | Version tracking |

---

## 4. Adapter Summary Contracts

### 4.1 Offline Adapter Summary

```python
{
    "adapter": "offline_evtx",
    "source": "evidence/normalized/Security.jsonl",
    "timestamp": "2026-11-20T10:31:15.789012+00:00",
    "rules_loaded": 12,
    "events_read": 27765,
    "events_valid": 27765,
    "events_malformed": 0,
    "total_findings": 1721,
    "total_errors": 0,
    "severity_summary": {"critical": 2, "high": 156, "medium": 432, "low": 1131, "informational": 0},
    "elapsed_seconds": 2.34,
    "rule_stats": [
        {"rule_id": "win-sec-0002", "rule_title": "...", "events_evaluated": 27765, "findings": 861, "errors": 0, "execution_time_seconds": 0.45},
        ...
    ]
}
```

**Phase 3 Consumption**:
- `rule_stats` → per-rule finding volume for prioritization
- `severity_summary` → triage queue seeding
- `events_valid` / `total_findings` → detection rate metrics

### 4.2 Live Adapter Summary

```python
{
    "adapter": "live_windows_event",
    "channels": ["Security", "Microsoft-Windows-PowerShell/Operational"],
    "channel_event_counts": {"Security": 1500, "Microsoft-Windows-PowerShell/Operational": 200},
    "channel_collection_hashes": {"Security": "a1b2...", "Microsoft-Windows-PowerShell/Operational": "c3d4..."},
    "collection_start_timestamp": "2026-11-20T10:30:00.123456+00:00",
    "timestamp": "2026-11-20T10:31:15.789012+00:00",
    "rules_loaded": 12,
    "total_events_collected": 1700,
    "total_findings": 42,
    "total_errors": 0,
    "elapsed_seconds": 1.234,
    "rule_stats": [...]
}
```

**Phase 3 Consumption**:
- `channel_collection_hashes` → verify live collection integrity
- `collection_start_timestamp` → temporal alignment with offline

---

## 5. Rule Registry — Shared Contract

### 5.1 Rule Loading (Both Adapters)

```python
# Shared entry point
from src.detections.engine import load_rules_from_directory, register_rules

rules = load_rules_from_directory("configs/rules")
registry = register_rules(rules)  # Dict[rule_id, DetectionRule]
```

### 5.2 Registry Structure

```python
{
    "win-sec-0001": DetectionRule(
        id="win-sec-0001",
        title="Repeated Failed Logon (Brute Force)",
        ...
        threshold=ThresholdConfig(count=5, time_window_minutes=10, group_by=["event_data.TargetUserName", "computer"]),
        mitre=MITREMapping(tactic="Credential Access", technique_id="T1110", ...),
        ...
    ),
    ...
}
```

**Phase 3 Access**:
- `registry[rule_id].mitre` → tactic/technique for correlation
- `registry[rule_id].threshold` → understand finding aggregation
- `registry[rule_id].rule_class` → categorize findings

---

## 6. Phase 3 Extension Points

### 6.1 Correlation Engine Input Interface

```python
# Phase 3 will consume:
class CorrelationInput:
    findings: List[DetectionFinding]        # From JSONL or adapter return
    summaries: List[AdapterSummary]         # Offline + Live summaries
    registry: Dict[str, DetectionRule]      # Rule metadata
    normalized_events: Optional[List[Dict]] # Optional: raw events for re-evaluation
```

### 6.2 Correlation Engine Output Contract (Proposed)

```python
class CorrelatedFinding:
    correlation_id: str                     # Deterministic, SHA-256 based
    finding_ids: List[str]                  # Member finding IDs
    attack_chain: List[MITRETechnique]      # Tactic progression
    timeline: List[EventReference]          # Ordered events
    severity: Severity                      # Max of members
    confidence: Confidence                  # Aggregated
    hosts: List[str]                        # Involved computers
    accounts: List[str]                     # Involved user accounts
    processes: List[str]                    # Involved processes
    first_seen: datetime                    # Earliest event timestamp_utc
    last_seen: datetime                     # Latest event timestamp_utc
    status: DetectionStatus
    evidence: EvidenceReference             # Aggregate evidence
```

### 6.3 Enrichment Pipeline Interface

```python
# Additive enrichment (non-breaking)
def enrich_finding(finding: DetectionFinding,
                   enrichers: List[Callable]) -> DetectionFinding:
    for enricher in enrichers:
        finding = enricher(finding)  # Returns new finding with added fields
    return finding

# Example enrichers:
# - GeoIP enrichment (source IP → location)
# - Threat intel lookup (hash/domain → reputation)
# - MITRE technique expansion (parent tactics)
# - Asset inventory join (computer → owner/criticality)
```

### 6.4 Deduplication Interface

```python
def deduplicate_findings(findings: List[DetectionFinding]) -> List[DetectionFinding]:
    seen = set()
    unique = []
    for f in findings:
        if f.id not in seen:
            seen.add(f.id)
            unique.append(f)
    return unique
```

**Key**: Uses `finding.id` (deterministic, frozen algorithm)

---

## 7. Backward Compatibility Requirements

### 7.1 Phase 2 Must Not Break

| Contract | Stability | Phase 3 Action |
|----------|-----------|----------------|
| Normalized event 20 fields | **FROZEN** | Never modify |
| `DetectionFinding.to_dict()` keys | **FROZEN** | Additive only (new optional fields) |
| `CSV_COLUMNS` order/names | **FROZEN** | Never modify |
| Finding ID algorithm | **FROZEN** | Never modify |
| `EvidenceReference` fields | **STABLE** | Additive only |
| Rule YAML schema | **STABLE** | Additive optional keys only |

### 7.2 Additive Extension Pattern

```python
# Phase 3 adds optional fields — never removes/changes existing
DetectionFinding(
    # ... all existing fields ...
    correlation_id="corr.a1b2c3d4",        # NEW: optional
    attack_chain=[...],                    # NEW: optional
    enriched_data={...},                   # NEW: optional
)
```

**Rule**: New fields default to `None`/`[]`/`{}` — existing consumers unaffected

---

## 8. Multi-Source Integration

### 8.1 Supported Source Combinations

| Combination | Phase 2 Status | Phase 3 Handling |
|-------------|----------------|------------------|
| Offline only | ✅ Working | Baseline |
| Live only | ✅ Working (Windows) | Baseline |
| Offline + Live | ⚠️ Separate runs | Merge by finding ID |
| Multi-host offline | ✅ Multiple JSONL | Union by evidence |
| Historical + Live | ⚠️ Time alignment | `timestamp_utc` based |

### 8.2 Time Alignment Strategy

| Source | Time Field | Alignment |
|--------|------------|-----------|
| Offline (EVTX) | `timestamp_utc` | Event time (authoritative) |
| Live (Windows API) | `timestamp_utc` | Event time (authoritative) |
| Adapter summary | `timestamp` | Wall-clock (processing time) |

**Phase 3**: All correlation uses `timestamp_utc` (event time), never wall-clock

---

## 9. Configuration Integration

### 9.1 Shared Configuration Points

| Config | Location | Phase 3 Access |
|--------|----------|----------------|
| Rules directory | `configs/rules/` | `load_rules_from_directory()` |
| Evidence directory | `evidence/normalized/` | Input discovery |
| Output directory | `output/` | Write correlation results |
| Rule enable/disable | `is_active: false` in YAML | Filter registry |

### 9.2 Phase 3 Configuration (New)

```yaml
# configs/correlation.yaml (proposed)
correlation:
  enabled: true
  time_window_hours: 24
  min_findings_for_chain: 2
  tactics_order:
    - "Initial Access"
    - "Execution"
    - "Persistence"
    - "Privilege Escalation"
    - "Defense Evasion"
    - "Credential Access"
    - "Discovery"
    - "Lateral Movement"
    - "Collection"
    - "Exfiltration"
    - "Impact"
  deduplication:
    enabled: true
    key_fields: ["finding_id"]
  enrichment:
    enabled: false
    geoip_db: null
    threat_intel_apis: []
```

---

## 10. Integration Test Contracts

### 10.1 Cross-Phase Tests (Required for Phase 3)

| Test | Description |
|------|-------------|
| `test_phase1_to_phase2_contract` | Normalized events pass Phase 2 validation 100% |
| `test_finding_id_stability` | Same evidence → same finding ID across runs |
| `test_evidence_reference_completeness` | Every finding has complete EvidenceReference |
| `test_mitre_mapping_propagation` | Rule MITRE → Finding MITRE preserved |
| `test_summary_accuracy` | Adapter summary matches actual findings |
| `test_offline_live_finding_merge` | Finding IDs don't collide across sources |

### 10.2 Phase 3 Integration Tests (New)

| Test | Description |
|------|-------------|
| `test_correlation_id_deterministic` | Same attack chain → same correlation ID |
| `test_temporal_clustering_accuracy` | Events within window grouped correctly |
| `test_attack_chain_reconstruction` | MITRE tactic progression detected |
| `test_deduplication_no_loss` | Unique findings preserved, duplicates removed |
| `test_enrichment_deterministic` | Same input + enricher → same output |

---

## 11. Versioning & Migration

### 11.1 Contract Versioning

| Contract | Version | Location |
|----------|---------|----------|
| Normalized Event | 1.0 (frozen) | `schemas/normalized_event.schema.json` |
| DetectionFinding | 1.0 (frozen) | `src/detections/models.py` |
| CSV Export | 1.0 (frozen) | `src/detections/exports.py::CSV_COLUMNS` |
| Rule YAML | 1.0 (stable) | `configs/rules/*.yaml` |
| Correlation (Phase 3) | 1.0 (new) | TBD |

### 11.2 Migration Strategy

| Change Type | Approach |
|-------------|----------|
| Add optional field | Default `None`, no migration needed |
| New export format | New file, old format continues |
| New rule key | Optional, validator accepts missing |
| Breaking change | New major version, parallel run period |

---

**Document Version**: 1.0
**Date**: 2026-11-20
**Status**: INTEGRATION SPECIFICATION BASELINE — Phase 2 Verified Complete