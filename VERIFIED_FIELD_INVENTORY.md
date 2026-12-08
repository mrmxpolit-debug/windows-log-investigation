# Verified Field Inventory — Phase 1 & 2 Contracts

**Generated**: 2026-11-20
**Purpose**: Authoritative reference for Phase 3.1 correlation engine — ONLY use fields verified here.

---

## 1. Normalized Event (20 Fields) — FROZEN CONTRACT

**Source**: `schemas/normalized_event.schema.json`, `src/normalization/normalizer.py`
**Validation**: `validate_event()` with JSON Schema Draft 2020-12

| # | Field | Type | Required | Source | Populated in Evidence | Validation | Suitable for Correlation |
|---|-------|------|----------|--------|----------------------|------------|-------------------------|
| 1 | `event_id` | string/null | ✅ | System/EventID | Always | Required by schema | ✅ **Primary filter** — ALL 12 rules use |
| 2 | `record_id` | string/null | ✅ | System/EventRecordID | Always | Required by schema | ✅ **Finding ID**, evidence ref |
| 3 | `timestamp` | string/null | ✅ | System/TimeCreated/@SystemTime | Always | Required by schema | ⚠️ Provenance only (not UTC) |
| 4 | `timestamp_utc` | string/null | ✅ | Converted from timestamp | When TZ present | ISO 8601 format | ✅ **CRITICAL** — threshold windows, temporal ordering |
| 5 | `provider` | string/null | ✅ | System/Provider/@Name | Always | Required by schema | ✅ Rule filtering |
| 6 | `channel` | string/null | ✅ | System/Channel | Always | Required by schema | ✅ Source mode detection |
| 7 | `computer` | string/null | ✅ | System/Computer | Always | Required by schema | ✅ **Host correlation** — group_by in 2 rules |
| 8 | `host` | string/null | ✅ | computer.lower() | When computer present | Derived | ✅ Canonical host key |
| 9 | `user_sid` | string/null | ✅ | System/Security/@UserID or event_data | Often | Required by schema | ✅ **Identity correlation** |
| 10 | `user_name` | string/null | ✅ | event_data.TargetUserName/SubjectUserName | Often | Required by schema | ✅ **Account correlation** |
| 11 | `domain` | string/null | ✅ | event_data.TargetDomainName/SubjectDomainName | Often | Required by schema | ✅ Domain correlation |
| 12 | `process_name` | string/null | ✅ | basename(process_path) | When process_path present | Derived | ✅ Process correlation |
| 13 | `process_path` | string/null | ✅ | event_data.NewProcessName/ProcessName | 4688 events | Required by schema | ✅ Process correlation |
| 14 | `process_id` | string/null | ✅ | event_data.NewProcessId/ProcessId | 4688 events | Required by schema | ✅ Process tree |
| 15 | `parent_process_id` | string/null | ✅ | event_data.ProcessId | 4688 events | Required by schema | ✅ Process tree |
| 16 | `command_line` | string/null | ✅ | event_data.CommandLine/ProcessCommandLine | 4688 events | Required by schema | ✅ Command analysis |
| 17 | `event_data` | object | ✅ | All EventData/Data | Always (at least {}) | Required by schema | ✅ **PRIMARY** — all rule conditions use this |
| 18 | `user_data` | object/null | ✅ | UserData tree | When present | Optional | ⚠️ Extended, not in production rules |
| 19 | `source_file` | string | ✅ | Caller-provided | Always | minLength=1 | ✅ **Provenance**, finding ID |
| 20 | `source_sha256` | string | ✅ | SHA-256 of EVTX | Always | Pattern `^[0-9a-fA-F]{64}$` | ✅ **Provenance**, finding ID |

**Contract Guarantees**:
- All 20 fields present in every normalized event
- `source_sha256` is valid 64-char hex
- `event_data` duplicate names become arrays in source order
- `timestamp_utc` is `null` when original has no explicit TZ
- Deterministic serialization: `sort_keys=True`, compact separators

---

## 2. DetectionFinding — FROZEN CONTRACT

**Source**: `src/detections/models.py::DetectionFinding`
**Serialization**: `to_dict()` — deterministic, all nested objects

| Field | Type | Required | Source | Correlation Use |
|-------|------|----------|--------|-----------------|
| `id` | string | ✅ | Engine (`_make_finding_id`) | ✅ **Primary key**, dedup |
| `rule_id` | string | ✅ | Rule definition | ✅ Rule grouping |
| `title` | string | ✅ | Rule title | ✅ Display |
| `description` | string | ✅ | Rule description | Context |
| `severity` | Severity enum | ✅ | Rule severity | ✅ **Triage priority** |
| `confidence` | Confidence enum | ✅ | Rule confidence | ✅ Aggregation |
| `source_mode` | SourceMode enum | ✅ | Adapter | ✅ Offline/Live split |
| `source_computer` | string/null | ❌ | Event computer | ✅ Host grouping |
| `evidence` | EvidenceReference/null | ❌ | Engine (`_build_finding`) | ✅ **Cross-finding linkage** |
| `mitre` | MITREMapping/null | ❌ | Rule MITRE | ✅ **Tactic/technique chain** |
| `detected_at` | datetime/null | ❌ | Event `timestamp_utc` | ✅ **Temporal ordering** (event time) |
| `first_seen` | datetime/null | ❌ | Phase 3 | ✅ Chain start |
| `last_seen` | datetime/null | ❌ | Phase 3 | ✅ Chain end |
| `status` | DetectionStatus | Default ACTIVE | Engine | ✅ Triage |
| `event_references` | List[EventReference] | Default [] | Engine | ✅ Event-level granularity |
| `validation_errors` | List[str] | Default [] | Engine | Quality |
| `warnings` | List[str] | Default [] | Engine | Quality |

**Finding ID Algorithm** (FROZEN):
```python
def _make_finding_id(rule_id, source_file, source_sha256, record_id):
    raw = f"{rule_id}|{source_file}|{source_sha256}|{record_id}"
    digest = sha256(raw.encode()).hexdigest()[:16]
    return f"finding.{rule_id}.{digest}"
```
Properties: Deterministic, provenance-rich, no randomness, stable dedup key.

---

## 3. EvidenceReference — STABLE CONTRACT

**Source**: `src/detections/models.py::EvidenceReference`
**All fields required except `detection_timestamp`**

| Field | Type | Required | Source | Correlation Use |
|-------|------|----------|--------|-----------------|
| `source_file` | string | ✅ | Event `source_file` | ✅ **Join findings from same source** |
| `source_sha256` | string | ✅ | Event `source_sha256` | ✅ **Verify identical evidence base** |
| `record_ids` | List[str] | ✅ | Matched event `record_ids` | ✅ **Link to specific source records** |
| `event_ids` | List[str] | ✅ | Matched event `event_ids` | ✅ **Filter by event type across findings** |
| `matched_fields` | List[str] | ✅ | Condition field paths | ✅ Understand rule trigger context |
| `detected_at` | datetime | ✅ | Event `timestamp_utc` | ✅ **Temporal ordering (event time)** |
| `detection_timestamp` | datetime/null | ❌ | Wall-clock processing time | ⚠️ Processing order only |

**Validation**: All fields non-empty (except `detection_timestamp`), enforced in `__post_init__`.

---

## 4. EventReference — STABLE CONTRACT

**Source**: `src/detections/models.py::EventReference`

| Field | Type | Default | Correlation Use |
|-------|------|---------|-----------------|
| `event_id` | string/null | None | Event type filtering |
| `record_id` | string/null | None | Specific record linkage |
| `source_file` | string/null | None | Source file join |
| `source_sha256` | string/null | None | Evidence verification |
| `contributing_fields` | List[str] | [] | Trigger context |

---

## 5. MITREMapping — STABLE CONTRACT

**Source**: `src/detections/models.py::MITREMapping`
**`technique_id` validated against `^T\d{4}(\.\d{3})?$`**

| Field | Type | Required | Correlation Use |
|-------|------|----------|-----------------|
| `tactic` | string/null | ❌ | ✅ **Group findings by MITRE tactic** |
| `technique_id` | string/null | ❌ (validated if present) | ✅ **Technique progression** (e.g., T1110 → T1059 → T1078) |
| `technique_name` | string/null | ❌ | Display |
| `sub_technique_id` | string/null | ❌ | Granular technique tracking |
| `source` | string/null | ❌ | Attribution for enrichment |
| `mapped_at` | datetime | Default now UTC | Version tracking |

---

## 6. Adapter Summary Contracts

### Offline Adapter Summary (`src/detections/offline_adapter.py::_make_summary()`)
```python
{
    "adapter": "offline_evtx",
    "source": "evidence/normalized/Security.jsonl",
    "timestamp": "2026-11-20T10:31:15.789012+00:00",  # processing time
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

### Live Adapter Summary (`src/detections/live_adapter.py::run_live_detection()`)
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
- `rule_stats` → per-rule finding volume for prioritization
- `severity_summary` → triage queue seeding
- `channel_collection_hashes` → verify live collection integrity
- `collection_start_timestamp` → temporal alignment with offline

---

## 7. Rule Registry — STABLE CONTRACT

**Source**: `src/detections/engine.py::load_rules_from_directory()`, `register_rules()`

```python
registry = {
    "win-sec-0001": DetectionRule(
        id="win-sec-0001",
        title="Repeated Failed Logon (Brute Force)",
        rule_class="brute_force",
        severity=Severity.HIGH,
        confidence=Confidence.LIKELY,
        source_mode=SourceMode.OFFLINE_EVTX,
        rule_metadata=RuleMetadata(...),
        conditions={"and": [{"field": "event_id", "operator": "==", "value": "4625"}]},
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
- `registry[rule_id].is_active` → filter disabled rules

---

## 8. Production Rules Field Usage (VERIFIED FROM ACTUAL RULES)

| Field Path | Used By Rules | Purpose |
|------------|---------------|---------|
| `event_id` | **ALL 12 rules** | Primary filter |
| `event_data.TargetUserName` | win-sec-0001, win-sec-0002 | `group_by` for threshold |
| `event_data.NewProcessName` | win-sec-0003 | 8 conditions with `endswith` |
| `event_data.ScriptBlockText` | win-sec-0004 | 8 conditions with `contains` |
| `computer` | win-sec-0001, win-sec-0002 | `group_by` for threshold |

**Event IDs Covered**: 4625, 4624, 4688, 4104, 4103, 4698, 4720, 4728, 4732, 4719, 4672, 1102

---

## 9. Export Contracts — FROZEN

**Source**: `src/detections/exports.py`

### CSV_COLUMNS (17 columns, fixed order)
```python
CSV_COLUMNS = [
    "finding_id", "rule_id", "rule_title", "severity", "confidence",
    "source_mode", "source_computer", "evidence_source_file",
    "evidence_source_sha256", "evidence_record_ids", "evidence_event_ids",
    "evidence_matched_fields", "evidence_detected_at",
    "mitre_tactic", "mitre_technique_id", "mitre_technique_name",
    "detected_at"
]
```

### JSONL
Each line = `DetectionFinding.to_dict()` — deterministic serialization.

---

## 10. Fields NOT Suitable for Correlation (Do Not Use)

| Field | Reason |
|-------|--------|
| `timestamp` (non-UTC) | Not normalized, no TZ guarantee |
| `detection_timestamp` | Wall-clock, not event time |
| `user_data` | Not populated in production evidence, no rules use it |
| `validation_errors`, `warnings` | Quality metadata, not correlation signal |
| `event_references` (empty in threshold findings) | Use `evidence.record_ids` instead |
| `first_seen`, `last_seen` | Currently `None` — Phase 3 will populate |
| `source_mode` in EvidenceReference | Not present; use Finding.source_mode |

---

## 11. Verification Commands

```bash
# Verify schema
python -c "
from src.normalization.normalizer import validate_event
import json
with open('evidence/normalized/Security.jsonl') as f:
    for line in f:
        validate_event(json.loads(line))
print('All events valid')
"

# Verify finding ID determinism
python -c "
import hashlib
raw = 'win-sec-0002|Security.evtx|abc123...|12345'
expected = 'finding.win-sec-0002.' + hashlib.sha256(raw.encode()).hexdigest()[:16]
print(expected)
"

# Verify production rule field usage
grep -r "event_data\." configs/rules/
# Shows only: TargetUserName, NewProcessName, ScriptBlockText

# Verify no eval/exec in codebase
grep -r "eval\|exec\|compile" src/
# Expected: no matches
```

---

**END OF VERIFIED FIELD INVENTORY**
**Only fields documented above may be used in Phase 3.1 correlation logic.**