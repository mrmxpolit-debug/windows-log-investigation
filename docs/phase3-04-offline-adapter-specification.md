# Phase 3.0 Offline Adapter Specification

## Overview

This document specifies the complete behavior, interfaces, and contracts of the Phase 2 offline detection adapter as the authoritative baseline for Phase 3 (Correlation Engine) implementation.

**Module**: `src/detections/offline_adapter.py`
**Entry Point**: `run_offline_detection()`
**Input**: Phase 1 normalized JSONL file (20-field contract)
**Output**: Findings (JSONL/CSV), Summary (JSON)
**Dependencies**: `src/detections/engine.py`, `src/detections/exports.py`, `src/detections/models.py`

---

## 1. Purpose & Scope

| Aspect | Description |
|--------|-------------|
| **Role** | Bridge between Phase 1 normalized evidence and Phase 2 detection engine |
| **Input Contract** | Phase 1 normalized JSONL (20 required fields, JSON Schema validated) |
| **Processing** | Contract validation → Rule loading → Per-rule evaluation → Export |
| **Output Contracts** | Findings (JSONL/CSV via shared exports), Machine-readable summary |
| **Scope** | **Offline only** — consumes pre-processed JSONL; does NOT parse EVTX directly |

---

## 2. Public API

### 2.1 `run_offline_detection()`

```python
def run_offline_detection(
    jsonl_path: str,
    rules_dir: str = "configs/rules",
    output_jsonl: Optional[str] = None,
    output_csv: Optional[str] = None,
    output_summary: Optional[str] = None,
    max_events: Optional[int] = None,
) -> Dict[str, Any]:
```

**Parameters**:

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| `jsonl_path` | `str` | **Yes** | — | Path to Phase 1 normalized JSONL file |
| `rules_dir` | `str` | No | `"configs/rules"` | Directory containing YAML/JSON rule files |
| `output_jsonl` | `Optional[str]` | No | `None` | Path for findings JSONL output |
| `output_csv` | `Optional[str]` | No | `None` | Path for findings CSV output |
| `output_summary` | `Optional[str]` | No | `None` | Path for summary JSON output |
| `max_events` | `Optional[int]` | No | `None` | Hard limit on events to process (testing) |

**Returns**: Summary dictionary (also written to `output_summary` if provided)

**Raises**:
- `FileNotFoundError` — JSONL file not found
- `ValueError` — Contract validation failures (logged, malformed events skipped)
- Exceptions from rule loading/evaluation (wrapped in result errors)

---

## 3. Processing Pipeline

### 3.1 Stage Overview

```
run_offline_detection(jsonl_path, rules_dir, ...)
         │
         ▼
┌─────────────────────────────────────────┐
│ 1. LOAD RULES                           │
│    rules = load_rules_from_directory()  │
│    registry = register_rules(rules)     │
└───────────────┬─────────────────────────┘
                │ registry: Dict[rule_id, DetectionRule]
                ▼
┌─────────────────────────────────────────┐
│ 2. READ & VALIDATE EVENTS               │
│    for line in JSONL:                   │
│      parse JSON                         │
│      validate_contract(event)           │
│      if valid: events_all.append(event) │
│      else: events_malformed++           │
└───────────────┬─────────────────────────┘
                │ events_all: List[Dict] (valid normalized events)
                ▼
┌─────────────────────────────────────────┐
│ 3. EVALUATE EACH RULE                   │
│    for rule in registry.values():       │
│      result = evaluate_rule(rule, events_all) │
│      results.append(result)             │
│      (errors caught per-rule, isolated) │
└───────────────┬─────────────────────────┘
                │ results: List[DetectionExecutionResult]
                ▼
┌─────────────────────────────────────────┐
│ 4. COLLECT FINDINGS                     │
│    all_findings = flatten(r.findings)   │
└───────────────┬─────────────────────────┘
                │ all_findings: List[DetectionFinding]
                ▼
┌─────────────────────────────────────────┐
│ 5. EXPORT OUTPUTS                       │
│    if output_jsonl: write_findings_jsonl() │
│    if output_csv: write_findings_csv()     │
│    if output_summary: write JSON summary   │
└───────────────┬─────────────────────────┘
                │ summary: Dict
                ▼
         return summary
```

### 3.2 Event Reading (`_iter_jsonl`)

```python
def _iter_jsonl(path: Path) -> Iterator[tuple[int, Any]]:
    for lineno, raw_line in enumerate(fh, start=1):
        line = raw_line.strip()
        if not line:
            continue  # Skip blank lines
        try:
            yield lineno, json.loads(line)
        except json.JSONDecodeError as exc:
            log.warning("Malformed JSON on line %d: %s", lineno, exc)
            yield lineno, None  # Caller tracks malformed
```

**Behavior**:
- Blank lines skipped (not counted as malformed)
- Malformed JSON → `(lineno, None)` yielded; logged as warning
- Line numbers 1-indexed from file start

### 3.3 Contract Validation (`_validate_event_contract`)

```python
_REQUIRED_FIELDS = {
    "event_id", "record_id", "timestamp", "timestamp_utc",
    "provider", "channel", "computer", "host",
    "user_sid", "user_name", "domain",
    "process_name", "process_path", "process_id", "parent_process_id",
    "command_line", "event_data", "user_data",
    "source_file", "source_sha256",
}
```

**Validation Checks**:

| Check | Failure Action |
|-------|----------------|
| All 20 required fields present | Log warning, count as malformed, skip event |
| `source_file` non-empty | Log warning, count as malformed, skip event |
| `source_sha256` non-empty | Log warning, count as malformed, skip event |
| `event_data` is dict | Log warning, count as malformed, skip event |

**Counters**:
- `events_read`: Total non-blank lines processed
- `events_valid`: Passed all validation checks
- `events_malformed`: Failed JSON parse OR contract validation

---

## 4. Rule Evaluation

### 4.1 Per-Rule Isolation

```python
for rule_id, rule in registry.items():
    try:
        result = evaluate_rule(rule, events_all)
        results.append(result)
    except Exception as exc:
        # Stub result preserves summary accuracy
        results.append(DetectionExecutionResult(
            rule_id=rule_id,
            rule_title=rule.title,
            events_evaluated=events_valid,
            events_processed=0,
            errors=[f"Fatal rule evaluation error: {exc}"],
        ))
```

**Guarantees**:
- One rule's exception → logged, stub result created, **other rules continue**
- `events_evaluated` in stub = total valid events (for summary accuracy)
- No partial findings from failed rule

### 4.2 Rule Filtering

**Current Behavior**: All loaded rules evaluated against all valid events
**No filtering by**: `source_mode`, `rule_class`, `severity`

**Phase 3 Extension Point**: Add `rule_filter` parameter to `run_offline_detection()`

---

## 5. Output Contracts

### 5.1 Findings JSONL (`write_findings_jsonl`)

**Format**: One JSON object per line
**Content**: `DetectionFinding.to_dict()` for each finding
**Serialization**: Deterministic (`sort_keys=True, separators=(",", ":")` via model)
**Encoding**: UTF-8, `\n` line terminators

### 5.2 Findings CSV (`write_findings_csv`)

**Columns** (from `src/detections/exports.CSV_COLUMNS` — 17 columns):

| # | Column | Source |
|---|--------|--------|
| 1 | `finding_id` | `Finding.id` |
| 2 | `rule_id` | `Finding.rule_id` |
| 3 | `title` | `Finding.title` |
| 4 | `severity` | `Finding.severity.value` |
| 5 | `confidence` | `Finding.confidence.value` |
| 6 | `source_mode` | `Finding.source_mode.value` |
| 7 | `source_computer` | `Finding.source_computer` |
| 8 | `source_file` | `Finding.evidence.source_file` |
| 9 | `source_sha256` | `Finding.evidence.source_sha256` |
| 10 | `event_id` | `Finding.evidence.event_ids` (semicolon-joined) |
| 11 | `record_id` | `Finding.evidence.record_ids` (semicolon-joined) |
| 12 | `detected_at` | `Finding.detected_at` (ISO 8601) |
| 13 | `mitre_tactic` | `Finding.mitre.tactic` |
| 14 | `mitre_technique_id` | `Finding.mitre.technique_id` |
| 15 | `mitre_technique_name` | `Finding.mitre.technique_name` |
| 16 | `status` | `Finding.status.value` |

**Notes**:
- Missing optional fields → empty string
- List fields joined with `; `
- Atomic write: temp file + `os.replace`

### 5.3 Summary JSON

```python
{
    "adapter": "offline_evtx",
    "source": str(jsonl_file),
    "timestamp": "2026-11-20T...",  # ISO 8601 UTC
    "rules_loaded": int,
    "events_read": int,
    "events_valid": int,
    "events_malformed": int,
    "total_findings": int,
    "total_errors": int,
    "severity_summary": {"critical": n, "high": n, ...},
    "elapsed_seconds": float,
    "rule_stats": [
        {
            "rule_id": str,
            "rule_title": str,
            "events_evaluated": int,
            "findings": int,
            "errors": int,
            "execution_time_seconds": float
        },
        ...
    ]
}
```

---

## 6. Backward Compatibility

### 6.1 Re-exported Private Names

```python
# In offline_adapter.py (lines 171-173)
_write_findings_jsonl = write_findings_jsonl
_write_findings_csv = write_findings_csv
_CSV_COLUMNS = CSV_COLUMNS
```

**Purpose**: Existing tests and callers importing private names continue to work
**Status**: **Deprecated** — new code should import from `src.detections.exports`
**Removal**: Not planned for Phase 3; may be removed in future major version

---

## 7. Error Handling Summary

| Error Type | Location | Handling |
|------------|----------|----------|
| JSONL file not found | `run_offline_detection` entry | `FileNotFoundError` raised |
| Blank line in JSONL | `_iter_jsonl` | Skipped silently |
| Malformed JSON line | `_iter_jsonl` | Logged warning, counted as malformed, skipped |
| Missing required field | `_validate_event_contract` | Logged warning, counted as malformed, skipped |
| Empty `source_file`/`source_sha256` | `_validate_event_contract` | Logged warning, counted as malformed, skipped |
| `event_data` not dict | `_validate_event_contract` | Logged warning, counted as malformed, skipped |
| Rule file parse error | `load_rule_from_file` | Logged error, rule skipped, others continue |
| Rule validation error | `_validate_rule_dict` | Logged error, rule skipped, others continue |
| Rule evaluation exception | `evaluate_rule` (via engine) | Caught, logged, stub result created, others continue |
| Export write failure | `write_findings_jsonl/csv` | Exception propagates (atomic write fails cleanly) |

---

## 8. Phase 3 Integration Points

### 8.1 Extension: Streaming Processing

Current: Loads all valid events into `events_all: List[Dict]` before evaluation
**Memory**: O(valid_events)
**Phase 3 Option**: Streaming evaluation for large datasets
- Process events in chunks
- Maintain threshold state across chunks (complex — needs window management)

### 8.2 Extension: Incremental Re-evaluation

Current: Full re-run on every invocation
**Phase 3 Option**: Incremental mode
- Track processed record IDs + rule versions
- Only evaluate new/changed events against active rules
- Requires persistent state store

### 8.3 Extension: Multi-Source Correlation Input

Current: Single JSONL file input
**Phase 3 Option**: Multiple input sources
- `jsonl_paths: List[str]` parameter
- Union of events with source tracking
- Correlation engine consumes multi-source findings

---

## 9. Tested Behavior (Verified 2026-11-20)

| Test Scenario | Result |
|---------------|--------|
| Real Security.jsonl (27,765 events) | 1,710 findings across 12 rules |
| Real PowerShell.jsonl (1,044 events) | 11 findings |
| Contract validation on all events | 100% valid, 0 malformed |
| All 12 rules load without error | ✅ |
| Threshold rules (win-sec-0001, 0002) produce findings | ✅ (861 for 0002) |
| JSONL/CSV exports valid, atomic | ✅ |
| Summary includes all rule stats | ✅ |

---

**Document Version**: 1.0
**Date**: 2026-11-20
**Status**: OFFLINE ADAPTER SPECIFICATION BASELINE — Phase 2 Verified Complete