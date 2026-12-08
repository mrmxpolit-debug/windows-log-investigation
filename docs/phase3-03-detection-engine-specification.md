# Phase 3.0 Detection Engine Specification

## Overview

This document specifies the complete behavior, algorithms, and contracts of the Phase 2 detection engine as the authoritative baseline for Phase 3 (Correlation Engine) implementation.

**Module**: `src/detections/engine.py`
**Entry Points**: `evaluate_rule()`, `load_rules_from_directory()`, `register_rules()`
**Dependencies**: `src/detections/models.py` (data contracts only)

---

## 1. Evaluation Model

### 1.1 Two-Pass Architecture

```
Input: DetectionRule + List[NormalizedEventDict]
         │
         ▼
┌─────────────────────────────────────┐
│ PASS 1: Condition Matching          │
│ • Iterate all events                │
│ • Recursive condition tree eval     │
│ • Collect (event, matched_fields)   │
│   for every matching event          │
└──────────────┬──────────────────────┘
               │ matched_events[]
               ▼
┌─────────────────────────────────────┐
│ PASS 2: Threshold Application       │
│ • If rule.threshold is None:        │
│     → Every matched event = finding │
│ • If rule.threshold configured:     │
│     → Group by threshold.group_by   │
│     → Sliding window on timestamp_utc│
│     → Count >= threshold.count      │
│       within time_window_minutes    │
└──────────────┬──────────────────────┘
               │ findings[]
               ▼
        DetectionExecutionResult
```

### 1.2 Determinism Guarantees

| Property | Implementation |
|----------|----------------|
| Input order independence | Events processed in list order; threshold uses timestamp_utc ordering |
| Finding ID stability | `_make_finding_id(rule_id, source_file, source_sha256, record_id)` — SHA-256 truncated to 16 hex chars |
| Rule evaluation order | `load_rules_from_directory()` returns sorted by rule ID |
| Serialization | `sort_keys=True, separators=(",", ":")` on all `to_dict()` |

---

## 2. Condition Evaluation

### 2.1 Condition Tree Grammar

```yaml
# Leaf condition
condition := {field: str, operator: ConditionOperator, value: Any}

# AND group
condition := {and: [condition, condition, ...]}

# OR group
condition := {or: [condition, condition, ...]}

# Nesting: arbitrary depth
condition := {and: [{or: [leaf, leaf]}, leaf, {and: [leaf, leaf]}]}
```

### 2.2 Evaluation Semantics

| Node Type | Logic | Short-Circuit |
|-----------|-------|---------------|
| Leaf | `_match_condition_pair(event[field], operator, value)` | N/A |
| AND | All children must return `True` | Returns `False` on first failure |
| OR | At least one child returns `True` | Returns `True` on first success |

**Return Value**: `(matched: bool, matched_fields: List[str])`
- Leaf: `[field]` if matched, `[]` if not
- AND: Concatenated matched fields from all children
- OR: Matched fields from first successful child

### 2.3 Field Resolution (`_resolve_field_value`)

**Supported Paths**:
- Top-level: `event_id`, `record_id`, `computer`, `host`, `user_sid`, `user_name`, `domain`, `process_name`, `process_path`, `process_id`, `parent_process_id`, `command_line`, `provider`, `channel`, `timestamp`, `timestamp_utc`, `source_file`, `source_sha256`
- Nested (dot notation): `event_data.TargetUserName`, `event_data.NewProcessName`, `event_data.CommandLine`, `user_data.*`

**Behavior**: Returns `None` if any path segment missing — never raises

### 2.4 Operator Semantics (9 Operators)

| Operator | Enum Value | Type Handling | Case Sensitivity |
|----------|------------|---------------|------------------|
| `==` | `eq` | String: exact; Non-string: direct equality | Case-sensitive |
| `!=` | `ne` | String: exact; Non-string: direct inequality | Case-sensitive |
| `>` | `gt` | Both coerced to float; `None` if fails → `False` | N/A |
| `<` | `lt` | Both coerced to float; `None` if fails → `False` | N/A |
| `>=` | `gte` | Both coerced to float; `None` if fails → `False` | N/A |
| `<=` | `lte` | Both coerced to float; `None` if fails → `False` | N/A |
| `contains` | `contains` | Both stringified; substring search | **Case-insensitive** |
| `startswith` | `startswith` | Both stringified; prefix check | **Case-insensitive** |
| `endswith` | `endswith` | Both stringified; suffix check | **Case-insensitive** |

**Error Handling**: Unsupported operator → `ValueError` raised immediately — **never silently falls back to equality**

---

## 3. Threshold Logic

### 3.1 Configuration Schema

```python
ThresholdConfig:
    count: int                    # >= 1
    time_window_minutes: int      # >= 1
    group_by: List[str]           # Non-empty, dot-notation field paths
```

### 3.2 Algorithm: `_check_threshold_against_events`

```
Input: candidate_event, all_matched_events[], threshold
Output: bool (threshold met when candidate included)

1. candidate_key = extract_group_key(candidate_event, threshold.group_by)
2. same_group = [ev for ev in all_matched_events
                 if extract_group_key(ev, threshold.group_by) == candidate_key
                 and parse_timestamp(ev) is not None]
3. If same_group empty: return False
4. latest_ts = max(parse_timestamp(ev) for ev in same_group)
5. window_start = latest_ts - timedelta(minutes=threshold.time_window_minutes)
6. count = sum(1 for ts, _ in same_group if window_start <= ts <= latest_ts)
7. return count >= threshold.count
```

### 3.3 Key Properties

| Property | Implementation |
|----------|----------------|
| **Event-time based** | Uses `timestamp_utc` (or `timestamp` fallback), NOT wall-clock |
| **Window anchoring** | Anchored at **latest** timestamp in group (handles out-of-order) |
| **Window direction** | Backward-looking: `[latest - window, latest]` |
| **Group isolation** | Separate counting per `group_by` key tuple |
| **Candidate inclusion** | Candidate event always included in count (called after match) |

### 3.4 Group-By Field Paths

| Path Pattern | Resolves To |
|--------------|-------------|
| `computer` | `event["computer"]` |
| `host` | `event["host"]` |
| `user_sid` | `event["user_sid"]` |
| `event_data.TargetUserName` | `event["event_data"]["TargetUserName"]` |
| `event_data.NewProcessName` | `event["event_data"]["NewProcessName"]` |
| `event_data.*` | Any `event_data` sub-key |

---

## 4. Finding Construction (`_build_finding`)

### 4.1 Finding ID Algorithm

```python
def _make_finding_id(rule_id, source_file, source_sha256, record_id):
    raw = f"{rule_id}|{source_file}|{source_sha256}|{record_id}"
    digest = sha256(raw.encode()).hexdigest()[:16]
    return f"finding.{rule_id}.{digest}"
```

**Properties**:
- **Deterministic**: Same inputs → same ID
- **Collision-resistant**: 16 hex chars = 64 bits
- **Provenance-encoded**: Rule, file, hash, record all in input
- **No randomness**: No UUIDs, no timestamps, no counters

### 4.2 Evidence Reference

Every finding carries an `EvidenceReference`:
```python
EvidenceReference(
    source_file=event["source_file"],
    source_sha256=event["source_sha256"],
    record_ids=[event["record_id"]],
    event_ids=[event["event_id"]],
    matched_fields=matched_fields or ["<no_field>"],
    detected_at=event_ts or now(UTC),
    detection_timestamp=now(UTC)
)
```

### 4.3 Event Reference

Every finding includes an `EventReference` in `event_references`:
```python
EventReference(
    event_id=event["event_id"],
    record_id=event["record_id"],
    source_file=event["source_file"],
    source_sha256=event["source_sha256"],
    contributing_fields=matched_fields
)
```

### 4.4 MITRE Mapping

If `rule.mitre` present, copied directly to finding:
```python
MITREMapping(
    tactic=rule.mitre.tactic,
    technique_id=rule.mitre.technique_id,  # Validated ^T\d{4}(\.\d{3})?$
    technique_name=rule.mitre.technique_name,
    sub_technique_id=rule.mitre.sub_technique_id,
    source=rule.mitre.source or "Phase 2 rule library",
    mapped_at=now(UTC)
)
```

---

## 5. Rule Loading & Validation

### 5.1 Loader Security Guarantees

| Guarantee | Implementation |
|-----------|----------------|
| No code execution | Only `.yaml`, `.yml`, `.json` files parsed; `.py` files **ignored** |
| No `eval()`/`exec()` | Uses `yaml.safe_load()` / `json.loads()` only |
| Path traversal protection | `Path.resolve()` before read |
| Size limits | Not implemented — relies on OS/file system |

### 5.2 Validation Pipeline (`_validate_rule_dict`)

```
Raw YAML/JSON dict
        │
        ▼
┌─────────────────────────┐
│ Required keys present?  │ (id, title, description, rule_class,
│                         │  severity, confidence, source_mode, conditions)
└───────────┬─────────────┘
            │ Missing → error
            ▼
┌─────────────────────────┐
│ Enum values valid?      │ severity∈5, confidence∈4, source_mode∈2
└───────────┬─────────────┘
            │ Invalid → error
            ▼
┌─────────────────────────┐
│ Rule ID format?         │ Non-empty string, NO spaces
└───────────┬─────────────┘
            │ Invalid → error
            ▼
┌─────────────────────────┐
│ Conditions structure?   │ Must be dict (leaf or group)
└───────────┬─────────────┘
            │ Invalid → error
            ▼
┌─────────────────────────┐
│ Threshold (if present)? │ count≥1, window≥1, group_by non-empty list
└───────────┬─────────────┘
            │ Invalid → error
            ▼
┌─────────────────────────┐
│ MITRE (if present)?     │ technique_id matches ^T\d{4}(\.\d{3})?$
└───────────┬─────────────┘
            │ Invalid → error
            ▼
      Valid Rule
```

### 5.3 Rule Registry (`register_rules`)

- Input: `List[DetectionRule]`
- Output: `Dict[rule_id, DetectionRule]`
- Duplicate IDs: **Warning logged**, first occurrence kept, later discarded
- Ordering: Deterministic (rules loaded sorted by filename, registry preserves insertion order in Python 3.7+)

---

## 6. Execution Result Contract

### 6.1 `DetectionExecutionResult` Fields

| Field | Type | Description |
|-------|------|-------------|
| `rule_id` | `str` | Rule identifier |
| `rule_title` | `str` | Human-readable title |
| `events_evaluated` | `int` | Total events passed to condition evaluator |
| `events_processed` | `int` | Alias for `events_evaluated` (backward compat) |
| `findings` | `List[DetectionFinding]` | Generated findings |
| `errors` | `List[str]` | Evaluation errors (per-event, threshold, finding build) |
| `warnings` | `List[str]` | Non-fatal warnings (currently unused) |
| `execution_time_seconds` | `float` | `time.monotonic()` delta |
| `finished_at` | `datetime` | UTC, timezone-aware |

### 6.2 Error Isolation

**Critical Property**: One rule's failure **never** corrupts other rules' results.

```python
for rule_id, rule in registry.items():
    try:
        result = evaluate_rule(rule, events_all)
        results.append(result)
    except Exception as exc:
        # Stub result with error recorded, other rules continue
        results.append(DetectionExecutionResult(
            rule_id=rule_id,
            rule_title=rule.title,
            events_evaluated=events_valid,
            events_processed=0,
            errors=[f"Fatal rule evaluation error: {exc}"],
        ))
```

---

## 7. Phase 3 Integration Points

### 7.1 Extension: Custom Operators

Current operators are **closed set** (`_VALID_OPERATORS`). To extend:
1. Add to `ConditionOperator` enum in `models.py`
2. Add case to `_match_condition_pair()`
3. Add to `_VALID_OPERATORS` set

### 7.2 Extension: Threshold Algorithms

Current algorithm is **single implementation** (`_check_threshold_against_events`). To add alternatives:
- New `threshold.algorithm` field in rule schema
- Dispatch in `evaluate_rule()` Pass 2

### 7.3 Extension: Finding Enrichment

`_build_finding()` is the single enrichment point. Phase 3 correlation can:
- Add `event_references` for chaining
- Populate `first_seen`/`last_seen` across related findings
- Attach correlation IDs via new `correlation_id` field (additive)

---

## 8. Performance Characteristics

| Metric | Current Behavior |
|--------|------------------|
| Time complexity (no threshold) | O(events × condition_depth) |
| Time complexity (with threshold) | O(matched_events²) worst case (group scan) |
| Space complexity | O(matched_events) for threshold pass |
| Typical throughput | ~10,000 events/sec per rule (pure Python) |

**Optimization Opportunities for Phase 3**:
- Index events by `group_by` fields for threshold
- Streaming threshold (sliding window with deque)
- Parallel rule evaluation (rules are independent)

---

**Document Version**: 1.0
**Date**: 2026-11-20
**Status**: ENGINE SPECIFICATION BASELINE — Phase 2 Verified Complete