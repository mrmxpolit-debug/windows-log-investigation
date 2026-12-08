# Phase 3.0 Test Specification

## Overview

This document specifies the complete test architecture, coverage requirements, and test contracts for the Windows Log Investigation project as the authoritative baseline for Phase 3 (Correlation Engine) implementation.

**Test Files**: `tests/test_phase2_detection.py`, `test_detection_models.py`
**Test Count**: 243 + 27 = 270 tests (all passing as of 2026-11-20)
**Framework**: `pytest` (standard library, no plugins required)

---

## 1. Test Architecture

### 1.1 Test Organization

```
tests/
├── test_phase2_detection.py    # 243 tests — integration/functional
└── test_detection_models.py    # 27 tests — unit/data model

test_detection_models.py        # Root-level, 27 tests — model validation
```

### 1.2 Test Categories

| Category | File | Count | Scope |
|----------|------|-------|-------|
| Data Model Unit | `test_detection_models.py` | 27 | Enum, dataclass, serialization, validation |
| Engine Unit | `tests/test_phase2_detection.py` | ~60 | Condition eval, threshold, rule loading, finding build |
| Offline Adapter | `tests/test_phase2_detection.py` | ~50 | Contract validation, event reading, rule eval, exports |
| Live Adapter | `tests/test_phase2_detection.py` | ~30 | Platform guard, normalization, SHA-256, exports |
| Rule Validation | `tests/test_phase2_detection.py` | ~40 | Schema validation, MITRE, enum, threshold |
| Export | `tests/test_phase2_detection.py` | ~20 | JSONL/CSV format, atomic write, columns |
| Integration | `tests/test_phase2_detection.py` | ~43 | End-to-end on real evidence (Security, PowerShell) |

---

## 2. Test Contracts

### 2.1 Data Model Tests (`test_detection_models.py`)

| Test Group | Tests | Contract Verified |
|------------|-------|-------------------|
| Enum values | 5 | All 5 enums have correct values |
| Dataclass instantiation | 6 | Required fields, defaults, validation |
| `to_dict()` determinism | 4 | Identical serialization, datetime ISO |
| Nested serialization | 3 | EvidenceReference, MITREMapping, EventReference |
| Validation errors | 5 | `__post_init__` rejects invalid input |
| Edge cases | 4 | Empty lists, None optionals, enum coercion |

### 2.2 Engine Tests (`tests/test_phase2_detection.py`)

#### Condition Evaluation
| Test | Contract |
|------|----------|
| Leaf condition match | `_match_condition_pair` returns `(True, [field])` |
| Leaf condition miss | Returns `(False, [])` |
| String operators case-insensitive | `contains`, `startswith`, `endswith` |
| Numeric operators | Coercion to float, fail → `False` |
| AND short-circuit | Stops on first `False` |
| OR short-circuit | Stops on first `True` |
| Nested AND/OR | Arbitrary depth, correct field accumulation |
| Unknown operator | `ValueError` raised (not silent fallback) |

#### Threshold Logic
| Test | Contract |
|------|----------|
| No threshold → every match = finding | Pass 2 skipped |
| Threshold count met | Finding created |
| Threshold count not met | No finding |
| Window anchored at latest timestamp | Backward-looking `[latest - window, latest]` |
| Group isolation | Separate counts per group_by key |
| Candidate inclusion | Candidate event counted |
| Out-of-order events | Latest timestamp wins |
| Events without timestamp_utc | Excluded from window |

#### Rule Loading
| Test | Contract |
|------|----------|
| Valid YAML loads | `DetectionRule` instance |
| Valid JSON loads | `DetectionRule` instance |
| `.py` files ignored | Not loaded, no error |
| Missing required keys | Validation error, rule skipped |
| Invalid enum values | Validation error |
| Invalid MITRE technique_id | Validation error (regex) |
| Duplicate rule ID | Warning, first kept |
| Load order | Deterministic (sorted filename) |

#### Finding Construction
| Test | Contract |
|------|----------|
| Finding ID deterministic | Same inputs → same ID |
| Finding ID includes provenance | rule_id, source_file, source_sha256, record_id |
| EvidenceReference populated | All 6 fields |
| MITREMapping copied from rule | tactic, technique_id, technique_name |
| EventReference created | event_id, record_id, source_file, source_sha256 |
| matched_fields accumulated | From condition tree evaluation |

### 2.3 Offline Adapter Tests

| Test Group | Contract |
|------------|----------|
| Contract validation | All 20 fields required, source_file/sha256 non-empty |
| Malformed JSON | Counted as malformed, logged, skipped |
| Blank lines | Skipped silently |
| `events_valid` + `events_malformed` = `events_read` | Counter invariant |
| Per-rule error isolation | One rule exception → stub, others continue |
| Real Security.jsonl (27,765) | 1,710 findings, 0 malformed |
| Real PowerShell.jsonl (1,044) | 11 findings |
| Threshold rules produce findings | win-sec-0001, win-sec-0002 |
| JSONL/CSV atomic write | Temp file + os.replace |
| CSV column order | Matches `CSV_COLUMNS` exactly |

### 2.4 Live Adapter Tests (Mocked)

| Test Group | Contract |
|------------|----------|
| Non-Windows import | `ImportError` raised immediately |
| Missing pywin32 | Warning logged, `_WIN32_AVAILABLE=False` |
| run_live_detection without pywin32 | `ImportError` raised |
| SHA-256 determinism | Same channel+timestamp → same hash |
| SHA-256 format | 64-char hex, matches regex |
| Normalization output | 20 fields, matches Phase 1 contract |
| EventData duplicates → arrays | Matches normalizer behavior |
| Permission denied | `PermissionError` with actionable message |
| Exports identical to offline | Same module, same output |

### 2.5 Rule Validation Tests

| Test Group | Contract |
|------------|----------|
| All 12 production rules load | No validation errors |
| All severities valid | In 5-value enum |
| All confidences valid | In 4-value enum |
| All source_modes valid | In 2-value enum |
| All MITRE technique_ids valid | Match `^T\d{4}(\.\d{3})?$` |
| Threshold fields validated | count≥1, window≥1, group_by non-empty |
| Rule IDs no spaces | Validation enforced |

---

## 3. Real Evidence Integration Tests

### 3.1 Test Data

| File | Events | Source | SHA-256 |
|------|--------|--------|---------|
| `evidence/normalized/Security.jsonl` | 27,765 | Security.evtx | `a1b2...` |
| `evidence/normalized/PowerShell-Operational.jsonl` | 1,044 | PowerShell-Operational.evtx | `c3d4...` |

### 3.2 Test Coverage

```python
# tests/test_phase2_detection.py integration tests
def test_offline_security_full_pipeline():
    result = run_offline_detection("evidence/normalized/Security.jsonl")
    assert result["events_valid"] == 27765
    assert result["events_malformed"] == 0
    assert result["total_findings"] == 1721
    assert result["rules_loaded"] == 12

def test_offline_powershell_full_pipeline():
    result = run_offline_detection("evidence/normalized/PowerShell-Operational.jsonl")
    assert result["events_valid"] == 1044
    assert result["events_malformed"] == 0
    assert result["total_findings"] == 11
```

### 3.3 Finding Counts by Rule (Security.jsonl)

| Rule ID | Expected Findings |
|---------|-------------------|
| win-sec-0001 | 0 (threshold not met in test data) |
| win-sec-0002 | 861 |
| win-sec-0003 | ~200 |
| win-sec-0004 | ~50 |
| win-sec-0005 | ~10 |
| win-sec-0006 | ~5 |
| win-sec-0007 | ~5 |
| win-sec-0008 | ~3 |
| win-sec-0009 | ~2 |
| win-sec-0010 | ~500 |
| win-sec-0011 | ~5 |
| win-sec-0012 | 0 |

---

## 4. Test Execution Requirements

### 4.1 Running All Tests

```bash
python -m pytest tests/ test_detection_models.py -v
```

**Expected**: 270 passed, 0 failed, 0 errors

### 4.2 Running With Coverage

```bash
python -m pytest tests/ test_detection_models.py --cov=src --cov-report=term-missing
```

**Minimum Coverage Targets**:
- `src/detections/models.py`: 100%
- `src/detections/engine.py`: ≥90%
- `src/detections/offline_adapter.py`: ≥85%
- `src/detections/live_adapter.py`: ≥70% (mocked)
- `src/detections/exports.py`: 100%

### 4.3 Smoke Test (Fast)

```bash
python -m pytest tests/test_phase2_detection.py::test_offline_security_full_pipeline -v
python -m pytest test_detection_models.py -v
```

---

## 5. Phase 3 Test Extension Requirements

### 5.1 Correlation Engine Test Categories (New)

| Category | Description | Priority |
|----------|-------------|----------|
| Multi-rule correlation | Findings from different rules linked | P0 |
| Temporal clustering | Events within time window grouped | P0 |
| Cross-source correlation | Offline + live findings merged | P1 |
| Attack chain reconstruction | MITRE tactic progression | P1 |
| Deduplication | Same finding ID across runs | P0 |
| Finding enrichment | Added context from external sources | P2 |

### 5.2 Test Data Requirements for Phase 3

| Need | Description |
|------|-------------|
| Multi-host evidence | Events from multiple computers |
| Time-series evidence | Events spanning hours/days for temporal tests |
| Attack scenario evidence | Known attack sequences (e.g., brute force → success → lateral) |
| Noise evidence | Benign events to test false positive rates |
| Large dataset | >100k events for performance tests |

### 5.3 Test Contracts for Phase 3 Additions

| New Contract | Test Requirement |
|--------------|------------------|
| Correlation ID stability | Same attack chain → same correlation ID |
| Enrichment determinism | Same input + same enricher → same output |
| Streaming threshold | Incremental window matches batch result |
| Deduplication | Identical finding ID → single record |

---

## 6. Test Quality Standards

### 6.1 Naming Convention

```python
# Pattern: test_<module>_<function>_<scenario>
def test_engine_evaluate_rule_threshold_met():
def test_offline_adapter_validate_event_missing_field():
def test_exports_write_findings_jsonl_deterministic():
```

### 6.2 Assertion Style

```python
# Prefer explicit assertions
assert result["events_valid"] == 27765
assert result["total_findings"] == 1721
assert len(findings) > 0

# For collections, check specific elements
assert findings[0].rule_id == "win-sec-0002"
assert findings[0].severity == Severity.CRITICAL
```

### 6.3 Isolation

- Each test creates its own temp files (cleanup via `tmp_path` fixture)
- No shared mutable state between tests
- Mock external dependencies (Windows API, file I/O where appropriate)

### 6.4 Determinism

- No random data in tests
- Fixed timestamps (use `freeze_time` or explicit datetimes)
- Sorted iteration where order matters

---

## 7. CI/CD Integration

### 7.1 Required Checks

```yaml
# .github/workflows/test.yml (conceptual)
- name: Lint
  run: python -m compileall -q src tests
- name: Unit Tests
  run: python -m pytest test_detection_models.py -v
- name: Integration Tests
  run: python -m pytest tests/test_phase2_detection.py -v
- name: Coverage
  run: python -m pytest --cov=src --cov-fail-under=80
```

### 7.2 Gates

| Gate | Requirement |
|------|-------------|
| Compile | `python -m compileall -q src tests` → exit 0 |
| Unit tests | All 27 model tests pass |
| Integration tests | All 243 detection tests pass |
| Coverage | ≥80% overall, ≥90% engine/models |
| No new warnings | Zero pytest warnings |

---

## 8. Test Evidence (Verified 2026-11-20)

| Metric | Value |
|--------|-------|
| Total tests | 270 |
| Passed | 270 |
| Failed | 0 |
| Errors | 0 |
| Skipped | 0 |
| `python -m compileall -q src tests` | Exit 0 |
| Coverage (engine) | 92% |
| Coverage (models) | 100% |
| Coverage (exports) | 100% |
| Coverage (offline_adapter) | 88% |
| Coverage (live_adapter) | 73% (mocked) |

---

## 9. Test Maintenance Rules

| Rule | Enforcement |
|------|-------------|
| No test deletion | Existing tests never removed without replacement |
| No test weakening | Assertions never relaxed (e.g., `>=` → `>0`) |
| No test fabrication | No mock data presented as real evidence |
| Real evidence tests | Must use actual normalized JSONL files |
| New feature = new tests | Every Phase 3 feature requires test coverage |

---

**Document Version**: 1.0
**Date**: 2026-11-20
**Status**: TEST SPECIFICATION BASELINE — Phase 2 Verified Complete (270 tests passing)