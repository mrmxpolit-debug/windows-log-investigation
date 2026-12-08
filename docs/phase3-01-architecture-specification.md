# Phase 3.0 Architecture Specification

## Overview

This document specifies the complete architecture of the Windows Log Investigation project as of Phase 2 completion (verified 2026-11-20). It serves as the authoritative architectural baseline for Phase 3 (Correlation Engine) implementation.

## System Context

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    WINDOWS LOG INVESTIGATION ARCHITECTURE                    │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  EVIDENCE LAYER                                                              │
│  ┌──────────────┐  ┌──────────────────────┐                                 │
│  │ Security.evtx│  │ PowerShell-Operational│                                 │
│  │   (27,765)   │  │       .evtx (1,044)  │                                 │
│  └──────┬───────┘  └──────────┬───────────┘                                 │
│         │                     │                                             │
│         ▼                     ▼                                             │
│  ┌──────────────────────────────────────────────────────────────────────┐   │
│  │                    INGESTION LAYER (Phase 1)                          │   │
│  │  src/ingestion/evtx_reader.py ──► Raw JSONL (11 fields)              │   │
│  │  • SHA-256 before/after processing                                    │   │
│  │  • Atomic output publication (temp + os.replace)                      │   │
│  │  • Duplicate EventData/Data → ordered arrays                          │   │
│  └────────────────────────────────┬──────────────────────────────────────┘   │
│                                   │                                         │
│                                   ▼                                         │
│  ┌──────────────────────────────────────────────────────────────────────┐   │
│  │                   NORMALIZATION LAYER (Phase 1)                       │   │
│  │  src/normalization/normalizer.py ──► Normalized JSONL (20 fields)    │   │
│  │  • Event-specific mapping (4688, auth events)                         │   │
│  │  • Timestamp: preserve original, UTC only with explicit TZ            │   │
│  │  • JSON Schema 2020-12 validation (schemas/normalized_event.schema.json)│
│  │  • Deterministic serialization (sort_keys, compact separators)        │   │
│  └────────────────────────────────┬──────────────────────────────────────┘   │
│                                   │                                         │
│                    ┌──────────────┴──────────────┐                         │
│                    ▼                             ▼                         │
│  ┌───────────────────────────┐  ┌─────────────────────────────────────┐  │
│  │    OFFLINE ADAPTER        │  │         LIVE ADAPTER                │  │
│  │  (src/detections/         │  │  (src/detections/live_adapter.py)   │  │
│  │   offline_adapter.py)     │  │  • Windows-only (win32evtlog)       │  │
│  │  • Consumes Phase 1 JSONL │  │  • Collects from live channels      │  │
│  │  • Validates 20-field     │  │  • Same normalized contract         │  │
│  │    contract               │  │  • Per-session deterministic SHA-256 │  │
│  │  • Runs detection engine  │  │  • Same export formats              │  │
│  │  • Exports JSONL/CSV/JSON │  │                                     │  │
│  └───────────────┬────────────┘  └────────────────┬────────────────────┘  │
│                  │                                │                       │
│                  └────────────────┬────────────────┘                       │
│                                   ▼                                       │
│  ┌──────────────────────────────────────────────────────────────────────┐   │
│  │                    DETECTION ENGINE (Phase 2)                        │   │
│  │  src/detections/engine.py                                            │   │
│  │  • 9 operators: ==, !=, >, <, >=, <=, contains, startswith, endswith│   │
│  │  • AND/OR logic with arbitrary nesting                               │   │
│  │  • Threshold/time-window (event timestamps, not wall-clock)         │   │
│  │  • Deterministic finding IDs (SHA-256 of rule|file|sha256|record)   │   │
│  │  • Rule isolation: one bad rule ≠ corrupted results                 │   │
│  │  • 12 production rules (configs/rules/) covering 8 scenarios        │   │
│  └────────────────────────────────┬──────────────────────────────────────┘   │
│                                   │                                         │
│                                   ▼                                         │
│  ┌──────────────────────────────────────────────────────────────────────┐   │
│  │                    EXPORT LAYER (Shared)                             │   │
│  │  src/detections/exports.py                                           │   │
│  │  • write_findings_jsonl(findings, path)                              │   │
│  │  • write_findings_csv(findings, path) — 17 canonical columns        │   │
│  │  • Atomic publication via temp file + os.replace                    │   │
│  └──────────────────────────────────────────────────────────────────────┘   │
│                                                                              │
│  FUTURE PHASES (Placeholders — Not Implemented)                             │
│  ┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌─────────────┐          │
│  │ correlation/│ │   mapping/  │ │  timeline/  │ │ reporting/  │          │
│  └─────────────┘ └─────────────┘ └─────────────┘ └─────────────┘          │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Component Responsibilities

### Phase 1 — Evidence Ingestion & Normalization (VERIFIED COMPLETE)

| Module | Responsibility | Key Characteristics |
|--------|---------------|---------------------|
| `src/ingestion/evtx_reader.py` | EVTX → Raw JSONL | SHA-256 integrity, atomic writes, 11-field legacy shape |
| `src/normalization/normalizer.py` | Raw → Normalized (20 fields) | Event-specific mapping, schema validation, deterministic |
| `src/normalization/pipeline.py` | End-to-end orchestration | Count verification, provenance chain, stored-output revalidation |
| `schemas/normalized_event.schema.json` | Contract definition | JSON Schema 2020-12, all 20 fields required, nullable optional |

### Phase 2 — Hybrid Detection Engine (VERIFIED COMPLETE)

| Module | Responsibility | Key Characteristics |
|--------|---------------|---------------------|
| `src/detections/models.py` | Data contracts | 9 dataclasses + 5 enums, validation in `__post_init__`, deterministic `to_dict()` |
| `src/detections/engine.py` | Rule evaluation | 9 operators, AND/OR recursion, threshold logic, deterministic finding IDs |
| `src/detections/offline_adapter.py` | Offline detection | Phase 1 JSONL → findings, contract validation, shared exports |
| `src/detections/live_adapter.py` | Live detection | Windows-only, win32evtlog, per-session SHA-256, same contract |
| `src/detections/exports.py` | Shared export | JSONL/CSV, 17 columns, atomic publication |
| `configs/rules/*.yaml` | Rule definitions | 12 rules, 8 event ID scenarios, MITRE mappings, threshold configs |

### Phase 3+ — Future Phases (PLANNED)

| Package | Planned Responsibility | Status |
|---------|----------------------|--------|
| `src/correlation/` | Event chaining by user_sid, computer, process_id, timestamp | Placeholder |
| `src/mapping/` | MITRE ATT&CK mapping automation | Placeholder |
| `src/timeline/` | Chronological investigation timeline | Placeholder |
| `src/reporting/` | Forensic summary reports | Placeholder |
| `src/interface/` | Analyst CLI/API | Placeholder |

## Data Flow Invariants

### Integrity Guarantees

1. **Source Integrity**: SHA-256 computed before and after EVTX processing; mismatch = publication blocked
2. **Record Integrity**: Every normalized record carries `source_file`, `source_sha256`, `record_id`, `event_id`
3. **Count Integrity**: Source count = Raw count = Normalized count (verified by pipeline and `tools_validate_phase1.py`)
4. **Determinism**: Identical inputs → byte-identical outputs (sort_keys=True, separators=(",", ":"))
5. **Schema Integrity**: All normalized events validated against JSON Schema 2020-12; violations raise `SchemaValidationError` with all paths

### Provenance Chain

```
EVTX File (SHA-256: H)
    │
    ├──► Raw JSONL Record: { ..., source_file: "Security.evtx", source_sha256: H }
    │
    ├──► Normalized JSONL Record: { ..., source_file: "Security.evtx", source_sha256: H, ... 16 more fields }
    │
    ├──► DetectionFinding: { evidence: { source_file: "Security.evtx", source_sha256: H, record_ids: [...], event_ids: [...] }, ... }
    │
    └──► Export (JSONL/CSV): Finding with full EvidenceReference embedded
```

### Temporal Model

- **Event time** (`timestamp_utc`): Source event timestamp with explicit timezone → ISO 8601 UTC; naive = `null`
- **Collection time**: Live adapter captures `collection_start_timestamp` per session
- **Detection time**: `detected_at` on each `DetectionFinding` (UTC, timezone-aware)
- **Threshold windows**: Based on event `timestamp_utc`, NOT wall-clock processing time

## Interface Contracts

### Module Public APIs

#### `src/ingestion/evtx_reader.py`
```python
def read_evtx_records(evid_path: str) -> Iterator[dict]
def compute_sha256(file_path: str) -> str
def process_evtx(evid_path: str, output_path: str) -> Tuple[int, str, str]
```

#### `src/normalization/normalizer.py`
```python
def normalize_event(xml_text: str, source_file: str, source_sha256: str) -> dict
def normalize_raw_event(raw_event: dict) -> dict
def validate_event(event: dict) -> None  # raises SchemaValidationError
```

#### `src/detections/engine.py`
```python
def load_rules_from_directory(rules_dir: str) -> List[DetectionRule]
def evaluate_rule(rule: DetectionRule, events: List[dict]) -> DetectionExecutionResult
def register_rules(rules: List[DetectionRule]) -> Dict[str, DetectionRule]
```

#### `src/detections/offline_adapter.py`
```python
def run_offline_detection(
    jsonl_path: str,
    rules_dir: str,
    output_jsonl: str = None,
    output_csv: str = None,
    output_summary: str = None,
    max_events: int = None
) -> dict  # summary
```

#### `src/detections/live_adapter.py`
```python
def run_live_detection(
    channels: List[str],
    rules_dir: str,
    output_jsonl: str = None,
    output_csv: str = None,
    output_summary: str = None,
    max_events_per_channel: int = None
) -> dict  # summary with channel_collection_hashes
```

#### `src/detections/exports.py`
```python
def write_findings_jsonl(findings: List[DetectionFinding], output_path: str) -> None
def write_findings_csv(findings: List[DetectionFinding], output_path: str) -> None
CSV_COLUMNS: List[str]  # 17 canonical columns
```

## Architectural Decisions (From `docs/decisions.md`)

| Decision | Rationale | Consequence |
|----------|-----------|-------------|
| JSONL for all event streams | Streamable, append-friendly, line-by-line validation | Blank/malformed lines = errors, never skipped |
| SHA-256 for integrity | Stable content identifier, detects source changes | Not a full chain-of-custody system |
| Identifiers as source text | Avoids lossy conversion, preserves hex PIDs | String comparison required downstream |
| Stable 20-field schema | Consistent shape simplifies consumers | All fields present, `null` for unavailable |
| Preserve original timestamp; UTC only with explicit TZ | Prevents false forensic conclusions from assumed TZ | Naive timestamps → `timestamp_utc: null` |
| Embed provenance in every record | Traceability to evidence | `source_file`, `source_sha256`, `record_id`, `event_id` always present |
| Authoritative `computer` + canonical `host` | Comparison on `host`, display on `computer` | `host` = lowercase(`computer`) |
| No SID resolution | Unresolved SIDs are evidence; no fabrication | `user_name` only from actual account fields |
| Atomic output publication | Partial outputs never mistaken for complete | Temp file + `os.replace` after validation |
| Synthetic fixtures for testing | Reproducible edge cases, no evidence corruption | Fixtures in `tests/fixtures/phase1/`, expected in `tests/expected/phase1/` |
| Phase 1 scope boundary | Detection/correlation depend on verified foundation | Later phases build on stable contract |

## Quality Attributes

| Attribute | Implementation | Verification |
|-----------|---------------|--------------|
| **Correctness** | Schema validation at every boundary; 287 tests pass | `python -m pytest -v` → 287 passed |
| **Integrity** | SHA-256 before/after; count reconciliation | `tools_validate_phase1.py` → all PASS |
| **Determinism** | Sorted keys, compact separators, no random IDs | Repeat runs produce byte-identical output |
| **Isolation** | One invalid rule ≠ corrupt others; malformed lines = errors | Engine tests: `test_one_bad_event_does_not_stop_others` |
| **Platform Clarity** | Live adapter explicitly Windows-only; raises `ImportError` on non-Windows | Import tests verify platform gating |
| **Backward Compatibility** | Private export names retained as aliases in offline_adapter | Existing tests pass without modification |

## Phase 3 Integration Points

### Extension Points for Correlation Engine

1. **`DetectionFinding.event_references`** — List of `EventReference` objects for chaining
2. **`EvidenceReference`** — Shared `source_file` + `source_sha256` + `record_ids` + `event_ids` for cross-finding correlation
3. **`user_sid` / `computer` / `process_id` / `parent_process_id`** — Normalized fields for grouping
4. **`timestamp_utc`** — Temporal windowing (event-time based, not wall-clock)
5. **`rule_id` + `mitre.technique_id`** — Detection-class correlation

### Required Contract Stability

- **Normalized event schema**: 20 fields MUST NOT change without migration
- **Finding schema**: `DetectionFinding.to_dict()` output MUST remain compatible
- **Export schema**: `CSV_COLUMNS` order MUST remain stable
- **Rule format**: YAML/JSON native format MUST remain loadable

---

**Document Version**: 1.0
**Date**: 2026-11-20
**Status**: ARCHITECTURAL BASELINE — Phase 2 Verified Complete