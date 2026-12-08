# FEATURE_MATRIX.md
## Feature Classification — Windows Log Investigation Project

This matrix classifies every feature relevant to the project. Classification categories:
- **Implemented and tested:** Feature is coded, all tests pass, and it has been verified against real evidence.
- **Implemented but not sufficiently tested:** Feature is coded but lacks adequate test coverage or has not been validated against real evidence.
- **Partially implemented:** Feature has partial code coverage but is missing edge cases or complementary functionality.
- **Planned:** Feature is roadmapped for a future phase but not yet coded.
- **Blocked:** Feature cannot proceed until a dependency is resolved.

### EVTX Ingestion
| Status | Implemented and tested |
|---|---|
| Evidence | Pipeline confirmed on both evidence files: `Security.evtx` (27,765 records) and `PowerShell-Operational.evtx` (1,044 records). |
| Validation | `tools_validate_phase1.py` reports all counts match, all deterministic, all provenance valid. |
| SHA-256 integrity | Source hash computed before and after; mismatch prevents publication. |
| EVTX header validation | Magic bytes (`ElfFile\x00`) and minimum size (4096 bytes) verified; corrupted/truncated headers raise `ValueError`. |
| Atomic publication | Temp file + `os.replace` pattern; partial outputs never published. |
| **Evidence path** | `src/ingestion/evtx_reader.py::ingest_evtx()` |
| **Validation method** | Run pipeline on evidence files; verify SHA-256 before/after; run `tools_validate_phase1.py`. |

### SHA-256 Integrity Handling
| Status | Implemented and tested |
|---|---|
| **Evidence path** | `src/ingestion/evtx_reader.py::sha256_file()` + `pipeline.py::process_evtx()` |
| **Validation method** | Pipeline prints source hash before and after; `tools_validate_phase1.py` verifies stored hashes match. |

### XML Parsing Behavior
| Status | Implemented and tested |
|---|---|
| Namespace-aware parsing | `ET.fromstring()` with `NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}` |
| Missing System element | Raises `NormalizationError` ("Event XML has no System element") |
| Missing Provider/Channel/computer/Timestamp | Handled as `null` in output |
| EventData extraction | Duplicate `Name` attributes become ordered lists; single values remain strings |
| **Evidence path** | `src/normalization/normalizer.py::normalize_event()` and `evtx_reader.py::normalize_event()` |
| **Validation method** | All 44 tests pass, including synthetic fixtures matched to expected output, duplicate-key handling, and missing-field handling. |

### EventData Duplicate-Key Handling
| Status | Implemented and tested |
|---|---|
| **Evidence path** | `src/normalization/normalizer.py::_add_data_value()` / `_extract_event_data()` |
| **Test** | `test_duplicate_event_data_keys_become_ordered_lists` — verifies duplicate "Repeated" keys become `["first", "second"]` and single "Single" stays `"only"` |
| **Expected output** | `tests/expected/phase1/synthetic-duplicate-event-data.json` |
| **Validation method** | Run `test_duplicate_event_data_keys_become_ordered_lists`; inspect fixture `synthetic-duplicate-event-data.xml` and its expected JSON. |

### Event Normalization
| Status | Implemented and tested |
|---|---|
| 20-field stable contract | All fields always present; missing values are `null` |
| Event-specific mapping | Event ID 4688 (process creation), auth events (4624/4625/4634/4647/4648/4649/4776/4778/4779) |
| Generic process/user mapping | From known source field names only |
| No SID resolution or username fabrication | Unresolved SIDs preserved as-source text |
| **Evidence path** | `src/normalization/normalizer.py::normalize_event()` and `normalize_raw_event()` |
| **Test coverage** | 40/44 tests in `test_normalizer.py` cover normalization |
| **Validation method** | Run synthetic fixtures against expected outputs; run `tools_validate_phase1.py` on real evidence; all 44 pytest tests pass. |

### Timestamp Handling
| Status | Implemented and tested |
|---|---|
| Preserve original `SystemTime` | Verbatim in `timestamp` field |
| UTC conversion | When source has explicit `Z` or offset (`+HH:MM`, `+HHMM`, `+HH`), `timestamp_utc` is ISO 8601 UTC |
| Naive timestamps | `timestamp_utc` is `null`; no timezone assumed |
| Fractional precision | Retained (e.g., `2026-01-15T10:30:00.1234567Z`) |
| Malformed timestamps | Raise `NormalizationError`; never silently discarded |
| **Evidence path** | `src/normalization/normalizer.py::_normalize_timestamp()` |
| **Test coverage** | 5 tests in `test_normalizer.py` cover timestamp edge cases |
| **Validation method** | Run timestamp tests; inspect fixture timestamps vs. expected output; run pipeline on real evidence (0 timestamp policy violations reported). |

### Provenance Preservation
| Status | Implemented and tested |
|---|---|
| `source_file` in every record | Supplied by caller; embedded in every raw and normalized record |
| `source_sha256` in every record | 64-char hex digest of source evidence file |
| `record_id` and `event_id` preserved as source text | From `System/EventRecordID` and `System/EventID` |
| **Evidence path** | `src/ingestion/evtx_reader.py` and `src/normalization/normalizer.py` |
| **Validation method** | `tools_validate_phase1.py` reports all provenance valid for both evidence files; all 44 tests assert `source_file` and `source_sha256`. |

### Schema Validation
| Status | Implemented and tested |
|---|---|
| JSON Schema 2020-12 | `schemas/normalized_event.schema.json` |
| Format checking | `jsonschema.Draft202012Validator` with `FormatChecker` |
| All 28 required fields | Verified in every normalized record |
| `event_data` additionalProperties | Allows string or array of strings |
| `user_data` recursive definition | Complex type defined in `$defs` |
| **Evidence path** | `src/normalization/normalizer.py::validate_event()` and `pipeline.py::verify_normalized_jsonl()` |
| **Validation method** | Run `test_schema_document_is_valid_json_schema`; run pipeline on evidence; `tools_validate_phase1.py` reports all schema valid (0 violations) for both evidence files. |

### JSONL Output Behavior
| Status | Implemented and tested |
|---|---|
| One event per line | `json.dumps(event, ensure_ascii=False) + "\n"` per record |
| Blank lines rejected | `PipelineError` raised if blank line encountered |
| Malformed JSON rejected | `PipelineError` raised with line number |
| **Evidence path** | `src/ingestion/evtx_reader.py` and `src/normalization/pipeline.py` |
| **Validation method** | `validate_raw_jsonl()` and `verify_normalized_jsonl()` functions; both raise on blank/malformed lines. Run `tools_validate_phase1.py` — 0 malformed records reported for both evidence files. |

### Deterministic Serialization
| Status | Implemented and tested |
|---|---|
| `sort_keys=True, separators=(",", ":")` | Produces byte-identical output for same input |
| **Test** | `test_serialization_is_deterministic` — reorders dict keys but serialization order is irrelevant; two separate pipeline runs on same input produce identical raw and normalized SHA-256. |
| **Evidence path** | `src/normalization/normalizer.py::serialize_event()` |
| **Validation method** | Run pipeline twice on same input; compare raw_sha256 and normalized_sha256 in summary; they match. `tools_validate_phase1.py` reports `all_deterministic: true`. |

### Error Handling
| Status | Implemented and tested |
|---|---|
| `PipelineError` (subclass of `RuntimeError`) | Raised for all pipeline failure modes |
| `NormalizationError` (subclass of `ValueError`) | Raised for normalization-specific failures |
| No silent record discard | Every failure stops pipeline; temp file cleaned up; existing output preserved |
| Permission errors propagated | Not suppressed; `test_permission_error_is_not_suppressed` verifies |
| **Evidence path** | `src/normalization/pipeline.py` — all stages raise on failure |
| **Validation method** | All 20 negative tests in `test_pipeline_negative.py` pass; permission error test verifies propagation; corrupted/ truncated EVTX header tests verify failure without publishing output. |

### MITRE ATT&CK Mapping
| Status | Planned |
|---|---|
| No ATT&CK mapping implemented in Phase 1 | Documented in `docs/scope.md` and `docs/decisions.md` |
| Package placeholder `src/mapping/` exists but contains no code |
| **Next stage** | Development Roadmap stage 6 |

### Detection Engine
| Status | Implemented and tested |
|---|---|
| Data contracts (DetectionRule, DetectionFinding, MITREMapping, EvidenceReference, RuleMetadata, ThresholdConfig, DetectionExecutionResult, DetectionCondition, EventReference, Severity, Confidence, SourceMode, DetectionStatus, ConditionOperator) implemented in `src/detections/models.py` — all Python dataclasses with validation and deterministic serialization |
| Evidence | All 9 models imported and validated successfully; 182 tests pass |
| Python detection engine implemented in `src/detections/engine.py` — rule evaluation with support for: |
| - 9 operators: ==, !=, >, <, >=, <=, contains, startswith, endswith |
| - AND/OR logic with arbitrary nesting |
| - Threshold/ time-window logic (event-timestamp based, not wall-clock) |
| - Finding generation with full provenance (source_file, source_sha256, record_id, event_id) |
| - MITRE ATT&CK mapping attachment |
| - Deterministic finding IDs (SHA-256 of rule|source|sha256|record) |
| Offline adapter: `src/detections/offline_adapter.py` — consumes Phase 1 JSONL, validates contract, runs engine, exports JSONL/CSV/summary |
| Live adapter: `src/detections/live_adapter.py` — Windows-only, uses win32evtlog, same normalized contract |
| Evidence | 182 tests pass; real-evidence validation on Security.evtx (27,765 records) and PowerShell-Operational.evtx (1,044 records) |
| Implementation | `src/detections/models.py` (9 models); `src/detections/engine.py` (evaluation engine); `src/detections/offline_adapter.py`; `src/detections/live_adapter.py` |
| Validation | Run `python -m pytest tests/test_phase2_detection.py` — 182 passed |
| **Evidence path** | `src/detections/models.py`, `src/detections/engine.py`, `src/detections/offline_adapter.py`, `src/detections/live_adapter.py` |
| **Validation method** | Run full test suite; verify rules load from `configs/rules/` |
| **Next stage** | Development Roadmap Stage 4 — Event Correlation |

### Sigma Rule Compatibility
| Status | Not Applicable (Native rule format used) |
|---|---|
| The project uses a native Python/YAML/JSON rule format (see `configs/rules/RULE_FORMAT.md`) | No Sigma parser is implemented or planned. The native format supports all required detection scenarios and provides: AND/OR logic, 9 operators, threshold/time-window, MITRE ATT&CK mapping, provenance tracking. |
| Evidence | All 8 required detection scenarios (Event IDs 4625, 4624, 4688, 4104, 4103, 4698, 4720, 1102) covered by 12 native rules in `configs/rules/`. |
| **Validation method** | `python -m pytest tests/test_phase2_detection.py::TestWindowsDetectionRules` — all 12 rules load and match expected events. |

### Event Correlation
| Status | Planned |
|---|---|
| No correlation engine implemented in Phase 1 | Documented in `docs/scope.md` and `docs/decisions.md` |
| **Next stage** | Development Roadmap stage 4 |

### Investigation Timeline
| Status | Planned |
|---|---|
| No timeline engine implemented in Phase 1 | Documented in `docs/scope.md` and `docs/decisions.md` |
| **Next stage** | Development Roadmap stage 5 |

### MITRE ATT&OCK Mapping
| Status | Planned |
|---|---|
| No ATT&OCK mapping implemented in Phase 1 | Documented in `docs/scope.md` and `docs/decisions.md` |
| **Next stage** | Development Roadmap stage 6 |

### Forensic Reporting
| Status | Planned |
|---|---|
| No reporting implemented in Phase 1 | Documented in `docs/scope.md` and `docs/decisions.md` |
| **Next stage** | Development Roadmap stage 7 |

### Analyst Interface
| Status | Planned |
|---|---|
| No analyst interface implemented in Phase 1 | Documented in `docs/scope.md` and `docs/decisions.md` |
| Package placeholders `src/interface/` exist but contain no code |
| **Next stage** | Development Roadmap stage 8 |