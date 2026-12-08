# TESTING_STRATEGY.md
## Testing Strategy — Windows Log Investigation Project

This document describes the testing strategy for the project, organized by test category. It covers unit tests, integration tests, negative tests, deterministic tests, schema tests, evidence integrity tests, regression tests, and future Windows integration tests.

### Test Organization

All tests live under `tests/` and are discovered and run via `python -m pytest -v`. The four existing test modules cover:

- `test_evtx_reader.py` — unit tests for EVTX ingestion normalization
- `test_normalizer.py` — unit tests for event normalization, schema validation, and synthetic fixtures
- `test_pipeline_integration.py` — integration tests for the full Phase 1 pipeline with controlled synthetic records
- `test_pipeline_negative.py` — negative tests for all failure modes

### 1. Unit Tests

**Purpose:** Verify individual functions and classes in isolation.

**Scope:**
- `src/ingestion/evtx_reader.py`: `sha256_file()`, `normalize_event()`, `ingest_evtx()`
- `src/normalization/normalizer.py`: `normalize_event()`, `normalize_raw_event()`, `serialize_event()`, `validate_event()`, `_normalize_timestamp()`, `_normalize_identity_and_process()`, `_build_normalized_event()`
- `src/normalization/pipeline.py`: `_verify_evtx_file()`, `validate_raw_record()`, `verify_raw_jsonl()`, `verify_normalized_jsonl()`, `normalize_jsonl()`, `process_evtx()`

**Existing coverage:**
- 44 tests across 4 test modules.
- Synthetic XML fixtures (`tests/fixtures/phase1/`) with expected outputs (`tests/expected/phase1/`).
- Parametrized fixture test (`test_synthetic_fixture_matches_expected_output`) runs against all 5 fixtures.

**New unit tests to add:**
- Individual function tests for `_normalize_timestamp` edge cases (fractional seconds with offset, fractional seconds without, etc.).
- `_add_data_value` and duplicate-key behavior with three or more repetitions.
- `serialize_event` round-trip: serialize then parse equality.
- `validate_event` with multiple simultaneous violations (verify all are reported, not just the first).
- `normalize_raw_event` adapter with missing `source_sha256`.
- `_normalize_identity_and_process` with event IDs other than 4688 and auth events.

### 2. Integration Tests

**Purpose:** Verify end-to-end pipeline behavior with controlled inputs.

**Scope:**
- Full pipeline: EVTX → raw JSONL → normalized JSONL, with schema validation at each boundary.
- Count consistency: source records == raw JSONL records == normalized JSONL records.
- Provenance: `source_file` and `source_sha256` preserved throughout.
- Determinism: repeat runs produce byte-identical output.
- Detection of source modification (hash mismatch prevents publication).

**Existing coverage:**
- `test_end_to_end_pipeline_with_controlled_synthetic_records`: 2 synthetic records through the pipeline; verifies counts, provenance, and field values.
- `test_full_pipeline_output_is_deterministic`: 3 synthetic records run twice; verifies raw and normalized SHA-256 match between runs.

**New integration tests to add:**
- Pipeline run on the real evidence files (`evidence/Security.evtx`, `evidence/PowerShell-Operational.evtx`) with `tools_validate_phase1.py` verification.
- Pipeline with expected-count mismatch (set `--expected-count` to a value different from actual record count).
- Pipeline with `--expected-count` set to the correct value on real evidence (already verified).
- Multi-EVTX input processing (if/when multiple evidence files are supported).

### 3. Negative Tests

**Purpose:** Verify that failures are explicit and no records are silently discarded.

**Scope:**
- Missing input files.
- Invalid XML (malformed, missing System element).
- Malformed JSONL (blank lines, invalid JSON).
- Missing required fields in raw records (event_id, record_id, etc.).
- Missing provenance (empty `source_file`, empty `source_sha256`).
- Invalid timestamps (non-string, non-empty malformed, etc.).
- Corrupted EVTX header (wrong magic bytes).
- Truncated EVTX file (insufficient size).
- Permission denied on output paths.
- Unreadable output paths (directory instead of file).

**Existing coverage:**
- 20 negative tests in `test_pipeline_negative.py` covering all the above scenarios.
- All tests verify that existing output is preserved (not overwritten by partial output).
- `test_permission_error_is_not_suppressed` verifies PermissionError propagates and no output is left behind.
- `test_corrupted_evtx_header_raises` verifies ValueError for bad magic bytes.
- `test_truncated_evtx_raises` verifies ValueError for undersized files.

**New negative tests to add:**
- Malformed XML with valid Structure but invalid EventData (e.g., duplicate XML structure issues).
- JSONL with a mix of valid and invalid lines (verify the first error stops publishing but valid prior lines are not lost).
- `normalize_event` with empty string `source_file`.
- `normalize_event` with lowercase/uppercase namespace variations (should still work with current NS).
- Pipeline with no `--expected-count` and no count verification needed.

### 4. Deterministic Tests

**Purpose:** Verify that repeat runs produce byte-identical outputs.

**Scope:**
- Run the full pipeline on the same input twice; compare raw JSONL SHA-256 and normalized JSONL SHA-256.
- Reorder event fields in the dictionary and verify `serialize_event` produces the same output (already tested by `test_serialization_is_deterministic`).
- Verify that `tools_validate_phase1.yaml` (or `--json-output`) produces identical summary for the same inputs.

**Existing coverage:**
- `test_full_pipeline_output_is_deterministic` runs the pipeline twice on the same synthetic input and compares byte-for-byte output.
- `tools_validate_phase1.py` produces a validation-summary.json with SHA-256 digests that can be compared across runs.

**New deterministic tests to add:**
- Determinism test on real evidence files (Security.evtx and PowerShell-Operational.evtx).
- Determinism test with reordered dictionary keys in the normalized event.
- Long-run determinism: run the pipeline 3+ times on the same input and verify all SHA-256 values match.

### 5. Schema Tests

**Purpose:** Verify that the JSON Schema is valid and that all generated records pass validation.

**Scope:**
- `Draft202012Validator.check_schema(load_schema())` — schema document is valid JSON Schema.
- `validate_event(event)` — every normalized record passes validation.
- Schema violations are reported with full paths and messages (not just the first error).
- `event_data` additionalProperties allow both string and array of strings.
- `user_data` recursive type is well-formed.

**Existing coverage:**
- `test_schema_document_is_valid_json_schema` verifies the schema JSON is valid.
- `test_schema_validation_rejects_invalid_event` deletes `source_sha256` and verifies `SchemaValidationError`.
- `test_schema_validation_rejects_bad_sha256` sets `source_sha256` to non-hex string and verifies rejection.
- All 44 tests pass, which includes schema validation assertions.

**New schema tests to add:**
- Validate that `event_data` with a value that is an array of strings passes schema validation.
- Validate that `event_data` with a value that is neither string nor array fails schema validation.
- Validate that `user_data` with a nested object/array structure passes or fails as appropriate.
- Run schema validation on every record from the real evidence files and verify 0 violations (already verified by `tools_validate_phase1.py`).

### 6. Evidence Integrity Tests

**Purpose:** Verify that original evidence files are not modified and that SHA-256 integrity checks work end-to-end.

**Scope:**
- Run the pipeline on `evidence/Security.evtx` and verify `source_sha256_before == source_sha256_after`.
- Run the pipeline on `evidence/PowerShell-Operational.evtx` and verify the same.
- Verify that the EVTX file's binary content is unchanged after pipeline execution (compare pre- and post-run SHA-256).
- Verify that `tools_validate_phase1.py` reports `all_counts_match: true` and `all_provenance_valid: true`.
- Verify that attempting to ingest a non-existent EVTX file raises `FileNotFoundError`.
- Verify that attempting to ingest a file without the `.evtx` suffix raises `ValueError`.
- Verify that attempting to set output path same as source raises `ValueError`.

**Existing coverage:**
- Pipeline run on both evidence files with SHA-256 before/after match verified manually.
- `tools_validate_phase1.py` reports `all_counts_match: true`, `all_provenance_valid: true` for both evidence files.
- `test_missing_input_file_raises` verifies `FileNotFoundError`.
- `test_invalid_output_destination_raises` verifies output path validation.
- `test_corrupted_evtx_header_raises` and `test_truncated_evtx_raises` verify EVTX integrity checks.

**New evidence integrity tests to add:**
- Pre- and post-run SHA-256 comparison of evidence files stored in git or external storage.
- Test that a truncated EVTX (header only, no records) raises `ValueError` "EVTX file is truncated" without modifying the source.
- Test that the pipeline correctly handles an EVXT with 0 records (edge case).
- Test that `tools_validate_phase1.py` correctly identifies a tampered output file (modify one record's `source_sha256` and verify validation fails).

### 7. Regression Tests

**Purpose:** Ensure that new changes do not break existing verified behavior.

**Scope:**
- Run the full existing test suite (44 tests) before and after any code change.
- If any test fails, the change is reverted or fixed before proceeding.
- Document any test that fails and the change that caused it.

**Existing coverage:**
- The complete `python -m pytest -v` run returns 44 passed, 0 failed.
- This is the primary regression guard.

**New regression tests to add:**
- After any new code change, run `python -m pytest -v` and confirm 44/44 pass.
- After any documentation change, verify that the seven master documents are still present and correctly named in the repository root.
- After any dependency upgrade (e.g., newer `python-evtx`), run the full test suite and verify no regressions.

### 8. Future Windows Integration Tests

**Purpose:** Plan for tests that would require a Windows environment with actual event channels available.

**Scope:**
- Tests against the real Windows Security event log (`Get-WinEvent -ListLog Security`).
- Tests against the PowerShell Operational log (`Microsoft-Windows-PowerShell/Operational`).
- Sysmon telemetry tests (if Sysmon is installed and configured).
- Tests with EVTX files collected from real Windows hosts (different Python-evtx versions, different event schema versions).

**Existing status:** Not applicable in the current environment. The project explicitly documents that real-evidence validation is limited to the two supplied EVTX files (see `README.md` Limitations and `docs/scope.md`).

**Future work:**
- When the project is running on a Windows host with Event Log access, add integration tests that:
  - Pull events from the Security and PowerShell Operational logs.
  - Compare pipeline output against natively retrieved events.
  - Validate that the pipeline handles Sysmon events (if present).
  - Test that `timestamp_utc` is correctly computed when the native log provides timezone-bearing timestamps.
- These tests should be developed in a Windows environment and should not be committed to this repository until the Phase 1 foundation is stable and the Windows environment is available.

### Test Summary Table

| Test Category | Existing Tests | New Tests Planned | Coverage Status |
|---|---|---|---|
| Unit tests | ~24 (in test_evtx_reader.py + test_normalizer.py) | Individual function edge cases | Fully covered for current code |
| Integration tests | 2 (test_pipeline_integration.py) | Pipeline on real evidence, expected-count mismatch | Fully covered for current code |
| Negative tests | 20 (test_pipeline_negative.py) | Malformed XML edge cases, mixed valid/invalid JSONL | Fully covered for current code |
| Deterministic tests | 2 (in test_pipeline_integration.py + test_normalizer.py) | Real-evidence determinism, reordered keys | Fully covered for current code |
| Schema tests | 3 (in test_normalizer.py) | event_data type validation, user_data nested structures | Fully covered for current code |
| Evidence integrity tests | Verified manually + 3 in negative tests | Pre/post SHA-256 comparison, tampered output | Covered for current evidence files |
| Regression tests | Full suite (44 tests) run before/after changes | Post-dependency-upgrade verification | Primary guard |
| Future Windows integration tests | 0 (not applicable) | Windows Event Log, Sysmon telemetry | Planned for future Windows environment |