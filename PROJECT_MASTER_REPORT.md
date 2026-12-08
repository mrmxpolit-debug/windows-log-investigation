# PROJECT_MASTER_REPORT.md
## Windows Log Investigation Project — Master Report

### Project Purpose
This project provides a reproducible, evidence-preserving foundation for investigating Windows event logs. It implements Phase 1 functionality covering EVTX ingestion, raw JSONL generation, standardized normalization, and schema validation. Future phases will build on the verified normalized contract with detection, correlation, MITRE ATT&CK mapping, timelines, reporting, case management, and dashboards.

### Scope
- **Supported sources:** Windows EVTX files readable by `python-evtx` (version 0.8.1). Real-evidence validation covers `evidence/Security.evtx` (27,765 records) and `evidence/PowerShell-Operational.evtx` (1,044 records).
- **Supported events:** All records ingestable by `python-evtx` are normalized into the stable 20-field contract. Event-specific mapping exists for Event ID 4688 (process creation) and common authentication events (4624, 4625, 4634, 4647, 4648, 4649, 4776, 4778, 4779). Other events are preserved with generic extraction from known fields; unavailable values remain `null`.
- **Current features:** EVTX ingestion, source SHA-256 before/after processing, raw JSONL generation and validation, standardized normalized events, JSON Schema 2020-12 validation, provenance preservation, record-count consistency checks, atomic output publication, deterministic serialization, synthetic fixtures and expected outputs, unit/integration/negative tests, stored-output validation utility.
- **Unsponsored functionality (Phase 1):** Detection engine, correlation engine, MITRE ATT&CK mapping, timeline engine, reporting, case management, dashboard, Windows audit-policy configuration, Sysmon configuration or collection, external SID/account lookup.

### Architecture
The pipeline consists of three stages:

1. **Ingestion** (`src/ingestion/evtx_reader.py`): Read EVTX records with `python-evtx`, compute source file SHA-256 before processing, produce one JSON object per line (raw JSONL), validate every published line is valid JSON, compare source and output counts, write to a temporary file and publish with `os.replace` only after checks pass. Raw records retain the legacy shape with 11 fields.

2. **Normalization** (`src/normalization/normalizer.py`): Create the standardized 20-field event contract from raw records. Key properties:
   - Stable field set across event types.
   - Identifier values preserved as source text.
   - Missing values represented as `null`.
   - Event-specific mapping for Event ID 4688 and common authentication events.
   - Generic process/user mapping only from known event field names.
   - No external SID lookup and no fabricated usernames.
   - `computer` retained as authoritative; `host` is its lowercase canonical form.
   - Original timestamp preserved; UTC conversion occurs only when an explicit timezone is present.
   - Provenance retained in every record.

   `normalize_raw_event()` adapts the legacy raw shape, while `normalize_event()` works directly from event XML.

3. **Schema validation** (`schemas/normalized_event.schema.json`): JSON Schema 2020-12 document defining required fields, nullable optional fields, timestamp format, event-data value shapes, and SHA-256 provenance pattern. `validate_event()` uses `jsonschema` with format checking and raises `SchemaValidationError` with all violations.

**Pipeline coordination** (`src/normalization/pipeline.py`):
1. Verify the EVTX header and size.
2. Run ingestion into raw JSONL.
3. Verify every raw record.
4. Normalize and schema-validate every record.
5. Verify counts and source integrity again.
6. Atomically publish normalized JSONL.

`process_evtx()` returns source, raw, and normalized counts plus SHA-256 digests.

### Current Verified Implementation
- **EVTX ingestion** with `python-evtx` 0.8.1: confirmed working on both evidence files (27,765 and 1,044 records).
- **SHA-256 integrity handling:** source hash computed before and after processing; mismatch fails pipeline.
- **XML parsing** with `ElementTree` and Windows event namespace (`http://schemas.microsoft.com/win/2004/08/events/event`).
- **EventData duplicate-key handling:** duplicate `Name` attributes become ordered lists; single values remain plain strings.
- **Event normalization** to 20-field contract: all fields always present, null for missing/unavailable.
- **Timestamp handling:** original `SystemTime` preserved verbatim in `timestamp`; `timestamp_utc` is ISO 8601 UTC when source has explicit timezone, `null` when naive; malformed non-empty timestamps raise `NormalizationError`.
- **Provenance preservation:** `source_file` and `source_sha256` embedded in every raw and normalized record.
- **Schema validation** against JSON Schema 2020-12: all generated records pass.
- **JSONL output:** one event per line; blank lines and malformed JSON treated as errors, never silently skipped.
- **Deterministic serialization:** `json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":"))` produces byte-identical output for same input.
- **Error handling:** `PipelineError` raised for all failure modes; no silent record discard. Temp-file + `os.replace` pattern ensures partial outputs are not published.
- **Test suite:** 44 tests passing, covering unit tests, synthetic fixtures matched to expected output, schema document validity, timestamp edge cases, authentication event preferences, duplicate event-data keys, missing optional fields, provenance preservation, user data extraction, invalid XML rejection, missing provenance rejection, schema validation rejection, deterministic serialization, raw event adapter, end-to-end pipeline with controlled synthetic records, full-pipeline determinism, negative tests for missing input, invalid XML, malformed JSONL, missing required fields, missing provenance, invalid timestamps, corrupted/ truncated EVTX headers, permission errors, and unreadable paths.

### Evidence Inventory
| File | Records | SHA-256 |
|------|---------|---------|
| `evidence/Security.evtx` | 27,765 | `caa066f5a20177b29dbca57e87bc58eaf492b1b220c3a154970a42dc6f8f4e7d` |
| `evidence/PowerShell-Operational.evtx` | 1,044 | `f6233ee6e6a1cc2b28a70196ff5e502f64e0dfa61ddfa7674e3fb5404e153ea6` |

### Test Results
- **44/44 tests passed** across four test modules:
  - `test_evtx_reader.py` (2 tests): XML normalization and invalid XML rejection
  - `test_normalizer.py` (40 tests): synthetic fixture matching, schema validity, timestamp handling, authentication preferences, duplicate event-data keys, missing optional fields, provenance, user data, schema validation rejection, deterministic serialization, raw event adapter
  - `test_pipeline_integration.py` (2 tests): end-to-end pipeline with synthetic records, full-pipeline determinism
  - `test_pipeline_negative.py` (20 tests): missing input, invalid XML, malformed JSONL, missing required fields, missing provenance, invalid timestamps, corrupted/truncated EVTX headers, destination path errors, permission errors, unreadable paths

### Limitations
- Authentication uses whatever fields are present; no external SID lookup and no username fabrication.
- `timestamp_utc` is `null` for timestamps without an explicit timezone; no local timezone is assumed.
- Generic normalization preserves events without event-specific process/user mappings, but process/user fields remain `null` when source fields are not present.
- The project does not manage Windows audit policy.
- The project does not provide a Sysmon configuration or Sysmon collection.
- Real-evidence validation covers the two supplied EVTX files only.
- `Evtx` module (`python-evtx`) must be installed for ingestion; not a pure-Python EVTX parser.

### Risks and Blockers
- **EVTX dependency risk:** Ingestion depends on the `python-evtx` third-party package. If the package becomes unmaintained or incompatible with a newer Python version, ingestion would break.
- **Schema evolution risk:** The JSON Schema 2020-12 document is the single source of truth for normalized-event shape. Any field addition/removal must be coordinated between the normalizer, schema, and all downstream consumers.
- **Timestamp interpretability risk:** Naive timestamps (no timezone) have `timestamp_utc: null`. Consumers assuming UTC may draw incorrect conclusions. This is by design but requires operator awareness.
- **SID resolution risk:** Unresolved SIDs are preserved as-source text. Downstream risk scoring that expects resolved usernames will fail silently or produce false negatives.
- **No Sysmon support:** Without Sysmon, the project can only process Windows native event channels (Security, PowerShell Operational, etc.). Sysmon telemetry is not available.

### Development Strategy
- **Evidence-driven changes:** Every modification must be validated against the real evidence files. No behavior change is accepted without re-running the pipeline on `evidence/Security.evtx` and `evidence/PowerShell-Operational.evtx` and verifying SHA-256 consistency.
- **Incremental implementation:** New features (Phase 2+) must not break existing Phase 1 pipeline behavior. New stages are added after the verified foundation is established.
- **Regression testing:** The full 44-test suite must pass after any change. New tests are added for each new feature before the feature code is implemented.
- **Documentation updates:** Whenever source code behavior changes, the relevant documentation files (`docs/`, root-level master documents) are updated in the same commit.
- **Separation of concerns:** Raw evidence (`evidence/`) is never overwritten. Generated reports (`reports/`) are artifacts that can be regenerated. The `.gitignore` does not ignore `evidence/` or `reports/`, making them visible in the repo but not committed to version control (they are binary/large).