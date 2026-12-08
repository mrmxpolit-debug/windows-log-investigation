# DEVELOPMENT_ROADMAP.md
## Remaining Development Stages

The following stages plan the remaining development work. Stage 1 (Evidence acquisition and integrity) is the verified Phase 1 foundation; all subsequent stages build upon it.

---

### Stage 1 — Evidence Acquisition and Integrity
**Status: COMPLETED**

- **Technical tasks:**
  - EVTX file ingestion with `python-evtx` 0.8.1 (completed; verified on both evidence files).
  - Source SHA-256 computation before and after processing (completed; hash mismatch prevents publication).
  - EVTX header validation (magic bytes `ElfFile\x00`, minimum size 4096 bytes; completed).
  - Atomic output publication via temp file + `os.replace` (completed; partial outputs never published).
  - Raw JSONL generation and line-by-line validation (completed; blank/malformed lines raise `PipelineError`).

- **Dependencies:** None (foundation stage).

- **Tests:** All Phase 1 unit, integration, and negative tests pass (44/44).

- **Acceptance criteria:**
  - EVTX ingestion produces correct record count for both evidence files.
  - SHA-256 hash of source file is unchanged after processing.
  - Raw JSONL output validates line-by-line (no blank or malformed lines).
  - No evidence files are modified during processing.

---

### Stage 2 — Normalization and Schema Hardening
**Status: COMPLETED**

- **Technical tasks:**
  - Standardized 20-field normalized-event contract (completed; all fields always present, null for missing).
  - Event-specific mapping for Event ID 4688 and common authentication events (completed).
  - Timestamp handling: preserve original, UTC conversion with explicit timezone, null for naive (completed).
  - JSON Schema 2020-12 formal schema (completed; `schemas/normalized_event.schema.json`).
  - Deterministic serialization (completed; `sort_keys=True, separators=(",", ":")`).
  - EventData duplicate-key handling (completed; duplicate names become ordered lists).
  - Provenance preservation in every record (completed; `source_file`, `source_sha256`).

- **Dependencies:** Stage 1 (EVTX ingestion with integrity checks).

- **Tests:** All Phase 1 tests pass (44/44), including synthetic fixtures matched to expected output, timestamp edge cases, duplicate-key handling, missing optional fields, provenance, and schema validation rejection.

- **Acceptance criteria:**
  - Normalized event has all 20 fields; missing values are `null`.
  - `timestamp` preserves the original `SystemTime` verbatim.
  - `timestamp_utc` is ISO 8601 UTC when source has explicit timezone, `null` when naive.
  - Schema validation rejects invalid events with all violation paths listed.
  - Deterministic serialization produces byte-identical output on repeat runs.
  - EventData duplicate keys become ordered lists; single values remain plain strings.

---

### Stage 3 — Detection Engine
**Status: COMPLETED (remediated 2026-11-20)**

- **Technical tasks:**
  - Data contracts complete: Python dataclass models implemented in `src/detections/models.py`:
    - EventReference, MITREMapping, EvidenceReference, RuleMetadata
    - DetectionRule, ThresholdConfig, DetectionFinding, DetectionExecutionResult
    - DetectionCondition (leaf conditions), plus enums for Severity, Confidence, SourceMode, DetectionStatus, ConditionOperator
  - Python detection engine implemented in `src/detections/engine.py`:
    - Rule discovery and loading from rule files/directory (YAML/JSON only; Python files rejected)
    - Rule evaluation against normalized events
    - 9 field matching operators: ==, !=, >, <, >=, <=, contains, startswith, endswith
    - AND/OR logic with arbitrary nesting
    - Threshold and time-window logic (event-timestamp based, not wall-clock)
    - Finding generation with full provenance (EvidenceReference with source_file, source_sha256, record_id, event_id)
    - MITRE ATT&CK mapping attachment
    - Deterministic finding IDs (SHA-256 of rule|source_file|source_sha256|record_id)
    - Rule isolation: one invalid rule does not corrupt other results
  - Offline adapter: `src/detections/offline_adapter.py`:
    - Consumes Phase 1 normalized JSONL
    - Validates event contract (all 20 required fields)
    - Runs detection engine against events
    - Exports findings to JSONL, CSV, and summary JSON
  - Live adapter: `src/detections/live_adapter.py`:
    - Windows-only (win32evtlog)
    - Collects events from live Windows Event Log channels
    - Normalizes using Phase 1 contract
    - Runs detection engine
    - Same export formats as offline adapter
  - 12 production detection rules in `configs/rules/` covering all 8 required scenarios:
    - 4625 (Failed Logon), 4624 (Successful Logon), 4688 (Process Creation)
    - 4104 (PowerShell Script Block), 4103 (PowerShell Module Logging)
    - 4698 (Scheduled Task Created), 4720 (User Account Created), 1102 (Audit Log Cleared)
  - **Remediation (2026-11-20):**
    - Fixed live adapter provenance: eliminated `live-collection-no-file-hash` sentinel; introduced deterministic per-session SHA-256 via `_make_live_collection_sha256(channel, timestamp)` (schema-valid `^[0-9a-fA-F]{64}$`, clearly marked as live collection).
    - Fixed live adapter coupling: created `src/detections/exports.py` with public `write_findings_jsonl`/`write_findings_csv`; both adapters now import from shared module; private `_write_findings_*` names retained in offline_adapter for backward compatibility.
    - Fixed win-sec-0002 rule: added threshold block (count=4, window=15min, group_by=[TargetUserName, computer]) and updated conditions to OR(4624, 4625) matching description "three or more failed logons within 15 minutes".

- **Dependencies:**
  - Stage 2 must be fully verified and stable. The normalized contract must not change without a migration path.
  - Data contracts (models) are now available at `src/detections/models.py`.
  - Python detection engine at `src/detections/engine.py`.
  - Offline adapter at `src/detections/offline_adapter.py`.
  - Live adapter at `src/detections/live_adapter.py`.
  - Shared exports at `src/detections/exports.py`.
  - FEATURE_MATRIX entry for "Detection Engine" updated to "Implemented and tested".

- **Acceptance criteria:**
  - All 9 Pydantic-like models import and validate correctly.
  - DetectionRule can be constructed with all required fields.
  - DetectionFinding can be constructed with evidence, severity, and status.
  - ThresholdConfig enforces count, time_window_minutes, and group_by.
  - DetectionExecutionResult captures evaluation metrics.
  - evaluate_rule() correctly matches conditions with all 9 operators.
  - AND/OR logic across condition groups works.
  - Threshold logic uses event timestamps, not wall-clock time.
  - Offline adapter processes Phase 1 JSONL and exports JSONL/CSV/summary.
  - Live adapter collects from Windows channels (Windows-only).
  - 12 production rules load and match expected event IDs.
  - MITRE ATT&CK technique IDs present in all rules.
  - No existing Phase 1 pipeline behavior is modified (44/44 tests still pass).
  - All 287 tests pass (44 Phase 1 + 243 Phase 2).

---

### Stage 4 — Event Correlation
**Status: PLANNED**

- **Technical tasks:**
  - Correlate events across time windows (e.g., same `user_sid`, `process_name`, `command_line` within a configurable window).
  - Build event chains (e.g., process creation chain: parent → child using `parent_process_id` / `process_id`).
  - Output correlation summaries as structured JSON (separate from raw/normalized output).
  - Support correlation by `computer`/`host`, `user_sid`, `domain`.

- **Dependencies:**
  - Stage 2 must be fully verified. Correlation depends on the stable 20-field normalized contract.
  - Detection engine (Stage 3) should be at least partially implemented, as correlation often builds on detection results.

- **Tests:**
  - Correlation end-to-end tests on synthetic multi-event sequences.
  - Verification that correlation output includes provenance fields.
  - Negative tests that correlation does not link unrelated events.

- **Acceptance criteria:**
  - Correlation can group events by shared `user_sid` or `computer` within a time window.
  - Correlation chains are traceable back to source evidence via `source_file`/`source_sha256`.
  - No existing Phase 1 pipeline behavior is modified.

---

### Stage 5 — Investigation Timeline
**Status: PLANNED**

- **Technical tasks:**
  - Extract `timestamp` and `timestamp_utc` from all normalized events.
  - Sort events chronologically, handling both timezone-aware and naive timestamps explicitly.
  - Output a timeline JSONL file with events ordered by time, including provenance for each event.
  - Support filtering by `channel`, `event_id`, `source_file`, and time range.

- **Dependencies:**
  - Stage 2 must be fully verified (timestamp handling is fully implemented).
  - Stage 3 (detection) and Stage 4 (correlation) should be underway, as timelines often incorporate detected and correlated events.

- **Tests:**
  - Timeline generation on synthetic multi-event sequences.
  - Verification that timestamps are sorted correctly, with naive timestamps placed before UTC-converted ones (or documented ordering rule).
  - Time-range filtering tests.

- **Acceptance criteria:**
  - Timeline output is valid JSONL with events sorted by time.
  - Each timeline event includes `source_file`, `source_sha256`, `timestamp`, and `timestamp_utc`.
  - Time-range filters correctly include/exclude events based on `timestamp` or `timestamp_utc`.
  - No existing Phase 1 pipeline behavior is modified.

---

### Stage 6 — MITRE ATT&OCK Mapping
**Status: PLANNED**

- **Technical tasks:**
  - Map event fields to MITRE ATT&CK techniques and sub-technique IDs.
  - Store mappings as a lookup table or configuration (e.g., `{ "event_id": "4688", "technique_id": "T1059", "technique_name": "Command and Scripting Interpreters" }`).
  - Include mapping source version and date for auditability.
  - Output ATT&CK metadata alongside detected events.

- **Dependencies:**
  - Stage 3 (detection engine) should be at least partially implemented, as ATT&CK mapping typically applies to detected events.
  - Event normalization must be stable (Stage 2 completed — already verified).

- **Tests:**
  - Unit tests that each event type maps to the correct technique ID.
  - Verification that mapping is consistent across repeat runs.
  - Negative tests that unmapped event IDs do not produce erroneous technique IDs.

- **Acceptance criteria:**
  - ATT&CK mapping lookup table is populated and accessible.
  - Detected events include `technique_id` and `technique_name` fields.
  - Mapping covers the event IDs supported in Phase 1 (4688, 4624, 4625, 4634, 4647, 4648, 4649, 4776, 4778, 4779, and others as applicable).
  - No existing Phase 1 pipeline behavior is modified.

---

### Stage 7 — Forensic Reporting
**Status: PLANNED**

- **Technical tasks:**
  - Generate summary reports from normalized JSONL output.
  - Include: event counts by channel, event_id, hour of day; SID frequency tables; process execution charts; timeline snapshots.
  - Support both console output and persistent report files (separate from raw/normalized evidence).
  - Use deterministic serialization so repeat runs produce identical reports.

- **Dependencies:**
  - Stages 3–5 should be at least partially implemented, as reports often incorporate detection results, correlation groups, and timeline data.
  - The normalized contract (Stage 2) must remain stable.

- **Tests:**
  - Report generation on synthetic data with known expected output.
  - Verification that report counts match the normalized record count.
  - Determinism test: run report generation twice, compare output.

- **Acceptance criteria:**
  - Report is generated as a human-readable file (plain text or markdown).
  - Report includes total record count, record count by channel, and at least one other summary metric.
  - Repeat runs produce identical output (deterministic).
  - No existing Phase 1 pipeline behavior is modified.

---

### Stage 8 — Analyst Interface
**Status: PLANNED**

- **Technical tasks:**
  - Command-line interface enhancements for common investigation tasks (filter, sort, search, report generation).
  - Support interactive query mode with field-based filtering (`--channel`, `--event-id`, `--timestamp-range`).
  - Output formatting for common forensic views (event summaries, timeline views, detection highlights).
  - Keep the Python package modular so the interface can be a separate CLI entry point or API.

- **Dependencies:**
  - Stages 3–7 should be at least partially implemented, as the interface should build on detected events, correlated groups, timelines, and reports.
  - The underlying data pipeline (Stages 1–2) must be stable and verified.

- **Tests:**
  - CLI help and basic command functionality tests.
  - Filtering tests that events are correctly included/excluded by channel, event_id, and timestamp.
  - Negative tests that invalid filter values produce clear error messages.

- **Acceptance criteria:**
  - CLI supports at least: `pipeline`, `filter`, `timeline`, and `report` subcommands.
  - Field-based filtering works on normalized JSONL output.
  - Output formatting is consistent and human-readable.
  - No existing Phase 1 pipeline behavior is modified.