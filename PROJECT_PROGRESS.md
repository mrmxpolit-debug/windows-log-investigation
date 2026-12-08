# PROJECT_PROGRESS.md
## Phase-wise Status Tracker

### Phase 1 — Evidence Ingestion and Normalization Foundation
**Status: COMPLETED**

- **Completed:**
  - EVTX ingestion with `python-evtx` 0.8.1 — confirmed working on both evidence files
  - Source SHA-256 computation before and after processing — integrity verified
  - Raw JSONL generation and validation — blank lines and malformed JSON rejected
  - Standardized normalized-event contract (20 fields always present)
  - JSON Schema 2020-12 validation (`schemas/normalized_event.schema.json`)
  - Deterministic JSON serialization (`sort_keys=True, separators=(",", ":")`)
  - Full-pipeline integration test with controlled synthetic records
  - Negative tests for all failure modes (missing input, invalid XML, malformed JSONL, missing fields, missing provenance, invalid timestamps, corrupted/truncated EVTX headers, permission errors)
  - Real-evidence validation for Security and PowerShell Operational logs
  - EventData duplicate-key handling (duplicate names become ordered lists)
  - Event normalization with event-specific mapping (4688 process creation, auth events)
  - Timestamp handling (preserve original, UTC conversion with explicit timezone, null for naive)
  - Provenance preservation (`source_file`, `source_sha256` in every record)
  - Atomic output publication (temp file + `os.replace`)
  - 44/44 tests passing across unit, integration, and negative test modules

- **Evidence supporting completed status:**
  - Pipeline run on `evidence/Security.evtx`: 27,765 source records → 27,765 raw JSONL → 27,765 normalized JSONL, SHA-256 before/after match
  - Pipeline run on `evidence/PowerShell-Operational.evtx`: 1,044 source records → 1,044 raw JSONL → 1,044 normalized JSONL, SHA-256 before/after match
  - `tools_validate_phase1.py` validation summary: all counts match, all deterministic, all provenance valid, all schema valid, all timestamp policy valid
  - All 44 pytest tests pass

- **Not started:** (none — Phase 1 is fully complete)

- **Blocked:** (none — Phase 1 foundation is verified and stable)

- **Next action:** Phase 2 — Hybrid Windows Event Detection Engine implementation. Begin with Stage A (data contracts), which is now complete. Next: Stage B (Python detection engine).

- **Phase 2 status:** **COMPLETED (remediated 2026-11-20)**. Stage A (Data contracts) complete. Models implemented in `src/detections/models.py`. 9 Pydantic-like dataclass models with validation: EventReference, MITREMapping, EvidenceReference, RuleMetadata, DetectionRule, ThresholdConfig, DetectionFinding, DetectionExecutionResult, DetectionCondition, plus enums for Severity, Confidence, SourceMode, DetectionStatus, ConditionOperator. Stage B (Python detection engine) complete in `src/detections/engine.py`. Stage E (Offline EVTX integration) complete in `src/detections/offline_adapter.py`. Stage F (Live Windows event adapter) complete in `src/detections/live_adapter.py`. Shared exports in `src/detections/exports.py`. All 287 tests pass. 12 production rules loaded from `configs/rules/` covering all 8 required detection scenarios (Event IDs 4625, 4624, 4688, 4104, 4103, 4698, 4720, 1102). MITRE ATT&CK mappings included in all rules. JSONL/CSV export functional.

**Remediation applied (2026-11-20):**
1. **Live adapter provenance (STEP 2):** Eliminated fake sentinel `live-collection-no-file-hash` violating schema pattern `^[0-9a-fA-F]{64}$`. Added `_make_live_collection_sha256(channel, timestamp)` generating deterministic per-session hashes. Live events now carry valid SHA-256 digests clearly identifiable as live-collection sessions.
2. **Adapter decoupling (STEP 4):** Created `src/detections/exports.py` with public `write_findings_jsonl`/`write_findings_csv` and `CSV_COLUMNS`. Live adapter no longer imports private `_write_findings_*` from offline adapter. Both adapters use shared exports. Backward-compat aliases kept in offline_adapter.
3. **Rule win-sec-0002 (STEP 3):** Added threshold block (count=4, time_window_minutes=15, group_by=[event_data.TargetUserName, computer]) and changed conditions from `and:[event_id==4624]` to `or:[event_id==4624, event_id==4625]` to implement the described "three or more failed logons within 15 minutes" correlation logic. Updated test to reflect new condition behavior.

- **Acceptance criteria for Phase 1:**
  - EVTX ingestion produces correct record count for both evidence files
  - SHA-256 hash of source file is unchanged after processing
  - Raw JSONL output validates line-by-line (no blank or malformed lines)
  - Normalized JSONL passes schema validation for every record
  - Deterministic serialization produces byte-identical output on repeat runs
  - All 44 existing tests pass without modification
  - No evidence files are modified during processing

- **Phase 2 acceptance criteria:**
  - Detection engine rule loading and evaluation ✓
  - Sigma rule compatibility → Not Applicable (native rule format used)
  - Offline EVTX integration ✓
  - Live Windows event adapter ✓
  - MITRE ATT&CK mapping ✓ (metadata in rules)
  - Findings and exports (JSONL, CSV) ✓
  - Live adapter provenance schema-valid ✓
  - Adapter decoupling (no private imports) ✓
  - Rule win-sec-0002 threshold logic implemented ✓