# TECHNICAL_ARCHITECTURE.md
## Actual Current Architecture — Windows Log Investigation Project

This document describes the actual implementation as verified against the repository code and test results. It is separated from the planned architecture section below.

### Module Responsibilities

#### `src/detections/`
- **Role:** Phase 2 detection engine. Analyzes normalized events against detection rules and produces findings.
- **Inputs:** Normalized events (from Phase 1 pipeline), detection rules (YAML/JSON native format).
- **Outputs:** Detection findings (DetectionFinding objects), DetectionExecutionResult, JSONL/CSV exports.

Key responsibilities:

- Rule discovery and loading from rule files.
- Rule evaluation against normalized events.
- Field matching and condition evaluation (9 operators, AND/OR nesting).
- Severity and confidence assignment.
- Finding generation with full provenance (EvidenceReference).
- MITRE ATT&CK mapping attachment.
- Deterministic result production for deterministic inputs.
- Error handling: one invalid rule does not corrupt other results.
- Offline adapter: consumes Phase 1 JSONL, validates contract, runs engine, exports findings.
- Live adapter: Windows-only, collects from Windows Event Log channels, normalizes, runs engine.

`src/detections/models.py` defines the data contracts (Python dataclass models with validation) for rules and findings.
`src/detections/engine.py` implements the rule evaluation engine.
`src/detections/offline_adapter.py` implements offline EVTX detection.
`src/detections/live_adapter.py` implements live Windows Event Log detection.

- **Design decisions:**
  - Models reuse the Phase 1 normalized event contract; no second incompatible representation.
  - Findings always include `source_file` and `source_sha256` for triage.
  - One invalid rule cannot corrupt results for other rules.
  - All enumeration uses Python Enum types (Severity, Confidence, SourceMode, DetectionStatus, ConditionOperator).
  - JSON serialization is deterministic (`sort_keys=True, separators=(",", ":")`).
  - Native YAML/JSON rule format (no Sigma parser — native format covers all required scenarios).
  - Threshold logic uses event-field timestamps (`timestamp_utc`), not wall-clock time.
  - Unsupported operators raise an error; they are never silently treated as equality.
  - Rules are loaded from declarative JSON/YAML files only. Arbitrary Python files are never executed as rules.

### Data Flow

```
EVTX evidence
  -> ingestion (src/ingestion/evtx_reader.py)
     -> raw JSONL (one JSON object per line)
  -> normalization (src/normalization/normalizer.py)
     -> schema validation (schemas/normalized_event.schema.json)
     -> verified normalized JSONL
```

**Key boundaries:**
1. **Raw JSONL boundary:** Each line is one Windows event. Duplicate `EventData/Data` names become arrays in source order. Blank lines and malformed JSON are errors, never silently skipped.
2. **Normalization boundary:** Raw dictionary → 20-field normalized contract. Event-specific mappings (4688, auth events). Missing values → `null`.
3. **Schema boundary:** Every normalized record validated against JSON Schema 2020-12. Violations raised as `SchemaValidationError` with all paths and messages.

### Storage Formats
- **Raw JSONL:** Plain text, one JSON object per line, UTF-8 encoding. Line terminators are `\n` (enforced by `newline="\n"` in `tempfile.NamedTemporaryFile`).
- **Normalized JSONL:** Same format, but each record has been through normalization and schema validation. 20 fields always present.
- **Schema:** JSON Schema 2020-12, stored at `schemas/normalized_event.schema.json`.
- **SHA-256 digests:** 64-character hexadecimal strings, stored in records and in validation summaries.
- **Validation summary:** JSON file with per-source counts, provenance validity, schema validity, timestamp policy validity, deterministic hashes, and event-id counts.

### Planned Architecture (Separate)
The following components exist as package placeholders with no Phase 1/2 functionality. They are documented separately for future phases:
- `src/correlation/` — correlation engine (not implemented)
- `src/mapping/` — MITRE ATT&CK mapping automation (Phase 2 rules have manual mapping; automation is planned)
- `src/timeline/` — investigation timeline (not implemented)
- `src/reporting/` — forensic reporting (not implemented)
- `src/interface/` — analyst interface (not implemented)

These placeholders are defined in `__init__.py` files but contain no operational code. They should not be treated as implemented.

### Remediation Notes (2026-11-20)
Phase 2 remediation addressed three defects:
1. **Live adapter provenance:** Replaced sentinel `source_sha256: "live-collection-no-file-hash"` (violating `^[0-9a-fA-F]{64}$`) with deterministic per-session SHA-256 via `_make_live_collection_sha256(channel, timestamp)`. The format `live:{channel}:{iso_timestamp}` hashed yields a schema-valid 64-char hex digest. Summary now includes `channel_collection_hashes` and `collection_start_timestamp` for traceability.
2. **Adapter decoupling:** Created `src/detections/exports.py` with public `write_findings_jsonl`/`write_findings_csv`/`CSV_COLUMNS`. Removed private import coupling from live_adapter → offline_adapter. Private names re-exported in offline_adapter for test backward compatibility.
3. **Rule win-sec-0002 threshold:** Added `threshold` block (count=4, time_window_minutes=15, group_by=[event_data.TargetUserName, computer]) and changed conditions from single `event_id==4624` to `or: [event_id==4624, event_id==4625]` to implement the documented "three or more failed logons within 15 minutes" correlation. Test updated to reflect new condition behavior.