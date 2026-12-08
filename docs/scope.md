# Scope

## Supported sources

Phase 1 supports Windows EVTX files that `python-evtx` can read. Real-evidence
validation covers:

- `evidence/Security.evtx`
- `evidence/PowerShell-Operational.evtx`

## Supported events

All records that can be ingested are normalized into the stable contract.
Event-specific mapping exists for:

- Event ID 4688 — process creation.
- Authentication/security events including 4624, 4625, 4634, 4647, 4648,
  4649, 4776, 4778, and 4779 — target-account fields are preferred.

Other event IDs are preserved with generic extraction from known process,
user, and event-data fields. Unavailable values remain `null`.

## Current features

**Phase 1 (Evidence Ingestion & Normalization):**
- EVTX ingestion.
- Source SHA-256 before/after processing.
- Raw JSONL generation and validation.
- Standardized normalized events.
- JSON Schema 2020-12 validation.
- Provenance preservation.
- Record-count consistency checks.
- Atomic output publication.
- Deterministic serialization.
- Synthetic fixtures and expected outputs.
- Unit, integration, and negative tests.
- Stored-output validation utility.

**Phase 2 (Hybrid Windows Event Detection Engine):**
- Detection engine with data contracts (DetectionRule, DetectionFinding, EvidenceReference, etc.)
- Python rule evaluation engine: 9 operators (==, !=, >, <, >=, <=, contains, startswith, endswith), AND/OR logic, threshold/time-window
- Offline adapter: consumes Phase 1 JSONL, validates contract, exports findings (JSONL/CSV/summary)
- Live adapter: Windows-only, collects from Windows Event Log channels (win32evtlog), same normalized contract
- 12 production detection rules covering 8 required scenarios (Event IDs 4625, 4624, 4688, 4104, 4103, 4698, 4720, 1102)
- MITRE ATT&CK technique mappings in all rules
- Deterministic finding IDs with full provenance
- Shared export utilities (JSONL/CSV) via `src/detections/exports.py`

## Unsupported functionality

Not implemented in Phase 1:

- Correlation engine.
- MITRE ATT&CK mapping automation (Phase 2 rules have manual mapping; automation is planned for Stage 6).
- Timeline engine.
- Reporting.
- Case management.
- Dashboard.
- Windows audit-policy configuration.
- Sysmon configuration or Sysmon collection.
- External SID/account lookup.

## Configuration status

- Windows audit policy configuration: **Not implemented.**
- Sysmon configuration: **Not implemented.**

No fake configuration files are provided.

## Future phases

Phase 2 may add detection, correlation, ATT&CK mapping, timelines,
reporting, case management, or a dashboard on top of the verified normalized
contract. None of those features is available now.
