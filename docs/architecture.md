# Architecture

Phase 1 is a staged pipeline with explicit validation at each boundary.

```
EVTX file
  -> ingestion
  -> raw JSONL
  -> normalization
  -> JSON Schema validation
  -> verified normalized JSONL
```

## Ingestion

`src/ingestion/evtx_reader.py` is the historical ingestion stage.

Responsibilities:

- Read EVTX records with `python-evtx`.
- Compute the source file SHA-256 before processing.
- Recompute it after processing and fail if the source changed.
- Produce one JSON object per line.
- Validate that every published line is valid JSON.
- Compare source and output counts.
- Write to a temporary file and publish with `os.replace` only after checks.

Raw records retain the legacy shape:

- `event_id`
- `record_id`
- `provider`
- `channel`
- `computer`
- `timestamp`
- `user_sid`
- `event_data`
- `user_data_xml`
- `source_file`
- `source_sha256`

This stage is intentionally unchanged by the standardized normalization
work so existing behavior and tests remain stable.

## Raw events

Raw JSONL is the boundary between ingestion and normalization. Each line is
one Windows event. Duplicate `EventData/Data` names become arrays in source
order. Blank lines and malformed JSON are errors, never silently skipped.

`src/normalization/pipeline.py::verify_raw_jsonl` revalidates raw records
before normalization.

## Normalization

`src/normalization/normalizer.py` creates the standardized 20-field event
contract documented in `docs/normalization.md`.

Key properties:

- Stable field set across event types.
- Identifier values preserved as source text.
- Missing values represented as `null`.
- Event-specific mapping for Event ID 4688 and common authentication events.
- Generic process/user mapping only from known event field names.
- No external SID lookup and no fabricated usernames.
- `computer` retained as authoritative; `host` is its lowercase canonical
  form.
- Original timestamp preserved; UTC conversion occurs only when an explicit
  timezone is present.
- Provenance retained in every record.

`normalize_raw_event()` adapts the legacy raw shape, while
`normalize_event()` works directly from event XML.

## Schema validation

`schemas/normalized_event.schema.json` is a JSON Schema 2020-12 document.
It defines required fields, nullable optional fields, timestamp format,
event-data value shapes, and the SHA-256 provenance pattern.

`validate_event()` uses `jsonschema` with format checking and raises a
`SchemaValidationError` containing all violations.

## Pipeline coordination

`src/normalization/pipeline.py` implements the complete path:

1. Verify the EVTX header and size.
2. Run ingestion into raw JSONL.
3. Verify every raw record.
4. Normalize and schema-validate every record.
5. Verify counts and source integrity again.
6. Atomically publish normalized JSONL.

`process_evtx()` returns source, raw, and normalized counts plus SHA-256
digests. `tools_validate_phase1.py` independently revalidates stored outputs.

## Determinism

Normalized events are serialized with sorted keys, compact separators, and
UTF-8 encoding. No random identifiers or environment-dependent timestamps
are inserted. Running the same input twice produces byte-identical raw and
normalized outputs in the real-evidence validation.

## Future processing components

The following package placeholders exist but contain no Phase 1
functionality and must not be treated as implemented:

- `src/correlation/`
- `src/mapping/`
- `src/timeline/`
- `src/reporting/`
- `src/interface/`

**Phase 2 (Detection Engine) is implemented in `src/detections/`:**
- `src/detections/models.py` — data contracts (DetectionRule, DetectionFinding, EvidenceReference, etc.)
- `src/detections/engine.py` — rule evaluation engine (9 operators, AND/OR, threshold/time-window)
- `src/detections/offline_adapter.py` — consumes Phase 1 JSONL, runs detection, exports findings
- `src/detections/live_adapter.py` — Windows-only live collection from Windows Event Log channels
- `src/detections/exports.py` — shared finding export helpers (JSONL/CSV)
- 12 production detection rules in `configs/rules/` covering 8 required scenarios

Phase 1 does not implement correlation, MITRE ATT&CK mapping automation,
timelines, reporting, case management, or a dashboard.
