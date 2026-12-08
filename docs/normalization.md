# Normalized Event Contract (Phase 1)

This document describes the standardized event produced by
`src/normalization/normalizer.py`. It is separate from the historical
raw-event shape emitted by `src/ingestion/evtx_reader.py`, which remains
unchanged.

## Pipeline position

```
EVTX evidence -> ingestion -> raw event -> normalization -> schema validation
```

`normalize_event(xml_text, source_file, source_sha256)` normalizes one raw
Windows event XML document. `normalize_raw_event(raw_event)` adapts the
dictionary currently produced by the ingestion stage. No function modifies
the original EVTX file.

## Field rules

All 20 fields are always present so downstream consumers can rely on a stable
shape. Missing values are `null`; they are never guessed or fabricated.

| Field | Source / rule |
| --- | --- |
| `event_id` | `System/EventID`, preserved as source text |
| `record_id` | `System/EventRecordID`, preserved as source text |
| `timestamp` | Original `System/TimeCreated/@SystemTime`, verbatim |
| `timestamp_utc` | Deterministic ISO 8601 UTC conversion, or `null` |
| `provider` | `System/Provider/@Name` |
| `channel` | `System/Channel` |
| `computer` | `System/Computer`, authoritative host value, original case |
| `host` | `computer` lowercased; canonical host form |
| `user_sid` | Event-specific SID field, else `System/Security/@UserID` |
| `user_name` | Event-specific account name only; never derived from a SID |
| `domain` | Event-specific account domain only |
| `process_name` | Basename of `process_path` when available |
| `process_path` | Actual process image/path field |
| `process_id` | Process identifier as source text (hex form preserved) |
| `parent_process_id` | Parent/creator process identifier as source text |
| `command_line` | Command line from an actual event field |
| `event_data` | All `EventData/Data` values; duplicate names become arrays |
| `user_data` | Extracted `UserData` tree, or `null` |
| `source_file` | Provenance supplied by the caller |
| `source_sha256` | Provenance supplied by the caller (64 hex characters) |

## Timestamp handling

- The exact source string is preserved in `timestamp`.
- An explicit `Z`, `+HH:MM`, `+HHMM`, or `+HH` offset is converted to UTC.
- Fractional seconds are preserved in `timestamp_utc`, including precision
  beyond microseconds.
- A naive timestamp (no timezone designator) is **not** assumed to be UTC.
  `timestamp` is preserved and `timestamp_utc` is `null`.
- A missing timestamp produces `null` for both fields.
- A malformed non-empty timestamp raises `NormalizationError`; it is not
  silently discarded.

## User handling

No external SID lookup is performed. An unresolved SID remains in `user_sid`
and `user_name` stays `null`. For Event ID 4688 the creator fields
`SubjectUserSid`, `SubjectUserName`, and `SubjectDomainName` are preferred,
with `Target*` and then `System/Security/@UserID` as fallbacks. Authentication
events (for example 4624/4625) prefer `Target*` because the target account is
the logon subject.

## Process handling (Event ID 4688)

The mapping follows actual 4688 fields:

| Normalized field | 4688 field |
| --- | --- |
| `process_path` | `NewProcessName` (falls back to `ProcessPath`/`Image`) |
| `process_name` | basename of `process_path` |
| `process_id` | `NewProcessId` |
| `parent_process_id` | `ParentProcessId`, else creator `ProcessId` |
| `command_line` | `CommandLine` (legacy `ProcessCommandLine` accepted) |
| `user_sid` | `SubjectUserSid`, then `TargetUserSid`, then Security `UserID` |

Fields absent from the source remain `null`.

## Host handling

`computer` is authoritative and retains original casing.
`host` is the canonicalized (lowercase) form of `computer`. Consumers should
join or compare on `host`; `computer` exists for provenance and display.

## Provenance

Every event retains `source_file`, `source_sha256`, `record_id`, and
`event_id`, allowing traceability back to the original evidence.

## Schema and validation

The formal schema is `schemas/normalized_event.schema.json`
(JSON Schema 2020-12). Validation uses `jsonschema` with format checking:

```python
from src.normalization.normalizer import validate_event
validate_event(event)
```

Validation raises `SchemaValidationError` with all violations listed.

## Synthetic fixtures

`tests/fixtures/phase1/` contains synthetic XML documents only. They are
clearly labeled as synthetic and are not derived from real evidence.
`tests/expected/phase1/` contains the deterministic expected output for each
fixture.
