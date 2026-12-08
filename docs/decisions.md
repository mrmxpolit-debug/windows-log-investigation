# Decisions

## JSONL for raw and normalized events

**Decision:** Use newline-delimited JSON with one event per line.

**Reason:** JSONL is append-friendly, streamable, easy to validate line by
line, and preserves record ordering. It avoids loading a full evidence set
into memory.

**Consequence:** Blank lines and malformed JSON are treated as errors; the
pipeline does not silently skip them.

## SHA-256 for evidence and output integrity

**Decision:** Use SHA-256 for source fingerprints and output hashes.

**Reason:** It provides a stable content identifier and detects source
changes during processing.

**Consequence:** SHA-256 is an integrity control, not a complete
chain-of-custody system. Collection and handling records remain outside this
phase.

## Identifier fields are source text

**Decision:** Preserve `event_id`, `record_id`, `process_id`, and
`parent_process_id` as source text.

**Reason:** This avoids lossy numeric conversion, preserves hexadecimal
process identifiers, and avoids precision concerns for large record IDs.

## Stable normalized schema

**Decision:** Always emit the same 20 fields and use `null` for unavailable
values.

**Reason:** A consistent shape simplifies downstream validation and prevents
consumers from guessing whether a field exists.

**Consequence:** `schemas/normalized_event.schema.json` requires all fields
but allows null where appropriate.

## Timestamp strategy

**Decision:** Preserve the original timestamp and only produce
`timestamp_utc` when the source has an explicit timezone.

**Reason:** Assuming a local timezone for naive timestamps could create false
forensic conclusions. Fractional precision is retained because Windows
timestamps commonly include 100-nanosecond fractions.

**Consequence:** Naive timestamps have `timestamp_utc: null` and are
documented as such.

## Provenance strategy

**Decision:** Embed `source_file`, `source_sha256`, `record_id`, and
`event_id` in every normalized event; hash the source before and after
processing.

**Reason:** Every normalized record must be traceable to its evidence and
the pipeline must detect source changes.

## Host strategy

**Decision:** Treat `computer` as authoritative and preserve its casing.
Define `host` as the lowercase canonical form.

**Reason:** This provides one documented comparison form without discarding
the original host value.

## No SID resolution or fabricated identities

**Decision:** Do not perform external SID lookups and do not infer usernames
from SIDs.

**Reason:** Unresolved SIDs are evidence; replacing them with guessed names
would be fabrication. Usernames are populated only from actual source
account-name fields.

## Atomic output publication

**Decision:** Write outputs to a temporary file in the destination directory
and publish with `os.replace` only after validation succeeds.

**Reason:** A failed run must not leave a partial output that could be
mistaken for complete evidence.

## Synthetic test fixture policy

**Decision:** Use clearly labeled synthetic XML fixtures for unit and
integration testing; keep expected outputs alongside them.

**Reason:** Synthetic fixtures avoid exposing or corrupting real evidence and
make edge cases (duplicate event-data keys, missing optional fields, invalid
timestamps) reproducible.

**Consequence:** Fixture-based integration tests use an injected controlled
EVTX record source; real binary EVTX parsing is validated separately against
the supplied evidence files.

## Evidence and report tracking

**Decision:** Do not ignore `evidence/` or `reports/` in `.gitignore`.

**Reason:** Ignoring evidence or reports could hide critical artifacts.
Only local environments, caches, and temporary files are ignored.

## Scope boundary for Phase 1

**Decision:** Do not implement detection, correlation, MITRE ATT&CK mapping,
timelines, reporting, case management, or dashboards in Phase 1.

**Reason:** These depend on a verified normalized foundation and belong to
later phases.
