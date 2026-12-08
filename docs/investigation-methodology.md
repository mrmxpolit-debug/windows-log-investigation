# Investigation Methodology

## Evidence preservation

- Original EVTX files are treated as immutable evidence.
- Processing reads source files and writes to separate report directories.
- Source and output paths are checked so normalized output cannot overwrite
  source evidence.
- The pipeline hashes the source before and after processing.
- The pipeline never modifies EVTX evidence.

## SHA-256

SHA-256 is used to:

- Identify the source evidence.
- Detect source changes during processing.
- Embed provenance in every raw and normalized record.
- Compare deterministic repeat-run outputs.

SHA-256 alone is not a complete chain-of-custody system. It can show that
content matches a digest, but it does not establish who collected or handled
the evidence, when collection occurred, or whether the host was compromised.
Those controls are outside Phase 1.

Reference hashes:

- `Security.evtx`:
  `caa066f5a20177b29dbca57e87bc58eaf492b1b220c3a154970a42dc6f8f4e7d`
- `PowerShell-Operational.evtx`:
  `f6233ee6e6a1cc2b28a70196ff5e502f64e0dfa61ddfa7674e3fb5404e153ea6`

## Provenance

Every normalized record retains:

- `source_file`
- `source_sha256`
- `record_id`
- `event_id`

The raw JSONL stage retains the same source provenance. Counts at every
stage must match the source record count; a mismatch fails the pipeline
instead of publishing a partial result.

## Timestamp handling

- The original `SystemTime` value is preserved verbatim in `timestamp`.
- Explicit UTC/offset timestamps are converted to ISO 8601 UTC in
  `timestamp_utc`.
- Fractional-second precision is preserved.
- Naive timestamps are not assigned a timezone; `timestamp_utc` is `null`.
- Missing timestamps produce `null` in both fields.
- Malformed non-empty timestamps raise an explicit normalization error.

## Normalization

Normalization maps source fields into the stable contract without inventing
values. Event-specific handling includes:

- Event ID 4688 process creation fields.
- Common authentication events using target-account fields.
- Generic process mapping only from known source field names.

Unresolved SIDs are preserved. Usernames are only populated from source
account-name fields. Process names are derived from an actual process path
when a path exists.

## Validation

Validation occurs at each boundary:

1. Ingestion checks JSONL validity and source/output count consistency.
2. Raw validation checks required raw fields and provenance.
3. Normalization checks timestamps and field extraction.
4. Schema validation checks the formal normalized contract.
5. Stored-output validation rechecks schema, counts, provenance, timestamp
   policy, and deterministic hashes.

Any failure stops publication of the final output.

## Synthetic fixtures

Synthetic XML fixtures are clearly labeled in `tests/fixtures/phase1/` and
are not real forensic evidence. Expected normalized outputs live in
`tests/expected/phase1/`.

## Limitations

- No external SID resolution.
- No audit-policy or Sysmon configuration management.
- No detection, correlation, timeline, reporting, case management, or
  dashboard.
- Real-evidence validation is limited to the supplied Security and
  PowerShell Operational logs.
- SHA-256 is an integrity check, not a full chain-of-custody system.
