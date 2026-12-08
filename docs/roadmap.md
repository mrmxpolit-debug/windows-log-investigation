# Development Roadmap

This roadmap is a working plan based on the 8 December 2026 project audit. It does not imply that planned work is already implemented.

## Step 0 — Establish a trustworthy repository baseline

- [ ] Import the actual local project source and documentation.
- [ ] Review local Git history, branches, remotes, and uncommitted changes before reconciling with GitHub.
- [ ] Keep original forensic evidence read-only and exclude raw evidence from ordinary commits.
- [ ] Add dependency and environment instructions based on the real project files.
- [ ] Re-run the existing tests and compile check on the imported checkout.
- [ ] Record reproducible baseline commands and results.

**Exit condition:** GitHub contains the verified project source, a reproducible setup, and a documented test baseline.

## Step 1 — Reconfirm Phase 1 and Phase 2

- [ ] Validate EVTX/XML ingestion behavior.
- [ ] Validate normalized event fields, UTC timestamp handling, and source provenance.
- [ ] Re-run schema validation and negative-case tests.
- [ ] Re-run all 12 detection rules against controlled fixtures.
- [ ] Reproduce the previously reported event and finding totals where the evidence set permits.
- [ ] Document any differences from the historical 287-test baseline.

**Exit condition:** The Phase 1/2 foundation is reproducible from a clean checkout.

## Step 2 — Implement Phase 3 in small, testable increments

The audit lists specifications for architecture, data contracts, detection engine, offline and live adapters, rule schema, export, tests, integration, deployment, security, and operations.

Suggested order:

1. Architecture boundaries and data contracts.
2. Detection engine interfaces and rule schema.
3. Offline adapter and deterministic fixture-based tests.
4. Export contract and validation.
5. Integration tests and end-to-end pipeline.
6. Security controls, deployment, and operational behavior.
7. Live adapter only after offline behavior and safety controls are established.

For each increment:
- Map specification requirements to code and tests.
- Preserve deterministic behavior and provenance.
- Add negative, malformed-input, and boundary tests.
- Document decisions and compatibility expectations.
- Do not mark a specification complete until its acceptance tests pass.

**Exit condition:** Phase 3 components are integrated and validated end to end, with gaps explicitly documented.

## Step 3 — Investigation workflow and reporting

- [ ] Define case and evidence metadata requirements.
- [ ] Design event correlation and timeline behavior.
- [ ] Preserve links from findings back to source records.
- [ ] Define analyst review and disposition workflow.
- [ ] Specify report formats and reproducibility requirements.
- [ ] Validate report output against controlled investigation scenarios.

**Exit condition:** An analyst can trace each reported finding to source evidence and documented processing steps.

## Step 4 — Security and operational hardening

- [ ] Threat-model evidence ingestion and rule execution.
- [ ] Define safe handling for untrusted input and exported files.
- [ ] Establish dependency and vulnerability review.
- [ ] Define logging, error handling, resource limits, and failure recovery.
- [ ] Test on representative Windows environments and controlled evidence sets.
- [ ] Document supported platforms, limitations, and release criteria.

**Exit condition:** Security and operational claims are backed by repeatable tests and documented limitations.

## Release discipline

A feature is complete only when implementation, tests, documentation, and evidence agree. Historical audit figures must not be presented as current results unless reproduced on the current commit.
