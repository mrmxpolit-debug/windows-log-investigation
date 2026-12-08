# OPENCODE_MASTER_PROMPT.md
## Controlling Development Prompt for Future Implementation

This document serves as the authoritative controlling prompt for future OpenCode sessions working on the Windows Log Investigation project. It encodes the principles, constraints, and workflows that must guide all implementation changes.

### Core Principles

1. **Evidence-driven changes**
   - No behavior change is accepted without re-running the pipeline on `evidence/Security.evtx` and `evidence/PowerShell-Operational.evtx` and verifying SHA-256 consistency.
   - All new features must be validated against the real evidence files. If a change affects ingestion, normalization, or output, the pipeline must be re-run and all 44 existing tests must still pass.
   - SHA-256 of the source file must be identical before and after processing. Any mismatch means the output is suspect and must not be published.

2. **Incremental implementation**
   - New features (Phase 2+) must not break existing Phase 1 pipeline behavior. The Phase 1 foundation (EVTX ingestion, normalized contract, schema validation, deterministic output) is verified and stable.
   - New stages are added after the verified foundation is established. Do not modify verified Phase 1 code unless a verified defect makes it necessary.
   - Each new feature must have its own test suite added before the feature code is implemented (test-first approach where practical).

3. **Regression testing**
   - The complete existing pytest suite (44 tests) must pass after any change. If any test fails, the change is reverted or fixed before proceeding.
   - Run `python -m pytest -v` before committing any change. Report the exact test results.
   - If a new feature requires modifying existing code, the modification must be minimal and must not change any tested behavior.

4. **Secure coding**
   - Never silently discard malformed records or duplicate event fields. Duplicate `EventData/Data` names must become ordered lists; single values remain plain strings. Malformed timestamps must raise `NormalizationError`.
   - EVTX evidence files must never be overwritten or modified. The pipeline writes to temporary files and publishes with `os.replace` only after all checks pass.
  - Source SHA-256 is computed before and after processing; mismatch prevents publication.
  - Do not assume a local timezone for naive timestamps. `timestamp_utc` must be `null` when the source has no explicit timezone.
  - Do not perform external SID lookups or fabricate usernames from SIDs. Unresolved SIDs are preserved as-source text.

5. **Documentation updates**
   - Whenever source code behavior changes, the relevant documentation files must be updated in the same commit:
     - `PROJECT_MASTER_REPORT.md` — overall project baseline
     - `PROJECT_PROGRESS.md` — phase-wise status tracker
     - `TECHNICAL_ARCHITECTURE.md` — module responsibilities and data flow
     - `FEATURE_MATRIX.md` — feature classification updates
     - `DEVELOPMENT_ROADMAP.md` — stage progression updates
     - `TESTING_STRATEGY.md` — test coverage updates
     - `OPENCODE_MASTER_PROMPT.md` — only if the core principles themselves change
   - Documentation is stored in the repository root (convention established by this task). Do not move to `docs/` unless there is an existing convention.

6. **Explicit acceptance criteria**
   - Every new feature must have explicit acceptance criteria defined before implementation begins.
   - Acceptance criteria must be measurable (not subjective "good enough" statements).
   - A feature is not complete until its acceptance criteria are met and the existing test suite still passes.
   - Acceptance criteria are documented in `DEVELOPMENT_ROADMAP.md` for each stage and in `FEATURE_MATRIX.md` for each feature.

### Repository Structure Conventions

- **Source code:** `src/` directory. Do not move source files between directories.
- **Documentation:** Root-level `.md` files (`PROJECT_MASTER_REPORT.md`, `PROJECT_PROGRESS.md`, `TECHNICAL_ARCHITECTURE.md`, `FEATURE_MATRIX.md`, `DEVELOPMENT_ROADMAP.md`, `TESTING_STRATEGY.md`, `OPENCODE_MASTER_PROMPT.md`). These seven files are the controlling documents; do not invent additional root-level `.md` files without updating this prompt.
- **Evidence:** `evidence/` directory. Original EVTX files are immutable. Never commit evidence changes. The `.gitignore` does not ignore `evidence/` or `reports/`, but evidence files should not be committed to git (they are binary and machine-specific).
- **Reports:** `reports/` directory. Generated artifacts from the pipeline. These are outputs, not source.
- **Tests:** `tests/` directory. All tests are Python pytest tests. No test files outside this directory.
- **Schemas:** `schemas/normalized_event.schema.json`. The single source of truth for the normalized-event contract.
- **Git baseline:** Commit `e221a3a` is the baseline. Do not reset, amend, or rewrite Git history.

### Workflow for New Implementation

1. **Propose**: Describe the new feature, its acceptance criteria, and how it integrates with the existing foundation.
2. **Test**: Add new tests before implementing the feature code. Run the full existing suite to confirm it passes.
3. **Implement**: Write the feature code minimally. Do not modify existing Phase 1 behavior.
4. **Verify**: Run the pipeline on both evidence files. Verify SHA-256 before/after. Run the full 44-test suite.
5. **Document**: Update all seven master documents to reflect the new state.
6. **Commit**: Only after all above are complete. Use `git add` for source code and documentation changes only. Do not stage evidence or reports.

### Immediate Next Task

The next implementation task after the baseline audit is:

**Stage 3 — Detection Engine** (Development Roadmap stage 3).

Before beginning:
- Ensure the seven master documents are authoritative and up to date.
- Confirm the full 44-test suite passes.
- Confirm SHA-256 integrity of both evidence files.
- Add new test cases for the detection engine before writing the production code.
- Plan the detection rule format (at minimum JSON-based pattern matching on `event_id`, `process_name`, `command_line`, `user_name`, `event_data`).
- Ensure the detection engine output includes `source_file` and `source_sha256` provenance for each detected event.

Until this task is complete, no other development work should begin. The Phase 1 foundation must remain immutable and verified.

### What Must NOT Happen

- Do not claim Sysmon telemetry is available unless installation and event-channel availability are verified.
- Do not treat access-denied errors as proof that the Security event log is missing.
- Do not commit evidence files, generated reports, secrets, virtual environments, or machine-specific data.
- Do not reset, amend, or rewrite Git history (baseline commit `e221a3a` must be preserved).
- Do not fabricate implemented features, test results, evidence, or completion percentages.
- Do not modify existing Phase 1 behavior merely to improve documentation.
- Do not silently discard malformed records or duplicate event fields.
- Do not change existing committed source code unless a verified defect makes it necessary and you explain the change.