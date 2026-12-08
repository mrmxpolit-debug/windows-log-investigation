# Windows Log Investigation & Digital Forensics Platform

A Python-based project for turning Windows Event Log evidence into structured, traceable, investigation-ready data.

The project is designed around a repeatable workflow:

**Evidence intake → parsing and normalization → validation and provenance → detection → correlation and timeline analysis → analyst review → reporting**

## Project goals

- Ingest Windows event-log evidence (including EVTX and XML sources).
- Normalize source-specific records into a consistent event representation.
- Preserve timestamps, source provenance, and traceability.
- Validate event data and make processing deterministic and testable.
- Evaluate configurable detection rules and produce structured findings.
- Build toward correlation, investigation timelines, and forensic reporting.

## Current project baseline

The project audit dated **8 December 2026** records the following as historical results from earlier Phase 1 and Phase 2 work:

| Measure | Previously reported result |
|---|---:|
| Normalized events | 28,809 |
| Detection rules | 12 |
| Findings | 1,721 |
| Automated tests | 287/287 passing |
| Python compile check | Successful |

These are **historical audit figures**, not a claim that the current GitHub checkout has been tested. The audit reported Phase 1 and Phase 2 as complete. Phase 3 has a substantial specification package, but its end-to-end implementation and integration were not established.

## Repository status

This GitHub repository was empty when initialized. This first commit establishes project documentation and a safe starting point. The original local source tree, test suite, and EVTX evidence have **not** been imported by this commit.

See:
- [Project status](docs/project-status.md)
- [Development roadmap](docs/roadmap.md)

## Development environment

The earlier audit verified Python **3.12.10** and use of **pytest**. Reconfirm the active interpreter and dependencies from the actual checkout before running the project.

## Evidence handling

Treat original forensic evidence as read-only. Work from verified copies, record hashes where appropriate, preserve chain-of-custody information, and avoid committing sensitive or large raw evidence files to Git.

## Disclaimer

This is an engineering and learning project. Do not describe it as a production-ready SIEM or complete digital-forensics suite until the required implementation, security, validation, and operational testing have been demonstrated.
