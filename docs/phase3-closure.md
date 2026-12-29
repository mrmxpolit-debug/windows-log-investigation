# Phase 3 closure and acceptance checklist

This branch extends the Phase 3.5 baseline, preserving the original detection and correlation contracts, React dashboard, native Python tools, stored cases, and production API. It does not begin Phase 4.

## Corrections
- Added two channel/provider-qualified review rules for Service Control Manager 7045 and Security-Auditing 4722. These are investigative leads, not proof of maliciousness. The original 12 rules remain active and unchanged.
- Added negative same-ID/different-provider scenarios. Four existing false-positive scenarios have no authorization evidence in their event fields; the engine must not infer approved management from a benign-sounding label or silently suppress such events. Confirm change tickets and environment context during triage.
- Replaced legacy formatted-message parsing with the Windows Event Log EvtQuery/EvtNext/EvtRender XML API, canonical normalization (including timezone/provenance), bounded reads and explicit handle closure. A failed channel is counted in the run's errors, rather than appearing successful with zero records. API signature reference: https://github.com/mhammond/pywin32/blob/main/win32/src/win32evtlog.i
- Added cross-platform mocked native-acquisition tests and a read-only native System-channel smoke test for Windows CI. It collects at most three records and publishes no raw events.
- Added local-only original evidence verification by known source hashes and record counts, repeated normalization and cross-engine finding checks. It fails rather than substituting a synthetic source.

## Verification
From a repository checkout with frozen dependencies installed:
```sh
npm run lint
npm test
python -m pytest -q -rs
python -m quality.evaluate
python -m quality.performance
python -m quality.verify_evidence --evidence-dir evidence
```

The historical `test_evidence_files_exist` remains in the full suite. The original Security.evtx and PowerShell-Operational.evtx are excluded from Git and CI on purpose. The local evidence verification additionally checks their exact reference hashes and counts. Never upload private logs to the public repository, GitHub Actions or a shared runtime artifact. The Windows smoke test validates hosted Windows System acquisition only, not the operator's Security or PowerShell channel permissions. For operator-side acceptance, use the adapter on the authorized local machine and record only aggregates; any collection_errors or failed channel is a failure.

## Acceptance boundaries
| Area | Evidence needed |
| --- | --- |
| 3.1 Python recovery | Historical tests and genuine original evidence |
| 3.2 Correctness | Mixed invalid evidence, deduplication, sequence isolation and rule contract tests |
| 3.3 Correlation | Cross-engine benchmark and reconstruction digest |
| 3.4 Quality | Linux/Windows CI, explicit synthetic metrics, delivery checksum |
| 3.5 Hardening | Auth/RBAC, streamed intake, digest verification, configured storage and startup tests |
| Real evidence | Run the local exact-source gate with both original files |
| Native Windows collection | Real System smoke on Windows plus operator-authorized Security and PowerShell channels |
| Enterprise production | Per-user authentication, encryption/HTTPS and deployment operational verification, monitoring/retention/backup controls, load testing, independent assessment |

The last three rows may not be certified by source changes, synthetic data, or CI alone. The older Phase 3 architecture documents also describe future Redis/PostgreSQL, queues, distributed deployment, enrichment and continuous monitoring; the file-backed single-process pilot does not implement that infrastructure. Do not mark that architecture or enterprise readiness as complete without an approved scope and verification.
