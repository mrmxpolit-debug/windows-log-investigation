# Structured dashboard — frontend-only change

Baseline: Phase 5 tree 538ee269204ca36b38fbd11016ac12beb0c16ab7 (commit 8bfe415).
The UI redesign keeps the existing API, evidence and result schemas, rule engines,
persistence, role restrictions, authorization, audit and export contracts.

## Navigation
- Overview: real current-run summary, training example label, source provenance and investigation workflow.
- Evidence intake: select a synthetic example, upload authorized XML / normalized JSONL, configure and run. The raw editor is an explicit disclosure rather than the main screen.
- Findings, correlations, timeline and MITRE ATT&CK remain distinct analysis views. Exports are available from an accessible disclosure.
- Saved investigations: a dedicated managed case list, visible integrity verification, evidence/result downloads, and clearly labeled case summary, timeline, review and history.
- Rules & schema: all rules and schema remain inspectable. Rule execution details remain available on overview/intake.
- Reviewer sees saved investigations only; monitor sees operational status only. No new authorization or endpoint access granted.
- Authenticated actor and role are visible. Tokens remain in memory as before; no new browser persistence.

The default synthetic fixture is explicitly labeled. Results from a previous run
are identified when the evidence draft is edited or the current run fails.
Temporary analysis is visibly distinguished from saved evidence. Findings are
investigative leads, not confirmed incidents.

## UX checks
Check desktop and 390 px mobile navigation, keyboard focus, no page-level horizontal
overflow, sign-in, synthetic scenario, file import, rule execution, evidence provenance,
saved case selection and integrity, report, timeline filters, disposition, sign-out and
reviewer/monitor boundaries. No production-ready claim is inferred from a build or API tests.
