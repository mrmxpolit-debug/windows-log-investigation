# Windows Log Investigation & Digital Forensics Platform

**Investigate Windows events from the first failed sign-in to the last audit record.** WLI & DFP is a local investigation dashboard built with React, TypeScript and Express. It connects Windows event records to detection rules, a timeline and MITRE ATT&CK techniques.

[Run the demo](#run-the-demo) · [Walk through the case](#walk-through-the-case) · [Verify the results](#verify-the-results) · [Explore the code](#explore-the-code) · [Mr.M’s portfolio ↗](https://mrmxpolit-debug.github.io/)

![Detection findings with the selected logon record, rule details and source hash](docs/images/dashboard.png)

*The built-in case uses synthetic data. Select a finding to inspect the host, record ID, matched fields and source hash.*

## Run the demo

Use **Node.js 24** and npm in an isolated development environment. No Windows host or real logs are needed. The server listens on all interfaces on port 3000 and has no sign-in screen. Keep the port off shared networks and use synthetic data.

```sh
git clone https://github.com/mrmxpolit-debug/windows-log-investigation.git
cd windows-log-investigation
npm install
node --import tsx server.ts
```

Open [localhost:3000](http://localhost:3000). **Evidence Intake** automatically runs **Multi-Stage Intrusion Scenario (12 Events)**. To replay it, select the scenario and click **Run Investigation Pipeline**.

## Walk through the case

Five failed logons for `svc_backup` appear on `DC01.corp.local`. Eighteen seconds after the last failure, the same account signs in successfully. What happened next?

| UTC | Windows event IDs | What to inspect |
| --- | --- | --- |
| 08:00:10–08:01:10 | 4625 × 5 | Compare the account and host across the failed logons. |
| 08:01:28–08:01:30 | 4624, 4672 | Check the successful logon and subsequent privilege assignment. |
| 08:02:05–08:02:22 | 4688, 4104 | Compare the process creation record with the PowerShell script block. |
| 08:03:00–08:04:00 | 4698, 4720, 1102 | Review scheduled task creation, account creation and audit log clearing. |

**Timeline & Normalized** shows the record behind each event. **Correlations** groups related findings for review. **MITRE ATT&CK** shows which techniques the matched rules reference.

| Timeline and normalized record | ATT&CK view |
| :---: | :---: |
| [![Timeline beside normalized JSON](docs/images/timeline.png)](docs/images/timeline.png) | [![Techniques grouped by tactic](docs/images/matrix.png)](docs/images/matrix.png) |

## Verify the results

With the server running, open another terminal in the repository root.

```sh
node scripts/check-demo.mjs
npm run lint
npm run build
```

The [demo check](scripts/check-demo.mjs) submits the built-in XML, exports the normalized events as JSONL, replays them and checks both CSV exports. It compares the event records and result counts across both runs. The other commands type-check the project and build the frontend.

| Sample run | Valid events | Detection rules loaded | Correlation rules loaded | Findings | Correlations |
| --- | ---: | ---: | ---: | ---: | ---: |
| XML and JSONL replay | 12/12 | 12 | 3 | 17 | 9 |

**How to interpret these numbers.** Multiple rules can match the same event. In this case, the “Successful Logon After Repeated Failures” rule also appears on failed logon records (4625). Check the actual success record (4624) before drawing conclusions. The counts measure dashboard output, not distinct incidents or detection accuracy.

## Explore the code

| Area | Implementation |
| --- | --- |
| Evidence intake | [API routes](server.ts) accept Windows event XML or normalized JSONL. [Fixtures](server/fixtures.ts) supply the demo case. |
| Normalization | [Normalizer](server/normalizer.ts) extracts fields and checks records against the [event schema](schemas/normalized_event.schema.json). |
| Detection | [Detection engine](server/detectionEngine.ts) evaluates [YAML rules](configs/rules). |
| Correlation | [Correlation engine](server/correlationEngine.ts) groups findings using [correlation rules](configs/correlation_rules). |
| Analyst workspace | [React dashboard](src/App.tsx) and [ATT&CK matrix](src/components/MitreMatrixView.tsx) present the results. |

### Scope and limitations

- The dashboard accepts text data. Convert binary EVTX files to event XML before import. The displayed input hash covers the submitted text.
- Schema validation is reported separately. Invalid records can still reach detection, so review validation errors before interpreting results.
- The API has a 10 MB JSON request limit. This is a development project for authorized lab investigations.
- Earlier Python workflows and phase specifications are historical context. The current dashboard runs on Node.js.

### Contributing

For a rule change, include a synthetic example that should match and one that should stay quiet. Include expected event IDs and explain how you checked the result. Keep real evidence, credentials and personal information out of issues and commits.

No license has been specified.

Maintained by [Mr.M](https://github.com/mrmxpolit-debug).
