# Windows Log Investigation & Digital Forensics Platform (WLI & DFP)

A platform with Python analysis tools and a separate React and TypeScript dashboard for ingesting, normalizing, analyzing, and investigating Windows Event Log data. The project aims to provide a reproducible and evidence-preserving workflow for digital forensics and security event investigation.

## Phase 3.5

[Production setup, authentication, evidence storage, monitoring and recovery](docs/phase35.md). Set a random WLI_TOKEN of at least 32 characters before production startup. Use Save and analyze to persist a case. Existing temporary analysis stays separate.

## Phase 3.4

[Testing, detection accuracy, performance results and delivery](docs/phase34.md) cover the automated checks and the limits of the synthetic evaluation.

## Phase 3.3

[Reconstruct process lineage and attack sequences across evidence sources](docs/phase33.md). The guide includes limits, interpretation and benchmark commands.

## Phase 3.2 verification

Run from the repository root. The dashboard uses the TypeScript engine. Both implementations load the shared YAML rules and run the cases in `tests/fixtures/phase32.json`.

```sh
bun install --frozen-lockfile
npm run lint
npm test
npm start
```

The Node tests build the dashboard and start a temporary production server on loopback. For a standalone production run, use `npm run build` before `npm start`. Use `npm run dev` for Vite development. The default listener is `127.0.0.1:3000`. Use `PORT` to change the port.

In a Python 3.12 virtual environment, run the following commands.

```sh
python -m pip install -r requirements.txt
python -m pytest -q -rs
```

The evidence-presence test requires local copies of `evidence/Security.evtx` and `evidence/PowerShell-Operational.evtx`. Keep the originals outside Git. Windows-only tests need Windows. Live collection requires pywin32 and appropriate channel permissions.

Duplicate input rows remain visible in the validated event count. Rules count a source record once. For the login rules, the window includes its lower time boundary. A success closes the failure streak. Only earlier failures qualify. The three built-in chains require a shared host. Account creation and scheduled-task creation can appear in either order.

## Project Overview

Windows Event Logs contain valuable information for security monitoring, incident response, and digital forensic investigations.

WLI & DFP is designed to process Windows event-log evidence and convert it into structured, traceable data that can be used for detection and investigation.

**Core workflow:**

Evidence Intake → EVTX Parsing → Raw Data Extraction → Event Normalization → Schema Validation → Threat Detection → Correlation → Timeline Analysis → Reporting

## Implementation Status

### Phase 1 — Evidence Ingestion and Normalization

Implemented components include:

- EVTX ingestion and parsing.
- Source SHA-256 hash computation.
- Raw JSONL generation.
- Standardized event normalization.
- JSON Schema 2020-12 validation.
- Deterministic JSON serialization.
- Provenance and source traceability.
- Unit, integration, and negative test coverage.

### Phase 2 — Hybrid Windows Event Detection Engine

Implemented components include:

- Configurable detection engine.
- Field-matching operators and logical conditions.
- Detection rule loading and evaluation.
- Offline detection using normalized JSONL data.
- Live Windows Event Log collection adapter.
- Structured detection findings.
- JSONL and CSV exports.
- MITRE ATT&CK technique mappings.
- Twelve detection rule configurations.

### Phase 3 — Architecture and Technical Specifications

A Phase 3 specification package is included in the repository.

It documents planned architecture and extensions covering:

- Data contracts.
- Detection engine improvements.
- Offline and live adapters.
- Rule schema.
- Export functionality.
- Testing strategy.
- System integration.
- Deployment.
- Security.
- Operational requirements.

These documents are design specifications; they should not be interpreted as proof that all Phase 3 features have been implemented.

## Project Architecture

```text
Windows Event Log Evidence
          |
          v
   EVTX Ingestion
          |
          v
     Raw JSONL
          |
          v
   Event Normalization
          |
          v
   Schema Validation
          |
          v
 Normalized Event Data
          |
          v
    Detection Engine
          |
          v
   Detection Findings
          |
          v
    Export and Analysis
```

### Main Source Directories

| Directory | Purpose |
|---|---|
| `src/ingestion/` | EVTX ingestion and parsing |
| `src/normalization/` | Event normalization and pipeline |
| `src/detections/` | Detection engine, models, adapters, and exports |
| `src/correlation/` | Correlation-related components |
| `src/interface/` | Interface-related components |
| `src/mapping/` | Mapping-related components |
| `src/reporting/` | Reporting-related components |
| `src/timeline/` | Timeline-related components |
| `configs/rules/` | Detection rule configurations |
| `configs/correlation_rules/` | Correlation rule configurations |
| `schemas/` | Event data schemas |
| `tests/` | Automated tests and test fixtures |
| `docs/` | Architecture, methodology, and technical specifications |

## Technology Stack

- **Language:** Python
- **Event Processing:** Windows EVTX and XML event data
- **Data Format:** JSON and JSONL
- **Validation:** JSON Schema
- **Testing:** pytest
- **Configuration:** YAML
- **Version Control:** Git and GitHub

See `requirements.txt` for the project's Python dependencies.

## Installation

### 1. Clone the Repository

```powershell
git clone https://github.com/mrmxpolit-debug/windows-log-investigation.git
cd windows-log-investigation
```

### 2. Create a Virtual Environment

```powershell
python -m venv .venv
```

### 3. Activate the Environment

```powershell
.\.venv\Scripts\Activate.ps1
```

### 4. Install Dependencies

```powershell
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Usage

### Run the Phase 1 Pipeline

Example command using a local EVTX evidence file:

```powershell
python -m src.normalization.pipeline `
  evidence\Security.evtx `
  reports\phase1-final\raw\Security.jsonl `
  reports\phase1-final\normalized\Security.jsonl `
  --expected-count 27765
```

The evidence file and output directories must exist or be created as required by the pipeline.

### Validate Phase 1 Outputs

```powershell
python tools_validate_phase1.py `
  --json-output reports\phase1-final\validation-summary.json
```

### Run the Test Suite

```powershell
python -m pytest -v
```

Test results should be verified in the local environment before being reported as passing.

## Detection Rules

The repository includes twelve Windows security detection rule configurations covering scenarios such as:

- Repeated failed logon attempts.
- Successful logon following failed attempts.
- Suspicious process execution.
- Suspicious PowerShell activity.
- User account creation.
- Group membership changes.
- Scheduled task creation.
- Audit policy modification.
- Special privilege assignment.
- PowerShell module logging.
- Security audit log clearing.

Correlation rule configurations are also included under `configs/correlation_rules/`.

## Evidence Handling and Security

Digital forensic evidence must be handled carefully to preserve integrity and traceability.

The project follows these principles:

- Original EVTX evidence should be treated as immutable.
- Source SHA-256 hashes should be calculated to help verify file integrity.
- Raw and normalized records should retain source provenance.
- Investigation outputs should be reproducible where possible.
- Raw forensic evidence should not be committed to the public source repository.
- Generated investigation reports should not be committed to the public source repository.
- SHA-256 verification alone does not constitute a complete chain-of-custody process.

### Local Evidence Directories

| Directory | Purpose |
|---|---|
| `evidence/` | Original or working copies of EVTX evidence |
| `reports/` | Generated investigation outputs and validation reports |

These directories and EVTX files are excluded from normal Git commits through `.gitignore`.

Never upload confidential logs, personal information, credentials, private keys, or sensitive forensic evidence to a public repository.

## Testing and Validation

The repository contains:

- Unit tests.
- Normalization tests.
- Detection engine tests.
- Pipeline integration tests.
- Negative tests.
- Synthetic XML fixtures.
- Expected normalized JSON outputs.

Historical project documentation reports earlier test results. These results should be treated as historical until independently reproduced against the current checkout.

## Current Limitations

- Windows live collection requires a compatible Windows environment and appropriate permissions.
- Detection results depend on the available event fields and configured rules.
- The project does not automatically configure Windows audit policies.
- Sysmon configuration and collection are not implemented.
- Sigma rule parsing is not implemented.
- Phase 3 specifications do not imply completed Phase 3 functionality.
- Production readiness requires further security, reliability, and operational validation.

## Development Roadmap

Future development may include:

1. Correlation engine integration and validation.
2. Investigation timeline generation.
3. Advanced detection capabilities.
4. Improved reporting and export functionality.
5. Case management.
6. Analyst dashboard.
7. Expanded automated testing.
8. Deployment and operational improvements.

Refer to `DEVELOPMENT_ROADMAP.md` and `docs/` for detailed project planning and technical specifications.

## Contributing

Contributions, bug reports, and suggestions are welcome.

When contributing:

1. Create a separate feature branch.
2. Keep changes focused and documented.
3. Add or update tests where appropriate.
4. Do not include raw forensic evidence or sensitive information.
5. Verify changes before submitting a pull request.

## Disclaimer

WLI & DFP is a software development and digital forensics learning project. It is intended for authorized security investigation, research, and educational use.

It should not be considered a fully validated enterprise SIEM or a complete production-ready digital forensics platform.

## License

A license has not yet been specified. Until a license is added, the repository should not be assumed to grant permission for unrestricted reuse or redistribution.

---

**Project:** Windows Log Investigation & Digital Forensics Platform
**Repository:** https://github.com/mrmxpolit-debug/windows-log-investigation
**Primary Language:** Python