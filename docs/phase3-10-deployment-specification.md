# Phase 3.0 Deployment Specification

## Overview

This document specifies the deployment architecture, requirements, and operational procedures for the Windows Log Investigation platform as the authoritative baseline for Phase 3 (Correlation Engine) implementation.

**Scope**: Phase 1+2 production deployment; Phase 3 deployment extensions noted
**Target Environments**: Windows Server (live), Linux (offline processing), Containerized
**Current Version**: Phase 2 Complete (2026-11-20)

---

## 1. Deployment Architecture

### 1.1 Component Deployment Models

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           DEPLOYMENT TOPOLOGY                                │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  OFFLINE PROCESSING (Linux/Windows)     LIVE COLLECTION (Windows Only)      │
│  ┌─────────────────────────────────┐    ┌─────────────────────────────────┐ │
│  │                                 │    │                                 │ │
│  │  Evidence Store (EVTX/JSONL)    │    │  Windows Event Log (Security,   │ │
│  │  ┌─────────────────────────┐    │    │  PowerShell, Sysmon, etc.)      │ │
│  │  │ Security.evtx           │    │    │  ┌─────────────────────────┐    │ │
│  │  │ PowerShell-Operational  │    │    │  │ win32evtlog API         │    │ │
│  │  └───────────┬─────────────┘    │    │  └───────────┬─────────────┘    │ │
│  │              │                  │    │              │                  │ │
│  │  Phase 1 Normalizer             │    │  Live Adapter                  │ │
│  │  ┌─────────────────────────┐    │    │  ┌─────────────────────────┐    │ │
│  │  │ normalize_event()       │    │    │  │ run_live_detection()    │    │ │
│  │  │ → 20-field JSONL        │    │    │  │ → Normalized events     │    │ │
│  │  └───────────┬─────────────┘    │    │  └───────────┬─────────────┘    │ │
│  │              │                  │    │              │                  │ │
│  │  ┌───────────▼─────────────┐    │    │  ┌───────────▼─────────────┐    │ │
│  │  │ evidence/normalized/    │    │    │  │ Detection Engine        │    │ │
│  │  │   Security.jsonl        │    │    │  │  (shared engine.py)     │    │ │
│  │  │   PowerShell.jsonl      │    │    │  └───────────┬─────────────┘    │ │
│  │  └───────────┬─────────────┘    │    │              │                  │ │
│  │              │                  │    │              │                  │ │
│  │  Offline Adapter            │    │    │  ┌───────────▼─────────────┐    │ │
│  │  ┌─────────────────────────┐    │    │  │ Exports (JSONL/CSV)     │    │ │
│  │  │ run_offline_detection() │    │    │  │ Summary JSON            │    │ │
│  │  │ → Findings + Summary    │    │    │  └─────────────────────────┘    │ │
│  │  └─────────────────────────┘    │    │                                 │ │
│  │                                 │    │                                 │ │
│  └─────────────────────────────────┘    └─────────────────────────────────┘ │
│                                                                              │
│  SHARED COMPONENTS                                                          │
│  ┌──────────────────────────────────────────────────────────────────────┐   │
│  │ configs/rules/ (12 YAML rules)                                       │   │
│  │ src/detections/engine.py, models.py, exports.py                      │   │
│  │ Python 3.11+ runtime                                                  │   │
│  └──────────────────────────────────────────────────────────────────────┘   │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

### 1.2 Deployment Artifacts

| Artifact | Source | Target |
|----------|--------|--------|
| Source code | `src/` | All environments |
| Rule definitions | `configs/rules/*.yaml` | All environments |
| Normalized evidence | `evidence/normalized/*.jsonl` | Offline processor |
| Python dependencies | `requirements.txt` | All environments |
| Documentation | `docs/` | All environments |

---

## 2. Environment Requirements

### 2.1 Python Runtime

| Requirement | Specification |
|-------------|---------------|
| **Python Version** | 3.11+ (3.11, 3.12, 3.13 tested) |
| **Architecture** | x64 (Windows), x64/ARM64 (Linux) |
| **Virtual Environment** | Required (venv/conda) |
| **Package Manager** | pip 23+ |

### 2.2 Python Dependencies (`requirements.txt`)

```txt
# Core dependencies
evtx==0.8.1           # EVTX parsing (Phase 1)
pywin32==306          # Windows Event Log API (Live adapter ONLY)
jsonschema==4.23.0    # JSON Schema validation (Phase 1)
pyyaml==6.0.1         # Rule YAML parsing
python-dateutil==2.9.0 # Timestamp parsing utilities

# Standard library (no install needed)
# json, csv, hashlib, datetime, pathlib, dataclasses, enum, typing, re, os, sys
```

**Critical**: `pywin32` **only required on Windows** for live adapter. Offline processing works without it.

### 2.3 Platform Requirements

#### Offline Processing (Linux/Windows/macOS)

| Requirement | Specification |
|-------------|---------------|
| **OS** | Linux (Ubuntu 22.04+, RHEL 9+), Windows 10/11, macOS 13+ |
| **CPU** | 2+ cores recommended |
| **RAM** | 4 GB minimum, 8 GB+ for large EVTX (>100k events) |
| **Disk** | SSD recommended; 2x EVTX size for normalized JSONL |
| **Network** | Not required (air-gapped capable) |

#### Live Collection (Windows Only)

| Requirement | Specification |
|-------------|---------------|
| **OS** | Windows Server 2019/2022, Windows 10/11 Pro/Enterprise |
| **Privileges** | Administrator for Security channel; standard user for others |
| **Python** | 3.11+ x64 (Microsoft Store or python.org) |
| **pywin32** | Post-install: `python -m pywin32_postinstall` |
| **Event Log Access** | Local or remote (via `OpenEventLog(server, channel)`) |

---

## 3. Installation Procedures

### 3.1 Standard Installation (All Platforms)

```bash
# 1. Clone repository
git clone <repository-url>
cd windows-log-investigation

# 2. Create virtual environment
python -m venv .venv
source .venv/bin/activate  # Linux/macOS
# .venv\Scripts\activate   # Windows

# 3. Install dependencies
pip install --upgrade pip
pip install -r requirements.txt

# 4. Verify installation
python -m compileall -q src tests
python -m pytest test_detection_models.py -v
```

### 3.2 Windows Live Adapter Setup

```powershell
# Run as Administrator
# 1. Install pywin32
pip install pywin32==306

# 2. Register COM components (required for win32evtlog)
python -m pywin32_postinstall

# 3. Verify
python -c "import win32evtlog; print('pywin32 OK')"

# 4. Test live adapter import
python -c "from src.detections.live_adapter import run_live_detection; print('Live adapter OK')"
```

**Note**: `pywin32_postinstall` must run elevated (Admin) for system-wide registration.

### 3.3 Air-Gapped Installation

```bash
# On connected machine:
pip download -r requirements.txt -d ./wheels

# Transfer wheels/ directory to air-gapped machine

# On air-gapped machine:
pip install --no-index --find-links ./wheels -r requirements.txt
```

**Note**: `evtx` and `pywin32` have binary wheels — ensure platform-matched wheels downloaded.

---

## 4. Configuration Management

### 4.1 Configuration Files

| File | Purpose | Environment Override |
|------|---------|---------------------|
| `configs/rules/*.yaml` | Detection rules | `RULES_DIR` env var |
| `evidence/normalized/` | Input evidence | `EVIDENCE_DIR` env var |
| `output/` | Default output | `OUTPUT_DIR` env var |

### 4.2 Environment Variables

```bash
# Optional overrides
export RULES_DIR="/opt/wli/configs/rules"
export EVIDENCE_DIR="/data/evidence/normalized"
export OUTPUT_DIR="/data/output"
export PYTHONPATH="/opt/wli/src"  # If not installed as package
```

### 4.3 Rule Configuration

```yaml
# configs/rules/win-sec-0001-repeated-failed-logon.yaml
id: win-sec-0001
title: Repeated Failed Logon (Brute Force)
# ... other fields ...
is_active: true  # Set false to disable without deleting
```

**Disable Rule**: Set `is_active: false` — rule skipped at load time

---

## 5. Execution Procedures

### 5.1 Offline Detection (Batch)

```bash
# Basic usage
python -m src.detections.offline_adapter \
    evidence/normalized/Security.jsonl \
    --rules-dir configs/rules \
    --output-jsonl output/findings.jsonl \
    --output-csv output/findings.csv \
    --output-summary output/summary.json

# With event limit (testing)
python -m src.detections.offline_adapter \
    evidence/normalized/Security.jsonl \
    --max-events 1000 \
    --output-summary output/summary.json
```

**Module Entry Point**: `src/detections/offline_adapter.py` has `if __name__ == "__main__"` CLI

### 5.2 Live Detection (Windows Only)

```powershell
# Run as Administrator for Security channel
python -m src.detections.live_adapter \
    --channels Security "Microsoft-Windows-PowerShell/Operational" \
    --max-events-per-channel 5000 \
    --output-jsonl output/live_findings.jsonl \
    --output-csv output/live_findings.csv \
    --output-summary output/live_summary.json
```

**Module Entry Point**: `src/detections/live_adapter.py` has `if __name__ == "__main__"` CLI

### 5.3 Programmatic Usage (Recommended for Automation)

```python
# Offline
from src.detections.offline_adapter import run_offline_detection

result = run_offline_detection(
    jsonl_path="evidence/normalized/Security.jsonl",
    rules_dir="configs/rules",
    output_jsonl="output/findings.jsonl",
    output_csv="output/findings.csv",
    output_summary="output/summary.json",
)

# Live (Windows only)
from src.detections.live_adapter import run_live_detection

result = run_live_detection(
    channels=["Security", "System"],
    rules_dir="configs/rules",
    max_events_per_channel=10000,
    output_jsonl="output/live_findings.jsonl",
    output_csv="output/live_findings.csv",
    output_summary="output/live_summary.json",
)
```

---

## 6. Output Management

### 6.1 Output Directory Structure

```
output/
├── findings.jsonl          # JSONL findings (one per line)
├── findings.csv            # CSV findings (17 columns)
├── summary.json            # Run summary
├── live_findings.jsonl     # Live adapter outputs
├── live_findings.csv
├── live_summary.json
└── archive/                # Optional: retention policy
    ├── 2026-11-20/
    └── 2026-11-19/
```

### 6.2 Retention Policy (Recommended)

| Artifact | Retention | Rationale |
|----------|-----------|-----------|
| Findings JSONL/CSV | 90 days | Investigation, audit |
| Summary JSON | 1 year | Trending, capacity planning |
| Normalized JSONL | 30 days | Re-processing capability |
| Raw EVTX | Per org policy | Legal/forensic hold |

### 6.3 Output Validation

```bash
# Validate JSONL format
python -c "
import json
with open('output/findings.jsonl') as f:
    for i, line in enumerate(f, 1):
        json.loads(line)  # Raises if invalid
print(f'{i} valid JSONL lines')
"

# Validate CSV columns
python -c "
import csv
with open('output/findings.csv') as f:
    reader = csv.reader(f)
    header = next(reader)
    expected = [
        'finding_id','rule_id','rule_title','severity','confidence',
        'source_mode','source_computer','evidence_source_file',
        'evidence_source_sha256','evidence_record_ids','evidence_event_ids',
        'evidence_matched_fields','evidence_detected_at',
        'mitre_tactic','mitre_technique_id','mitre_technique_name',
        'detected_at'
    ]
    assert header == expected, f'Column mismatch: {header}'
    print(f'CSV valid: {header}')
"
```

---

## 7. Container Deployment

### 7.1 Dockerfile (Offline Processor)

```dockerfile
# Dockerfile.offline
FROM python:3.11-slim

WORKDIR /app

# Install system dependencies for evtx
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc libxml2-dev libxslt-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy and install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application
COPY src/ ./src/
COPY configs/ ./configs/
COPY schemas/ ./schemas/

# Create directories
RUN mkdir -p /data/evidence /data/output

# Non-root user
RUN useradd -m -u 1000 wli && chown -R wli:wli /app /data
USER wli

# Entry point
ENTRYPOINT ["python", "-m", "src.detections.offline_adapter"]
CMD ["--help"]
```

### 7.2 Docker Compose (Development)

```yaml
# docker-compose.yml
version: '3.8'

services:
  offline-processor:
    build:
      context: .
      dockerfile: Dockerfile.offline
    volumes:
      - ./evidence:/data/evidence:ro
      - ./output:/data/output
      - ./configs:/app/configs:ro
    environment:
      - RULES_DIR=/app/configs/rules
      - EVIDENCE_DIR=/data/evidence/normalized
      - OUTPUT_DIR=/data/output
    command: >
      /data/evidence/normalized/Security.jsonl
      --rules-dir /app/configs/rules
      --output-jsonl /data/output/findings.jsonl
      --output-csv /data/output/findings.csv
      --output-summary /data/output/summary.json
```

### 7.3 Live Adapter Container (Windows Containers)

```dockerfile
# Dockerfile.live (Windows Base Image)
FROM mcr.microsoft.com/windows/servercore:ltsc2022

# Install Python
RUN powershell -Command \
    "Invoke-WebRequest -Uri 'https://www.python.org/ftp/python/3.11.9/python-3.11.9-amd64.exe' -OutFile 'python.exe'; \
     Start-Process -FilePath 'python.exe' -Args '/quiet InstallAllUsers=1 PrependPath=1' -Wait; \
     Remove-Item python.exe"

# Install pywin32
RUN python -m pip install pywin32==306
RUN python -m pywin32_postinstall

WORKDIR C:/app
COPY src/ ./src/
COPY configs/ ./configs/

ENTRYPOINT ["python", "-m", "src.detections.live_adapter"]
```

**Note**: Windows containers require Windows host; not portable to Linux.

---

## 8. Scaling & Performance

### 8.1 Offline Processing Scaling

| Dataset Size | Events | Expected Time | Memory | Recommended |
|--------------|--------|---------------|--------|-------------|
| Small | <10k | <10 sec | <500 MB | Single process |
| Medium | 10k-100k | 10-60 sec | 500 MB-2 GB | Single process |
| Large | 100k-1M | 1-10 min | 2-8 GB | Chunked processing |
| X-Large | >1M | 10+ min | 8+ GB | Distributed (Phase 3) |

### 8.2 Current Performance (Verified)

| Metric | Value |
|--------|-------|
| Security.jsonl (27,765 events) | ~2.3 sec |
| PowerShell.jsonl (1,044 events) | ~0.4 sec |
| Rules loaded | 12 rules in ~0.05 sec |
| Memory peak (Security) | ~400 MB |
| Findings/second | ~750 |

### 8.3 Phase 3 Scaling Extensions

| Extension | Implementation |
|-----------|----------------|
| Chunked processing | `max_events` + offset iteration |
| Parallel rule evaluation | `ThreadPoolExecutor` over rules |
| Streaming JSONL | `ijson` for iterative parse |
| Distributed | Celery/Ray workers (Phase 3) |

---

## 9. Monitoring & Observability

### 9.1 Key Metrics

| Metric | Source | Alert Threshold |
|--------|--------|-----------------|
| `events_valid` | Adapter summary | Drop >10% vs baseline |
| `events_malformed` | Adapter summary | >0 (investigate) |
| `total_findings` | Adapter summary | Spike >3σ |
| `elapsed_seconds` | Adapter summary | >2x baseline |
| `rule_stats[].errors` | Adapter summary | >0 |

### 9.2 Logging

```python
# Current logging (stdlib logging)
import logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s"
)

# Key log events:
# - "Loaded X rules from Y"
# - "Processed Z events, W valid, V malformed"
# - "Rule R produced N findings in T sec"
# - "Permission denied reading channel C"
```

### 9.3 Health Checks

```bash
# Liveness: Can import modules
python -c "from src.detections.engine import evaluate_rule; print('OK')"

# Readiness: Can load rules + validate schema
python -c "
from src.detections.engine import load_rules_from_directory
rules = load_rules_from_directory('configs/rules')
assert len(rules) == 12
print('OK')
"
```

---

## 10. Backup & Recovery

### 10.1 Critical Data

| Data | Backup Frequency | Method |
|------|------------------|--------|
| `configs/rules/` | On change | Git (version controlled) |
| `evidence/normalized/` | After each normalization | Copy to archive |
| `output/` | After each run | Retention policy |
| `schemas/` | On change | Git |

### 10.2 Recovery Procedures

| Scenario | Recovery |
|----------|----------|
| Corrupted JSONL | Re-normalize from raw EVTX (Phase 1) |
| Missing findings | Re-run adapter (deterministic) |
| Rule corruption | Restore from Git |
| Schema drift | Validate against `normalized_event.schema.json` |

---

## 11. Security Hardening

### 11.1 File Permissions

```bash
# Evidence (read-only for processor)
chmod 440 evidence/normalized/*.jsonl
chown wli:wli evidence/normalized/*.jsonl

# Rules (read-only)
chmod 440 configs/rules/*.yaml
chown wli:wli configs/rules/*.yaml

# Output (write for processor)
chmod 750 output/
chown wli:wli output/
```

### 11.2 Network (If Applicable)

| Component | Network Access |
|-----------|----------------|
| Offline adapter | None required |
| Live adapter | Local only (Event Log API) |
| Remote collection | SMB/RPC to target hosts (Windows) |

### 11.3 Secrets Management

**No secrets in code or config**. All credentials via:
- Windows integrated auth (live adapter)
- OS credential store (remote collection)
- Environment variables (runtime only)

---

## 12. Phase 3 Deployment Extensions

### 12.1 Correlation Engine Deployment

| Component | New Requirements |
|-----------|------------------|
| Correlation service | Persistent state (Redis/PostgreSQL) |
| API layer | FastAPI/Flask REST + WebSocket |
| UI/Dashboard | React/Vue frontend (optional) |
| Scheduler | Cron/systemd timer or Celery Beat |

### 12.2 New Infrastructure

```
Phase 3 Adds:
┌─────────────────────────────────────────────────────────────┐
│  Correlation Engine Service                                 │
│  ├── State Store (Redis/PostgreSQL)                         │
│  ├── Message Queue (Redis/RabbitMQ) for async processing    │
│  ├── API Gateway (nginx/Traefik)                            │
│  └── Metrics (Prometheus + Grafana)                         │
└─────────────────────────────────────────────────────────────┘
```

### 12.3 Migration Path

| Phase | Deployment Change |
|-------|-------------------|
| 2 (Current) | Batch CLI, file-based I/O |
| 3.0 | Add correlation service, keep CLI |
| 3.1 | API layer, deprecate direct CLI for automation |
| 3.2 | Full service mesh, UI dashboard |

---

**Document Version**: 1.0
**Date**: 2026-11-20
**Status**: DEPLOYMENT SPECIFICATION BASELINE — Phase 2 Verified Complete