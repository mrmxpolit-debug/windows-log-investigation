# Phase 3.0 Operational Specification

## Overview

This document specifies the operational procedures, runbooks, and operational contracts for the Windows Log Investigation platform as the authoritative baseline for Phase 3 (Correlation Engine) implementation.

**Scope**: Day-to-day operations, incident response, maintenance, and Phase 3 operational extensions
**Current Version**: Phase 2 Complete (2026-11-20)

---

## 1. Operational Roles

| Role | Responsibilities | Access Level |
|------|-----------------|--------------|
| **Analyst** | Run detections, review findings, triage | Read evidence, write output, read rules |
| **Engineer** | Maintain pipeline, update rules, deploy | Full code access, config management |
| **Admin** | Infrastructure, permissions, backup | System level, credential management |
| **Auditor** | Verify integrity, compliance | Read-only all artifacts |

---

## 2. Standard Operating Procedures

### 2.1 Daily Detection Run (Offline)

```bash
#!/bin/bash
# daily_offline_detection.sh

set -euo pipefail

DATE=$(date +%Y-%m-%d)
EVIDENCE_DIR="evidence/normalized"
OUTPUT_DIR="output/${DATE}"
RULES_DIR="configs/rules"

mkdir -p "${OUTPUT_DIR}"

# 1. Verify evidence integrity
echo "[$(date)] Verifying evidence..."
for f in "${EVIDENCE_DIR}"/*.jsonl; do
    python -c "
import json, sys
with open('$f') as fp:
    for i, line in enumerate(fp, 1):
        json.loads(line)
    print(f'  {f}: {i} valid lines')
"
done

# 2. Run offline detection on all normalized files
echo "[$(date)] Running offline detection..."
for jsonl in "${EVIDENCE_DIR}"/*.jsonl; do
    base=$(basename "$jsonl" .jsonl)
    python -m src.detections.offline_adapter \
        "$jsonl" \
        --rules-dir "$RULES_DIR" \
        --output-jsonl "${OUTPUT_DIR}/${base}_findings.jsonl" \
        --output-csv "${OUTPUT_DIR}/${base}_findings.csv" \
        --output-summary "${OUTPUT_DIR}/${base}_summary.json"
done

# 3. Aggregate summaries
echo "[$(date)] Aggregating summaries..."
python -c "
import json, glob
total_findings = 0
total_events = 0
for summary in glob.glob('${OUTPUT_DIR}/*_summary.json'):
    with open(summary) as f:
        s = json.load(f)
        total_findings += s.get('total_findings', 0)
        total_events += s.get('events_valid', 0)
print(f'Total events processed: {total_events}')
print(f'Total findings generated: {total_findings}')
"

# 4. Archive
echo "[$(date)] Archiving..."
tar -czf "output/${DATE}.tar.gz" -C output "${DATE}"
echo "[$(date)] Complete."
```

### 2.2 Live Collection Run (Windows)

```powershell
# daily_live_collection.ps1
# Run as Administrator

$Date = Get-Date -Format "yyyy-MM-dd"
$OutputDir = "output\$Date"
$RulesDir = "configs\rules"
$Channels = @("Security", "Microsoft-Windows-PowerShell/Operational", "System")

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

Write-Host "[$(Get-Date)] Starting live collection for channels: $($Channels -join ', ')"

python -m src.detections.live_adapter `
    --channels $Channels `
    --max-events-per-channel 10000 `
    --rules-dir $RulesDir `
    --output-jsonl "$OutputDir\live_findings.jsonl" `
    --output-csv "$OutputDir\live_findings.csv" `
    --output-summary "$OutputDir\live_summary.json"

Write-Host "[$(Get-Date)] Live collection complete. Output: $OutputDir"
```

### 2.3 Rule Update Procedure

```bash
#!/bin/bash
# update_rule.sh <rule_id> <new_yaml_file>

set -euo pipefail

RULE_ID="$1"
NEW_YAML="$2"
RULES_DIR="configs/rules"
TARGET="${RULES_DIR}/${RULE_ID}.yaml"

# 1. Validate new rule
echo "Validating new rule..."
python -c "
from src.detections.engine import load_rule_from_file, _validate_rule_dict
import yaml
with open('$NEW_YAML') as f:
    rule_dict = yaml.safe_load(f)
_validate_rule_dict(rule_dict)
print('Rule validation passed')
"

# 2. Backup current
cp "$TARGET" "${TARGET}.bak.$(date +%Y%m%d_%H%M%S)"

# 3. Deploy
cp "$NEW_YAML" "$TARGET"

# 4. Verify load
echo "Verifying rule loads..."
python -c "
from src.detections.engine import load_rules_from_directory
rules = load_rules_from_directory('$RULES_DIR')
found = [r for r in rules if r.id == '$RULE_ID']
if found:
    print(f'Rule {found[0].id} loaded: {found[0].title}')
else:
    print('ERROR: Rule not found after deploy')
    exit(1)
"

# 5. Test run (sample)
echo "Running test detection..."
python -m src.detections.offline_adapter \
    evidence/normalized/Security.jsonl \
    --rules-dir "$RULES_DIR" \
    --max-events 100 \
    --output-summary /tmp/test_summary.json

echo "Rule update complete."
```

### 2.4 Evidence Ingestion (Phase 1 → Phase 2)

```bash
#!/bin/bash
# ingest_evtx.sh <evtx_file> [expected_sha256]

set -euo pipefail

EVTX_FILE="$1"
EXPECTED_SHA256="${2:-}"
NORMALIZED_DIR="evidence/normalized"

# 1. Compute SHA-256
ACTUAL_SHA256=$(sha256sum "$EVTX_FILE" | cut -d' ' -f1)
echo "SHA-256: $ACTUAL_SHA256"

if [ -n "$EXPECTED_SHA256" ] && [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then
    echo "ERROR: SHA-256 mismatch! Expected: $EXPECTED_SHA256"
    exit 1
fi

# 2. Normalize
BASENAME=$(basename "$EVTX_FILE" .evtx)
OUTPUT_JSONL="${NORMALIZED_DIR}/${BASENAME}.jsonl"

python -m src.normalization.normalizer \
    "$EVTX_FILE" \
    --output "$OUTPUT_JSONL" \
    --sha256 "$ACTUAL_SHA256"

# 3. Validate output
echo "Validating normalized output..."
python -c "
from src.normalization.normalizer import validate_event
import json
with open('$OUTPUT_JSONL') as f:
    for i, line in enumerate(f, 1):
        event = json.loads(line)
        validate_event(event)
print(f'Validated {i} events')
"

echo "Ingestion complete: $OUTPUT_JSONL"
```

---

## 3. Finding Triage Workflow

### 3.1 Triage Levels

| Level | Criteria | Action | SLA |
|-------|----------|--------|-----|
| **P0 - Critical** | Severity=critical, confidence=definite/likely | Immediate investigation, escalate | 1 hour |
| **P1 - High** | Severity=high, confidence=likely/possible | Investigation within shift | 4 hours |
| **P2 - Medium** | Severity=medium, any confidence | Queued for investigation | 24 hours |
| **P3 - Low** | Severity=low/informational | Periodic review | 7 days |

### 3.2 Triage Process

```bash
# triage_findings.sh <findings_jsonl>

FINDINGS="$1"

# 1. Load and sort by severity/confidence
python -c "
import json, sys
from collections import Counter

with open('$FINDINGS') as f:
    findings = [json.loads(line) for line in f]

# Severity order
severity_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'informational': 4}
confidence_order = {'definite': 0, 'likely': 1, 'possible': 2, 'unlikely': 3}

findings.sort(key=lambda f: (
    severity_order.get(f.get('severity', ''), 99),
    confidence_order.get(f.get('confidence', ''), 99)
))

# Print triage queue
for i, f in enumerate(findings[:20], 1):
    print(f'{i:3d}. [{f[\"severity\"]:14s}] [{f[\"confidence\"]:10s}] {f[\"rule_id\"]} - {f[\"title\"]} (host: {f.get(\"source_computer\", \"N/A\")})')

# Summary
sev_counts = Counter(f['severity'] for f in findings)
print()
for sev in ['critical', 'high', 'medium', 'low', 'informational']:
    print(f'  {sev:14s}: {sev_counts.get(sev, 0)}')
"
```

### 3.3 Finding Investigation Checklist

For each finding:
- [ ] Verify finding ID matches evidence (recompute hash)
- [ ] Review contributing events (record_ids, event_ids)
- [ ] Check MITRE technique context
- [ ] Correlate with other findings (same host, account, time window)
- [ ] Check for false positive indicators
- [ ] Document determination (true positive / false positive / benign)
- [ ] Update finding status if using tracking system

---

## 4. Monitoring & Alerting

### 4.1 Key Operational Metrics

| Metric | Source | Normal Range | Alert Threshold |
|--------|--------|--------------|-----------------|
| Events processed | Adapter summary | Baseline ±20% | Drop >50% |
| Findings generated | Adapter summary | Baseline ±50% | Spike >300% |
| Malformed events | Adapter summary | 0 | >0 |
| Rule errors | Adapter summary | 0 | >0 |
| Processing time | Adapter summary | Baseline ±50% | >2x baseline |
| Live collection errors | Live summary | 0 | >0 |

### 4.2 Health Check Script

```bash
#!/bin/bash
# health_check.sh

set -euo pipefail

echo "=== Windows Log Investigation Health Check ==="
echo "Date: $(date)"
echo

# 1. Python environment
echo "1. Python Environment"
python --version
python -c "import src.detections.engine; print('  Engine import: OK')"
python -c "import src.detections.offline_adapter; print('  Offline adapter import: OK')"
python -c "import src.detections.live_adapter; print('  Live adapter import: OK')" 2>/dev/null || echo "  Live adapter: NOT AVAILABLE (non-Windows or pywin32 missing)"
echo

# 2. Rules
echo "2. Rule Loading"
python -c "
from src.detections.engine import load_rules_from_directory
rules = load_rules_from_directory('configs/rules')
print(f'  Rules loaded: {len(rules)}')
for r in rules:
    status = 'ACTIVE' if r.is_active else 'INACTIVE'
    print(f'    {r.id}: {r.title} [{status}]')
"
echo

# 3. Evidence
echo "3. Evidence Availability"
for f in evidence/normalized/*.jsonl; do
    lines=$(wc -l < "$f")
    size=$(du -h "$f" | cut -f1)
    echo "  $(basename $f): $lines lines, $size"
done
echo

# 4. Recent runs
echo "4. Recent Output"
ls -lt output/ 2>/dev/null | head -10 || echo "  No output directory"
echo

# 5. Disk space
echo "5. Disk Space"
df -h . | tail -1
echo

echo "=== Health Check Complete ==="
```

---

## 5. Maintenance Procedures

### 5.1 Weekly Maintenance

```bash
#!/bin/bash
# weekly_maintenance.sh

set -euo pipefail

echo "[$(date)] Starting weekly maintenance"

# 1. Clean old output (keep 30 days)
echo "Cleaning output older than 30 days..."
find output -type d -mtime +30 -exec rm -rf {} + 2>/dev/null || true

# 2. Clean old normalized evidence (keep 30 days)
echo "Cleaning normalized evidence older than 30 days..."
find evidence/normalized -name "*.jsonl" -mtime +30 -delete 2>/dev/null || true

# 3. Verify rule integrity
echo "Verifying rule files..."
python -c "
import hashlib, os
for f in sorted(os.listdir('configs/rules')):
    if f.endswith('.yaml'):
        path = os.path.join('configs/rules', f)
        with open(path, 'rb') as fp:
            h = hashlib.sha256(fp.read()).hexdigest()[:16]
        print(f'  {f}: {h}')
"

# 4. Test run on sample
echo "Running smoke test..."
python -m src.detections.offline_adapter \
    evidence/normalized/Security.jsonl \
    --max-events 100 \
    --output-summary /tmp/smoke_test.json

python -c "
import json
with open('/tmp/smoke_test.json') as f:
    s = json.load(f)
print(f'  Events: {s[\"events_valid\"]}, Findings: {s[\"total_findings\"]}, Errors: {s[\"total_errors\"]}')
assert s['total_errors'] == 0
print('  Smoke test: PASSED')
"

# 5. Update dependencies (dry-run)
echo "Checking for dependency updates..."
pip list --outdated --format=freeze | grep -E "evtx|pywin32|jsonschema|pyyaml|python-dateutil" || echo "  All current"

echo "[$(date)] Weekly maintenance complete"
```

### 5.2 Monthly Maintenance

- Review and update rules (MITRE mappings, new techniques)
- Validate evidence SHA-256 hashes against source
- Review false positive rates, tune rules
- Update documentation
- Dependency security scan (`pip audit`)

### 5.3 Quarterly Maintenance

- Full penetration test of pipeline
- Review and update threat model
- Disaster recovery drill
- Capacity planning review
- Staff training on new rules/techniques

---

## 6. Incident Response Runbooks

### 6.1 Detection Pipeline Failure

**Symptom**: Offline adapter crashes or produces no output

**Diagnosis**:
```bash
# Check recent errors
python -m src.detections.offline_adapter evidence/normalized/Security.jsonl --max-events 10 2>&1 | head -50

# Check Python environment
python -m compileall -q src tests

# Check evidence integrity
python -c "
import json
with open('evidence/normalized/Security.jsonl') as f:
    for i, line in enumerate(f):
        json.loads(line)
    print(f'Valid lines: {i+1}')
"
```

**Resolution**:
1. Fix code/environment issue
2. Re-run from last known-good evidence
3. Verify output matches expected baseline

### 6.2 Rule Producing Excessive False Positives

**Symptom**: Finding count spikes >300% baseline

**Diagnosis**:
```bash
# Identify noisy rule
python -c "
import json, glob, collections
counts = collections.Counter()
for f in glob.glob('output/*/findings.jsonl'):
    with open(f) as fp:
        for line in fp:
            finding = json.loads(line)
            counts[finding['rule_id']] += 1
for rule, count in counts.most_common():
    print(f'{rule}: {count}')
"
```

**Resolution**:
1. Disable rule: `is_active: false` in YAML
2. Analyze false positive pattern
3. Refine condition/threshold
4. Test on historical data
5. Re-enable

### 6.3 Evidence Tampering Suspected

**Symptom**: Finding ID mismatch, SHA-256 mismatch

**Diagnosis**:
```bash
# Verify finding IDs
python -c "
import json, hashlib
with open('output/findings.jsonl') as f:
    for line in f:
        finding = json.loads(line)
        ev = finding['evidence']
        raw = f\"{finding['rule_id']}|{ev['source_file']}|{ev['source_sha256']}|{ev['record_ids'][0]}\"
        expected = 'finding.' + finding['rule_id'] + '.' + hashlib.sha256(raw.encode()).hexdigest()[:16]
        if finding['id'] != expected:
            print(f'MISMATCH: {finding[\"id\"]} != {expected}')
"

# Verify source SHA-256
python -c "
import hashlib
with open('evidence/normalized/Security.jsonl') as f:
    first = json.loads(f.readline())
    print(f'JSONL source_sha256: {first[\"source_sha256\"]}')
# Compare to original EVTX
"
```

**Resolution**:
1. Isolate affected evidence
2. Restore from known-good backup
3. Re-normalize, re-run detection
4. Document incident

### 6.4 Live Adapter Permission Denied

**Symptom**: `PermissionError` on Security channel

**Diagnosis**:
```powershell
# Check current user privileges
whoami /priv

# Check Event Log permissions
wevtutil gl Security
```

**Resolution**:
1. Run as Administrator
2. Or configure channel permissions (advanced)
3. Or exclude Security channel from collection

---

## 7. Capacity Planning

### 7.1 Current Baseline (Verified 2026-11-20)

| Dataset | Events | Processing Time | Memory Peak | Output Findings |
|---------|--------|-----------------|-------------|-----------------|
| Security.jsonl | 27,765 | 2.3 sec | ~400 MB | 1,721 |
| PowerShell.jsonl | 1,044 | 0.4 sec | ~150 MB | 11 |

### 7.2 Scaling Projections

| Events | Est. Time | Est. Memory | Recommendation |
|--------|-----------|-------------|----------------|
| 100k | ~8 sec | ~1.5 GB | Single process OK |
| 500k | ~40 sec | ~7 GB | Chunked processing |
| 1M | ~80 sec | ~14 GB | Distributed (Phase 3) |
| 5M | ~7 min | OOM risk | Streaming + distributed |

### 7.3 Resource Guidelines

| Deployment Size | CPU | RAM | Disk (SSD) |
|-----------------|-----|-----|------------|
| Small (<100k events/day) | 2 cores | 8 GB | 100 GB |
| Medium (100k-1M/day) | 4 cores | 16 GB | 500 GB |
| Large (>1M/day) | 8+ cores | 32+ GB | 1+ TB (Phase 3) |

---

## 8. Phase 3 Operational Extensions

### 8.1 Correlation Engine Operations

| New Operational Task | Frequency | Owner |
|---------------------|-----------|-------|
| Correlation service health check | Every 5 min | Monitoring |
| Finding deduplication review | Daily | Analyst |
| Attack chain validation | Per incident | Analyst |
| Enrichment pipeline monitoring | Continuous | Engineer |
| Correlation rule tuning | Weekly | Engineer |

### 8.2 New Runbooks (Phase 3)

| Runbook | Trigger |
|---------|---------|
| `correlation_service_restart.md` | Service unhealthy |
| `deduplication_failure.md` | Duplicate finding IDs |
| `enrichment_api_failure.md` | External API errors |
| `attack_chain_missed.md` | Known attack not correlated |
| `state_store_backup.md` | Daily backup |

### 8.3 SLA Extensions (Phase 3)

| Metric | Phase 2 SLA | Phase 3 Target |
|--------|-------------|----------------|
| Detection latency | Batch (daily) | Near-real-time (<5 min) |
| Correlation latency | N/A | <30 sec after finding |
| Enrichment latency | N/A | <10 sec per finding |
| API availability | N/A | 99.9% |

---

## 9. Documentation & Knowledge Management

### 9.1 Required Documentation

| Document | Location | Update Frequency |
|----------|----------|------------------|
| Architecture | `docs/architecture.md` | Per major change |
| Rule catalog | `configs/rules/` (self-documenting) | Per rule change |
| Runbooks | `docs/runbooks/` | Per incident |
| Threat model | `docs/security.md` | Quarterly |
| Deployment guide | `docs/deployment.md` | Per release |

### 9.2 Knowledge Base Entries

| Topic | Format |
|-------|--------|
| Common false positives | Markdown table |
| Rule tuning examples | Jupyter notebook |
| MITRE technique references | External links in rules |
| Incident timelines | Timeline documents |

---

## 10. Training & Onboarding

### 10.1 Analyst Onboarding Checklist

- [ ] Read architecture overview (`docs/architecture.md`)
- [ ] Understand normalized event schema (20 fields)
- [ ] Review all 12 production rules
- [ ] Run offline detection end-to-end
- [ ] Practice finding triage on sample data
- [ ] Learn MITRE ATT&CK mapping
- [ ] Shadow senior analyst for 1 week

### 10.2 Engineer Onboarding Checklist

- [ ] Complete analyst onboarding
- [ ] Understand detection engine internals
- [ ] Review condition evaluation, threshold logic
- [ ] Practice rule development (add test rule)
- [ ] Understand live adapter constraints
- [ ] Review security specification
- [ ] Contribute to test suite

---

## 11. Glossary

| Term | Definition |
|------|------------|
| **EVTX** | Windows Event Log file format |
| **Normalized Event** | 20-field JSON structure (Phase 1 output) |
| **Finding** | Detection result with full provenance |
| **Rule** | YAML-defined detection logic (conditions + optional threshold) |
| **Threshold** | Count + time window + group-by for aggregation |
| **MITRE ATT&CK** | Adversary tactic/technique framework |
| **Source SHA-256** | SHA-256 hash of source EVTX file (provenance) |
| **Finding ID** | Deterministic SHA-256(rule\|file\|hash\|record)[:16] |
| **Offline Adapter** | Processes normalized JSONL files |
| **Live Adapter** | Collects live from Windows Event Log (Windows-only) |
| **Correlation Engine** | Phase 3: multi-finding analysis, attack chains |

---

**Document Version**: 1.0
**Date**: 2026-11-20
**Status**: OPERATIONAL SPECIFICATION BASELINE — Phase 2 Verified Complete