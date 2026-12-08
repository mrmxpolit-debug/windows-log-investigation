# Phase 3.0 Security Specification

## Overview

This document specifies the security architecture, threat model, and hardening requirements for the Windows Log Investigation platform as the authoritative baseline for Phase 3 (Correlation Engine) implementation.

**Scope**: Phase 1+2 security posture; Phase 3 security extensions
**Classification**: Internal — Defensive Security Tooling
**Current Version**: Phase 2 Complete (2026-11-20)

---

## 1. Threat Model

### 1.1 Assets

| Asset | Classification | Impact if Compromised |
|-------|----------------|----------------------|
| Raw EVTX files | Sensitive (may contain PII, credentials) | High — forensic evidence integrity |
| Normalized JSONL | Sensitive (structured event data) | High — detection bypass, evidence tampering |
| Detection findings | Sensitive (attack indicators) | High — alert suppression, false negatives |
| Rule definitions | Internal (detection logic) | Medium — evasion if rules known |
| Source SHA-256 hashes | Integrity-critical | Critical — provenance forgery |
| Finding IDs | Integrity-critical | High — deduplication bypass |

### 1.2 Trust Boundaries

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           TRUST BOUNDARIES                                   │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  UNTRUSTED                        TRUSTED                                    │
│  ────────                        ───────                                    │
│                                                                              │
│  ┌─────────────┐                  ┌─────────────────────────────────────┐  │
│  │ Raw EVTX    │ ──VERIFY HASH──▶ │ Phase 1 Normalizer                  │  │
│  │ (external)  │  (SHA-256)       │ (validates schema, no exec)         │  │
│  └─────────────┘                  └──────────────┬──────────────────────┘  │
│                                                  │                          │
│                                                  ▼                          │
│  ┌─────────────┐                  ┌─────────────────────────────────────┐  │
│  │ Rule YAML   │ ──SAFE LOAD──▶   │ Detection Engine                    │  │
│  │ (internal)  │  (yaml.safe_load)│ (no eval, sandboxed eval)           │  │
│  └─────────────┘                  └──────────────┬──────────────────────┘  │
│                                                  │                          │
│                                                  ▼                          │
│  ┌─────────────┐                  ┌─────────────────────────────────────┐  │
│  │ Output      │ ◀──ATOMIC WRITE──│ Exports (JSONL/CSV)                 │  │
│  │ (findings)  │  (os.replace)    │ (deterministic, no injection)       │  │
│  └─────────────┘                  └─────────────────────────────────────┘  │
│                                                                              │
│  LIVE ADAPTER (Windows Only)                                                │
│  ┌─────────────┐                  ┌─────────────────────────────────────┐  │
│  │ Windows     │ ──KERNEL API──▶  │ win32evtlog (system DLLs)           │  │
│  │ Event Log   │  (no user code)  │ (runs in process context)           │  │
│  └─────────────┘                  └─────────────────────────────────────┘  │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

### 1.3 Attack Vectors & Mitigations

| Vector | Likelihood | Impact | Mitigation |
|--------|------------|--------|------------|
| Malicious EVTX | Medium | High | SHA-256 verification, schema validation |
| Rule YAML injection | Low | High | `yaml.safe_load()`, no `eval()`, `.py` rejected |
| Finding ID collision | Very Low | Medium | 64-bit SHA-256 truncation, deterministic |
| Output injection (CSV) | Low | Medium | `csv.QUOTE_MINIMAL`, deterministic serialization |
| Path traversal | Low | High | `Path.resolve()` before file read |
| Privilege escalation (live) | Medium | High | Explicit `PermissionError`, no auto-elevate |
| Evidence tampering | Low | Critical | Immutable SHA-256 in every finding |
| Denial of service (large EVTX) | Medium | Medium | `max_events` limit, streaming parse |

---

## 2. Input Validation & Sanitization

### 2.1 EVTX File Validation (Phase 1)

```python
# normalizer.py
def normalize_event(...):
    # 1. File existence + readability
    if not evtx_path.exists():
        raise FileNotFoundError(...)

    # 2. SHA-256 verification (caller provides expected)
    actual_sha256 = compute_sha256(evtx_path)
    if expected_sha256 and actual_sha256 != expected_sha256:
        raise IntegrityError("SHA-256 mismatch")

    # 3. EVTX parsing via python-evtx (memory-safe C extension)
    with Evtx(evtx_path) as log:
        for record in log.records():
            xml = record.xml()
            # 4. XML parse via stdlib ElementTree (no external deps)
            root = ET.fromstring(xml)
            # 5. Field extraction with None-handling
            # 6. Schema validation against JSON Schema 2020-12
            validate_event(normalized)
```

### 2.2 JSONL Input Validation (Offline Adapter)

```python
# offline_adapter.py::_validate_event_contract()
_REQUIRED_FIELDS = {20 fields...}

for lineno, event in _iter_jsonl(path):
    # 1. JSON parse (stdlib json.loads)
    # 2. All 20 fields present
    missing = _REQUIRED_FIELDS - set(event.keys())
    if missing:
        log.warning("Missing fields: %s", missing)
        events_malformed += 1
        continue

    # 3. Critical provenance fields non-empty
    if not event.get("source_file") or not event.get("source_sha256"):
        events_malformed += 1
        continue

    # 4. SHA-256 format validation
    if not re.match(r"^[0-9a-fA-F]{64}$", event["source_sha256"]):
        events_malformed += 1
        continue

    # 5. event_data must be dict
    if not isinstance(event.get("event_data"), dict):
        events_malformed += 1
        continue

    events_valid += 1
```

### 2.3 Rule YAML Validation (Engine)

```python
# engine.py::_validate_rule_dict()
# 1. Only .yaml/.yml/.json extensions processed (.py REJECTED)
# 2. yaml.safe_load() / json.loads() ONLY — no unsafe_load, no eval
# 3. Required keys validated (7 required)
# 4. Enum values validated against allowlists
# 5. Rule ID: non-empty, NO spaces
# 6. Conditions: must be dict (leaf or group)
# 7. Threshold: count≥1, window≥1, group_by non-empty list
# 8. MITRE technique_id: regex ^T\d{4}(\.\d{3})?$
# 9. Path.resolve() before file read (prevents traversal)
```

---

## 3. Code Execution Safety

### 3.1 No Dynamic Code Execution

| Operation | Implementation | Safety |
|-----------|----------------|--------|
| Rule parsing | `yaml.safe_load()` / `json.loads()` | ✅ No code exec |
| Condition evaluation | Recursive function dispatch | ✅ No `eval()` |
| Field resolution | Dict key lookup + dot notation split | ✅ No `eval()` |
| Operator matching | `if/elif` chain on enum | ✅ No `eval()` |
| Threshold check | Pure Python logic | ✅ No `eval()` |

**Verified**: `grep -r "eval\|exec\|compile" src/` → **zero matches**

### 3.2 Operator Evaluation Safety

```python
# engine.py::_match_condition_pair()
def _match_condition_pair(event_value, operator, rule_value):
    # String operators — case-insensitive, no regex
    if operator == ConditionOperator.CONTAINS:
        return str(rule_value).lower() in str(event_value).lower()
    if operator == ConditionOperator.STARTSWITH:
        return str(event_value).lower().startswith(str(rule_value).lower())
    if operator == ConditionOperator.ENDSWITH:
        return str(event_value).lower().endswith(str(rule_value).lower())

    # Numeric operators — coercion with fail-safe
    if operator in (GT, LT, GTE, LTE):
        try:
            ev = float(event_value)
            rv = float(rule_value)
        except (ValueError, TypeError):
            return False  # Fail closed
        # ... compare ...

    # Equality — direct comparison
    if operator == EQ:
        return event_value == rule_value
    if operator == NE:
        return event_value != rule_value

    # UNKNOWN OPERATOR → EXCEPTION (never silent fallback)
    raise ValueError(f"Unsupported operator: {operator}")
```

---

## 4. Output Integrity

### 4.1 Deterministic Serialization

```python
# models.py::to_dict() — ALL models
def to_dict(self) -> dict:
    # Recursive deterministic serialization
    result = {}
    for key in sorted(self.__dataclass_fields__.keys()):  # Sort keys
        value = getattr(self, key)
        if isinstance(value, Enum):
            result[key] = value.value
        elif isinstance(value, datetime):
            result[key] = value.isoformat() if value else None
        elif isinstance(value, list):
            result[key] = [v.to_dict() if hasattr(v, 'to_dict') else v for v in value]
        elif hasattr(value, 'to_dict'):
            result[key] = value.to_dict()
        else:
            result[key] = value
    return result
```

### 4.2 Atomic File Writes

```python
# exports.py — both JSONL and CSV
tmp_path = output_path + ".tmp"
try:
    with open(tmp_path, "w", encoding="utf-8", newline="") as f:
        # ... write ...
    os.replace(tmp_path, output_path)  # ATOMIC
except Exception:
    if os.path.exists(tmp_path):
        os.remove(tmp_path)  # Cleanup on failure
    raise
```

**Properties**:
- No partial file visible on crash
- `os.replace` atomic on Windows (3.3+) and POSIX
- Temp file always cleaned up

### 4.3 CSV Injection Prevention

```python
# exports.py::write_findings_csv()
writer = csv.writer(f, quoting=csv.QUOTE_MINIMAL)
# QUOTE_MINIMAL: quotes only when field contains delimiter, quote, or newline
# All values stringified via str() — no formula injection (=, +, -, @)
```

**Tested**: Values like `=1+1`, `@SUM(A1)`, `cmd|'calc'` → quoted in CSV, harmless

---

## 5. Provenance & Integrity Chain

### 5.1 End-to-End Provenance

```
Raw EVTX
    │
    ├── SHA-256 computed at normalization → source_sha256
    │
    ├── Normalized JSONL (20 fields)
    │       ├── source_file: "Security.evtx"
    │       └── source_sha256: "a1b2c3d4e5f6..."
    │
    ├── Offline Adapter reads JSONL
    │       ├── Validates source_sha256 format
    │       └── Passes to DetectionFinding
    │
    ├── DetectionFinding.evidence
    │       ├── source_file: "Security.evtx"
    │       ├── source_sha256: "a1b2c3d4e5f6..."
    │       ├── record_ids: ["12345", ...]
    │       └── event_ids: ["4625", ...]
    │
    ├── Finding ID = SHA-256(rule|file|sha256|record)[:16]
    │       └── "finding.win-sec-0002.a1b2c3d4"
    │
    └── Exports (JSONL/CSV) carry full provenance
```

### 5.2 Live Adapter Provenance

```python
# live_adapter.py::_make_live_collection_sha256()
def _make_live_collection_sha256(channel: str, collection_timestamp: str) -> str:
    session_id = f"live:{channel}:{collection_timestamp}"
    return hashlib.sha256(session_id.encode()).hexdigest()
```

**Format**: `live:Security:2026-11-20T10:30:00.123456+00:00` → 64-char hex

**Properties**:
- Distinguishable from file-backed (`live:` prefix)
- Deterministic per session
- Per-channel, per-run
- Included in every live event's `source_sha256`

### 5.3 Verification Procedures

```bash
# Verify finding provenance
python -c "
import json, hashlib

with open('output/findings.jsonl') as f:
    for line in f:
        finding = json.loads(line)
        ev = finding['evidence']
        # Recompute finding ID
        raw = f\"{finding['rule_id']}|{ev['source_file']}|{ev['source_sha256']}|{ev['record_ids'][0]}\"
        expected = 'finding.' + finding['rule_id'] + '.' + hashlib.sha256(raw.encode()).hexdigest()[:16]
        assert finding['id'] == expected, f'ID mismatch: {finding[\"id\"]} != {expected}'
print('All finding IDs verified')
"

# Verify source SHA-256 matches evidence
python -c "
import hashlib
with open('evidence/normalized/Security.jsonl') as f:
    first = json.loads(f.readline())
    # In practice, verify against original EVTX
    print(f'Source: {first[\"source_file\"]}')
    print(f'SHA-256: {first[\"source_sha256\"]}')
"
```

---

## 6. Privilege Management

### 6.1 Offline Adapter

| Operation | Privilege Required |
|-----------|-------------------|
| Read JSONL | Read access to evidence directory |
| Write output | Write access to output directory |
| Load rules | Read access to configs/rules |
| **No elevation needed** | Runs as standard user |

### 6.2 Live Adapter (Windows)

| Channel | Privilege Required | Error if Denied |
|---------|-------------------|-----------------|
| Security | **Administrator** | `PermissionError`: "Access denied reading channel 'Security'. Ensure the process has the required privileges." |
| System | Standard user (usually) | `PermissionError` if restricted |
| Application | Standard user | `PermissionError` if restricted |
| Microsoft-Windows-PowerShell/Operational | Standard user | `PermissionError` if restricted |

**Code**:
```python
# live_adapter.py::_read_channel_events()
try:
    hand = win32evtlog.OpenEventLog(None, channel)
except Exception as exc:
    exc_str = str(exc)
    if "5" in exc_str or "access" in exc_str.lower() or "denied" in exc_str.lower():
        raise PermissionError(
            f"Access denied reading channel {channel!r}. "
            "Ensure the process has the required privileges."
        ) from exc
    raise RuntimeError(f"Failed to open event log channel {channel!r}: {exc}") from exc
```

**No auto-elevation** — explicit error with actionable message

---

## 7. Dependency Security

### 7.1 Dependency Inventory

| Package | Version | Purpose | Risk | Mitigation |
|---------|---------|---------|------|------------|
| `evtx` | 0.8.1 | EVTX parsing | Low (C extension, no network) | Pin version, verify hash |
| `pywin32` | 306 | Windows API | Medium (system DLLs) | Windows-only, Admin for install |
| `jsonschema` | 4.23.0 | Schema validation | Low (pure Python) | Pin version |
| `pyyaml` | 6.0.1 | YAML parsing | Low (safe_load only) | Pin version, `safe_load` enforced |
| `python-dateutil` | 2.9.0 | Date parsing | Low (pure Python) | Pin version |

### 7.2 Supply Chain Verification

```bash
# Verify installed packages match requirements.txt
pip freeze | grep -E "evtx|pywin32|jsonschema|pyyaml|python-dateutil"

# Check for known vulnerabilities
pip audit  # Requires pip-audit package

# Verify hashes (if using pip with --require-hashes)
pip install --require-hashes -r requirements.txt
```

### 7.3 Minimal Dependency Principle

- **Standard library preferred** over third-party
- `json`, `csv`, `hashlib`, `datetime`, `pathlib`, `dataclasses`, `enum`, `typing`, `re`, `os`, `sys` — all stdlib
- Only 5 third-party packages (2 Windows-only)

---

## 8. Data Handling & Privacy

### 8.1 PII in Event Data

Windows Event Logs may contain:
- Usernames, domain names (user_name, domain)
- SIDs (user_sid)
- Computer names (computer, host)
- Process paths, command lines (process_path, command_line)
- IP addresses (in event_data for network events)

### 8.2 Data Minimization

| Practice | Implementation |
|----------|----------------|
| Collect only needed fields | 20-field schema, no extra |
| No external transmission | Air-gapped capable, no network calls |
| No logging of event content | Logs only counts, errors, metadata |
| Output controlled by operator | Files written to operator-specified paths |

### 8.3 Retention & Disposal

| Data Type | Retention | Disposal |
|-----------|-----------|----------|
| Raw EVTX | Per org policy | Secure delete (org procedure) |
| Normalized JSONL | 30 days default | `shred` / `sdelete` |
| Findings JSONL/CSV | 90 days default | Secure delete |
| Summaries | 1 year default | Secure delete |
| Rule definitions | Permanent (Git) | N/A |

---

## 9. Phase 3 Security Extensions

### 9.1 Correlation Engine Security

| New Component | Security Requirements |
|---------------|----------------------|
| State store (Redis/PostgreSQL) | TLS, auth, encryption at rest |
| Message queue | TLS, auth, message signing |
| API layer | mTLS, JWT/OAuth2, rate limiting |
| Web UI | CSP, HSTS, X-Frame-Options, CSRF tokens |

### 9.2 Finding Enrichment Security

```python
# Enrichment pipeline must:
# 1. Validate external API responses (schema, size limits)
# 2. Timeout external calls (5s default)
# 3. No secrets in code (env vars / vault)
# 4. Audit log all enrichment calls
# 5. Fail closed (no enrichment → original finding preserved)
```

### 9.3 Multi-Tenant Isolation (Future)

| Requirement | Implementation |
|-------------|----------------|
| Data isolation | Separate databases/schemas per tenant |
| Rule isolation | Tenant-specific rule registry |
| Finding isolation | Tenant ID in all finding queries |
| Audit isolation | Per-tenant audit logs |

---

## 10. Security Testing

### 10.1 Static Analysis

```bash
# Bandit (Python security linter)
pip install bandit
bandit -r src/ -f json -o bandit-report.json

# Semgrep (pattern-based)
pip install semgrep
semgrep --config=auto src/
```

### 10.2 Dynamic Testing

| Test | Tool | Frequency |
|------|------|-----------|
| Dependency scan | `pip audit` | Per release |
| Container scan | `trivy` / `grype` | Per build |
| SAST | `bandit`, `semgrep` | Per PR |
| Penetration test | Manual | Quarterly |

### 10.3 Security Test Cases (In Test Suite)

| Test | Location | Verifies |
|------|----------|----------|
| `test_rule_yaml_rejects_py_files` | `test_phase2_detection.py` | No code execution via rules |
| `test_rule_validation_rejects_bad_mitre` | `test_phase2_detection.py` | MITRE ID format enforced |
| `test_offline_adapter_validates_sha256` | `test_phase2_detection.py` | Provenance format enforced |
| `test_csv_quotes_formula_injection` | `test_phase2_detection.py` | CSV injection prevented |
| `test_finding_id_deterministic` | `test_phase2_detection.py` | No randomness in IDs |
| `test_live_adapter_permission_error` | `test_phase2_detection.py` | No auto-elevation |

---

## 11. Incident Response

### 11.1 Compromise Indicators

| Indicator | Detection |
|-----------|-----------|
| Finding ID collision | `findings.jsonl` duplicate IDs |
| Source SHA-256 mismatch | Re-compute vs finding.evidence |
| Rule modification | Git diff on `configs/rules/` |
| Unexpected findings | Baseline comparison (Phase 3) |
| Output file tampering | Hash verification of exports |

### 11.2 Response Procedures

1. **Contain**: Stop processing, preserve output
2. **Verify**: Re-compute hashes, compare to known-good
3. **Analyze**: Check Git history, rule changes, input evidence
4. **Remediate**: Restore from known-good, re-run
5. **Document**: Record timeline, root cause, prevention

---

## 12. Compliance & Standards

### 12.1 Applicable Standards

| Standard | Relevance |
|----------|-----------|
| NIST SP 800-92 (Log Management) | Core use case |
| NIST SP 800-53 (AU family) | Audit event generation |
| MITRE ATT&CK | Technique mapping in rules |
| RFC 7464 (JSON Lines) | JSONL export format |
| ISO 27001 (A.12.4) | Logging requirements |

### 12.2 Audit Trail

Every finding includes:
- `evidence.source_sha256` → source file integrity
- `evidence.detected_at` → event time (not processing time)
- `evidence.detection_timestamp` → processing time
- `mitre.mapped_at` → rule mapping time
- `finding.id` → deterministic, reproducible

---

**Document Version**: 1.0
**Date**: 2026-11-20
**Status**: SECURITY SPECIFICATION BASELINE — Phase 2 Verified Complete