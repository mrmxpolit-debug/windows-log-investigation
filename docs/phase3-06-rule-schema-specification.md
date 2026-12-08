# Phase 3.0 Rule Schema Specification

## Overview

This document specifies the complete YAML/JSON rule schema, all 12 production rules, and the validation logic as the authoritative baseline for Phase 3 (Correlation Engine) implementation.

**Rule Directory**: `configs/rules/` (12 files, `.yaml` only)
**Loader**: `src/detections/engine.py::load_rules_from_directory()`
**Validation**: `src/detections/engine.py::_validate_rule_dict()`
**Format**: YAML or JSON only — `.py` files **rejected**

---

## 1. Rule Schema Definition

### 1.1 Required Top-Level Keys

| Key | Type | Required | Validation |
|-----|------|----------|------------|
| `id` | string | **Yes** | Non-empty, **no spaces**, unique |
| `title` | string | **Yes** | Non-empty |
| `description` | string | **Yes** | Non-empty |
| `rule_class` | string | **Yes** | Non-empty (e.g., "brute_force", "execution") |
| `severity` | string | **Yes** | One of: `critical`, `high`, `medium`, `low`, `informational` |
| `confidence` | string | **Yes** | One of: `definite`, `likely`, `possible`, `unlikely` |
| `source_mode` | string | **Yes** | One of: `offline_evtx`, `live_windows_event` |
| `conditions` | object | **Yes** | Valid condition tree (AND/OR/leaf) |
| `is_active` | boolean | No | Default: `true`; `false` → rule not loaded |

### 1.2 Optional Top-Level Keys

| Key | Type | Validation |
|-----|------|------------|
| `threshold` | object | `{count: int≥1, time_window_minutes: int≥1, group_by: [string] non-empty}` |
| `mitre` | object | `{tactic: str, technique_id: str (^T\d{4}(\.\d{3})?$), technique_name: str, sub_technique_id?: str}` |
| `references` | array[string] | URLs, documentation |
| `metadata` | object | Merged into `RuleMetadata` (author, version, tags, log_source, event_id[]) |

---

## 2. Condition Tree Grammar

```yaml
# Leaf condition
{field: str, operator: ConditionOperator, value: Any}

# AND group
{and: [condition, condition, ...]}

# OR group
{or: [condition, condition, ...]}

# Arbitrary nesting
{and: [{or: [leaf, leaf]}, leaf, {and: [leaf, leaf]}]}
```

### 2.1 Leaf Condition Fields

| Field | Required | Description |
|-------|----------|-------------|
| `field` | **Yes** | Field path (top-level or dot-notation for `event_data.*`) |
| `operator` | **Yes** | One of 9 supported operators (see below) |
| `value` | **Yes** | Comparison target (any JSON-serializable) |

### 2.2 Supported Operators

| Operator | Enum Value | Type Handling | Case Sensitivity |
|----------|------------|---------------|------------------|
| `==` | `eq` | String: exact; Other: direct | Case-sensitive |
| `!=` | `ne` | String: exact; Other: direct | Case-sensitive |
| `>` | `gt` | Both → float; fail → `False` | N/A |
| `<` | `lt` | Both → float; fail → `False` | N/A |
| `>=` | `gte` | Both → float; fail → `False` | N/A |
| `<=` | `lte` | Both → float; fail → `False` | N/A |
| `contains` | `contains` | Both → string; substring | **Case-insensitive** |
| `startswith` | `startswith` | Both → string; prefix | **Case-insensitive** |
| `endswith` | `endswith` | Both → string; suffix | **Case-insensitive** |

### 2.3 Supported Field Paths

| Path Category | Examples |
|---------------|----------|
| Top-level | `event_id`, `record_id`, `computer`, `host`, `provider`, `channel`, `timestamp`, `timestamp_utc`, `source_file`, `source_sha256`, `user_sid`, `user_name`, `domain`, `process_name`, `process_path`, `process_id`, `parent_process_id`, `command_line` |
| Nested (`event_data.*`) | `event_data.TargetUserName`, `event_data.NewProcessName`, `event_data.CommandLine`, `event_data.ScriptBlockText`, `event_data.SubjectUserName`, `event_data.TargetDomainName`, `event_data.MemberName`, `event_data.NewProcessId`, `event_data.ProcessId` |
| Nested (`user_data.*`) | `user_data.*` (any key) |

---

## 3. Threshold Configuration

```yaml
threshold:
  count: 4                    # integer >= 1
  time_window_minutes: 15     # integer >= 1
  group_by:                   # non-empty list of field paths
    - event_data.TargetUserName
    - computer
```

### 3.1 Algorithm Summary

- **Event-time based**: Uses `timestamp_utc` (or `timestamp` fallback), NOT wall-clock
- **Window anchoring**: Latest timestamp in group (handles out-of-order)
- **Window direction**: Backward-looking `[latest - window, latest]`
- **Group isolation**: Separate counting per `group_by` key tuple
- **Candidate inclusion**: Candidate event always included in count

---

## 4. MITRE ATT&CK Mapping

```yaml
mitre:
  tactic: Credential Access
  technique_id: T1110                    # Required: ^T\d{4}(\.\d{3})?$
  technique_name: Brute Force
  sub_technique_id: T1110.001            # Optional: same pattern
```

### 4.1 Technique ID Validation

```regex
^T\d{4}(\.\d{3})?$
```

**Valid**: `T1110`, `T1059.001`, `T1556.002`, `T1078`
**Invalid**: `1110`, `T111`, `TAAAA`, `T1110.01`, `T01110`

---

## 5. Production Rules Inventory (12 Rules)

### 5.1 Rule Summary Table

| Rule ID | Title | Event IDs | Class | Severity | Confidence | Threshold | MITRE |
|---------|-------|-----------|-------|----------|------------|-----------|-------|
| `win-sec-0001` | Repeated Failed Logon (Brute Force) | 4625 | brute_force | high | likely | count=5, 10min, [TargetUserName, computer] | T1110 |
| `win-sec-0002` | Successful Logon After Repeated Failures | 4624, 4625 | brute_force | critical | possible | count=4, 15min, [TargetUserName, computer] | T1110 |
| `win-sec-0003` | Suspicious Process Creation | 4688 | execution | medium | possible | — | T1059 |
| `win-sec-0004` | Suspicious PowerShell Script Block | 4104 | execution | high | possible | — | T1059.001 |
| `win-sec-0005` | New User Account Created | 4720 | persistence | medium | likely | — | T1136 |
| `win-sec-0006` | Member Added to Global Security Group | 4728 | privilege_escalation | high | likely | — | T1078 |
| `win-sec-0007` | Member Added to Local Security Group | 4732 | privilege_escalation | high | likely | — | T1078 |
| `win-sec-0008` | Scheduled Task Created | 4698 | persistence | medium | possible | — | T1053.005 |
| `win-sec-0009` | System Audit Policy Modified | 4719 | defense_evasion | high | likely | — | T1562.002 |
| `win-sec-0010` | Special Privileges Assigned to New Logon | 4672 | privilege_escalation | low | possible | — | T1134 |
| `win-sec-0011` | PowerShell Module Logging | 4103 | execution | low | possible | — | T1059.001 |
| `win-sec-0012` | Audit Log Cleared | 1102 | defense_evasion | critical | likely | — | T1562.002 |

### 5.2 Coverage by Event ID

| Event ID | Description | Rules |
|----------|-------------|-------|
| 4625 | Failed Logon | win-sec-0001, win-sec-0002 |
| 4624 | Successful Logon | win-sec-0002 |
| 4688 | Process Creation | win-sec-0003 |
| 4104 | PowerShell Script Block | win-sec-0004 |
| 4103 | PowerShell Module Logging | win-sec-0011 |
| 4720 | User Account Created | win-sec-0005 |
| 4728 | Global Group Member Added | win-sec-0006 |
| 4732 | Local Group Member Added | win-sec-0007 |
| 4698 | Scheduled Task Created | win-sec-0008 |
| 4719 | Audit Policy Modified | win-sec-0009 |
| 4672 | Special Privileges Assigned | win-sec-0010 |
| 1102 | Audit Log Cleared | win-sec-0012 |

### 5.3 Coverage by MITRE Tactic

| Tactic | Technique IDs | Rules |
|--------|---------------|-------|
| Credential Access | T1110 | win-sec-0001, win-sec-0002 |
| Execution | T1059, T1059.001 | win-sec-0003, win-sec-0004, win-sec-0011 |
| Persistence | T1136, T1053.005 | win-sec-0005, win-sec-0008 |
| Privilege Escalation | T1078, T1134 | win-sec-0006, win-sec-0007, win-sec-0010 |
| Defense Evasion | T1562.002 | win-sec-0009, win-sec-0012 |

---

## 6. Rule-by-Rule Detail

### 6.1 `win-sec-0001-repeated-failed-logon.yaml`

```yaml
id: win-sec-0001
title: Repeated Failed Logon (Brute Force)
description: Detects five or more failed logon attempts (Event ID 4625) for the same account on the same computer within a 10-minute window.
rule_class: brute_force
severity: high
confidence: likely
source_mode: offline_evtx
is_active: true

conditions:
  and:
    - field: event_id
      operator: "=="
      value: "4625"

threshold:
  count: 5
  time_window_minutes: 10
  group_by:
    - event_data.TargetUserName
    - computer

mitre:
  tactic: Credential Access
  technique_id: T1110
  technique_name: Brute Force

metadata:
  author: Windows Log Investigation Platform
  version: 1.0.0
  tags: [brute_force, authentication, credential_access]
  log_source: Security
  event_id: [4625]
  references:
    - https://attack.mitre.org/techniques/T1110/
```

### 6.2 `win-sec-0002-logon-after-failures.yaml`

```yaml
id: win-sec-0002
title: Successful Logon After Repeated Failures
description: Detects a successful logon (4624) for an account that previously generated three or more failed logons (4625) within 15 minutes. Matches both 4624 and 4625; threshold of 4 events in 15min grouped by TargetUserName+computer.
rule_class: brute_force
severity: critical
confidence: possible
source_mode: offline_evtx
is_active: true

conditions:
  or:
    - field: event_id
      operator: "=="
      value: "4624"
    - field: event_id
      operator: "=="
      value: "4625"

threshold:
  count: 4
  time_window_minutes: 15
  group_by:
    - event_data.TargetUserName
    - computer

mitre:
  tactic: Credential Access
  technique_id: T1110
  technique_name: Brute Force

metadata:
  author: Windows Log Investigation Platform
  version: 1.0.0
  tags: [brute_force, authentication, success_after_failure]
  log_source: Security
  event_id: [4624, 4625]
  references:
    - https://attack.mitre.org/techniques/T1110/
```

### 6.3 `win-sec-0003-suspicious-process.yaml`

```yaml
id: win-sec-0003
title: Suspicious Process Creation
description: Detects process creation (Event ID 4688) with names associated with attacker tooling/LOLBAS.
rule_class: execution
severity: medium
confidence: possible
source_mode: offline_evtx
is_active: true

conditions:
  or:
    - field: event_data.NewProcessName
      operator: endswith
      value: \mimikatz.exe
    - field: event_data.NewProcessName
      operator: endswith
      value: \mshta.exe
    - field: event_data.NewProcessName
      operator: endswith
      value: \bitsadmin.exe
    - field: event_data.NewProcessName
      operator: endswith
      value: \certutil.exe
    - field: event_data.NewProcessName
      operator: endswith
      value: \wmic.exe
    - field: event_data.NewProcessName
      operator: endswith
      value: \cscript.exe
    - field: event_data.NewProcessName
      operator: endswith
      value: \wscript.exe
    - field: event_data.NewProcessName
      operator: endswith
      value: \regsvr32.exe
    - field: event_data.NewProcessName
      operator: endswith
      value: \rundll32.exe

mitre:
  tactic: Execution
  technique_id: T1059
  technique_name: Command and Scripting Interpreter

metadata:
  author: Windows Log Investigation Platform
  version: 1.0.0
  tags: [execution, process_creation, lolbas]
  log_source: Security
  event_id: [4688]
  references:
    - https://attack.mitre.org/techniques/T1059/
    - https://lolbas-project.github.io/
```

### 6.4 `win-sec-0004-suspicious-powershell.yaml`

```yaml
id: win-sec-0004
title: Suspicious PowerShell Script Block
description: Detects PowerShell script block logging (Event ID 4104) with attacker-associated keywords.
rule_class: execution
severity: high
confidence: possible
source_mode: offline_evtx
is_active: true

conditions:
  and:
    - field: event_id
      operator: "=="
      value: "4104"
    - or:
        - field: event_data.ScriptBlockText
          operator: contains
          value: Invoke-Expression
        - field: event_data.ScriptBlockText
          operator: contains
          value: FromBase64String
        - field: event_data.ScriptBlockText
          operator: contains
          value: DownloadString
        - field: event_data.ScriptBlockText
          operator: contains
          value: Net.WebClient
        - field: event_data.ScriptBlockText
          operator: contains
          value: Invoke-Mimikatz
        - field: event_data.ScriptBlockText
          operator: contains
          value: Invoke-Shellcode
        - field: event_data.ScriptBlockText
          operator: contains
          value: AmsiUtils
        - field: event_data.ScriptBlockText
          operator: contains
          value: System.Reflection.Assembly

mitre:
  tactic: Execution
  technique_id: T1059.001
  technique_name: Command and Scripting Interpreter - PowerShell

metadata:
  author: Windows Log Investigation Platform
  version: 1.0.0
  tags: [execution, powershell, script_block, evasion]
  log_source: Microsoft-Windows-PowerShell/Operational
  event_id: [4104]
  references:
    - https://attack.mitre.org/techniques/T1059/001/
```

### 6.5 `win-sec-0005-user-account-created.yaml`

```yaml
id: win-sec-0005
title: New User Account Created
description: Detects creation of a new local or domain user account (Event ID 4720).
rule_class: persistence
severity: medium
confidence: likely
source_mode: offline_evtx
is_active: true

conditions:
  and:
    - field: event_id
      operator: "=="
      value: "4720"

mitre:
  tactic: Persistence
  technique_id: T1136
  technique_name: Create Account

metadata:
  author: Windows Log Investigation Platform
  version: 1.0.0
  tags: [persistence, account_creation, user_management]
  log_source: Security
  event_id: [4720]
  references:
    - https://attack.mitre.org/techniques/T1136/
```

### 6.6 `win-sec-0006-global-group-member-added.yaml`

```yaml
id: win-sec-0006
title: Member Added to Global Security Group
description: Detects a user being added to a global security group (Event ID 4728).
rule_class: privilege_escalation
severity: high
confidence: likely
source_mode: offline_evtx
is_active: true

conditions:
  and:
    - field: event_id
      operator: "=="
      value: "4728"

mitre:
  tactic: Privilege Escalation
  technique_id: T1078
  technique_name: Valid Accounts

metadata:
  author: Windows Log Investigation Platform
  version: 1.0.0
  tags: [privilege_escalation, group_membership, lateral_movement]
  log_source: Security
  event_id: [4728]
  references:
    - https://attack.mitre.org/techniques/T1078/
```

### 6.7 `win-sec-0007-local-group-member-added.yaml`

```yaml
id: win-sec-0007
title: Member Added to Local Security Group
description: Detects a user being added to a local security group (Event ID 4732).
rule_class: privilege_escalation
severity: high
confidence: likely
source_mode: offline_evtx
is_active: true

conditions:
  and:
    - field: event_id
      operator: "=="
      value: "4732"

mitre:
  tactic: Privilege Escalation
  technique_id: T1078
  technique_name: Valid Accounts

metadata:
  author: Windows Log Investigation Platform
  version: 1.0.0
  tags: [privilege_escalation, local_group, persistence]
  log_source: Security
  event_id: [4732]
  references:
    - https://attack.mitre.org/techniques/T1078/
```

### 6.8 `win-sec-0008-scheduled-task-created.yaml`

```yaml
id: win-sec-0008
title: Scheduled Task Created
description: Detects creation of a scheduled task (Event ID 4698).
rule_class: persistence
severity: medium
confidence: possible
source_mode: offline_evtx
is_active: true

conditions:
  and:
    - field: event_id
      operator: "=="
      value: "4698"

mitre:
  tactic: Persistence
  technique_id: T1053.005
  technique_name: Scheduled Task/Job - Scheduled Task

metadata:
  author: Windows Log Investigation Platform
  version: 1.0.0
  tags: [persistence, scheduled_task, lateral_movement]
  log_source: Security
  event_id: [4698]
  references:
    - https://attack.mitre.org/techniques/T1053/005/
```

### 6.9 `win-sec-0009-audit-policy-modified.yaml`

```yaml
id: win-sec-0009
title: System Audit Policy Modified
description: Detects modification of the system audit policy (Event ID 4719).
rule_class: defense_evasion
severity: high
confidence: likely
source_mode: offline_evtx
is_active: true

conditions:
  and:
    - field: event_id
      operator: "=="
      value: "4719"

mitre:
  tactic: Defense Evasion
  technique_id: T1562.002
  technique_name: Impair Defenses - Disable Windows Event Logging

metadata:
  author: Windows Log Investigation Platform
  version: 1.0.0
  tags: [defense_evasion, audit_policy, tampering]
  log_source: Security
  event_id: [4719]
  references:
    - https://attack.mitre.org/techniques/T1562/002/
```

### 6.10 `win-sec-0010-special-privileges-assigned.yaml`

```yaml
id: win-sec-0010
title: Special Privileges Assigned to New Logon
description: Detects assignment of special privileges at logon (Event ID 4672).
rule_class: privilege_escalation
severity: low
confidence: possible
source_mode: offline_evtx
is_active: true

conditions:
  and:
    - field: event_id
      operator: "=="
      value: "4672"

mitre:
  tactic: Privilege Escalation
  technique_id: T1134
  technique_name: Access Token Manipulation

metadata:
  author: Windows Log Investigation Platform
  version: 1.0.0
  tags: [privilege_escalation, special_privileges, access_token]
  log_source: Security
  event_id: [4672]
  references:
    - https://attack.mitre.org/techniques/T1134/
```

### 6.11 `win-sec-0011-powershell-module-logging.yaml`

```yaml
id: win-sec-0011
title: PowerShell Module Logging
description: Detects PowerShell module logging events (Event ID 4103).
rule_class: execution
severity: low
confidence: possible
source_mode: offline_evtx
is_active: true

conditions:
  and:
    - field: event_id
      operator: "=="
      value: "4103"

mitre:
  tactic: Execution
  technique_id: T1059.001
  technique_name: Command and Scripting Interpreter - PowerShell

metadata:
  author: Windows Log Investigation Platform
  version: 1.0.0
  tags: [execution, powershell, module_logging]
  log_source: Microsoft-Windows-PowerShell/Operational
  event_id: [4103]
  references:
    - https://attack.mitre.org/techniques/T1059/001/
```

### 6.12 `win-sec-0012-audit-log-cleared.yaml`

```yaml
id: win-sec-0012
title: Audit Log Cleared
description: Detects clearing of the security audit log (Event ID 1102).
rule_class: defense_evasion
severity: critical
confidence: likely
source_mode: offline_evtx
is_active: true

conditions:
  and:
    - field: event_id
      operator: "=="
      value: "1102"

mitre:
  tactic: Defense Evasion
  technique_id: T1562.002
  technique_name: Impair Defenses - Disable Windows Event Logging

metadata:
  author: Windows Log Investigation Platform
  version: 1.0.0
  tags: [defense_evasion, log_tampering, tampering]
  log_source: Security
  event_id: [1102]
  references:
    - https://attack.mitre.org/techniques/T1562/002/
```

---

## 7. Validation Logic (`_validate_rule_dict`)

### 7.1 Validation Checks

| Check | Error Condition | Error Message Pattern |
|-------|----------------|----------------------|
| Required keys | Missing any of 7 required | `"Missing required keys: [sorted(missing)]"` |
| Severity | Not in 5 valid values | `"Invalid severity 'X'. Must be one of [critical, high, medium, low, informational]"` |
| Confidence | Not in 4 valid values | `"Invalid confidence 'X'. Must be one of [definite, likely, possible, unlikely]"` |
| Source mode | Not in 2 valid values | `"Invalid source_mode 'X'. Must be one of [offline_evtx, live_windows_event]"` |
| Rule ID | Empty or contains space | `"Rule id must be a non-empty string"` / `"Rule id must not contain spaces"` |
| Conditions | Not a dict | `"Rule conditions must be a dict"` |
| Threshold | Missing count/window/group_by | `"threshold missing required key: 'X'"` |
| Threshold count | Not int ≥ 1 | `"threshold.count must be an integer >= 1"` |
| Threshold window | Not int ≥ 1 | `"threshold.time_window_minutes must be an integer >= 1"` |
| Threshold group_by | Not non-empty list | `"threshold.group_by must be a non-empty list"` |
| MITRE technique_id | Doesn't match regex | `"mitre.technique_id 'X' must match T#### or T####.###"` |

---

## 8. Rule Loading Behavior

### 8.1 `load_rules_from_directory()`

```python
def load_rules_from_directory(directory, extensions=[".yaml", ".yml", ".json"]):
    for entry in sorted(dir_path.iterdir()):  # Deterministic order
        if entry.suffix.lower() not in extensions:
            continue  # Skip .py files silently
        rule = load_rule_from_file(str(entry))
        if rule is not None:
            rules.append(rule)
    return rules
```

### 8.2 Security Guarantees

| Guarantee | Implementation |
|-----------|----------------|
| No Python execution | Only `.yaml/.yml/.json` extensions processed; `.py` files ignored |
| No `eval`/`exec` | `yaml.safe_load()` / `json.loads()` only |
| Path safety | `Path.resolve()` before read |
| Invalid rules isolated | Validation errors → rule skipped, others continue |
| Duplicate ID handling | Warning logged, first occurrence kept |

### 8.3 Load Order

1. Directory entries sorted by filename (lexicographic)
2. Each file loaded and validated independently
3. Valid rules appended to list in sorted order
4. `register_rules()` builds dict preserving insertion order (Python 3.7+)

---

## 9. Phase 3 Extension Points

### 9.1 Rule Format Extensions

| Extension | Mechanism |
|-----------|-----------|
| New operators | Add to `ConditionOperator` enum + `_match_condition_pair()` |
| New threshold algorithms | Add `threshold.algorithm` field + dispatch in `evaluate_rule()` |
| Rule dependencies | Add `depends_on: [rule_id]` field + topological evaluation |
| Rule templates | Add `template: rule_id` + parameter substitution |

### 9.2 Rule Metadata for Correlation

Current `metadata` fields useful for Phase 3:
- `rule_class` — Group findings by detection category
- `tags` — Free-form labels for filtering
- `log_source` — Channel/provider for multi-source correlation
- `event_id` — Event IDs for timeline reconstruction

---

## 10. Tested Behavior (Verified 2026-11-20)

| Test | Result |
|------|--------|
| All 12 rules load without error | ✅ |
| All rules have valid MITRE technique_id | ✅ (all match regex) |
| All rules have valid severity/confidence/source_mode | ✅ |
| Threshold rules (0001, 0002) produce findings on real evidence | ✅ (861 for 0002) |
| Invalid rule files skipped without corrupting others | ✅ |
| Duplicate rule ID handling | ✅ (warning logged, first kept) |
| `.py` files in rules directory ignored | ✅ |

---

**Document Version**: 1.0
**Date**: 2026-11-20
**Status**: RULE SCHEMA SPECIFICATION BASELINE — Phase 2 Verified Complete