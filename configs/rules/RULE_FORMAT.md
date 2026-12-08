# Detection Rule Language Reference
#
# Every rule file must be a YAML or JSON object with the following structure.
# Optional keys are marked [optional].
#
# id: string            Unique rule identifier. No spaces. E.g. "win-sec-0001".
# title: string         Human-readable rule title.
# description: string   What the rule detects and why it matters.
# rule_class: string    Category (e.g. brute_force, privilege_escalation).
# severity: string      One of: critical, high, medium, low, informational
# confidence: string    One of: definite, likely, possible, unlikely
# source_mode: string   One of: offline_evtx, live_windows_event
# is_active: bool       [optional, default: true]  Set false to disable.
#
# conditions: dict
#   Top-level AND group (implicit):
#     Each key is a field path; value is a condition spec.
#   Explicit AND group:
#     and:
#       - {field: ..., operator: ..., value: ...}
#       - ...
#   Explicit OR group:
#     or:
#       - {field: ..., operator: ..., value: ...}
#       - ...
#   Nesting: and/or groups may be nested to arbitrary depth.
#
#   Supported operators:
#     ==          Exact equality (string or numeric)
#     !=          Inequality
#     >           Numeric greater-than
#     <           Numeric less-than
#     >=          Numeric greater-than-or-equal
#     <=          Numeric less-than-or-equal
#     contains    Case-insensitive substring match
#     startswith  Case-insensitive prefix match
#     endswith    Case-insensitive suffix match
#
#   Field paths: use dot-notation for nested event_data fields.
#     Examples: event_id, computer, event_data.SubjectUserName
#
# threshold: dict       [optional]  Require N events in a window.
#   count: int          Minimum event count (>= 1)
#   time_window_minutes: int   Sliding window measured by event timestamp.
#   group_by: list[str]  Fields to group events by before counting.
#
# mitre: dict           [optional]  MITRE ATT&CK reference.
#   tactic: string      Tactic name (e.g. "Credential Access")
#   technique_id: string  Format: T#### or T####.### (e.g. T1110 or T1059.001)
#   technique_name: string
#
# metadata: dict        [optional]  Extra descriptive metadata.
#   author: string
#   version: string     Semver (e.g. 1.0.0)
#   tags: list[str]
#   references: list[str]
#   log_source: string  E.g. "Security", "Microsoft-Windows-PowerShell/Operational"
#   event_id: list[int] Event IDs targeted by this rule.
#
# SECURITY NOTE:
#   Python (.py) rule files are NEVER executed.  Only YAML/JSON are loaded.
#   Rules are validated against the rule schema before evaluation.
#   Malformed rules are rejected with an error message; they never cause
#   silent failure or misclassification.
