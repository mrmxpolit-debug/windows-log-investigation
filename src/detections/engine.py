"""Detection engine for Windows log investigation.

Phase 2: Hybrid detection engine supporting offline EVTX analysis and
live Windows Event Log monitoring.

The engine evaluates :class:`DetectionRule` objects against normalized
event dictionaries (from Phase 1 normalization) and produces
:class:`DetectionFinding` results.

Key design principles:
- One invalid rule does not corrupt results for other rules.
- All findings include full provenance (source_file, source_sha256).
- Deterministic results for deterministic inputs.
- No silent discarding of malformed records.
- Threshold logic uses event-field timestamps (``timestamp_utc``), not
  wall-clock time.
- Unsupported operators raise an error; they are never silently treated
  as equality.
- Rules are loaded from declarative JSON/YAML files only.  Arbitrary
  Python files are never executed as rules.
"""

from __future__ import annotations

import hashlib
from functools import lru_cache
from jsonschema import Draft202012Validator, FormatChecker
from src.normalization.normalizer import load_schema
import json
import logging
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from src.detections.models import (
    ConditionOperator,
    Confidence,
    DetectionExecutionResult,
    DetectionFinding,
    DetectionRule,
    DetectionStatus,
    EvidenceReference,
    EventReference,
    MITREMapping,
    RuleMetadata,
    Severity,
    SourceMode,
    ThresholdConfig,
)

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Rule schema: required top-level keys in a YAML/JSON rule file
# ---------------------------------------------------------------------------

_REQUIRED_RULE_KEYS = {
    "id",
    "title",
    "description",
    "rule_class",
    "severity",
    "confidence",
    "source_mode",
    "conditions",
}

_VALID_SEVERITIES = {s.value for s in Severity}
_VALID_CONFIDENCES = {c.value for c in Confidence}
_VALID_SOURCE_MODES = {m.value for m in SourceMode}
_VALID_OPERATORS = {o.value for o in ConditionOperator}

# ---------------------------------------------------------------------------
# Internal helpers — condition matching
# ---------------------------------------------------------------------------


def _coerce_numeric(value: Any) -> Optional[float]:
    """Try to convert *value* to float; return None on failure."""
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _match_condition_pair(
    event_field: Any,
    operator: str,
    target: Any,
) -> bool:
    """Apply a single *operator* comparison between *event_field* and *target*.

    Args:
        event_field: The value from the normalized event dict.  May be
            None if the field is absent.
        operator: One of the :class:`ConditionOperator` string values.
        target: Reference value from the rule condition.

    Returns:
        ``True`` when the comparison holds.

    Raises:
        ValueError: When *operator* is not in the supported set.  The
            engine never silently falls back to equality.
    """
    if operator not in _VALID_OPERATORS:
        raise ValueError(
            f"Unsupported operator {operator!r}. "
            f"Supported: {sorted(_VALID_OPERATORS)}"
        )

    if operator == ConditionOperator.EQ.value:
        # Exact equality: compare as strings if both are strings, else
        # compare directly.  Coerce None to empty string for string target.
        if isinstance(target, str):
            return str(event_field) == target if event_field is not None else False
        return event_field == target

    if operator == ConditionOperator.NE.value:
        if isinstance(target, str):
            return str(event_field) != target if event_field is not None else True
        return event_field != target

    if operator == ConditionOperator.GT.value:
        lhs = _coerce_numeric(event_field)
        rhs = _coerce_numeric(target)
        if lhs is None or rhs is None:
            return False
        return lhs > rhs

    if operator == ConditionOperator.LT.value:
        lhs = _coerce_numeric(event_field)
        rhs = _coerce_numeric(target)
        if lhs is None or rhs is None:
            return False
        return lhs < rhs

    if operator == ConditionOperator.GTE.value:
        lhs = _coerce_numeric(event_field)
        rhs = _coerce_numeric(target)
        if lhs is None or rhs is None:
            return False
        return lhs >= rhs

    if operator == ConditionOperator.LTE.value:
        lhs = _coerce_numeric(event_field)
        rhs = _coerce_numeric(target)
        if lhs is None or rhs is None:
            return False
        return lhs <= rhs

    if operator == ConditionOperator.CONTAINS.value:
        if event_field is None:
            return False
        return str(target).lower() in str(event_field).lower()

    if operator == ConditionOperator.STARTSWITH.value:
        if event_field is None:
            return False
        return str(event_field).lower().startswith(str(target).lower())

    if operator == ConditionOperator.ENDSWITH.value:
        if event_field is None:
            return False
        return str(event_field).lower().endswith(str(target).lower())

    # Should never reach here because _VALID_OPERATORS is exhaustive.
    raise ValueError(f"Internal error: unhandled operator {operator!r}")


def _resolve_field_value(event: Dict[str, Any], field_path: str) -> Any:
    """Resolve a field value from a normalized event dict.

    Supports dot-notation to reach nested ``event_data`` sub-keys:
    ``event_data.SubjectUserName`` → ``event["event_data"]["SubjectUserName"]``.

    Returns ``None`` when the field is absent.
    """
    parts = field_path.split(".", 1)
    top = event.get(parts[0])
    if len(parts) == 1:
        return top
    if isinstance(top, dict) and len(parts) == 2:
        return top.get(parts[1])
    return None


def _evaluate_condition_node(
    event: Dict[str, Any],
    node: Any,
) -> Tuple[bool, List[str]]:
    """Recursively evaluate a condition node against *event*.

    A condition node may be:

    - A **list** starting with the key ``"and"`` or ``"or"`` at the
      parent level (handled by the caller).
    - A **dict** with ``field``, ``operator``, and ``value`` keys
      (a leaf condition).
    - A **dict** with an ``"and"`` key whose value is a list of child
      nodes (AND group).
    - A **dict** with an ``"or"`` key whose value is a list of child
      nodes (OR group).

    Returns:
        A tuple ``(matched: bool, matched_fields: List[str])``.
    """
    if not isinstance(node, dict):
        log.warning("Condition node is not a dict: %r", node)
        return False, []

    # AND group
    if "and" in node:
        children = node["and"]
        if not isinstance(children, list):
            return False, []
        all_matched_fields: List[str] = []
        for child in children:
            ok, fields = _evaluate_condition_node(event, child)
            if not ok:
                return False, []
            all_matched_fields.extend(fields)
        return True, all_matched_fields

    # OR group
    if "or" in node:
        children = node["or"]
        if not isinstance(children, list):
            return False, []
        for child in children:
            ok, fields = _evaluate_condition_node(event, child)
            if ok:
                return True, fields
        return False, []

    # Leaf condition: must have field, operator, value
    if "field" in node and "operator" in node and "value" in node:
        f = node["field"]
        op = node["operator"]
        val = node["value"]
        event_val = _resolve_field_value(event, f)
        try:
            matched = _match_condition_pair(event_val, op, val)
        except ValueError as exc:
            log.error("Condition evaluation error: %s", exc)
            raise
        return matched, [f] if matched else []

    log.warning("Unrecognised condition node structure: %r", node)
    return False, []


# ---------------------------------------------------------------------------
# Threshold helpers (event-timestamp based)
# ---------------------------------------------------------------------------


def _parse_event_timestamp(event: Dict[str, Any]) -> Optional[datetime]:
    """Extract and parse the event's UTC timestamp.

    Prefers ``timestamp_utc`` (ISO 8601 string with explicit UTC offset
    as produced by Phase 1 normalization).  Falls back to ``timestamp``
    if ``timestamp_utc`` is absent or unparseable.
    """
    for key in ("timestamp_utc", "timestamp"):
        raw = event.get(key)
        if not raw:
            continue
        try:
            dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue
    return None


def _extract_group_key(
    event: Dict[str, Any],
    group_by: List[str],
) -> Tuple[str, ...]:
    """Build a grouping key tuple from the event's normalized fields."""
    return tuple(str(_resolve_field_value(event, f) or "") for f in group_by)


def _check_threshold_against_events(
    candidate_event: Dict[str, Any],
    all_matched_events: List[Dict[str, Any]],
    threshold: ThresholdConfig,
) -> bool:
    """Check the trailing event-time window at the candidate, never a future event."""
    end = _parse_event_timestamp(candidate_event)
    if end is None:
        return False
    start = end - timedelta(minutes=threshold.time_window_minutes)
    key = _extract_group_key(candidate_event, threshold.group_by)
    count = sum(1 for ev in all_matched_events
                if _extract_group_key(ev, threshold.group_by) == key
                and (ts := _parse_event_timestamp(ev)) is not None and start <= ts <= end)
    return count >= threshold.count


# ---------------------------------------------------------------------------
# Finding identifier
# ---------------------------------------------------------------------------


def _make_finding_id(
    rule_id: str,
    source_file: str,
    source_sha256: str,
    record_id: str,
) -> str:
    """Generate a stable, collision-resistant finding identifier.

    Encodes the rule, source file provenance, and event record ID so that
    the same event matched by the same rule in the same evidence file
    always produces the same finding ID.
    """
    raw = f"{rule_id}|{source_file}|{source_sha256}|{record_id}"
    digest = hashlib.sha256(raw.encode()).hexdigest()[:16]
    return f"finding.{rule_id}.{digest}"


# ---------------------------------------------------------------------------
# Core evaluation
# ---------------------------------------------------------------------------


@lru_cache(maxsize=1)
def _validator():
    return Draft202012Validator(load_schema(), format_checker=FormatChecker())


def event_errors(event):
    if not isinstance(event, dict):
        return ["Expected a normalized event object"]
    errors = [f"{e.json_path}: {e.message}" for e in _validator().iter_errors(event)]
    # jsonschema only checks date-time when its optional format extra is installed.
    raw = event.get("timestamp_utc")
    if not errors and raw is not None:
        try:
            parsed = datetime.fromisoformat(raw.upper().replace("Z", "+00:00"))
            if parsed.tzinfo is None or "T" not in raw.upper():
                raise ValueError
        except ValueError:
            errors.append("Invalid timestamp_utc")
    if not errors and not event["source_file"].strip():
        errors.append("Blank source_file")
    return errors


def _threshold_hits(rule, matches):
    """Use one sorted event-time window per group, inclusive of the time limit."""
    th = rule.threshold
    groups = {}
    for event, _ in matches:
        ts = _parse_event_timestamp(event) if event.get("timestamp_utc") else None
        key = tuple(k.strip() for k in _extract_group_key(event, th.group_by))
        if rule.id in {"win-sec-0001", "win-sec-0002"}:
            domain = event["event_data"].get("TargetDomainName") or ""
            key = tuple(part.lower() for part in key) + (str(domain).lower() or "<unspecified>",)
        if ts and all(k and k != "-" for k in key):
            groups.setdefault(key, []).append((ts, event))
    hits = set()
    window = timedelta(minutes=th.time_window_minutes)
    for group in groups.values():
        group.sort(key=lambda pair: (pair[0], pair[1]["event_id"] or ""))
        left = 0
        for i, (ts, event) in enumerate(group):
            while left < i and ts - group[left][0] > window:
                left += 1
            if rule.id == "win-sec-0002":
                if event["event_id"] != "4624":
                    continue
                if i - left >= th.count - 1:
                    hits.add(id(event))
                left = i + 1
            elif i - left + 1 >= th.count:
                if rule.id == "win-sec-0001":
                    hits.add(id(event))
                else:
                    hits.update(id(ev) for _, ev in group[left:i+1])
    return hits


def evaluate_rule(
    rule: DetectionRule,
    events: List[Dict[str, Any]],
    existing_findings: Optional[List[DetectionFinding]] = None,
) -> DetectionExecutionResult:
    """Evaluate a single :class:`DetectionRule` against a list of normalized events.

    Args:
        rule: The rule to evaluate.
        events: Normalized event dicts as produced by Phase 1.
        existing_findings: Previously emitted findings to suppress. Phase 2
            threshold logic works over the event stream, not findings.

    Returns:
        A :class:`DetectionExecutionResult` with findings, errors, and
        execution statistics.
    """
    return _evaluate_batch(rule, events, existing_findings, validated=False)


def _index_validated(events):
    """Deduplicate before indexing so conflicting duplicate rows retain first-row semantics."""
    unique = {}
    for event in events:
        key = event["source_file"], event["source_sha256"], _record_key(event)
        unique.setdefault(key, event)
    by_id = {}
    for event in unique.values():
        by_id.setdefault(event["event_id"], []).append(event)
    return list(unique.values()), by_id


def _candidates(condition, index):
    # Only skip a row if the first AND predicate must reject it.
    # Custom, nested and OR rules still see the full ordered batch.
    events, by_id = index
    if isinstance(condition, dict):
        children = condition.get("and")
        first = children[0] if isinstance(children, list) and children else condition
        if (isinstance(first, dict) and set(first) == {"field", "operator", "value"}
                and first["field"] == "event_id" and first["operator"] == "=="
                and isinstance(first["value"], str)):
            return by_id.get(first["value"], ())
    return events


def _evaluate_batch(rule, events, existing_findings=None, *, validated, index=None):
    """Only the offline adapter has already validated every input row."""
    t_start = time.monotonic()
    findings: List[DetectionFinding] = []
    errors: List[str] = []
    warnings: List[str] = []
    events_evaluated = 0

    if not rule.is_active:
        return DetectionExecutionResult(
            rule_id=rule.id,
            rule_title=rule.title,
            events_evaluated=0,
            events_processed=0,
            findings=[],
            errors=["Rule is inactive; skipped"],
            warnings=[],
            execution_time_seconds=0.0,
            finished_at=datetime.now(timezone.utc),
        )

    # Pass 1: collect all events that match the rule conditions
    matched_events: List[Tuple[Dict[str, Any], List[str]]] = []

    seen = set()
    if index is not None:
        events_evaluated = len(events)
        events = _candidates(rule.conditions, index)
    for event in events:
        if index is None:
            events_evaluated += 1
            issues = [] if validated else event_errors(event)
            if issues:
                errors.extend(issues)
                continue
            identity = event["source_file"], event["source_sha256"], _record_key(event)
            if identity in seen:
                continue
            seen.add(identity)
        try:
            matched, matched_fields = _evaluate_condition_node(
                event, rule.conditions
            )
            if matched:
                matched_events.append((event, matched_fields))
        except ValueError as exc:
            errors.append(
                f"Operator error evaluating event "
                f"{event.get('record_id', 'unknown')}: {exc}"
            )
        except Exception as exc:  # noqa: BLE001
            record_id = event.get("record_id", "unknown") if isinstance(event, dict) else "<non-dict>"
            errors.append(
                f"Unexpected error evaluating event "
                f"{record_id}: {exc}"
            )

    # Pass 2: apply threshold (if configured) using event timestamps
    if rule.threshold is not None:
        hits = _threshold_hits(rule, matched_events)
        for event, matched_fields in matched_events:
            try:
                if id(event) in hits:
                    finding = _build_finding(rule, event, matched_fields)
                    findings.append(finding)
            except Exception as exc:  # noqa: BLE001
                errors.append(
                    f"Threshold check error for event "
                    f"{event.get('record_id', 'unknown')}: {exc}"
                )
    else:
        # No threshold: every matching event generates a finding
        for event, matched_fields in matched_events:
            try:
                finding = _build_finding(rule, event, matched_fields)
                findings.append(finding)
            except Exception as exc:  # noqa: BLE001
                errors.append(
                    f"Finding generation error for event "
                    f"{event.get('record_id', 'unknown')}: {exc}"
                )

    if existing_findings:
        emitted = {f.id for f in existing_findings}
        findings = [f for f in findings if f.id not in emitted]
    t_end = time.monotonic()

    return DetectionExecutionResult(
        rule_id=rule.id,
        rule_title=rule.title,
        events_evaluated=events_evaluated,
        events_processed=events_evaluated,
        findings=findings,
        errors=errors,
        warnings=warnings,
        execution_time_seconds=t_end - t_start,
        finished_at=datetime.now(timezone.utc),
    )


def _record_key(event):
    # The normalized schema allows absent record IDs. Keep distinct events distinct.
    return event.get("record_id") or json.dumps(event, sort_keys=True, separators=(",", ":"))


def _entity_keys(event):
    host = (event["computer"] or "").strip().lower()
    if host in {"", "-", "unknown"}:
        return {}
    data = event["event_data"]
    user = event["user_sid"]
    if not user or user == "S-1-0-0":
        name = event["user_name"]
        user = json.dumps([event["domain"], name]) if name and name != "-" else None
    values = {"user": user, "process": event["process_id"],
              "session": data.get("TargetLogonId") or data.get("SubjectLogonId")}
    return {k: json.dumps([host, v.strip().lower()]) for k, v in values.items()
            if isinstance(v, str) and v.strip().lower() not in {"", "-", "0", "0x0"}}


def _build_finding(
    rule: DetectionRule,
    event: Dict[str, Any],
    matched_fields: List[str],
) -> DetectionFinding:
    """Build a :class:`DetectionFinding` for a single matched event."""
    source_file = str(event.get("source_file", "<unknown>"))
    source_sha256 = str(event.get("source_sha256", "<unknown>"))
    event_id = str(event.get("event_id", "<unknown>"))
    record_id = str(event.get("record_id", "<unknown>"))
    computer = event.get("computer")

    # Derive detected_at from event timestamp (not wall clock)
    event_ts = _parse_event_timestamp(event)
    detected_at = event_ts or datetime.now(timezone.utc)

    evidence = EvidenceReference(
        source_file=source_file,
        source_sha256=source_sha256,
        record_ids=[record_id],
        event_ids=[event_id],
        matched_fields=matched_fields if matched_fields else ["<no_field>"],
        detected_at=detected_at,
        detection_timestamp=datetime.now(timezone.utc),
    )

    finding_id = _make_finding_id(rule.id, source_file, source_sha256, _record_key(event))

    return DetectionFinding(
        id=finding_id,
        rule_id=rule.id,
        title=rule.title,
        description=rule.description,
        severity=rule.severity,
        confidence=rule.confidence,
        source_mode=rule.source_mode,
        source_computer=computer,
        evidence=evidence,
        mitre=rule.mitre,
        detected_at=detected_at,
        first_seen=detected_at,
        last_seen=detected_at,
        event_references=[
            EventReference(
                event_id=event_id,
                record_id=record_id,
                source_file=source_file,
                source_sha256=source_sha256,
                contributing_fields=matched_fields,
            )
        ],
        status=DetectionStatus.ACTIVE,
        entity_keys=_entity_keys(event),
        warnings=[] if event["timestamp_utc"] else ["Missing event time"],
    )


# ---------------------------------------------------------------------------
# Declarative rule loading (JSON / YAML only)
# ---------------------------------------------------------------------------

_RULE_SCHEMA_REQUIRED = _REQUIRED_RULE_KEYS


def _validate_rule_dict(raw: Dict[str, Any], source: str) -> List[str]:
    """Validate a raw rule dictionary against the rule schema.

    Returns a list of error strings (empty if valid).
    """
    errors: List[str] = []

    missing = _RULE_SCHEMA_REQUIRED - set(raw.keys())
    if missing:
        errors.append(f"Missing required keys: {sorted(missing)}")

    if "severity" in raw and raw["severity"] not in _VALID_SEVERITIES:
        errors.append(
            f"Invalid severity {raw['severity']!r}. "
            f"Must be one of {sorted(_VALID_SEVERITIES)}"
        )

    if "confidence" in raw and raw["confidence"] not in _VALID_CONFIDENCES:
        errors.append(
            f"Invalid confidence {raw['confidence']!r}. "
            f"Must be one of {sorted(_VALID_CONFIDENCES)}"
        )

    if "source_mode" in raw and raw["source_mode"] not in _VALID_SOURCE_MODES:
        errors.append(
            f"Invalid source_mode {raw['source_mode']!r}. "
            f"Must be one of {sorted(_VALID_SOURCE_MODES)}"
        )

    if "id" in raw:
        rule_id = raw["id"]
        if not isinstance(rule_id, str) or not rule_id:
            errors.append("Rule id must be a non-empty string")
        elif " " in rule_id:
            errors.append("Rule id must not contain spaces")

    if "conditions" in raw and not isinstance(raw["conditions"], dict):
        errors.append("Rule conditions must be a dict")

    if "threshold" in raw and raw["threshold"] is not None:
        th = raw["threshold"]
        if not isinstance(th, dict):
            errors.append("threshold must be a dict")
        else:
            for key in ("count", "time_window_minutes", "group_by"):
                if key not in th:
                    errors.append(f"threshold missing required key: {key!r}")
            if "count" in th and (not isinstance(th["count"], int) or th["count"] < 1):
                errors.append("threshold.count must be an integer >= 1")
            if "time_window_minutes" in th and (
                not isinstance(th["time_window_minutes"], int)
                or th["time_window_minutes"] < 1
            ):
                errors.append(
                    "threshold.time_window_minutes must be an integer >= 1"
                )
            if "group_by" in th and (
                not isinstance(th["group_by"], list) or not th["group_by"]
            ):
                errors.append("threshold.group_by must be a non-empty list")

    if "mitre" in raw and raw["mitre"] is not None:
        m = raw["mitre"]
        if not isinstance(m, dict):
            errors.append("mitre must be a dict")
        else:
            tid = m.get("technique_id")
            if tid is not None:
                import re as _re
                if not _re.match(r"^T\d{4}(\.\d{3})?$", str(tid)):
                    errors.append(
                        f"mitre.technique_id {tid!r} must match T#### or T####.###"
                    )

    return errors


def _build_rule_from_dict(raw: Dict[str, Any], source_file: str) -> DetectionRule:
    """Construct a :class:`DetectionRule` from a validated raw dict."""
    meta_raw = raw.get("metadata", {})
    metadata = RuleMetadata(
        name=meta_raw.get("name", raw.get("title", "")),
        description=meta_raw.get("description", raw.get("description", "")),
        author=meta_raw.get("author", raw.get("author", "unknown")),
        version=meta_raw.get("version", "1.0.0"),
        severity=Severity(raw["severity"]),
        confidence=Confidence(raw["confidence"]),
        tags=meta_raw.get("tags", raw.get("tags", [])),
        references=meta_raw.get("references", raw.get("references", [])),
        log_source=meta_raw.get("log_source", raw.get("log_source")),
        event_id=meta_raw.get("event_id", raw.get("event_id")),
    )

    threshold: Optional[ThresholdConfig] = None
    if raw.get("threshold"):
        th = raw["threshold"]
        threshold = ThresholdConfig(
            count=int(th["count"]),
            time_window_minutes=int(th["time_window_minutes"]),
            group_by=list(th["group_by"]),
        )

    mitre: Optional[MITREMapping] = None
    if raw.get("mitre"):
        m = raw["mitre"]
        mitre = MITREMapping(
            tactic=m.get("tactic"),
            technique_id=m.get("technique_id"),
            technique_name=m.get("technique_name"),
            sub_technique_id=m.get("sub_technique_id"),
            source=m.get("source", "Phase 2 rule library"),
        )

    return DetectionRule(
        id=raw["id"],
        title=raw["title"],
        description=raw["description"],
        rule_class=raw.get("rule_class", "general"),
        severity=Severity(raw["severity"]),
        confidence=Confidence(raw["confidence"]),
        source_mode=SourceMode(raw.get("source_mode", "offline_evtx")),
        rule_metadata=metadata,
        conditions=raw["conditions"],
        mitre=mitre,
        references=raw.get("references", []),
        threshold=threshold,
        is_active=raw.get("is_active", True),
    )


def _bounded_rule(value: Any) -> None:
    nodes = 0
    ancestors = set()

    def visit(item, depth):
        nonlocal nodes
        nodes += 1
        if nodes > 20000 or depth > 64:
            raise ValueError("Rule structure limit exceeded")
        if not isinstance(item, (dict, list, tuple)):
            return
        key = id(item)
        if key in ancestors:
            raise ValueError("Cyclic rule object")
        ancestors.add(key)
        for child in (item.values() if isinstance(item, dict) else item):
            visit(child, depth + 1)
        ancestors.remove(key)

    visit(value, 0)


def load_rule_from_file(rule_path: str) -> Optional[DetectionRule]:
    """Load a detection rule from a YAML or JSON file.

    Security guarantee: this function only reads and parses declarative
    data.  It does NOT execute Python files or eval any code.

    Args:
        rule_path: Absolute or relative path to a ``.yaml``, ``.yml``,
            or ``.json`` rule file.

    Returns:
        A validated :class:`DetectionRule`, or ``None`` with a warning
        logged when the file is invalid or the rule is inactive.
    """
    supplied = Path(rule_path)
    if supplied.is_symlink():
        log.warning("Symbolic-link rule rejected")
        return None
    path = supplied.resolve()
    if not path.is_file():
        log.warning("Rule file not found: %s", path)
        return None

    suffix = path.suffix.lower()
    if suffix not in {".yaml", ".yml", ".json"}:
        log.warning(
            "Rule file %s has unsupported extension %r. "
            "Only .yaml/.yml/.json are accepted.",
            path,
            suffix,
        )
        return None

    try:
        if path.stat().st_size > 1024 * 1024:
            log.error("Rule file exceeds size limit")
            return None
        raw_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        log.error("Cannot read rule file %s: %s", path, exc)
        return None

    try:
        if suffix == ".json":
            raw = json.loads(raw_text)
        else:
            raw = yaml.safe_load(raw_text)
        _bounded_rule(raw)
    except (ValueError, RecursionError, yaml.YAMLError) as exc:
        log.error("Parse error in rule file %s: %s", path, exc)
        return None

    if not isinstance(raw, dict):
        log.error("Rule file %s must contain a YAML/JSON object at the top level", path)
        return None

    errors = _validate_rule_dict(raw, str(path))
    if errors:
        log.error(
            "Rule file %s has %d validation error(s):\n  %s",
            path,
            len(errors),
            "\n  ".join(errors),
        )
        return None

    if not raw.get("is_active", True):
        log.debug("Rule %s is inactive; skipping", raw.get("id", path))
        return None

    try:
        return _build_rule_from_dict(raw, str(path))
    except (ValueError, KeyError) as exc:
        log.error("Failed to build rule from %s: %s", path, exc)
        return None


def load_rules_from_directory(
    directory: str,
    extensions: Optional[List[str]] = None,
) -> List[DetectionRule]:
    """Load all detection rules from a directory of YAML/JSON rule files.

    Security guarantee: Python ``.py`` files in the directory are ignored.
    Only ``.yaml``, ``.yml``, and ``.json`` files are loaded.

    Args:
        directory: Directory containing rule files.
        extensions: Optional list of allowed extensions (default:
            ``[".yaml", ".yml", ".json"]``).

    Returns:
        A list of successfully loaded and validated :class:`DetectionRule`
        objects, sorted by rule ID for deterministic ordering.
    """
    if extensions is None:
        extensions = [".yaml", ".yml", ".json"]

    dir_path = Path(directory).resolve()
    if not dir_path.is_dir():
        log.warning("Rules directory not found: %s", dir_path)
        return []

    rules: List[DetectionRule] = []
    entries = sorted(dir_path.iterdir())
    if len(entries) > 1024:
        raise ValueError("Rule directory limit exceeded")
    for entry in entries:
        if entry.suffix.lower() not in extensions:
            continue
        rule = load_rule_from_file(str(entry))
        if rule is not None:
            rules.append(rule)

    return rules


def register_rules(rules: List[DetectionRule]) -> Dict[str, DetectionRule]:
    """Build a rule registry (id → rule) from a list of rules.

    Duplicate IDs cause a warning; the later rule is discarded.
    """
    registry: Dict[str, DetectionRule] = {}
    for rule in rules:
        if rule.id in registry:
            log.warning(
                "Duplicate rule ID %r — keeping first occurrence, discarding later",
                rule.id,
            )
        else:
            registry[rule.id] = rule
    return registry
