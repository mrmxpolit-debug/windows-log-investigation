"""Offline EVTX detection adapter.

Stage E: Accepts Phase 1 normalized JSONL output, validates the event
contract, passes events through the detection engine, and produces
detection findings with full evidence provenance.

This adapter does NOT re-parse EVTX files.  It consumes the normalized
JSONL produced by Phase 1 (:mod:`src.normalization.pipeline`).

Usage::

    from src.detections.offline_adapter import run_offline_detection

    results = run_offline_detection(
        jsonl_path="reports/phase1-final/normalized/Security.jsonl",
        rules_dir="configs/rules",
        output_jsonl="reports/phase2/findings.jsonl",
        output_csv="reports/phase2/findings.csv",
    )
"""

from __future__ import annotations

import io
import json
import logging
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from src.detections.engine import (
    evaluate_rule,
    load_rules_from_directory,
    register_rules,
)
from src.detections.exports import (
    CSV_COLUMNS,
    write_findings_csv,
    write_findings_jsonl,
)
from src.detections.models import (
    DetectionExecutionResult,
    DetectionFinding,
    DetectionRule,
)

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Normalized event contract — required fields from Phase 1 schema
# ---------------------------------------------------------------------------

_REQUIRED_FIELDS = {
    "event_id",
    "record_id",
    "timestamp",
    "timestamp_utc",
    "provider",
    "channel",
    "computer",
    "host",
    "user_sid",
    "user_name",
    "domain",
    "process_name",
    "process_path",
    "process_id",
    "parent_process_id",
    "command_line",
    "event_data",
    "user_data",
    "source_file",
    "source_sha256",
}


def _validate_event_contract(event: Dict[str, Any]) -> List[str]:
    """Return a list of contract violations for a normalized event dict.

    An empty list means the event satisfies the Phase 1 normalized schema.
    """
    errors: List[str] = []
    missing = _REQUIRED_FIELDS - set(event.keys())
    if missing:
        errors.append(f"Missing required fields: {sorted(missing)}")
    if "source_file" in event and not event["source_file"]:
        errors.append("source_file must not be empty")
    if "source_sha256" in event and not event.get("source_sha256"):
        errors.append("source_sha256 must not be empty")
    if "event_data" in event and not isinstance(event["event_data"], dict):
        errors.append("event_data must be a dict")
    return errors


def _iter_jsonl(path: Path) -> Iterator[tuple[int, Any]]:
    """Yield (line_number, parsed_object) from a JSONL file.

    Skips blank lines.  Yields (line_number, None) for lines that cannot
    be parsed so the caller can track malformed records.
    """
    with path.open(encoding="utf-8") as fh:
        for lineno, raw_line in enumerate(fh, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                yield lineno, json.loads(line)
            except json.JSONDecodeError as exc:
                log.warning("Malformed JSON on line %d: %s", lineno, exc)
                yield lineno, None


# ---------------------------------------------------------------------------
# Execution summary
# ---------------------------------------------------------------------------


def _make_summary(
    jsonl_path: str,
    rules_loaded: int,
    events_read: int,
    events_valid: int,
    events_malformed: int,
    results: List[DetectionExecutionResult],
    elapsed_seconds: float,
) -> Dict[str, Any]:
    """Build a machine-readable execution summary dict."""
    total_findings = sum(len(r.findings) for r in results)
    total_errors = sum(len(r.errors) for r in results)

    severity_counts: Dict[str, int] = {}
    for r in results:
        for f in r.findings:
            sev = f.severity.value
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

    rule_stats = []
    for r in results:
        rule_stats.append(
            {
                "rule_id": r.rule_id,
                "rule_title": r.rule_title,
                "events_evaluated": r.events_evaluated,
                "findings": len(r.findings),
                "errors": len(r.errors),
                "execution_time_seconds": round(r.execution_time_seconds, 6),
            }
        )

    return {
        "adapter": "offline_evtx",
        "source": jsonl_path,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "rules_loaded": rules_loaded,
        "events_read": events_read,
        "events_valid": events_valid,
        "events_malformed": events_malformed,
        "total_findings": total_findings,
        "total_errors": total_errors,
        "severity_summary": severity_counts,
        "elapsed_seconds": round(elapsed_seconds, 3),
        "rule_stats": rule_stats,
    }


# ---------------------------------------------------------------------------
# Export helpers (re-exported from src.detections.exports for backward compat)
# ---------------------------------------------------------------------------

_write_findings_jsonl = write_findings_jsonl
_write_findings_csv = write_findings_csv
_CSV_COLUMNS = CSV_COLUMNS


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def run_offline_detection(
    jsonl_path: str,
    rules_dir: str = "configs/rules",
    output_jsonl: Optional[str] = None,
    output_csv: Optional[str] = None,
    output_summary: Optional[str] = None,
    max_events: Optional[int] = None,
) -> Dict[str, Any]:
    """Run detection rules against a Phase 1 normalized JSONL file.

    Args:
        jsonl_path: Path to the normalized JSONL file.
        rules_dir: Directory containing YAML/JSON rule files.
        output_jsonl: Optional path to write finding JSONL.
        output_csv: Optional path to write finding CSV.
        output_summary: Optional path to write summary JSON.
        max_events: Optional limit on events to process (for testing).

    Returns:
        A summary dict (also written to *output_summary* if provided).
    """
    t_start = time.monotonic()

    # Load rules
    rules = load_rules_from_directory(rules_dir)
    registry = register_rules(rules)
    log.info("Loaded %d rules from %s", len(registry), rules_dir)

    if not registry:
        log.warning("No rules loaded; no findings will be generated")

    # Read events
    jsonl_file = Path(jsonl_path).resolve()
    if not jsonl_file.is_file():
        raise FileNotFoundError(f"JSONL file not found: {jsonl_file}")

    events_all: List[Dict[str, Any]] = []
    events_malformed = 0
    events_read = 0

    for lineno, obj in _iter_jsonl(jsonl_file):
        if obj is None:
            events_malformed += 1
            continue
        events_read += 1

        contract_errors = _validate_event_contract(obj)
        if contract_errors:
            log.warning(
                "Line %d: event contract violation(s): %s",
                lineno,
                "; ".join(contract_errors),
            )
            events_malformed += 1
            continue

        events_all.append(obj)

        if max_events is not None and events_read >= max_events:
            log.info("max_events=%d reached; stopping read", max_events)
            break

    events_valid = len(events_all)
    log.info(
        "Read %d events (%d valid, %d malformed) from %s",
        events_read,
        events_valid,
        events_malformed,
        jsonl_file,
    )

    # Evaluate each rule
    results: List[DetectionExecutionResult] = []
    for rule_id, rule in registry.items():
        try:
            result = evaluate_rule(rule, events_all)
            results.append(result)
            log.info(
                "Rule %s: %d findings from %d events",
                rule_id,
                len(result.findings),
                result.events_evaluated,
            )
        except Exception as exc:  # noqa: BLE001
            log.error("Rule %s evaluation failed: %s", rule_id, exc)
            # Record the failure in a stub result so the summary is accurate
            results.append(
                DetectionExecutionResult(
                    rule_id=rule_id,
                    rule_title=rule.title,
                    events_evaluated=events_valid,
                    events_processed=0,
                    errors=[f"Fatal rule evaluation error: {exc}"],
                )
            )

    # Collect all findings
    all_findings: List[DetectionFinding] = []
    for r in results:
        all_findings.extend(r.findings)

    t_end = time.monotonic()
    elapsed = t_end - t_start

    summary = _make_summary(
        jsonl_path=str(jsonl_file),
        rules_loaded=len(registry),
        events_read=events_read,
        events_valid=events_valid,
        events_malformed=events_malformed,
        results=results,
        elapsed_seconds=elapsed,
    )

    # Write outputs
    if output_jsonl:
        _write_findings_jsonl(all_findings, Path(output_jsonl))

    if output_csv:
        _write_findings_csv(all_findings, Path(output_csv))

    if output_summary:
        summary_path = Path(output_summary)
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        with summary_path.open("w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2, ensure_ascii=False, default=str)
        log.info("Wrote summary to %s", summary_path)

    return summary
