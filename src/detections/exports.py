"""Shared finding export helpers for the Phase 2 detection engine.

This module provides the *public* export interface used by every adapter
(offline and live).  It is intentionally dependency-free beyond
:mod:`src.detections.models`, so it can be imported from any adapter
without creating a circular dependency.

Historically both ``offline_adapter`` and ``live_adapter`` duplicated
export logic, and ``live_adapter`` reached into ``offline_adapter`` to
import private helpers (``_write_findings_jsonl`` /
``_write_findings_csv``).  That coupling made the live adapter depend on
the offline adapter's internal implementation.  All export behaviour
now lives here and is exposed through public names.

The private names ``_write_findings_jsonl`` and ``_write_findings_csv``
are re-exported by :mod:`src.detections.offline_adapter` for backward
compatibility with existing tests and callers.
"""

from __future__ import annotations

import csv
import json
import logging
from pathlib import Path
from typing import List

from src.detections.models import DetectionFinding

log = logging.getLogger(__name__)

# Canonical column order for CSV findings export.  Kept here so that the
# offline and live adapters always produce byte-identical CSV output.
CSV_COLUMNS: List[str] = [
    "finding_id",
    "rule_id",
    "title",
    "severity",
    "confidence",
    "source_mode",
    "source_computer",
    "source_file",
    "source_sha256",
    "event_id",
    "record_id",
    "detected_at",
    "mitre_tactic",
    "mitre_technique_id",
    "mitre_technique_name",
    "status",
]


def write_findings_jsonl(findings: List[DetectionFinding], out_path: Path) -> None:
    """Write all findings to a JSONL file, one JSON object per line.

    The parent directory is created if it does not exist.  Output is
    UTF-8 with ``\\n`` line terminators.
    """
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        for f in findings:
            fh.write(json.dumps(f.to_dict(), ensure_ascii=False, default=str))
            fh.write("\n")
    log.info("Wrote %d findings to %s", len(findings), out_path)


def spreadsheet_cell(value: str) -> str:
    stripped = value.lstrip(" \t\r\n\ufeff")
    if (stripped and stripped[0] in "=+-@") or value.startswith(("\t", "\r", "\n")):
        return "'" + value
    return value


def write_findings_csv(findings: List[DetectionFinding], out_path: Path) -> None:
    """Write all findings to a CSV file with a fixed column schema."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for f in findings:
            ev = f.evidence
            row = {
                "finding_id": f.id,
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": f.severity.value,
                "confidence": f.confidence.value,
                "source_mode": f.source_mode.value,
                "source_computer": f.source_computer or "",
                "source_file": ev.source_file if ev else "",
                "source_sha256": ev.source_sha256 if ev else "",
                "event_id": (
                    "; ".join(ev.event_ids) if ev and ev.event_ids else ""
                ),
                "record_id": (
                    "; ".join(ev.record_ids) if ev and ev.record_ids else ""
                ),
                "detected_at": (
                    f.detected_at.isoformat() if f.detected_at else ""
                ),
                "mitre_tactic": (
                    f.mitre.tactic if f.mitre else ""
                ),
                "mitre_technique_id": (
                    f.mitre.technique_id if f.mitre else ""
                ),
                "mitre_technique_name": (
                    f.mitre.technique_name if f.mitre else ""
                ),
                "status": f.status.value,
            }
            writer.writerow({key: spreadsheet_cell(str(value)) for key, value in row.items()})
    log.info("Wrote %d findings to %s", len(findings), out_path)