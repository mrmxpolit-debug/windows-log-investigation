"""Live Windows Event Log detection adapter.

Stage F: Collects Windows Event Log entries from live channels using
the Windows-only ``win32evtlog`` API, normalizes them using the Phase 1
normalization contract, and runs them through the detection engine.

Platform restriction: This module is Windows-only.  It will raise
``ImportError`` on non-Windows platforms.  Callers should handle this
exception and fall back to offline analysis where appropriate.

No automatic privilege escalation is performed.  If the requested
channel requires administrative privileges (e.g., Security), the caller
must ensure the process has the necessary rights before calling this
module.  An explicit ``PermissionError`` is raised when access is denied.

Usage::

    from src.detections.live_adapter import run_live_detection

    summary = run_live_detection(
        channels=["Security"],
        rules_dir="configs/rules",
        max_events_per_channel=1000,
        output_jsonl="reports/phase2/live_findings.jsonl",
    )
"""

from __future__ import annotations

import hashlib
import json
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

log = logging.getLogger(__name__)


def _make_live_collection_sha256(channel: str, collection_timestamp: str) -> str:
    """Generate a deterministic SHA-256 digest for a live collection session.

    Live events have no on-disk EVTX file, so the standard ``source_sha256``
    field (which must match ``^[0-9a-fA-F]{64}$``) cannot be a file hash.
    Instead we hash a structured string that identifies the collection
    session: the channel name and the UTC timestamp when collection began.

    This provides:
    - Schema compliance (valid 64-char hex string)
    - Determinism: same channel + same start time = same hash
    - Distinguishability: the prefix ``live:`` makes it obvious this is not
      a file-backed evidence hash
    - Provenance: ties every live event to its collection session

    The format hashed is: ``live:{channel}:{collection_timestamp}``
    """
    session_id = f"live:{channel}:{collection_timestamp}"
    return hashlib.sha256(session_id.encode()).hexdigest()

# ---------------------------------------------------------------------------
# Platform guard
# ---------------------------------------------------------------------------

if sys.platform != "win32":
    raise ImportError(
        "src.detections.live_adapter is Windows-only. "
        "Use src.detections.offline_adapter for non-Windows environments."
    )

# ---------------------------------------------------------------------------
# Windows-specific imports — deferred so the module is importable for
# documentation purposes even when pywin32 is not installed, but a
# clear error is raised before any collection begins.
# ---------------------------------------------------------------------------

try:
    import win32evtlog  # type: ignore[import-untyped]

    _WIN32_AVAILABLE = True
except ImportError:
    _WIN32_AVAILABLE = False
    log.warning(
        "pywin32 is not installed. Live adapter requires pywin32. "
        "Install with: pip install pywin32"
    )

# ---------------------------------------------------------------------------
# Phase 1 normalizer import — reuse for event normalization
# ---------------------------------------------------------------------------

from src.detections.engine import (
    evaluate_rule,
    load_rules_from_directory,
    register_rules,
)
from src.detections.exports import (
    write_findings_jsonl,
    write_findings_csv,
)
from src.detections.models import (
    DetectionExecutionResult,
    DetectionFinding,
    SourceMode,
)

# ---------------------------------------------------------------------------
# Event XML normalization (live mode)
# ---------------------------------------------------------------------------

from src.detections.live_xml import normalize_live_xml, query_channel


def _normalize_live_event(xml_text: str, source_channel: str, collection_sha256: str):
    return normalize_live_xml(xml_text, source_channel, collection_sha256)


def _read_channel_events(channel: str, max_events: int, collection_sha256: str):
    if not _WIN32_AVAILABLE:
        raise ImportError("pywin32 is required for live event collection")
    return query_channel(win32evtlog, channel, max_events, collection_sha256)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def run_live_detection(
    channels: List[str],
    rules_dir: str = "configs/rules",
    max_events_per_channel: int = 10_000,
    output_jsonl: Optional[str] = None,
    output_csv: Optional[str] = None,
    output_summary: Optional[str] = None,
) -> Dict[str, Any]:
    """Run detection rules against live Windows Event Log channels.

    Args:
        channels: List of Windows Event Log channel names to collect from.
        rules_dir: Directory containing YAML/JSON rule files.
        max_events_per_channel: Hard limit on events collected per channel.
            Prevents uncontrolled collection.
        output_jsonl: Optional path for findings JSONL output.
        output_csv: Optional path for findings CSV output.
        output_summary: Optional path for summary JSON output.

    Returns:
        A summary dict.

    Raises:
        ImportError: When running on a non-Windows platform.
        ImportError: When pywin32 is not installed.
        PermissionError: When a channel cannot be accessed.
    """
    if not _WIN32_AVAILABLE:
        raise ImportError(
            "pywin32 is required. Install with: pip install pywin32"
        )

    if not isinstance(max_events_per_channel, int) or isinstance(max_events_per_channel, bool) or not 1 <= max_events_per_channel <= 200_000:
        raise ValueError("max_events_per_channel must be between 1 and 200000")
    t_start = time.monotonic()

    # Load rules
    rules = load_rules_from_directory(rules_dir)
    # For live mode: only load rules configured for live collection or offline
    # (we do not filter by source_mode here — both modes can run against live
    # events, since the same normalized contract is used)
    registry = register_rules(rules)
    log.info("Loaded %d rules from %s", len(registry), rules_dir)

    # Collect events from all channels
    all_events: List[Dict[str, Any]] = []
    channel_counts: Dict[str, int] = {}
    channel_hashes: Dict[str, str] = {}

    # Use a single collection timestamp for all channels in this run
    collection_start_ts = datetime.now(timezone.utc).isoformat()

    for channel in channels:
        log.info("Collecting from channel: %s (max %d)", channel, max_events_per_channel)
        try:
            ch_sha256 = _make_live_collection_sha256(channel, collection_start_ts)
            channel_hashes[channel] = ch_sha256
            ch_events = _read_channel_events(channel, max_events_per_channel, ch_sha256)
            all_events.extend(ch_events)
            channel_counts[channel] = len(ch_events)
            log.info("Collected %d events from %s (session_sha256=%s)", len(ch_events), channel, ch_sha256[:16] + "...")
        except PermissionError as exc:
            log.error("Permission denied for channel %s: %s", channel, exc)
            channel_counts[channel] = -1  # Sentinel for access denied
        except Exception as exc:
            log.error("Error collecting from channel %s: %s", channel, exc)
            channel_counts[channel] = -1

    log.info("Total events collected: %d", len(all_events))

    # Keep channel metadata outside the closed normalized event schema.
    # Evaluate rules
    results: List[DetectionExecutionResult] = []
    for rule_id, rule in registry.items():
        try:
            result = evaluate_rule(rule, all_events)
            for finding in result.findings:
                finding.source_mode = SourceMode.LIVE_WINDOWS_EVENT
            results.append(result)
        except Exception as exc:
            log.error("Rule %s evaluation failed: %s", rule_id, exc)
            results.append(
                DetectionExecutionResult(
                    rule_id=rule_id,
                    rule_title=rule.title,
                    events_evaluated=len(all_events),
                    events_processed=0,
                    errors=[f"Fatal rule evaluation error: {exc}"],
                )
            )

    # Collect findings
    all_findings: List[DetectionFinding] = []
    for r in results:
        all_findings.extend(r.findings)

    t_end = time.monotonic()
    elapsed = t_end - t_start

    summary = {
        "adapter": "live_windows_event",
        "channels": channels,
        "channel_event_counts": channel_counts,
        "channel_collection_hashes": channel_hashes,
        "collection_start_timestamp": collection_start_ts,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "rules_loaded": len(registry),
        "total_events_collected": len(all_events),
        "total_findings": sum(len(r.findings) for r in results),
        "collection_errors": sum(count < 0 for count in channel_counts.values()),
        "total_errors": sum(len(r.errors) for r in results) + sum(count < 0 for count in channel_counts.values()),
        "elapsed_seconds": round(elapsed, 3),
        "rule_stats": [
            {
                "rule_id": r.rule_id,
                "findings": len(r.findings),
                "errors": len(r.errors),
            }
            for r in results
        ],
    }

    # Write outputs
    if output_jsonl:
        write_findings_jsonl(all_findings, Path(output_jsonl))

    if output_csv:
        write_findings_csv(all_findings, Path(output_csv))

    if output_summary:
        summary_path = Path(output_summary)
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        with summary_path.open("w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2, ensure_ascii=False, default=str)

    return summary
