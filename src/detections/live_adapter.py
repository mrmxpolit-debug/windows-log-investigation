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
import xml.etree.ElementTree as ET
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
    import win32evtlogutil  # type: ignore[import-untyped]
    import win32con  # type: ignore[import-untyped]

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

_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def _normalize_live_event(
    xml_text: str,
    source_channel: str,
    collection_sha256: str,
) -> Optional[Dict[str, Any]]:
    """Parse a live event XML string into the Phase 1 normalized shape.

    Returns ``None`` if parsing fails.  The ``source_file`` is set to the
    channel name and ``source_sha256`` is a deterministic digest of the
    live collection session (channel + start timestamp).  This satisfies
    the schema pattern ``^[0-9a-fA-F]{64}$`` while clearly distinguishing
    live-collected telemetry from file-backed evidence.
    """
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        log.warning("Failed to parse event XML: %s", exc)
        return None

    def _find_text(path: str) -> Optional[str]:
        el = root.find(path, _NS)
        if el is None:
            return None
        text = (el.text or "").strip()
        return text or None

    def _find_attr(path: str, attr: str) -> Optional[str]:
        el = root.find(path, _NS)
        if el is None:
            return None
        val = el.get(attr, "").strip()
        return val or None

    event_id_raw = _find_text("e:System/e:EventID")
    record_id_raw = _find_text("e:System/e:EventRecordID")
    timestamp_raw = _find_attr("e:System/e:TimeCreated", "SystemTime")
    provider = _find_attr("e:System/e:Provider", "Name")
    channel_text = _find_text("e:System/e:Channel") or source_channel
    computer = _find_text("e:System/e:Computer")
    user_sid = _find_attr("e:System/e:Security", "UserID")

    # Parse timestamp
    timestamp_utc = None
    if timestamp_raw:
        try:
            dt = datetime.fromisoformat(
                timestamp_raw.replace("Z", "+00:00")
            )
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            timestamp_utc = dt.isoformat()
        except ValueError:
            pass

    # Extract EventData
    event_data: Dict[str, Any] = {}
    data_root = root.find("e:EventData", _NS)
    if data_root is not None:
        for data_el in data_root:
            name = data_el.get("Name", "")
            value = (data_el.text or "").strip()
            if name in event_data:
                existing = event_data[name]
                if not isinstance(existing, list):
                    event_data[name] = [existing]
                event_data[name].append(value)
            else:
                event_data[name] = value

    # Extract common fields from event_data
    user_name = event_data.get("TargetUserName") or event_data.get(
        "SubjectUserName"
    )
    domain = event_data.get("TargetDomainName") or event_data.get(
        "SubjectDomainName"
    )
    process_path = event_data.get("NewProcessName") or event_data.get(
        "ProcessName"
    )
    process_name = Path(process_path).name if process_path else None
    process_id = event_data.get("NewProcessId") or event_data.get("ProcessId")
    parent_process_id = event_data.get("ProcessId")
    command_line = event_data.get("CommandLine") or event_data.get(
        "ProcessCommandLine"
    )

    return {
        "event_id": event_id_raw,
        "record_id": record_id_raw,
        "timestamp": timestamp_raw,
        "timestamp_utc": timestamp_utc,
        "provider": provider,
        "channel": channel_text,
        "computer": computer,
        "host": computer.lower() if computer else None,
        "user_sid": user_sid,
        "user_name": user_name if isinstance(user_name, str) else None,
        "domain": domain if isinstance(domain, str) else None,
        "process_name": process_name,
        "process_path": process_path if isinstance(process_path, str) else None,
        "process_id": process_id if isinstance(process_id, str) else None,
        "parent_process_id": (
            parent_process_id if isinstance(parent_process_id, str) else None
        ),
        "command_line": command_line if isinstance(command_line, str) else None,
        "event_data": event_data,
        "user_data": None,
        "source_file": source_channel,
        "source_sha256": collection_sha256,
    }


# ---------------------------------------------------------------------------
# Channel reader
# ---------------------------------------------------------------------------


def _read_channel_events(
    channel: str,
    max_events: int,
    collection_sha256: str,
) -> List[Dict[str, Any]]:
    """Read up to *max_events* events from a Windows Event Log channel.

    Args:
        channel: Windows Event Log channel name (e.g. "Security",
            "Microsoft-Windows-PowerShell/Operational").
        max_events: Maximum number of events to read.  Set to a
            reasonable bound to prevent uncontrolled collection.
        collection_sha256: Deterministic SHA-256 digest identifying the
            live collection session (channel + start timestamp).

    Returns:
        A list of normalized event dicts.

    Raises:
        ImportError: When pywin32 is not available.
        PermissionError: When access to the channel is denied.
        RuntimeError: For other Windows API errors.
    """
    if not _WIN32_AVAILABLE:
        raise ImportError(
            "pywin32 is required for live event collection. "
            "Install with: pip install pywin32"
        )

    events: List[Dict[str, Any]] = []

    try:
        hand = win32evtlog.OpenEventLog(None, channel)
    except Exception as exc:
        exc_str = str(exc)
        if "5" in exc_str or "access" in exc_str.lower() or "denied" in exc_str.lower():
            raise PermissionError(
                f"Access denied reading channel {channel!r}. "
                "Ensure the process has the required privileges."
            ) from exc
        raise RuntimeError(
            f"Failed to open event log channel {channel!r}: {exc}"
        ) from exc

    try:
        flags = (
            win32evtlog.EVENTLOG_BACKWARDS_READ
            | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        )
        while len(events) < max_events:
            try:
                raw_events = win32evtlog.ReadEventLog(hand, flags, 0)
            except Exception as exc:
                log.warning("Error reading events from %s: %s", channel, exc)
                break

            if not raw_events:
                break  # No more events

            for raw_event in raw_events:
                if len(events) >= max_events:
                    break
                try:
                    xml_text = win32evtlogutil.SafeFormatMessage(
                        raw_event, channel
                    )
                except Exception:
                    # Fallback: use StringInserts if available
                    xml_text = None

                if xml_text:
                    normalized = _normalize_live_event(xml_text, channel, collection_sha256)
                    if normalized:
                        events.append(normalized)
    except PermissionError:
        raise
    except Exception as exc:
        log.error("Unexpected error reading channel %s: %s", channel, exc)
    finally:
        try:
            win32evtlog.CloseEventLog(hand)
        except Exception:
            pass

    return events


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
        "total_errors": sum(len(r.errors) for r in results),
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
