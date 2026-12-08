# Phase 3.0 Live Adapter Specification

## Overview

This document specifies the complete behavior, interfaces, and contracts of the Phase 2 live Windows Event Log detection adapter as the authoritative baseline for Phase 3 (Correlation Engine) implementation.

**Module**: `src/detections/live_adapter.py`
**Entry Point**: `run_live_detection()`
**Platform**: **Windows-only** (raises `ImportError` on non-Windows)
**Dependencies**: `win32evtlog`, `win32evtlogutil`, `win32con` (via `pywin32`), `src/detections/engine.py`, `src/detections/exports.py`, `src/detections/models.py`

---

## 1. Purpose & Scope

| Aspect | Description |
|--------|-------------|
| **Role** | Collect live Windows Event Log entries, normalize to Phase 1 contract, run detection engine |
| **Input** | Windows Event Log channels (e.g., "Security", "Microsoft-Windows-PowerShell/Operational") |
| **Processing** | Channel read → XML parse → Normalize → Contract validation → Rule evaluation → Export |
| **Output Contracts** | Findings (JSONL/CSV via shared exports), Machine-readable summary with collection hashes |
| **Platform Constraint** | Windows-only; explicit `ImportError` on non-Windows; requires `pywin32` |
| **Privilege Requirement** | No auto-escalation; Security channel requires admin; explicit `PermissionError` on denial |

---

## 2. Platform Guard & Dependencies

### 2.1 Platform Check (Module Load Time)

```python
if sys.platform != "win32":
    raise ImportError(
        "src.detections.live_adapter is Windows-only. "
        "Use src.detections.offline_adapter for non-Windows environments."
    )
```

**Behavior**: Module import fails immediately on non-Windows — callers must catch and fall back

### 2.2 pywin32 Availability (Deferred Check)

```python
try:
    import win32evtlog
    import win32evtlogutil
    import win32con
    _WIN32_AVAILABLE = True
except ImportError:
    _WIN32_AVAILABLE = False
    log.warning("pywin32 is not installed. Live adapter requires pywin32. Install with: pip install pywin32")
```

**Behavior**: Module imports successfully; `_WIN32_AVAILABLE` flag checked at runtime in `run_live_detection()` and `_read_channel_events()`

---

## 3. Public API

### 3.1 `run_live_detection()`

```python
def run_live_detection(
    channels: List[str],
    rules_dir: str = "configs/rules",
    max_events_per_channel: int = 10_000,
    output_jsonl: Optional[str] = None,
    output_csv: Optional[str] = None,
    output_summary: Optional[str] = None,
) -> Dict[str, Any]:
```

**Parameters**:

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| `channels` | `List[str]` | **Yes** | — | Windows Event Log channel names |
| `rules_dir` | `str` | No | `"configs/rules"` | Directory containing YAML/JSON rule files |
| `max_events_per_channel` | `int` | No | `10_000` | Hard limit per channel (prevents uncontrolled collection) |
| `output_jsonl` | `Optional[str]` | No | `None` | Path for findings JSONL output |
| `output_csv` | `Optional[str]` | No | `None` | Path for findings CSV output |
| `output_summary` | `Optional[str]` | No | `None` | Path for summary JSON output |

**Returns**: Summary dictionary (also written to `output_summary` if provided)

**Raises**:
- `ImportError` — Non-Windows platform OR `pywin32` not installed
- `PermissionError` — Channel access denied (e.g., Security without admin)
- `RuntimeError` — Other Windows API errors

---

## 4. Live Collection SHA-256 (Provenance)

### 4.1 Algorithm (`_make_live_collection_sha256`)

```python
def _make_live_collection_sha256(channel: str, collection_timestamp: str) -> str:
    session_id = f"live:{channel}:{collection_timestamp}"
    return hashlib.sha256(session_id.encode()).hexdigest()
```

**Input Format**: `live:{channel}:{ISO_8601_UTC_timestamp}`

**Example**: `live:Security:2026-11-20T10:30:00.123456+00:00`

**Properties**:
| Property | Implementation |
|----------|----------------|
| Schema compliance | 64-char hex matching `^[0-9a-fA-F]{64}$` |
| Deterministic | Same channel + same timestamp = same hash |
| Distinguishable | `live:` prefix identifies non-file-backed evidence |
| Provenance | Ties every event to its collection session |

### 4.2 Per-Channel, Per-Run Hashes

```python
collection_start_ts = datetime.now(timezone.utc).isoformat()

for channel in channels:
    ch_sha256 = _make_live_collection_sha256(channel, collection_start_ts)
    channel_hashes[channel] = ch_sha256
    ch_events = _read_channel_events(channel, max_events_per_channel, ch_sha256)
```

**Summary Includes**:
```python
"channel_collection_hashes": {"Security": "a1b2c3...", "System": "d4e5f6..."},
"collection_start_timestamp": "2026-11-20T10:30:00.123456+00:00"
```

---

## 5. Event Collection (`_read_channel_events`)

### 5.1 Windows API Usage

```python
hand = win32evtlog.OpenEventLog(None, channel)
flags = (
    win32evtlog.EVENTLOG_BACKWARDS_READ
    | win32evtlog.EVENTLOG_SEQUENTIAL_READ
)
while len(events) < max_events:
    raw_events = win32evtlog.ReadEventLog(hand, flags, 0)
    # Process each raw_event
win32evtlog.CloseEventLog(hand)
```

**Flags**:
- `EVENTLOG_BACKWARDS_READ` — Most recent first (newest events)
- `EVENTLOG_SEQUENTIAL_READ` — Sequential from current position

### 5.2 XML Extraction

```python
xml_text = win32evtlogutil.SafeFormatMessage(raw_event, channel)
# Fallback if SafeFormatMessage fails:
xml_text = None  # Will skip event
```

**Note**: If `SafeFormatMessage` fails, event is skipped (logged warning)

### 5.3 Permission Handling

```python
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

**Error Codes Checked**: Windows error 5 (ERROR_ACCESS_DENIED), "access", "denied" in message

---

## 6. Live Event Normalization (`_normalize_live_event`)

### 6.1 XML Parsing

```python
root = ET.fromstring(xml_text)  # Namespace: {e: "http://schemas.microsoft.com/win/2004/08/events/event"}
```

### 6.2 Field Mapping

| Normalized Field | XML Source | Notes |
|------------------|------------|-------|
| `event_id` | `e:System/e:EventID` | String |
| `record_id` | `e:System/e:EventRecordID` | String |
| `timestamp` | `e:System/e:TimeCreated/@SystemTime` | Preserved verbatim |
| `timestamp_utc` | Parsed from `timestamp` | ISO 8601 UTC; `None` if naive/unparseable |
| `provider` | `e:System/e:Provider/@Name` | String |
| `channel` | `e:System/e:Channel` or `source_channel` | Fallback to parameter |
| `computer` | `e:System/e:Computer` | Original case |
| `host` | `computer.lower()` | Canonical |
| `user_sid` | `e:System/e:Security/@UserID` | May be `None` |
| `user_name` | `event_data.TargetUserName` or `SubjectUserName` | From EventData |
| `domain` | `event_data.TargetDomainName` or `SubjectDomainName` | From EventData |
| `process_path` | `event_data.NewProcessName` or `ProcessName` | From EventData |
| `process_name` | `Path(process_path).name` | Derived |
| `process_id` | `event_data.NewProcessId` or `ProcessId` | From EventData |
| `parent_process_id` | `event_data.ProcessId` | Creator PID |
| `command_line` | `event_data.CommandLine` or `ProcessCommandLine` | From EventData |
| `event_data` | All `e:EventData/e:Data` | Duplicate names → arrays |
| `user_data` | `None` | Live events have no UserData |
| `source_file` | `source_channel` | Channel name as provenance |
| `source_sha256` | `collection_sha256` | Deterministic session hash |

### 6.3 EventData Duplicate Handling

```python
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
```

**Behavior**: Matches Phase 1 normalizer — duplicate `Name` attributes become ordered arrays

### 6.4 Timestamp Parsing

```python
if timestamp_raw:
    try:
        dt = datetime.fromisoformat(timestamp_raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        timestamp_utc = dt.isoformat()
    except ValueError:
        pass  # timestamp_utc remains None
```

**Contract**: Identical to Phase 1 — `timestamp_utc` only set when explicit timezone present

---

## 7. Processing Pipeline

### 7.1 Stage Overview

```
run_live_detection(channels, rules_dir, max_events_per_channel, ...)
         │
         ▼
┌─────────────────────────────────────────┐
│ 1. PLATFORM & DEPENDENCY CHECK          │
│    if not _WIN32_AVAILABLE: raise       │
└───────────────┬─────────────────────────┘
                ▼
┌─────────────────────────────────────────┐
│ 2. LOAD RULES                           │
│    rules = load_rules_from_directory()  │
│    registry = register_rules(rules)     │
└───────────────┬─────────────────────────┘
                ▼
┌─────────────────────────────────────────┐
│ 3. COLLECT FROM ALL CHANNELS            │
│    collection_start_ts = now(UTC)       │
│    for channel in channels:             │
│      ch_sha256 = make_live_sha256()     │
│      ch_events = read_channel_events()  │
│      all_events.extend(ch_events)       │
│      channel_counts[channel] = len()    │
│      channel_hashes[channel] = ch_sha256│
└───────────────┬─────────────────────────┘
                │ all_events: List[Dict] (normalized)
                ▼
┌─────────────────────────────────────────┐
│ 4. MARK LIVE COLLECTION                 │
│    for ev in all_events:                │
│      ev["_live_collection"] = True      │
└───────────────┬─────────────────────────┘
                ▼
┌─────────────────────────────────────────┐
│ 5. EVALUATE RULES                       │
│    for rule in registry.values():       │
│      result = evaluate_rule(rule, events)│
│      (errors caught per-rule)           │
└───────────────┬─────────────────────────┘
                ▼
┌─────────────────────────────────────────┐
│ 6. EXPORT OUTPUTS                       │
│    write_findings_jsonl/csv()           │
│    write summary JSON                   │
└───────────────┬─────────────────────────┘
                ▼
         return summary
```

---

## 8. Output Contracts

### 8.1 Findings JSONL/CSV

**Identical to Offline Adapter** — uses shared `src/detections.exports` module

### 8.2 Summary JSON

```python
{
    "adapter": "live_windows_event",
    "channels": ["Security", "System"],
    "channel_event_counts": {"Security": 1500, "System": 200},
    "channel_collection_hashes": {
        "Security": "a1b2c3d4e5f6...",  # 64-char hex
        "System": "d4e5f6a1b2c3..."
    },
    "collection_start_timestamp": "2026-11-20T10:30:00.123456+00:00",
    "timestamp": "2026-11-20T10:31:15.789012+00:00",
    "rules_loaded": 12,
    "total_events_collected": 1700,
    "total_findings": 42,
    "total_errors": 0,
    "elapsed_seconds": 1.234,
    "rule_stats": [
        {"rule_id": "win-sec-0001", "findings": 0, "errors": 0},
        ...
    ]
}
```

**Key Differences from Offline Summary**:
- `adapter`: `"live_windows_event"` (vs `"offline_evtx"`)
- `channel_collection_hashes`: Per-channel session hashes
- `collection_start_timestamp`: Single run start time
- No `events_valid`/`events_malformed` — all collected events are normalized
- No `source` field — channels are the source

---

## 9. Error Handling Summary

| Error Type | Location | Handling |
|------------|----------|----------|
| Non-Windows platform | Module import | `ImportError` raised immediately |
| `pywin32` not installed | `run_live_detection` entry | `ImportError` raised |
| Channel open failure (access denied) | `_read_channel_events` | `PermissionError` raised with actionable message |
| Channel open failure (other) | `_read_channel_events` | `RuntimeError` raised |
| `SafeFormatMessage` failure | `_read_channel_events` | Event skipped, warning logged |
| XML parse failure | `_normalize_live_event` | Event skipped, warning logged, returns `None` |
| Rule load/validation error | `load_rules_from_directory` | Rule skipped, error logged, others continue |
| Rule evaluation exception | `evaluate_rule` | Caught, stub result, others continue |
| Export write failure | `write_findings_jsonl/csv` | Exception propagates |

---

## 10. Limitations (Accepted)

| Limitation | Status | Notes |
|------------|--------|-------|
| Windows-only | **Architectural constraint** | Not a defect; by design |
| Requires `pywin32` | **Dependency** | `pip install pywin32` |
| Security channel needs admin | **OS constraint** | Explicit `PermissionError` if not |
| No UserData support | **Live event limitation** | `user_data: null` always |
| No historical collection | **API limitation** | Reads newest `max_events` only |
| Cannot test in CI | **Environment constraint** | Verified via code review only |

---

## 11. Phase 3 Integration Points

### 11.1 Extension: Continuous Monitoring

Current: Single-shot collection (`run_live_detection` returns after one pass)
**Phase 3 Option**: Streaming/continuous mode
- `run_live_detection_continuous(channels, interval_seconds, callback)`
- Maintains threshold state across intervals
- Emits findings in real-time via callback

### 11.2 Extension: Multi-Host Collection

Current: Local machine only (`OpenEventLog(None, channel)`)
**Phase 3 Option**: Remote collection
- `OpenEventLog(server_name, channel)` for remote hosts
- Aggregated findings with `source_computer` from event

### 11.3 Extension: Bookmark/Resume

Current: Always reads newest events
**Phase 3 Option**: Persistent bookmarks
- Track last `EventRecordID` per channel
- Resume from bookmark on restart
- Requires persistent state store

---

## 12. Tested Behavior (Verified 2026-11-20)

| Test Scenario | Result |
|---------------|--------|
| Module import on non-Windows | `ImportError` raised correctly |
| Module import without pywin32 | Warning logged, `_WIN32_AVAILABLE=False` |
| `run_live_detection` without pywin32 | `ImportError` raised |
| SHA-256 determinism | Same channel+timestamp → same hash |
| SHA-256 schema compliance | 64-char hex, matches `^[0-9a-fA-F]{64}$` |
| Channel read with invalid name | `RuntimeError` / `PermissionError` |
| Normalization output shape | 20 fields, matches Phase 1 contract |
| Rule evaluation on live events | Same engine, same finding structure |
| Export output | Identical to offline adapter |

**Note**: Live adapter **cannot be executed** in this environment (no Windows/pywin32). Testing is via unit tests with mocks and code review.

---

**Document Version**: 1.0
**Date**: 2026-11-20
**Status**: LIVE ADAPTER SPECIFICATION BASELINE — Phase 2 Verified Complete