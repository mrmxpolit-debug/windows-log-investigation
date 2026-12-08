"""Normalize Windows Event XML records into a stable, documented schema.

This module is intentionally separate from :mod:`src.ingestion.evtx_reader`.
The ingestion module keeps its historical raw-event shape for backwards
compatibility.  Callers that need the standardized contract use the functions
in this module.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

SCHEMA_PATH = (
    Path(__file__).resolve().parents[2] / "schemas" / "normalized_event.schema.json"
)

_AUTH_EVENT_IDS = {
    4624,
    4625,
    4634,
    4647,
    4648,
    4649,
    4776,
    4778,
    4779,
}

_TIMESTAMP_RE = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})[Tt ]"
    r"(?P<time>\d{2}:\d{2}:\d{2})"
    r"(?P<fraction>\.\d+)?"
    r"(?P<tz>Z|z|[+-]\d{2}:?\d{2}|[+-]\d{2})?$"
)


class NormalizationError(ValueError):
    """Raised when an event cannot be normalized without inventing data."""


class SchemaValidationError(ValueError):
    """Raised when a normalized event does not satisfy the formal schema."""


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _clean_text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value or None


def _add_data_value(target: dict[str, Any], name: str, value: Any) -> None:
    if name not in target:
        target[name] = value
        return

    previous = target[name]
    if not isinstance(previous, list):
        target[name] = [previous]
    target[name].append(value)


def _extract_event_data(root: ET.Element) -> dict[str, Any]:
    event_data: dict[str, Any] = {}
    data_root = root.find("e:EventData", NS)
    if data_root is None:
        return event_data

    for item in data_root.findall("e:Data", NS):
        name = item.get("Name") or f"Data{len(event_data)}"
        _add_data_value(event_data, name, item.text or "")
    return event_data


def _element_to_value(element: ET.Element) -> Any:
    children = list(element)
    if not children:
        return element.text or ""

    value: dict[str, Any] = {}
    for child in children:
        _add_data_value(value, _local_name(child.tag), _element_to_value(child))
    return value


def _extract_user_data(root: ET.Element) -> dict[str, Any] | None:
    user_data_root = root.find("e:UserData", NS)
    if user_data_root is None:
        return None

    value = _element_to_value(user_data_root)
    if isinstance(value, dict) and value:
        return value
    return None


def _extract_user_data_element(element: ET.Element) -> dict[str, Any] | None:
    value = _element_to_value(element)
    if isinstance(value, dict) and value:
        return value
    return None


def _optional_number(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _normalize_timestamp(value: Any) -> tuple[str | None, str | None]:
    """Return ``(original, utc_iso8601)``.

    The original value is always preserved verbatim.  UTC conversion is only
    performed when the source explicitly contains a timezone.  Naive source
    timestamps keep their original value but receive ``None`` for the UTC
    field: no timezone is guessed.  Malformed non-empty timestamps raise
    :class:`NormalizationError`.
    """

    if value is None:
        return None, None
    if not isinstance(value, str):
        raise NormalizationError(
            f"Timestamp must be a string, got {type(value).__name__}"
        )
    if not value:
        return None, None

    match = _TIMESTAMP_RE.match(value)
    if match is None:
        raise NormalizationError(f"Invalid timestamp: {value!r}")

    tz_part = match.group("tz")
    if tz_part is None:
        return value, None

    tz_part = tz_part.replace("z", "Z")
    if tz_part == "Z":
        offset = "+00:00"
    elif len(tz_part) == 3:
        offset = f"{tz_part}:00"
    else:
        offset = tz_part.replace(":", "")
        offset = f"{offset[:3]}:{offset[3:]}"

    base = f"{match.group('date')}T{match.group('time')}{offset}"
    try:
        parsed = datetime.fromisoformat(base)
    except ValueError as exc:
        raise NormalizationError(f"Invalid timestamp: {value!r}") from exc

    utc_value = parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    fraction = match.group("fraction") or ""
    return value, f"{utc_value}{fraction}Z"


def _pick(data: dict[str, Any], *names: str) -> str | None:
    for name in names:
        value = _clean_text(data.get(name))
        if value is not None:
            return value
    return None


def _process_name_from_path(path: str | None) -> str | None:
    if path is None:
        return None
    candidate = path.strip().strip('"')
    if not candidate:
        return None
    return re.split(r"[\\/]", candidate)[-1] or None


def _normalize_identity_and_process(
    event_id: str | None,
    event_data: dict[str, Any],
    security_user_sid: str | None,
) -> dict[str, Any]:
    event_number = _optional_number(event_id)

    process_path: str | None = None
    process_name: str | None = None
    process_id: str | None = None
    parent_process_id: str | None = None
    command_line: str | None = None
    user_sid: str | None = None
    user_name: str | None = None
    domain: str | None = None

    if event_number == 4688:
        process_path = _pick(event_data, "NewProcessName", "ProcessPath", "Image")
        process_id = _pick(event_data, "NewProcessId")
        parent_process_id = _pick(event_data, "ParentProcessId", "ProcessId")
        command_line = _pick(event_data, "CommandLine", "ProcessCommandLine")
        user_sid = _pick(
            event_data, "SubjectUserSid", "TargetUserSid"
        ) or security_user_sid
        user_name = _pick(event_data, "SubjectUserName", "TargetUserName")
        domain = _pick(event_data, "SubjectDomainName", "TargetDomainName")
    else:
        process_path = _pick(event_data, "ProcessPath", "Image", "NewProcessName")
        process_name = _pick(event_data, "ProcessName", "ImageName")
        process_id = _pick(event_data, "NewProcessId", "ProcessId")
        parent_process_id = _pick(event_data, "ParentProcessId")
        command_line = _pick(event_data, "CommandLine", "ProcessCommandLine")

        if event_number in _AUTH_EVENT_IDS:
            user_sid = _pick(
                event_data, "TargetUserSid", "SubjectUserSid", "UserSid"
            ) or security_user_sid
            user_name = _pick(
                event_data, "TargetUserName", "SubjectUserName", "UserName"
            )
            domain = _pick(
                event_data, "TargetDomainName", "SubjectDomainName", "DomainName"
            )
        else:
            user_sid = _pick(
                event_data, "SubjectUserSid", "TargetUserSid", "UserSid"
            ) or security_user_sid
            user_name = _pick(
                event_data, "SubjectUserName", "TargetUserName", "UserName"
            )
            domain = _pick(
                event_data, "SubjectDomainName", "TargetDomainName", "DomainName"
            )

    if process_name is None:
        process_name = _process_name_from_path(process_path)

    return {
        "user_sid": user_sid,
        "user_name": user_name,
        "domain": domain,
        "process_name": process_name,
        "process_path": process_path,
        "process_id": process_id,
        "parent_process_id": parent_process_id,
        "command_line": command_line,
    }


def _build_normalized_event(
    *,
    event_id: str | None,
    record_id: str | None,
    timestamp: str | None,
    provider: str | None,
    channel: str | None,
    computer: str | None,
    security_user_sid: str | None,
    event_data: dict[str, Any],
    user_data: dict[str, Any] | None,
    source_file: str,
    source_sha256: str,
) -> dict[str, Any]:
    timestamp_original, timestamp_utc = _normalize_timestamp(timestamp)
    identity = _normalize_identity_and_process(
        event_id, event_data, security_user_sid
    )

    return {
        "event_id": event_id,
        "record_id": record_id,
        "timestamp": timestamp_original,
        "timestamp_utc": timestamp_utc,
        "provider": provider,
        "channel": channel,
        "computer": computer,
        "host": computer.lower() if computer else None,
        "user_sid": identity["user_sid"],
        "user_name": identity["user_name"],
        "domain": identity["domain"],
        "process_name": identity["process_name"],
        "process_path": identity["process_path"],
        "process_id": identity["process_id"],
        "parent_process_id": identity["parent_process_id"],
        "command_line": identity["command_line"],
        "event_data": event_data,
        "user_data": user_data,
        "source_file": source_file,
        "source_sha256": source_sha256,
    }


def normalize_event(
    xml_text: str,
    source_file: str,
    source_sha256: str,
) -> dict[str, Any]:
    """Normalize one Windows Event XML document.

    ``source_file`` and ``source_sha256`` are provenance values supplied by the
    caller.  They are never inferred from the XML document.
    """

    if not isinstance(xml_text, str):
        raise NormalizationError("Event XML must be a string")
    if not isinstance(source_file, str) or not source_file:
        raise NormalizationError("source_file must be a non-empty string")
    if not isinstance(source_sha256, str) or not source_sha256:
        raise NormalizationError("source_sha256 must be a non-empty string")

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise NormalizationError(f"Invalid event XML: {exc}") from exc

    system = root.find("e:System", NS)
    if system is None:
        raise NormalizationError("Event XML has no System element")

    def system_text(path: str) -> str | None:
        element = system.find(path, NS)
        return element.text if element is not None else None

    provider = system.find("e:Provider", NS)
    created = system.find("e:TimeCreated", NS)
    security = system.find("e:Security", NS)

    # SystemTime is the authoritative source timestamp.  Windows commonly emits
    # it with a trailing "Z"; offset-bearing values are converted to UTC.
    timestamp = created.get("SystemTime") if created is not None else None

    return _build_normalized_event(
        event_id=_clean_text(system_text("e:EventID")),
        record_id=_clean_text(system_text("e:EventRecordID")),
        timestamp=timestamp,
        provider=_clean_text(provider.get("Name")) if provider is not None else None,
        channel=_clean_text(system_text("e:Channel")),
        computer=_clean_text(system_text("e:Computer")),
        security_user_sid=(
            _clean_text(security.get("UserID")) if security is not None else None
        ),
        event_data=_extract_event_data(root),
        user_data=_extract_user_data(root),
        source_file=source_file,
        source_sha256=source_sha256,
    )


def normalize_raw_event(raw_event: dict[str, Any]) -> dict[str, Any]:
    """Normalize the raw dictionary produced by the legacy ingestion stage.

    This adapter does not change ingestion output.  It gives later phases a
    migration path from the historical raw-event shape to the standardized
    contract.
    """

    if not isinstance(raw_event, dict):
        raise NormalizationError("raw_event must be a dictionary")

    source_file = raw_event.get("source_file")
    source_sha256 = raw_event.get("source_sha256")
    if not isinstance(source_file, str) or not source_file:
        raise NormalizationError("raw_event has no usable source_file")
    if not isinstance(source_sha256, str) or not source_sha256:
        raise NormalizationError("raw_event has no usable source_sha256")

    event_data = raw_event.get("event_data")
    if event_data is None:
        event_data = {}
    if not isinstance(event_data, dict):
        raise NormalizationError("raw_event event_data must be a dictionary")

    user_data = raw_event.get("user_data")
    if user_data is not None and not isinstance(user_data, dict):
        raise NormalizationError("raw_event user_data must be a dictionary")
    if user_data is None:
        user_data_xml = raw_event.get("user_data_xml")
        if isinstance(user_data_xml, str) and user_data_xml:
            try:
                user_data = _extract_user_data_element(ET.fromstring(user_data_xml))
            except ET.ParseError as exc:
                raise NormalizationError(
                    f"Invalid user_data_xml: {exc}"
                ) from exc

    event_id = raw_event.get("event_id")
    record_id = raw_event.get("record_id")

    return _build_normalized_event(
        event_id=None if event_id is None else str(event_id),
        record_id=None if record_id is None else str(record_id),
        timestamp=raw_event.get("timestamp"),
        provider=_clean_text(raw_event.get("provider")),
        channel=_clean_text(raw_event.get("channel")),
        computer=_clean_text(raw_event.get("computer")),
        security_user_sid=_clean_text(raw_event.get("user_sid")),
        event_data=event_data,
        user_data=user_data,
        source_file=source_file,
        source_sha256=source_sha256,
    )


def serialize_event(event: dict[str, Any]) -> str:
    """Serialize an event deterministically (sorted keys, compact JSON)."""

    return json.dumps(
        event,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


@lru_cache(maxsize=1)
def load_schema() -> dict[str, Any]:
    """Load the formal normalized-event JSON Schema."""

    with SCHEMA_PATH.open("r", encoding="utf-8") as stream:
        return json.load(stream)


def validate_event(
    event: dict[str, Any],
    schema: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate an event against the formal schema.

    Returns the event unchanged when valid and raises
    :class:`SchemaValidationError` with all validation messages otherwise.
    """

    from jsonschema import Draft202012Validator, FormatChecker

    validator = Draft202012Validator(
        schema if schema is not None else load_schema(),
        format_checker=FormatChecker(),
    )
    errors = sorted(
        validator.iter_errors(event),
        key=lambda error: [str(part) for part in error.absolute_path],
    )
    if errors:
        details = "; ".join(
            f"{'/'.join(str(part) for part in error.absolute_path) or '$'}: "
            f"{error.message}"
            for error in errors
        )
        raise SchemaValidationError(details)

    return event
