from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.ingestion.evtx_reader import normalize_event as normalize_legacy_event
from src.normalization.normalizer import (
    NormalizationError,
    SchemaValidationError,
    load_schema,
    normalize_event,
    normalize_raw_event,
    serialize_event,
    validate_event,
)

FIXTURES = Path(__file__).parent / "fixtures" / "phase1"
EXPECTED = Path(__file__).parent / "expected" / "phase1"
SYNTHETIC_SHA = "0" * 64


def _make_xml(
    *,
    event_id: str = "9999",
    record_id: str = "1",
    provider: str | None = "Synthetic-Provider",
    channel: str | None = "Application",
    computer: str | None = "TEST-PC",
    timestamp: str | None = "2026-10-16T08:00:00Z",
    security_sid: str | None = "S-1-5-18",
    event_data: str = "",
    user_data: str = "",
) -> str:
    provider_xml = (
        f'<Provider Name="{provider}"/>' if provider is not None else ""
    )
    timestamp_xml = (
        f'<TimeCreated SystemTime="{timestamp}"/>'
        if timestamp is not None
        else ""
    )
    security_xml = (
        f'<Security UserID="{security_sid}"/>'
        if security_sid is not None
        else ""
    )
    computer_xml = f"<Computer>{computer}</Computer>" if computer is not None else ""
    channel_xml = f"<Channel>{channel}</Channel>" if channel is not None else ""
    return f"""<?xml version="1.0"?>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    {provider_xml}
    <EventID>{event_id}</EventID>
    <EventRecordID>{record_id}</EventRecordID>
    {channel_xml}
    {computer_xml}
    {timestamp_xml}
    {security_xml}
  </System>
  {event_data}
  {user_data}
</Event>"""


def _normalize_fixture(name: str) -> dict:
    path = FIXTURES / name
    return normalize_event(
        path.read_text(encoding="utf-8"), path.name, SYNTHETIC_SHA
    )


@pytest.mark.parametrize(
    "xml_path",
    sorted(FIXTURES.glob("*.xml")),
    ids=lambda path: path.stem,
)
def test_synthetic_fixture_matches_expected_output(xml_path: Path) -> None:
    expected_path = EXPECTED / f"{xml_path.stem}.json"
    expected = json.loads(expected_path.read_text(encoding="utf-8"))

    event = normalize_event(
        xml_path.read_text(encoding="utf-8"), xml_path.name, SYNTHETIC_SHA
    )

    assert event == expected
    validate_event(event)


def test_schema_document_is_valid_json_schema() -> None:
    from jsonschema import Draft202012Validator

    Draft202012Validator.check_schema(load_schema())


def test_timestamp_preserves_original_and_produces_utc() -> None:
    original = "2026-10-16T08:00:00.000Z"
    event = normalize_event(
        _make_xml(timestamp=original), "synthetic.evtx", SYNTHETIC_SHA
    )

    assert event["timestamp"] == original
    assert event["timestamp_utc"] == original


def test_timestamp_preserves_fractional_precision() -> None:
    original = "2026-10-16T08:00:00.1234567Z"
    event = normalize_event(
        _make_xml(timestamp=original), "synthetic.evtx", SYNTHETIC_SHA
    )

    assert event["timestamp"] == original
    assert event["timestamp_utc"] == original


def test_timestamp_with_offset_is_converted_to_utc() -> None:
    event = normalize_event(
        _make_xml(timestamp="2026-10-16T08:00:00+02:00"),
        "synthetic.evtx",
        SYNTHETIC_SHA,
    )

    assert event["timestamp"] == "2026-10-16T08:00:00+02:00"
    assert event["timestamp_utc"] == "2026-10-16T06:00:00Z"


def test_naive_timestamp_does_not_assume_timezone() -> None:
    original = "2026-10-16T08:00:00"
    event = normalize_event(
        _make_xml(timestamp=original), "synthetic.evtx", SYNTHETIC_SHA
    )

    assert event["timestamp"] == original
    assert event["timestamp_utc"] is None


def test_invalid_timestamp_raises() -> None:
    with pytest.raises(NormalizationError, match="Invalid timestamp"):
        normalize_event(
            _make_xml(timestamp="not-a-timestamp"),
            "synthetic.evtx",
            SYNTHETIC_SHA,
        )


def test_non_string_timestamp_raises() -> None:
    raw = {
        "event_id": "9999",
        "record_id": "1",
        "timestamp": 12345,
        "source_file": "synthetic.evtx",
        "source_sha256": SYNTHETIC_SHA,
    }

    with pytest.raises(NormalizationError, match="Timestamp must be a string"):
        normalize_raw_event(raw)


def test_unresolved_user_sid_is_preserved_without_username() -> None:
    sid = "S-1-5-21-111-222-333-4444"
    event = normalize_event(
        _make_xml(security_sid=sid), "synthetic.evtx", SYNTHETIC_SHA
    )

    assert event["user_sid"] == sid
    assert event["user_name"] is None
    assert event["domain"] is None


def test_authentication_event_prefers_target_user() -> None:
    event = _normalize_fixture("synthetic-authentication.xml")

    assert event["user_sid"] == "S-1-5-21-100-200-300-1003"
    assert event["user_name"] == "analyst2"
    assert event["domain"] == "SYNTHETIC"


def test_host_is_canonicalized_from_authoritative_computer() -> None:
    event = normalize_event(
        _make_xml(computer="MiXeD-CaSe-PC"), "synthetic.evtx", SYNTHETIC_SHA
    )

    assert event["computer"] == "MiXeD-CaSe-PC"
    assert event["host"] == "mixed-case-pc"


def test_process_normalization_for_4688() -> None:
    event = _normalize_fixture("synthetic-process-creation.xml")

    assert event["event_id"] == "4688"
    assert event["process_name"] == "cmd.exe"
    assert event["process_path"] == r"C:\Windows\System32\cmd.exe"
    assert event["process_id"] == "0x0000000000001a2b"
    assert event["parent_process_id"] == "0x0000000000000abc"
    assert event["command_line"] == "cmd.exe /c echo synthetic"


def test_process_normalization_accepts_legacy_4688_field_names() -> None:
    xml = _make_xml(
        event_id="4688",
        event_data=(
            "<EventData>"
            '<Data Name="NewProcessName">C:\\Windows\\System32\\cmd.exe</Data>'
            '<Data Name="ProcessCommandLine">cmd.exe /c echo test</Data>'
            "</EventData>"
        ),
    )

    event = normalize_event(xml, "synthetic.evtx", SYNTHETIC_SHA)

    assert event["process_name"] == "cmd.exe"
    assert event["process_path"] == r"C:\Windows\System32\cmd.exe"
    assert event["command_line"] == "cmd.exe /c echo test"
    assert event["process_id"] is None
    assert event["parent_process_id"] is None


def test_duplicate_event_data_keys_become_ordered_lists() -> None:
    event = _normalize_fixture("synthetic-duplicate-event-data.xml")

    assert event["event_data"]["Repeated"] == ["first", "second"]
    assert event["event_data"]["Single"] == "only"


def test_missing_optional_fields_are_null() -> None:
    event = _normalize_fixture("synthetic-missing-optional.xml")

    for field in (
        "timestamp",
        "timestamp_utc",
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
        "user_data",
    ):
        assert event[field] is None


def test_provenance_is_preserved() -> None:
    event = _normalize_fixture("synthetic-powershell.xml")

    assert event["source_file"] == "synthetic-powershell.xml"
    assert event["source_sha256"] == SYNTHETIC_SHA
    assert event["record_id"] == "2001"
    assert event["event_id"] == "4104"


def test_user_data_is_extracted() -> None:
    xml = _make_xml(
        user_data=(
            "<UserData>"
            "<SyntheticData><Value>alpha</Value><Value>beta</Value></SyntheticData>"
            "</UserData>"
        )
    )

    event = normalize_event(xml, "synthetic.evtx", SYNTHETIC_SHA)

    assert event["user_data"] == {
        "SyntheticData": {"Value": ["alpha", "beta"]}
    }


def test_invalid_xml_raises_clear_error() -> None:
    with pytest.raises(NormalizationError, match="Invalid event XML"):
        normalize_event("<not-valid-xml", "synthetic.evtx", SYNTHETIC_SHA)


def test_missing_system_element_raises() -> None:
    xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "</Event>"
    )

    with pytest.raises(NormalizationError, match="no System element"):
        normalize_event(xml, "synthetic.evtx", SYNTHETIC_SHA)


def test_missing_provenance_raises() -> None:
    with pytest.raises(NormalizationError, match="source_file"):
        normalize_event(_make_xml(), "", SYNTHETIC_SHA)

    with pytest.raises(NormalizationError, match="source_sha256"):
        normalize_event(_make_xml(), "synthetic.evtx", "")


def test_schema_validation_rejects_invalid_event() -> None:
    event = _normalize_fixture("synthetic-process-creation.xml")
    del event["source_sha256"]

    with pytest.raises(SchemaValidationError, match="source_sha256"):
        validate_event(event)


def test_schema_validation_rejects_bad_sha256() -> None:
    event = _normalize_fixture("synthetic-process-creation.xml")
    event["source_sha256"] = "not-a-sha256"

    with pytest.raises(SchemaValidationError):
        validate_event(event)


def test_serialization_is_deterministic() -> None:
    event = _normalize_fixture("synthetic-process-creation.xml")
    reordered = dict(reversed(list(event.items())))

    first = serialize_event(event)
    second = serialize_event(
        normalize_event(
            (FIXTURES / "synthetic-process-creation.xml").read_text(
                encoding="utf-8"
            ),
            "synthetic-process-creation.xml",
            SYNTHETIC_SHA,
        )
    )

    assert first == second
    assert serialize_event(reordered) == first
    assert json.loads(first) == event


def test_raw_event_adapter_uses_legacy_ingestion_output() -> None:
    sample_xml = """<?xml version="1.0"?>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing"/>
    <EventID>4688</EventID>
    <EventRecordID>12345</EventRecordID>
    <Channel>Security</Channel>
    <Computer>TEST-PC</Computer>
    <TimeCreated SystemTime="2026-10-16T08:00:00.000Z"/>
    <Security UserID="S-1-5-18"/>
  </System>
  <EventData>
    <Data Name="NewProcessName">C:\\Windows\\System32\\cmd.exe</Data>
    <Data Name="ProcessCommandLine">cmd.exe /c echo test</Data>
  </EventData>
</Event>"""
    raw = normalize_legacy_event(sample_xml, "Security.evtx", "abc123")

    event = normalize_raw_event(raw)

    assert event["event_id"] == "4688"
    assert event["record_id"] == "12345"
    assert event["timestamp"] == "2026-10-16T08:00:00.000Z"
    assert event["timestamp_utc"] == "2026-10-16T08:00:00.000Z"
    assert event["process_name"] == "cmd.exe"
    assert event["command_line"] == "cmd.exe /c echo test"
    assert event["user_sid"] == "S-1-5-18"
    assert event["source_file"] == "Security.evtx"
    assert event["source_sha256"] == "abc123"
