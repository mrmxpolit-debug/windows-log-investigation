
import pytest

from src.ingestion.evtx_reader import normalize_event


SAMPLE_XML = """<?xml version="1.0"?>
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


def test_normalizes_process_creation_event():
    event = normalize_event(SAMPLE_XML, "Security.evtx", "abc123")

    assert event["event_id"] == "4688"
    assert event["record_id"] == "12345"
    assert event["channel"] == "Security"
    assert event["computer"] == "TEST-PC"
    assert event["event_data"]["ProcessCommandLine"] == "cmd.exe /c echo test"
    assert event["source_sha256"] == "abc123"


def test_rejects_invalid_xml():
    with pytest.raises(Exception):
        normalize_event("<not-valid-xml", "Security.evtx", "abc123")
