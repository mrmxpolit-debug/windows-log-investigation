"""Phase 3 closure regression tests, using synthetic evidence unless explicitly Windows."""
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

from src.detections.live_xml import normalize_live_xml, query_channel
from src.normalization.normalizer import normalize_event
from quality.evaluate import dataset
from src.detections.engine import load_rules_from_directory, evaluate_rule

FIXTURE = Path("tests/fixtures/phase1/synthetic-authentication.xml").read_text()
DIGEST = "a" * 64


def test_live_uses_canonical_contract_and_does_not_guess_utc():
    xml = FIXTURE.replace("2026-01-15T12:00:00+02:00", "2026-01-15T12:00:00")
    event = normalize_live_xml(xml, "Security", DIGEST)
    assert event == normalize_event(xml, "Security", DIGEST)
    assert event["timestamp_utc"] is None
    assert normalize_live_xml("<invalid/>", "Security", DIGEST) is None


def mock_api():
    api = Mock(EvtQueryChannelPath=1, EvtQueryReverseDirection=512, EvtRenderEventXml=1)
    query = Mock()
    events = (Mock(), Mock())
    api.EvtQuery.return_value = query
    api.EvtNext.return_value = events
    api.EvtRender.return_value = FIXTURE
    return api, query, events


def test_live_query_bound_and_closes_handles():
    api, query, events = mock_api()
    assert len(query_channel(api, "Security", 2, DIGEST)) == 2
    api.EvtQuery.assert_called_once_with("Security", 513, "*")
    api.EvtNext.assert_called_once_with(query, 2, 10_000, 0)
    query.Close.assert_called_once()
    for event in events:
        event.Close.assert_called_once()


def test_live_query_does_not_silently_succeed_with_invalid_xml():
    api, query, events = mock_api()
    api.EvtRender.side_effect = [FIXTURE, "rendered message, not XML"]
    with pytest.raises(RuntimeError, match="collection incomplete"):
        query_channel(api, "Security", 2, DIGEST)
    query.Close.assert_called_once()
    for event in events:
        event.Close.assert_called_once()


def test_live_query_permission_error_and_invalid_bound():
    api, query, _ = mock_api()
    with pytest.raises(ValueError):
        query_channel(api, "Security", 0, DIGEST)
    api.EvtQuery.side_effect = OSError(5, "Access denied")
    with pytest.raises(PermissionError):
        query_channel(api, "Security", 1, DIGEST)


def test_gap_rules_work_only_on_correct_channel_and_provider():
    cases, records = dataset()
    rules = {rule.id:rule for rule in load_rules_from_directory("configs/rules")}
    for rule_id, target in [("win-sec-0013","7045"),("win-sec-0014","4722")]:
        rows = [event for event in records if event["event_id"] == target]
        assert len(rows)==2
        result = evaluate_rule(rules[rule_id], rows)
        assert len(result.findings)==1
        assert result.findings[0].event_references[0].record_id==rows[0]["record_id"]


@pytest.mark.skipif(sys.platform != "win32", reason="Native Windows API smoke test")
def test_real_windows_system_channel_read_only():
    import win32evtlog
    events = query_channel(win32evtlog, "System", 3, DIGEST)
    assert 0 < len(events) <= 3
    assert all(e["channel"] == "System" and e["source_sha256"] == DIGEST for e in events)


def test_real_evidence_verification_fails_closed_if_missing_or_wrong(tmp_path):
    from quality.verify_evidence import verify
    with pytest.raises(FileNotFoundError, match="Missing original evidence"):
        verify(tmp_path)
    (tmp_path / "Security.evtx").write_bytes(b"not original evidence")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        verify(tmp_path)
