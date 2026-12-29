"""Run the same source records and expectations as the TypeScript engine."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

import pytest

from src.detections.engine import evaluate_rule, load_rules_from_directory
from src.detections.correlation_engine import run_correlation
from src.detections.offline_adapter import run_offline_detection

ROOT = Path(__file__).parent
BASE = json.loads((ROOT / "expected/phase1/synthetic-process-creation.json").read_text())
CASES = json.loads((ROOT / "fixtures/phase32.json").read_text())
RULES = load_rules_from_directory("configs/rules")


def records(specs):
    events = []
    for i, spec in enumerate(specs):
        if spec == "repeat":
            events.append(events[-1].copy())
            continue
        parts = spec.split(":")
        minutes = int(parts[1]) if len(parts) > 1 else i
        host = parts[2] if len(parts) > 2 else "A"
        user = parts[3] if len(parts) > 3 else "alice"
        ts = (datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(minutes=minutes)).isoformat()
        events.append(dict(BASE, event_id=parts[0], record_id=str(i), timestamp=ts,
                           timestamp_utc=ts, computer=host, host=host.lower(), user_sid=None,
                           process_id=None, user_name=user, event_data={
                               "TargetUserName": user, "NewProcessName": r"C:\Windows\wmic.exe"}))
    return events


def detect(events):
    results = [evaluate_rule(rule, events) for rule in RULES]
    assert not any(result.errors for result in results)
    return [f for result in results for f in result.findings]


@pytest.mark.parametrize("name,specs,expected,chains", CASES, ids=[case[0] for case in CASES])
def test_sequences(name, specs, expected, chains):
    findings = detect(records(specs))
    assert sorted(f.rule_id[-4:] for f in findings) == expected
    result = run_correlation(findings + findings)
    assert sorted(c.triggered_by_rule_id[-4:] for c in result if c.triggered_by_rule_id) == chains
    for c in result:
        assert len({m.finding.id for m in c.members}) == len(c.members)
        assert c.to_dict()["id"] == c.id


def test_contract_and_provenance(tmp_path):
    event = records(["4720"])[0]
    other = dict(event, source_sha256="b" * 64)
    assert len(detect([event, other])) == 2
    invalid = [None, [], 12, dict(event, source_sha256="bad"), dict(event, source_file=" "),
               dict(event, timestamp_utc="invalid"), dict(event, event_data=[])]
    source = tmp_path / "mixed.jsonl"
    source.write_text("\n".join(map(json.dumps, invalid + [event, event])))
    summary = run_offline_detection(str(source), "configs/rules")
    assert summary["events_malformed"] == len(invalid)
    assert summary["total_findings"] == 1


def test_entity_keys():
    events = records(["4720", "4720:1:A:bob"])
    assert {c.strategy.value for c in run_correlation(detect(events))} == {"shared_host", "time_window"}
    for ev in events:
        ev["process_id"] = "23"
        ev["event_data"]["SubjectLogonId"] = "0xab"
    assert {"process", "logon_session"} <= {c.strategy.value for c in run_correlation(detect(events))}
