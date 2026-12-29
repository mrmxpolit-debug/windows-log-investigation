import json
import random
from dataclasses import replace

import pytest

from quality.evaluate import dataset, metrics
from src.detections.engine import (_evaluate_batch, _index_validated, evaluate_rule,
                                   load_rules_from_directory)


@pytest.mark.parametrize("seed", [0, 34, 991])
def test_index_matches_direct_evaluation(seed):
    _, records = dataset()
    random.Random(seed).shuffle(records)
    records += [records[0], dict(records[1], event_id="4720")]
    rules = load_rules_from_directory("configs/rules")
    custom = replace(rules[0], threshold=None, conditions={"field": "computer", "operator": "contains",
                                                          "value": "host-"})
    index = _index_validated(records)
    for rule in [*rules, custom]:
        slow = evaluate_rule(rule, records)
        fast = _evaluate_batch(rule, records, validated=True, index=index)
        assert fast.events_evaluated == slow.events_evaluated == len(records)
        assert fast.errors == slow.errors == []
        assert [f.id for f in fast.findings] == [f.id for f in slow.findings]


def test_evaluation_denominators():
    assert metrics([])["precision"] is None
    assert metrics([(False, False)])["recall"] is None
    m = metrics([(True, True), (False, False), (False, True), (True, False)])
    assert m["accuracy"] == m["precision"] == m["recall"] == m["false_positive_rate"] == .5


def test_case_inventory():
    cases, records = dataset()
    assert len({row[0] for row in cases}) == len(cases) == 30
    assert len({r["record_id"] for r in records}) == len(records)
    assert all(type(case[1]) is bool for case in cases)


def test_mixed_invalid_and_replayed_rows(tmp_path):
    from src.detections.offline_adapter import run_offline_detection
    _, records = dataset()
    source = tmp_path/"inputs.jsonl"
    valid = next(e for e in records if e["event_id"] == "4720")
    rows = [dict(valid, source_sha256="invalid"), valid, valid, dict(valid, event_id="4698")]
    source.write_text("broken\n" + "\n".join(map(json.dumps, rows)))
    result = run_offline_detection(str(source))
    assert (result["events_read"], result["events_malformed"], result["total_findings"]) == (5, 2, 1)
