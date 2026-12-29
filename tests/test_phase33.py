import json
import pytest

from benchmarks.phase33 import batch
from src.detections.offline_adapter import run_offline_detection


@pytest.fixture
def run(tmp_path):
    def analyze(events):
        path = tmp_path/"input.jsonl"
        path.write_text("\n".join(map(json.dumps, events)))
        return run_offline_detection(str(path))["reconstruction"]
    return analyze


def test_replay_and_order(run):
    events = list(batch(1))[:7]
    links = run(events)
    assert links == run(events[::-1]+events)
    assert [x["kind"] for x in links] == ["process_lineage", "cross_source", "cross_source", "attack_sequence"]
    assert [s["record_id"] for s in links[-1]["steps"]] == ["3","5","6"]
    assert [s["pid"] for s in links[0]["steps"]] == ["4","5"]
    assert all(s["finding_ids"] for s in links[-1]["steps"])


@pytest.mark.parametrize("change", ["host", "session", "expiry", "logout", "reboot", "untrusted"])
def test_separate_contexts(run, change):
    events = list(batch(1))[:7]
    end = events[-1]
    if change == "host":
        end["computer"] = "other"
    elif change == "session":
        end["event_data"]["SubjectLogonId"] = "120"
    elif change == "expiry":
        end["timestamp_utc"] = "2026-01-01T02:00:00Z"
    elif change == "untrusted":
        end["source_sha256"] = "invalid"
    else:
        events.append(dict(end, event_id="4634" if change == "logout" else "4608",
                           record_id="7", timestamp_utc="2026-01-01T00:00:05.500Z"))
    links = run(events)
    assert all(x["kind"] != "attack_sequence" for x in links)
    assert all(s["record_id"] != "6" for x in links for s in x["steps"])


@pytest.mark.parametrize("boundary", ["4689", "4608", "4688"])
def test_process_lifetime(run, boundary):
    parent, child = list(batch(1))[4:6]
    marker = dict(parent, event_id=boundary, record_id="99", timestamp_utc="2026-01-01T00:00:04.500Z")
    links = run([child, marker, parent])
    parents = [x["steps"][0]["record_id"] for x in links if x["kind"] == "process_lineage"]
    assert parents == (["99"] if boundary == "4688" else [])


def test_same_digest_is_one_source(run):
    events = list(batch(1))[:7]
    events[5]["source_sha256"] = "A"*64
    assert not any(x["kind"] == "cross_source" for x in run(events))
