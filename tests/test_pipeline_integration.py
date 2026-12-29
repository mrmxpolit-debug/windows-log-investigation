from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.ingestion.evtx_reader import sha256_file
from src.normalization.normalizer import validate_event
from src.normalization.pipeline import (
    process_evtx,
    verify_normalized_jsonl,
    verify_raw_jsonl,
)

FIXTURES = Path(__file__).parent / "fixtures" / "phase1"
FAKE_EVTX_HEADER = b"ElfFile\x00" + b"\x00" * (4096 - len(b"ElfFile\x00"))


class FakeRecord:
    def __init__(self, xml_text: str, record_num: int) -> None:
        self._xml_text = xml_text
        self._record_num = record_num

    def xml(self) -> str:
        return self._xml_text

    def record_num(self) -> int:
        return self._record_num


class FakeEvtx:
    def __init__(self, path: str, records: list[FakeRecord]) -> None:
        self.path = path
        self._records = records

    def __enter__(self) -> "FakeEvtx":
        return self

    def __exit__(self, exc_type, exc, traceback) -> bool:
        return False

    def records(self):
        return iter(self._records)


def _install_fake_evtx(monkeypatch, fixture_names: list[str]) -> None:
    import src.ingestion.evtx_reader as evtx_reader

    records = [
        FakeRecord(
            (FIXTURES / name).read_text(encoding="utf-8"),
            index,
        )
        for index, name in enumerate(fixture_names, start=1)
    ]

    def factory(path: str) -> FakeEvtx:
        return FakeEvtx(path, records)

    monkeypatch.setattr(evtx_reader, "Evtx", factory)


def _write_fake_evtx(path: Path) -> Path:
    path.write_bytes(FAKE_EVTX_HEADER)
    return path


def test_end_to_end_pipeline_with_controlled_synthetic_records(
    monkeypatch, tmp_path: Path
) -> None:
    _install_fake_evtx(
        monkeypatch,
        [
            "synthetic-process-creation.xml",
            "synthetic-powershell.xml",
        ],
    )
    source = _write_fake_evtx(tmp_path / "synthetic-security.evtx")
    raw = tmp_path / "raw" / "synthetic-security.jsonl"
    normalized = tmp_path / "normalized" / "synthetic-security.jsonl"

    summary = process_evtx(
        source,
        raw,
        normalized,
        expected_count=2,
    )

    assert summary["source_records"] == 2
    assert summary["raw_records"] == 2
    assert summary["normalized_records"] == 2
    assert summary["source_sha256_before"] == sha256_file(source)
    assert summary["source_sha256_after"] == summary["source_sha256_before"]

    assert verify_raw_jsonl(raw) == 2
    assert verify_normalized_jsonl(normalized) == 2

    raw_records = [
        json.loads(line)
        for line in raw.read_text(encoding="utf-8").splitlines()
    ]
    assert [record["event_id"] for record in raw_records] == ["4688", "4104"]
    assert all(
        record["source_file"] == source.name for record in raw_records
    )
    assert all(
        record["source_sha256"] == summary["source_sha256_before"]
        for record in raw_records
    )

    events = [
        json.loads(line)
        for line in normalized.read_text(encoding="utf-8").splitlines()
    ]
    assert [event["event_id"] for event in events] == ["4688", "4104"]
    assert [event["record_id"] for event in events] == ["1001", "2001"]
    for event in events:
        validate_event(event)
        assert event["source_file"] == source.name
        assert event["source_sha256"] == summary["source_sha256_before"]

    process_event, powershell_event = events
    assert process_event["process_name"] == "cmd.exe"
    assert process_event["command_line"] == "cmd.exe /c echo synthetic"
    assert process_event["user_name"] == "analyst"
    assert powershell_event["user_name"] is None
    assert powershell_event["process_name"] is None
    assert powershell_event["event_data"]["ScriptBlockText"] == (
        "Write-Output 'synthetic'"
    )


def test_full_pipeline_output_is_deterministic(
    monkeypatch, tmp_path: Path
) -> None:
    _install_fake_evtx(
        monkeypatch,
        [
            "synthetic-process-creation.xml",
            "synthetic-authentication.xml",
            "synthetic-powershell.xml",
        ],
    )
    source = _write_fake_evtx(tmp_path / "synthetic-determinism.evtx")

    first = process_evtx(
        source,
        tmp_path / "first" / "raw.jsonl",
        tmp_path / "first" / "normalized.jsonl",
        expected_count=3,
    )
    second = process_evtx(
        source,
        tmp_path / "second" / "raw.jsonl",
        tmp_path / "second" / "normalized.jsonl",
        expected_count=3,
    )

    assert (tmp_path / "first" / "raw.jsonl").read_bytes() == (
        tmp_path / "second" / "raw.jsonl"
    ).read_bytes()
    assert (tmp_path / "first" / "normalized.jsonl").read_bytes() == (
        tmp_path / "second" / "normalized.jsonl"
    ).read_bytes()
    assert first["raw_sha256"] == second["raw_sha256"]
    assert first["normalized_sha256"] == second["normalized_sha256"]
    assert first["normalized_records"] == second["normalized_records"] == 3
