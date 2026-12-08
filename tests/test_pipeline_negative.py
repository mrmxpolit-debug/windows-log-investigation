from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.normalization.normalizer import normalize_event
from src.normalization.pipeline import (
    PipelineError,
    normalize_jsonl,
    process_evtx,
    validate_raw_record,
)

FAKE_EVTX_HEADER = b"ElfFile\x00" + b"\x00" * (4096 - len(b"ElfFile\x00"))
SYNTHETIC_SHA = "0" * 64


class FakeRecord:
    def __init__(self, xml_text: str, record_num: int = 1) -> None:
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


def _install_fake_evtx(monkeypatch, records: list[FakeRecord]) -> None:
    import src.ingestion.evtx_reader as evtx_reader

    monkeypatch.setattr(
        evtx_reader,
        "Evtx",
        lambda path: FakeEvtx(path, records),
    )


def _write_fake_evtx(path: Path, payload: bytes = FAKE_EVTX_HEADER) -> Path:
    path.write_bytes(payload)
    return path


def _raw_record(**overrides):
    record = {
        "event_id": "4688",
        "record_id": "1",
        "provider": "Microsoft-Windows-Security-Auditing",
        "channel": "Security",
        "computer": "TEST-PC",
        "timestamp": "2026-01-15T10:30:00Z",
        "user_sid": "S-1-5-18",
        "event_data": {
            "NewProcessName": r"C:\Windows\System32\cmd.exe",
            "CommandLine": "cmd.exe /c echo test",
        },
        "user_data_xml": None,
        "source_file": "synthetic.evtx",
        "source_sha256": SYNTHETIC_SHA,
    }
    record.update(overrides)
    return record


def _write_raw_jsonl(path: Path, records: list) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "\n".join(json.dumps(record) for record in records) + "\n",
        encoding="utf-8",
    )
    return path


def test_missing_input_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="EVTX input not found"):
        process_evtx(
            tmp_path / "missing.evtx",
            tmp_path / "raw.jsonl",
            tmp_path / "normalized.jsonl",
        )


def test_invalid_xml_fails_ingestion_without_publishing_output(
    monkeypatch, tmp_path: Path
) -> None:
    _install_fake_evtx(monkeypatch, [FakeRecord("<not-valid-xml")])
    source = _write_fake_evtx(tmp_path / "synthetic.evtx")
    raw = tmp_path / "raw.jsonl"
    normalized = tmp_path / "normalized.jsonl"

    with pytest.raises(RuntimeError, match="Ingestion failed"):
        process_evtx(source, raw, normalized, expected_count=1)

    assert not raw.exists()
    assert not normalized.exists()


def test_malformed_jsonl_raises_and_preserves_existing_output(
    tmp_path: Path,
) -> None:
    raw = tmp_path / "raw.jsonl"
    raw.write_text('{"event_id":\n', encoding="utf-8")
    output = tmp_path / "normalized.jsonl"
    output.write_text("SENTINEL\n", encoding="utf-8")

    with pytest.raises(PipelineError, match="Malformed JSON at line 1"):
        normalize_jsonl(raw, output)

    assert output.read_text(encoding="utf-8") == "SENTINEL\n"


def test_missing_required_event_field_raises() -> None:
    record = _raw_record()
    del record["event_id"]

    with pytest.raises(PipelineError, match="missing required fields: event_id"):
        validate_raw_record(record, 1)


def test_missing_provenance_raises(tmp_path: Path) -> None:
    missing_hash = _raw_record()
    del missing_hash["source_sha256"]
    _write_raw_jsonl(tmp_path / "missing-hash.jsonl", [missing_hash])

    with pytest.raises(
        PipelineError,
        match="missing required fields: source_sha256",
    ):
        normalize_jsonl(
            tmp_path / "missing-hash.jsonl",
            tmp_path / "out-missing-hash.jsonl",
        )

    missing_file = _raw_record(source_file="")
    _write_raw_jsonl(tmp_path / "missing-file.jsonl", [missing_file])

    with pytest.raises(PipelineError, match="no usable source_file provenance"):
        normalize_jsonl(
            tmp_path / "missing-file.jsonl",
            tmp_path / "out-missing-file.jsonl",
        )


def test_invalid_timestamp_fails_normalization(tmp_path: Path) -> None:
    _write_raw_jsonl(
        tmp_path / "raw.jsonl",
        [_raw_record(timestamp="not-a-timestamp")],
    )

    with pytest.raises(
        PipelineError,
        match="Normalization failed at line 1: Invalid timestamp",
    ):
        normalize_jsonl(tmp_path / "raw.jsonl", tmp_path / "out.jsonl")

    assert not (tmp_path / "out.jsonl").exists()


def test_invalid_xml_missing_system_raises() -> None:
    xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "</Event>"
    )

    with pytest.raises(Exception, match="no System element"):
        normalize_event(xml, "synthetic.evtx", SYNTHETIC_SHA)


def test_corrupted_evtx_header_raises(tmp_path: Path) -> None:
    source = _write_fake_evtx(
        tmp_path / "corrupted.evtx",
        b"NOT-EVTX" + b"\x00" * (4096 - 8),
    )

    with pytest.raises(ValueError, match="missing ElfFile header"):
        process_evtx(
            source,
            tmp_path / "raw.jsonl",
            tmp_path / "normalized.jsonl",
        )


def test_truncated_evtx_raises(tmp_path: Path) -> None:
    source = _write_fake_evtx(tmp_path / "truncated.evtx", b"ElfFile\x00")

    with pytest.raises(ValueError, match="EVTX file is truncated"):
        process_evtx(
            source,
            tmp_path / "raw.jsonl",
            tmp_path / "normalized.jsonl",
        )


def test_invalid_output_destination_raises(
    monkeypatch, tmp_path: Path
) -> None:
    _install_fake_evtx(
        monkeypatch,
        [FakeRecord((Path(__file__).parent / "fixtures" / "phase1" / "synthetic-powershell.xml").read_text(encoding="utf-8"))],
    )
    source = _write_fake_evtx(tmp_path / "synthetic.evtx")
    raw_directory = tmp_path / "raw-is-a-directory"
    raw_directory.mkdir()

    with pytest.raises(ValueError, match="Output path is a directory"):
        process_evtx(
            source,
            raw_directory,
            tmp_path / "normalized.jsonl",
        )

    normalized_directory = tmp_path / "normalized-is-a-directory"
    normalized_directory.mkdir()

    with pytest.raises(ValueError, match="Output path is a directory"):
        process_evtx(
            source,
            tmp_path / "raw.jsonl",
            normalized_directory,
        )


def test_permission_error_is_not_suppressed(
    monkeypatch, tmp_path: Path
) -> None:
    raw = _write_raw_jsonl(tmp_path / "raw.jsonl", [_raw_record()])
    output = tmp_path / "normalized.jsonl"
    original_open = Path.open

    def denied_open(self, *args, **kwargs):
        if self.resolve() == raw.resolve():
            raise PermissionError("simulated permission denied")
        return original_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", denied_open)

    with pytest.raises(PermissionError, match="simulated permission denied"):
        normalize_jsonl(raw, output)

    assert not output.exists()


def test_unreadable_jsonl_path_raises(tmp_path: Path) -> None:
    unreadable = tmp_path / "not-a-file.jsonl"
    unreadable.mkdir()

    with pytest.raises(FileNotFoundError, match="Raw JSONL input not found"):
        normalize_jsonl(unreadable, tmp_path / "out.jsonl")
