"""Phase 1 end-to-end pipeline: EVTX -> raw JSONL -> normalized JSONL."""

from __future__ import annotations

import argparse
import json
import os
import tempfile
from pathlib import Path
from typing import Any

from src.ingestion.evtx_reader import ingest_evtx, sha256_file

from .normalizer import (
    normalize_raw_event,
    serialize_event,
    validate_event,
)

EVTX_MAGIC = b"ElfFile\x00"
EVTX_HEADER_SIZE = 4096

RAW_REQUIRED_FIELDS = (
    "event_id",
    "record_id",
    "timestamp",
    "provider",
    "channel",
    "computer",
    "user_sid",
    "event_data",
    "source_file",
    "source_sha256",
)


class PipelineError(RuntimeError):
    """Raised when a pipeline stage fails without silently dropping records."""


def _resolve(path: Path) -> Path:
    return path.expanduser().resolve()


def _check_output_path(output_path: Path) -> None:
    if output_path.exists() and output_path.is_dir():
        raise ValueError(f"Output path is a directory: {output_path}")
    parent = output_path.parent
    if parent.exists() and not parent.is_dir():
        raise ValueError(f"Output parent is not a directory: {parent}")


def _verify_evtx_file(path: Path) -> None:
    if not path.is_file():
        raise FileNotFoundError(f"EVTX input not found: {path}")
    if path.suffix.lower() != ".evtx":
        raise ValueError(f"Input must be an .evtx file: {path}")

    size = path.stat().st_size
    if size < EVTX_HEADER_SIZE:
        raise ValueError(
            f"EVTX file is truncated: {path} has {size} bytes; "
            f"the header requires at least {EVTX_HEADER_SIZE}"
        )

    with path.open("rb") as stream:
        magic = stream.read(len(EVTX_MAGIC))
    if magic != EVTX_MAGIC:
        raise ValueError(
            f"Not a valid EVTX file (missing ElfFile header): {path}"
        )


def validate_raw_record(raw: Any, line_number: int | None = None) -> None:
    """Validate the legacy ingestion record before normalization."""

    location = f" at line {line_number}" if line_number is not None else ""
    if not isinstance(raw, dict):
        raise PipelineError(f"Raw record{location} must be a JSON object")

    missing = [name for name in RAW_REQUIRED_FIELDS if name not in raw]
    if missing:
        raise PipelineError(
            f"Raw record{location} is missing required fields: "
            + ", ".join(missing)
        )

    if not isinstance(raw.get("source_file"), str) or not raw["source_file"]:
        raise PipelineError(
            f"Raw record{location} has no usable source_file provenance"
        )
    if (
        not isinstance(raw.get("source_sha256"), str)
        or not raw["source_sha256"]
    ):
        raise PipelineError(
            f"Raw record{location} has no usable source_sha256 provenance"
        )
    if not isinstance(raw.get("event_data"), dict):
        raise PipelineError(
            f"Raw record{location} event_data must be a JSON object"
        )


def verify_raw_jsonl(path: Path) -> int:
    """Validate every raw JSONL line without modifying it."""

    path = _resolve(path)
    if not path.is_file():
        raise FileNotFoundError(f"Raw JSONL input not found: {path}")

    count = 0
    with path.open("r", encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            if not line.strip():
                raise PipelineError(f"Blank JSONL line at line {line_number}")
            try:
                raw = json.loads(line)
            except json.JSONDecodeError as exc:
                raise PipelineError(
                    f"Malformed JSON at line {line_number}: {exc}"
                ) from exc
            validate_raw_record(raw, line_number)
            count += 1
    return count


def verify_normalized_jsonl(path: Path) -> int:
    """Validate every normalized JSONL line against the formal schema."""

    path = _resolve(path)
    if not path.is_file():
        raise FileNotFoundError(f"Normalized JSONL not found: {path}")

    count = 0
    with path.open("r", encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            if not line.strip():
                raise PipelineError(f"Blank JSONL line at line {line_number}")
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise PipelineError(
                    f"Malformed JSON at line {line_number}: {exc}"
                ) from exc
            try:
                validate_event(event)
            except Exception as exc:
                raise PipelineError(
                    f"Schema validation failed at line {line_number}: {exc}"
                ) from exc
            count += 1
    return count


def normalize_jsonl(
    input_path: Path,
    output_path: Path,
    expected_count: int | None = None,
) -> dict[str, Any]:
    """Normalize a raw JSONL file and atomically publish verified output."""

    input_path = _resolve(input_path)
    output_path = _resolve(output_path)

    if not input_path.is_file():
        raise FileNotFoundError(f"Raw JSONL input not found: {input_path}")
    if input_path == output_path:
        raise ValueError("Output must not overwrite the raw input")
    if expected_count is not None and expected_count < 0:
        raise ValueError("Expected count cannot be negative")
    _check_output_path(output_path)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    temp_path: Path | None = None
    record_count = 0

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=output_path.parent,
            prefix=output_path.name + ".",
            suffix=".tmp",
            delete=False,
        ) as output:
            temp_path = Path(output.name)

            with input_path.open("r", encoding="utf-8") as stream:
                for line_number, line in enumerate(stream, start=1):
                    if not line.strip():
                        raise PipelineError(
                            f"Blank JSONL line at line {line_number}"
                        )
                    try:
                        raw = json.loads(line)
                    except json.JSONDecodeError as exc:
                        raise PipelineError(
                            f"Malformed JSON at line {line_number}: {exc}"
                        ) from exc

                    validate_raw_record(raw, line_number)
                    try:
                        event = normalize_raw_event(raw)
                    except Exception as exc:
                        raise PipelineError(
                            f"Normalization failed at line {line_number}: {exc}"
                        ) from exc
                    try:
                        validate_event(event)
                    except Exception as exc:
                        raise PipelineError(
                            f"Schema validation failed at line {line_number}: "
                            f"{exc}"
                        ) from exc

                    output.write(serialize_event(event) + "\n")
                    record_count += 1

            output.flush()
            os.fsync(output.fileno())

        verified_count = verify_normalized_jsonl(temp_path)
        if verified_count != record_count:
            raise PipelineError(
                "Normalized count mismatch: "
                f"written={record_count}, verified={verified_count}"
            )
        if expected_count is not None and record_count != expected_count:
            raise PipelineError(
                f"Normalized record count mismatch: expected {expected_count}, "
                f"got {record_count}. Final output was not replaced."
            )

        os.replace(temp_path, output_path)
        temp_path = None
    finally:
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                print(
                    f"Warning: temporary file needs manual cleanup: {temp_path}",
                    flush=True,
                )

    return {
        "raw_records": record_count,
        "normalized_records": verified_count,
        "output_sha256": sha256_file(output_path),
    }


def process_evtx(
    input_path: Path,
    raw_output_path: Path,
    normalized_output_path: Path,
    expected_count: int | None = None,
) -> dict[str, Any]:
    """Run the complete Phase 1 pipeline with integrity checks."""

    input_path = _resolve(input_path)
    raw_output_path = _resolve(raw_output_path)
    normalized_output_path = _resolve(normalized_output_path)

    _verify_evtx_file(input_path)
    if raw_output_path == input_path or normalized_output_path == input_path:
        raise ValueError("Output must not overwrite source evidence")
    if raw_output_path == normalized_output_path:
        raise ValueError("Raw and normalized outputs must be different files")
    _check_output_path(raw_output_path)
    _check_output_path(normalized_output_path)

    source_hash_before = sha256_file(input_path)
    source_count = ingest_evtx(
        input_path,
        raw_output_path,
        expected_count=expected_count,
    )

    raw_count = verify_raw_jsonl(raw_output_path)
    if raw_count != source_count:
        raise PipelineError(
            f"Raw JSONL count mismatch: ingested={source_count}, "
            f"validated={raw_count}"
        )

    normalization = normalize_jsonl(
        raw_output_path,
        normalized_output_path,
        expected_count=source_count,
    )

    source_hash_after = sha256_file(input_path)
    if source_hash_after != source_hash_before:
        raise PipelineError(
            "Source evidence hash changed during processing; "
            "the normalized output should be treated as suspect."
        )

    return {
        "source_file": input_path.name,
        "source_sha256_before": source_hash_before,
        "source_sha256_after": source_hash_after,
        "source_records": source_count,
        "raw_records": raw_count,
        "raw_sha256": sha256_file(raw_output_path),
        "normalized_records": normalization["normalized_records"],
        "normalized_sha256": normalization["output_sha256"],
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Run EVTX ingestion, raw JSONL validation, normalization, and "
            "normalized schema validation."
        )
    )
    parser.add_argument("input", type=Path, help="Input .evtx file")
    parser.add_argument("raw_output", type=Path, help="Raw JSONL output")
    parser.add_argument(
        "normalized_output",
        type=Path,
        help="Normalized JSONL output",
    )
    parser.add_argument(
        "--expected-count",
        type=int,
        default=None,
        help="Require this exact number of source records",
    )
    args = parser.parse_args()

    summary = process_evtx(
        args.input,
        args.raw_output,
        args.normalized_output,
        expected_count=args.expected_count,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    print("PHASE 1 PIPELINE: SUCCESS")


if __name__ == "__main__":
    main()
