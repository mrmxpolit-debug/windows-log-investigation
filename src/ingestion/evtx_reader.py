
"""Safely normalize Windows EVTX records into validated JSONL."""

import argparse
import hashlib
import json
import os
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from Evtx.Evtx import Evtx

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def sha256_file(path: Path) -> str:
    """Return the SHA-256 digest without modifying the source."""
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def normalize_event(xml_text: str, source_file: str, source_sha256: str) -> dict:
    """Convert one Windows event XML record to a stable dictionary."""
    root = ET.fromstring(xml_text)
    system = root.find("e:System", NS)

    if system is None:
        raise ValueError("Event XML has no System element")

    def system_text(path: str):
        element = system.find(path, NS)
        return element.text if element is not None else None

    provider = system.find("e:Provider", NS)
    created = system.find("e:TimeCreated", NS)
    security = system.find("e:Security", NS)

    event_data = {}
    data_root = root.find("e:EventData", NS)
    if data_root is not None:
        for item in data_root.findall("e:Data", NS):
            name = item.get("Name") or f"Data{len(event_data)}"
            value = item.text or ""
            if name in event_data:
                previous = event_data[name]
                if not isinstance(previous, list):
                    event_data[name] = [previous]
                event_data[name].append(value)
            else:
                event_data[name] = value

    user_data = root.find("e:UserData", NS)

    return {
        "event_id": system_text("e:EventID"),
        "record_id": system_text("e:EventRecordID"),
        "provider": provider.get("Name") if provider is not None else None,
        "channel": system_text("e:Channel"),
        "computer": system_text("e:Computer"),
        "timestamp": created.get("SystemTime") if created is not None else None,
        "user_sid": security.get("UserID") if security is not None else None,
        "event_data": event_data,
        "user_data_xml": (
            ET.tostring(user_data, encoding="unicode")
            if user_data is not None
            else None
        ),
        "source_file": source_file,
        "source_sha256": source_sha256,
    }


def validate_jsonl(path: Path) -> int:
    """Read back every JSONL record; fail on any invalid or blank line."""
    count = 0
    with path.open("r", encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            if not line.strip():
                raise ValueError(f"Blank JSONL line at line {line_number}")
            try:
                value = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Invalid JSON at line {line_number}: {exc}"
                ) from exc
            if not isinstance(value, dict):
                raise ValueError(f"Expected JSON object at line {line_number}")
            count += 1
    return count


def ingest_evtx(
    input_path: Path,
    output_path: Path,
    expected_count: int | None = None,
) -> int:
    """Export to a temporary file and publish only after validation."""
    input_path = input_path.resolve()
    output_path = output_path.resolve()

    if not input_path.is_file():
        raise FileNotFoundError(f"EVTX input not found: {input_path}")
    if input_path.suffix.lower() != ".evtx":
        raise ValueError("Input must be an .evtx file")
    if input_path == output_path:
        raise ValueError("Output must not overwrite source evidence")
    if expected_count is not None and expected_count < 0:
        raise ValueError("Expected count cannot be negative")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    source_hash_before = sha256_file(input_path)
    temp_path = None

    try:
        # Create the temporary output in the destination directory so that
        # os.replace can publish it atomically on the same filesystem.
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
            source_count = 0

            with Evtx(str(input_path)) as log:
                for record in log.records():
                    source_count += 1
                    try:
                        event = normalize_event(
                            record.xml(), input_path.name, source_hash_before
                        )
                        output.write(
                            json.dumps(event, ensure_ascii=False) + "\n"
                        )
                    except Exception as exc:
                        raise RuntimeError(
                            "Ingestion failed at source record "
                            f"{source_count} (record number "
                            f"{record.record_num()}): {exc}"
                        ) from exc

                    if source_count % 1000 == 0:
                        print(
                            f"Processed {source_count} source records...",
                            flush=True,
                        )

            output.flush()
            os.fsync(output.fileno())

        exported_count = validate_jsonl(temp_path)

        if exported_count != source_count:
            raise RuntimeError(
                f"Count mismatch: source iteration={source_count}, "
                f"JSONL records={exported_count}"
            )

        if expected_count is not None and source_count != expected_count:
            raise RuntimeError(
                f"Source count mismatch: expected {expected_count}, "
                f"processed {source_count}. Final output was not replaced."
            )

        source_hash_after = sha256_file(input_path)
        if source_hash_after != source_hash_before:
            raise RuntimeError(
                "Source evidence hash changed during ingestion; "
                "final output was not replaced."
            )

        # Existing final output is replaced only after all checks pass.
        os.replace(temp_path, output_path)
        temp_path = None

        print(f"Source records processed: {source_count}")
        print(f"JSONL records validated:  {exported_count}")
        print(f"Source SHA-256: {source_hash_after}")
        print(f"Published output: {output_path}")
        return exported_count

    finally:
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                print(
                    f"Warning: temporary file needs manual cleanup: {temp_path}",
                    flush=True,
                )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Safely normalize EVTX records to validated JSONL."
    )
    parser.add_argument("input", type=Path, help="Input .evtx file")
    parser.add_argument("output", type=Path, help="Output .jsonl file")
    parser.add_argument(
        "--expected-count",
        type=int,
        default=None,
        help="Require this exact number of source records before publishing",
    )
    args = parser.parse_args()

    count = ingest_evtx(
        args.input,
        args.output,
        expected_count=args.expected_count,
    )
    print(f"SUCCESS: {count} records exported and validated.")


if __name__ == "__main__":
    main()
