"""Validate stored Phase 1 outputs against the formal contract.

This utility is read-only: it does not re-ingest or modify evidence.
"""

from __future__ import annotations

import argparse
import filecmp
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from Evtx.Evtx import Evtx

from src.ingestion.evtx_reader import sha256_file
from src.normalization.normalizer import validate_event
from src.normalization.normalizer import _process_name_from_path
from src.normalization.pipeline import verify_normalized_jsonl, verify_raw_jsonl

PHASE_DIR = Path("reports") / "phase1-final"

SOURCES = (
    {
        "name": "Security",
        "evidence": Path("evidence") / "Security.evtx",
        "raw": PHASE_DIR / "raw" / "Security.jsonl",
        "normalized": PHASE_DIR / "normalized" / "Security.jsonl",
        "repeat_raw": PHASE_DIR / "determinism" / "Security.raw.jsonl",
        "repeat_normalized": (
            PHASE_DIR / "determinism" / "Security.normalized.jsonl"
        ),
        "reference_count": 27765,
    },
    {
        "name": "PowerShell-Operational",
        "evidence": Path("evidence") / "PowerShell-Operational.evtx",
        "raw": PHASE_DIR / "raw" / "PowerShell-Operational.jsonl",
        "normalized": (
            PHASE_DIR / "normalized" / "PowerShell-Operational.jsonl"
        ),
        "repeat_raw": (
            PHASE_DIR / "determinism" / "PowerShell-Operational.raw.jsonl"
        ),
        "repeat_normalized": (
            PHASE_DIR
            / "determinism"
            / "PowerShell-Operational.normalized.jsonl"
        ),
        "reference_count": 1044,
    },
)

_TZ_RE = re.compile(r"(?:Z|z|[+-]\d{2}:?\d{2}|[+-]\d{2})$")


def _count_evtx_records(path: Path) -> int:
    with Evtx(str(path)) as log:
        return sum(1 for _ in log.records())


def _is_aware_timestamp(value: str) -> bool:
    return _TZ_RE.search(value) is not None


def _validate_normalized_records(
    path: Path,
    source_file: str,
    source_sha256: str,
) -> dict[str, Any]:
    event_ids: Counter[str] = Counter()
    null_utc = 0
    missing_provenance = 0
    timestamp_policy_violations = 0
    process_violations = 0
    malformed = 0
    total = 0

    with path.open("r", encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                malformed += 1
                continue

            validate_event(event)
            total += 1
            event_ids[str(event.get("event_id"))] += 1

            if (
                event.get("source_file") != source_file
                or event.get("source_sha256") != source_sha256
            ):
                missing_provenance += 1

            timestamp = event.get("timestamp")
            timestamp_utc = event.get("timestamp_utc")
            if timestamp is None:
                if timestamp_utc is not None:
                    timestamp_policy_violations += 1
                else:
                    null_utc += 1
            elif _is_aware_timestamp(timestamp):
                if timestamp_utc is None:
                    timestamp_policy_violations += 1
            else:
                if timestamp_utc is not None:
                    timestamp_policy_violations += 1
                else:
                    null_utc += 1

            process_path = event.get("process_path")
            process_name = event.get("process_name")
            if process_path is not None and process_name is not None:
                expected = _process_name_from_path(process_path)
                if process_name != expected:
                    process_violations += 1

    return {
        "normalized_records": total,
        "malformed_records": malformed,
        "missing_provenance_records": missing_provenance,
        "timestamp_policy_violations": timestamp_policy_violations,
        "process_name_violations": process_violations,
        "records_without_timestamp_utc": null_utc,
        "event_id_counts": dict(event_ids.most_common()),
    }


def validate_source(spec: dict[str, Any]) -> dict[str, Any]:
    evidence = spec["evidence"]
    raw = spec["raw"]
    normalized = spec["normalized"]
    repeat_raw = spec["repeat_raw"]
    repeat_normalized = spec["repeat_normalized"]

    for path in (evidence, raw, normalized, repeat_raw, repeat_normalized):
        if not path.is_file():
            raise FileNotFoundError(f"Required Phase 1 artifact not found: {path}")

    source_sha256 = sha256_file(evidence)
    source_records = _count_evtx_records(evidence)
    raw_records = verify_raw_jsonl(raw)
    normalized_records = verify_normalized_jsonl(normalized)

    details = _validate_normalized_records(
        normalized,
        evidence.name,
        source_sha256,
    )

    raw_deterministic = filecmp.cmp(raw, repeat_raw, shallow=False)
    normalized_deterministic = filecmp.cmp(
        normalized,
        repeat_normalized,
        shallow=False,
    )

    return {
        "name": spec["name"],
        "source_file": evidence.name,
        "source_records": source_records,
        "reference_count": spec["reference_count"],
        "count_matches_reference": (
            source_records == spec["reference_count"]
        ),
        "raw_records": raw_records,
        "normalized_records": normalized_records,
        "count_consistency": (
            source_records == raw_records == normalized_records
        ),
        "source_sha256": source_sha256,
        "raw_sha256": sha256_file(raw),
        "normalized_sha256": sha256_file(normalized),
        "raw_deterministic": raw_deterministic,
        "normalized_deterministic": normalized_deterministic,
        **details,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--json-output",
        type=Path,
        default=None,
        help="Optional path to write the validation summary as JSON",
    )
    args = parser.parse_args()

    results = [validate_source(spec) for spec in SOURCES]
    summary = {
        "sources": results,
        "overall": {
            "all_counts_match": all(
                result["count_consistency"]
                and result["count_matches_reference"]
                for result in results
            ),
            "all_schema_valid": all(
                result["malformed_records"] == 0 for result in results
            ),
            "all_provenance_valid": all(
                result["missing_provenance_records"] == 0
                for result in results
            ),
            "all_timestamp_policy_valid": all(
                result["timestamp_policy_violations"] == 0
                for result in results
            ),
            "all_process_mappings_valid": all(
                result["process_name_violations"] == 0
                for result in results
            ),
            "all_deterministic": all(
                result["raw_deterministic"]
                and result["normalized_deterministic"]
                for result in results
            ),
        },
    }

    rendered = json.dumps(summary, indent=2, sort_keys=True)
    print(rendered)
    if args.json_output is not None:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(rendered + "\n", encoding="utf-8")

    if not all(summary["overall"].values()):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
