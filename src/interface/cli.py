"""Read-only normalized-log exploration and deterministic forensic reporting."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
from typing import Iterable

from jsonschema import Draft202012Validator, FormatChecker
from src.normalization.normalizer import load_schema
from src.normalization.pipeline import process_evtx

MAX_RECORDS = 200_000
MAX_LINE = 4 * 1024 * 1024


def utc(value: str | None):
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("Use an explicit ISO 8601 timestamp")
    parsed=datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("Use an explicit timezone")
    return parsed.astimezone(timezone.utc)


def read_records(path: Path):
    validator = Draft202012Validator(load_schema(), format_checker=FormatChecker())
    digest = hashlib.sha256()
    records = []
    with path.open("rb") as source:
        while True:
            line = source.readline(MAX_LINE + 1)
            if not line:
                break
            if len(line) > MAX_LINE:
                raise ValueError("Normalized line exceeds limit")
            digest.update(line)
            if not line.strip():
                continue
            if len(records) >= MAX_RECORDS:
                raise ValueError("Record limit exceeded")
            row = json.loads(line.decode("utf-8", errors="strict"))
            if not validator.is_valid(row) or not row["source_file"].strip():
                raise ValueError(f"Invalid normalized record at position {len(records)+1}")
            records.append(row)
    return records, digest.hexdigest()


def filter_records(rows: Iterable[dict], channel=None, event_id=None, host=None, start=None, end=None):
    lower, upper = utc(start), utc(end)
    if lower and upper and lower > upper:
        raise ValueError("Invalid timestamp range")
    for row in rows:
        if channel is not None and row["channel"] != channel:
            continue
        if event_id is not None and row["event_id"] != event_id:
            continue
        if host is not None and row["computer"] != host:
            continue
        when = utc(row["timestamp_utc"])
        if lower and (when is None or when < lower) or upper and (when is None or when > upper):
            continue
        yield row


def timeline(rows: Iterable[dict]):
    def key(row):
        when = utc(row["timestamp_utc"])
        return (when is None, when, row["source_sha256"], row["source_file"],
                row["record_id"] or "", row["event_id"] or "")
    return sorted(rows, key=key)


def report(rows: list[dict], digest: str):
    def counts(field):
        return sorted(Counter(row[field] for row in rows).items(),
                      key=lambda item: (-item[1], item[0] or ""))
    times = [utc(row["timestamp_utc"]) for row in rows if row["timestamp_utc"]]
    return {
        "schema": "wli-local-report-v1",
        "normalized_input_sha256": digest,
        "records": len(rows),
        "channels": counts("channel"),
        "event_ids": counts("event_id"),
        "top_sids": counts("user_sid")[:25],
        "top_processes": counts("process_name")[:25],
        "hours_utc": sorted(Counter(f"{time.hour:02}" for time in times).items()),
        "first_utc": min(times).isoformat() if times else None,
        "last_utc": max(times).isoformat() if times else None,
        "unknown_timestamps": len(rows) - len(times),
        "limitations": ["Input hash authenticates the read normalized JSONL bytes, not the original EVTX.",
                        "A source hash inside a row is reported provenance, not an independently verified source."],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    pipeline = sub.add_parser("pipeline", help="Ingest and normalize a local EVTX file")
    pipeline.add_argument("evidence", type=Path)
    pipeline.add_argument("--raw", type=Path, required=True)
    pipeline.add_argument("--normalized", type=Path, required=True)
    for name in ("filter", "timeline", "report"):
        cmd = sub.add_parser(name, help=f"{name} validated normalized JSONL")
        cmd.add_argument("input", type=Path)
        cmd.add_argument("--channel")
        cmd.add_argument("--event-id")
        cmd.add_argument("--host")
        cmd.add_argument("--from", dest="start")
        cmd.add_argument("--to", dest="end")
    args = parser.parse_args(argv)
    try:
        if args.command == "pipeline":
            if args.raw.exists() or args.normalized.exists():
                raise ValueError("Choose new output files; existing files will not be overwritten")
            result = process_evtx(args.evidence, args.raw, args.normalized)
            print(json.dumps(result, sort_keys=True, indent=2))
            return 0
        rows, digest = read_records(args.input)
        selected = list(filter_records(rows, args.channel, args.event_id, args.host, args.start, args.end))
        if args.command == "report":
            print(json.dumps(report(selected, digest), sort_keys=True, indent=2))
        else:
            if args.command == "timeline":
                selected = timeline(selected)
            for row in selected:
                print(json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
        return 0
    except (OSError, ValueError, TypeError, RuntimeError) as exc:
        print(f"Investigation failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
