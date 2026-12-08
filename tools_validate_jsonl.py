
import json
from collections import Counter
from pathlib import Path

files = [
    Path("reports/phase1/Security.jsonl"),
    Path("reports/phase1/PowerShell-Operational.jsonl"),
]

for path in files:
    valid = 0
    invalid = 0
    event_ids = Counter()

    with path.open("r", encoding="utf-8") as stream:
        for line in stream:
            try:
                event = json.loads(line)
                valid += 1
                event_ids[str(event.get("event_id"))] += 1
            except (json.JSONDecodeError, TypeError):
                invalid += 1

    print(f"\nFile: {path}")
    print(f"Valid JSON records: {valid}")
    print(f"Invalid lines: {invalid}")
    print(f"Most common event IDs: {event_ids.most_common(10)}")
