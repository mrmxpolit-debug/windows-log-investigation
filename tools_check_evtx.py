
import json
from pathlib import Path

from Evtx.Evtx import Evtx

source = Path("evidence/Security.evtx")
output = Path("reports/phase1/Security.jsonl")

with Evtx(str(source)) as log:
    source_count = sum(1 for _ in log.records())

with output.open("r", encoding="utf-8") as stream:
    output_count = sum(1 for line in stream if line.strip())

print(f"Source EVTX records: {source_count}")
print(f"JSONL records:       {output_count}")
print(f"Difference:          {source_count - output_count}")
print("Status:              " + (
    "COUNT MATCH (additional validation required)"
    if source_count == output_count
    else "COUNT MISMATCH"
))
