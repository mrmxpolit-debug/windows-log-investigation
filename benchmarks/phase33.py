"""Generate normalized synthetic batches and measure Python offline analysis."""
import json
import sys
import hashlib
from pathlib import Path
from datetime import datetime, timedelta, timezone
from time import perf_counter

from src.detections.offline_adapter import run_offline_detection


def batch(groups):
    base = json.loads(Path("tests/expected/phase1/synthetic-process-creation.json").read_text())
    for group in range(groups):
        host = f"host-{group}"
        for offset, kind in enumerate(["4625"]*3 + ["4624", "4688", "4688", "4698"] + ["1000"]*14):
            ts = (datetime(2026, 1, 1, tzinfo=timezone.utc) +
                  timedelta(seconds=group*400+offset)).isoformat()
            data = dict(TargetUserName="alice", TargetLogonId="0x77", SubjectLogonId="119")
            if kind == "4688":
                data["NewProcessName"] = r"C:\Windows\wmic.exe" if offset == 5 else r"C:\app.exe"
            src = "b" if offset == 5 else "a"
            yield dict(base, event_id=kind, record_id=str(group*21+offset), computer=host,
                       host=host, timestamp=ts, timestamp_utc=ts, event_data=data,
                       process_id=str(offset) if kind == "4688" else None,
                       process_path=data.get("NewProcessName"), parent_process_id="0x4" if offset == 5 else None,
                       source_file=src+".evtx", source_sha256=src*64)


if __name__ == "__main__":
    path = Path(sys.argv[1])
    groups = int(sys.argv[2])
    with path.open("x") as stream:
        for event in batch(groups):
            print(json.dumps(event), file=stream)
    print("Generated", groups*21, flush=True)
    start = perf_counter()
    summary = run_offline_detection(str(path))
    print("Python seconds", perf_counter()-start, summary["total_findings"], flush=True)
    assert summary["events_valid"] == groups*21 and summary["total_findings"] == groups*3
    assert not summary["total_errors"]
    assert len(summary["reconstruction"]) == groups*4
    if sys.platform == "linux":
        import resource
        print("peak KiB", resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    digest = hashlib.sha256()
    for link in summary["reconstruction"]:
        digest.update(json.dumps(link, sort_keys=True, separators=(",", ":")).encode())
    print("Link digest", digest.hexdigest())
    from collections import Counter
    assert Counter(x["kind"] for x in summary["reconstruction"]) == dict(process_lineage=groups, attack_sequence=groups, cross_source=groups*2)
