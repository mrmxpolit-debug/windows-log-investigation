"""Verify the two original Phase 1 sources locally; never upload or modify evidence."""
import argparse
import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from src.ingestion.evtx_reader import sha256_file
from src.normalization.pipeline import process_evtx
from src.detections.offline_adapter import run_offline_detection
from src.detections.engine import load_rules_from_directory

REFERENCES = {
    "Security.evtx": ("caa066f5a20177b29dbca57e87bc58eaf492b1b220c3a154970a42dc6f8f4e7d", 27765),
    "PowerShell-Operational.evtx": ("f6233ee6e6a1cc2b28a70196ff5e502f64e0dfa61ddfa7674e3fb5404e153ea6", 1044),
}


def verify(evidence_dir: Path):
    sources = []
    rules = sorted(rule.id for rule in load_rules_from_directory("configs/rules"))
    for name, (expected, count) in REFERENCES.items():
        source = evidence_dir / name
        if not source.is_file():
            raise FileNotFoundError(f"Missing original evidence: {name}")
        if sha256_file(source) != expected:
            raise ValueError(f"Original SHA-256 mismatch: {name}")
        with TemporaryDirectory(prefix="wli-evidence-") as folder:
            directory = Path(folder)
            raw, normalized = directory / "raw.jsonl", directory / "normalized.jsonl"
            first = process_evtx(source, raw, normalized, count)
            findings = directory / "findings.jsonl"
            summary = run_offline_detection(str(normalized), output_jsonl=str(findings))
            if summary["total_errors"] or summary["events_valid"] != count:
                raise ValueError(f"Detection or provenance failure: {name}")
            hits = sorted([f["event_references"][0]["record_id"], f["rule_id"]]
                          for f in map(json.loads, findings.read_text(encoding="utf-8").splitlines()))
            payload = json.dumps([json.loads(line) for line in normalized.read_text(encoding="utf-8").splitlines()])
            js = json.loads(subprocess.check_output(["node", "--import", "tsx", "quality/predict.mjs"],
                                                    input=payload, text=True, encoding="utf-8", timeout=300))
            if js != {"rules":rules, "hits":hits}:
                raise ValueError(f"Cross-engine detection mismatch: {name}")
            repeat = process_evtx(source, directory / "raw-repeat.jsonl", directory / "normalized-repeat.jsonl", count)
            if first != repeat or sha256_file(source) != expected:
                raise ValueError(f"Evidence determinism or integrity check failed: {name}")
            sources.append({"file":name,"sha256":expected,"records":count,"normalized_sha256":first["normalized_sha256"],
                            "findings":len(hits),"engines_agree":True,"repeat_identical":True})
    return {"verified":True,"sources":sources}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-dir", type=Path, default=Path("evidence"))
    arguments = parser.parse_args()
    print(json.dumps(verify(arguments.evidence_dir), indent=2))
