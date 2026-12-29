"""Offline, synthetic contract and review-label evaluation. Run from repository root."""
import json
import subprocess
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from src.detections.engine import load_rules_from_directory
from src.detections.offline_adapter import run_offline_detection


def metrics(pairs):
    counts = Counter(('t' if truth == pred else 'f') + ('p' if pred else 'n')
                     for truth, pred in pairs)
    tp, fp, tn, fn = (counts[k] for k in ('tp', 'fp', 'tn', 'fn'))

    def ratio(a, b):
        return round(a / b, 6) if b else None

    return dict(tp=tp, fp=fp, tn=tn, fn=fn, precision=ratio(tp, tp+fp),
                recall=ratio(tp, tp+fn), f1=ratio(2*tp, 2*tp+fp+fn),
                accuracy=ratio(tp+tn, tp+fp+tn+fn), false_positive_rate=ratio(fp, fp+tn))


def dataset():
    base = json.loads(Path('tests/expected/phase1/synthetic-authentication.json').read_text())
    cases = json.loads(Path('quality/cases.json').read_text())
    records = []
    for i, (_, _, ids, _, *extra) in enumerate(cases):
        for j, event_id in enumerate(ids.split()):
            ts = (datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(minutes=j)).isoformat()
            data = dict(TargetUserName='alice', **(extra[0] if extra else {}))
            records.append(dict(base, record_id=f'{i}-{j}', event_id=event_id, timestamp=ts,
                                timestamp_utc=ts, host=f'host-{i}', computer=f'host-{i}',
                                event_data=data, process_path=data.get('NewProcessName'), **(extra[1] if len(extra)>1 else {})))
    return cases, records


def evaluate():
    cases, records = dataset()
    rules = sorted(r.id for r in load_rules_from_directory('configs/rules'))
    with TemporaryDirectory() as folder:
        path = Path(folder)/'batch.jsonl'
        output = Path(folder)/'findings.jsonl'
        path.write_text(''.join(json.dumps(e)+'\n' for e in records))
        summary = run_offline_detection(str(path), output_jsonl=str(output))
        if summary['total_errors'] or summary['events_valid'] != len(records):
            raise ValueError('Invalid synthetic batch or detection errors')
        findings = map(json.loads, output.read_text().splitlines())
        hits = sorted([f['event_references'][0]['record_id'], f['rule_id']] for f in findings)
    js = json.loads(subprocess.check_output(['node', '--import', 'tsx', 'quality/predict.mjs'],
                                            input=json.dumps(records), text=True))
    if js != dict(rules=rules, hits=hits):
        raise ValueError('Python and TypeScript rule or record matches disagree')
    by_case = defaultdict(list)
    for record, rule in hits:
        by_case[int(record.split('-')[0])].append(rule)
    expected = [['win-sec-'+suffix for suffix in case[3]] for case in cases]
    errors = [case[0] for i, case in enumerate(cases) if sorted(by_case[i]) != sorted(expected[i])]
    if errors or sorted(set(r for row in expected for r in row)) != rules:
        raise ValueError(f'Rule contract mismatch or missing coverage: {errors}')
    return dict(cases=len(cases), records=len(records), engines_agree=True,
                review=metrics((c[1], bool(by_case[i])) for i, c in enumerate(cases)),
                false_positives=[c[0] for i,c in enumerate(cases) if not c[1] and by_case[i]],
                misses=[c[0] for i,c in enumerate(cases) if c[1] and not by_case[i]],
                rule_contract={r: metrics((r in row, r in by_case[i]) for i,row in enumerate(expected))
                               for r in rules})


if __name__ == '__main__':
    print(json.dumps(evaluate(), indent=2))
