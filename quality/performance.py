"""Full synthetic gate. Store traces in a temporary directory and publish only metrics."""
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path


def run():
    with tempfile.TemporaryDirectory() as directory:
        path = str(Path(directory)/'events.jsonl')
        py = subprocess.check_output([sys.executable, '-m', 'benchmarks.phase33', path, '5000'],
                                     text=True, timeout=300)
        js = subprocess.check_output(['node', '--import', 'tsx', 'benchmarks/phase33.mjs', path],
                                     text=True, timeout=300)

    def value(pattern, text):
        match = re.search(pattern, text)
        if not match:
            raise ValueError(f'Missing benchmark field {pattern}')
        return match[1]

    digest = value(r'Link digest ([a-f0-9]{64})', py)
    if digest != value(r'Link digest ([a-f0-9]{64})', js):
        raise ValueError('Reconstruction outputs differ')
    if int(value(r'clusters: (\d+)', js)) != 25000:
        raise ValueError('Unexpected TypeScript cluster count')
    result = dict(events=105000, findings=15000, links=20000, digest=digest,
                  python_seconds=float(value(r'Python seconds ([\d.]+)', py)),
                  node_seconds=float(value(r'totalSeconds: ([\d.]+)', js)))
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    run()
