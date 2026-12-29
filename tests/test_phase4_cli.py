import json
from pathlib import Path
from src.interface.cli import main, read_records, filter_records, timeline, report

SAMPLE=Path("tests/fixtures/phase33.jsonl")

def test_cli_filters_and_reports_are_deterministic(capsys):
    assert main(["filter",str(SAMPLE),"--event-id","4625"])==0
    rows=[json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert len(rows)==3 and all(r["event_id"]=="4625" for r in rows)
    assert main(["report",str(SAMPLE)])==0
    first=capsys.readouterr().out
    assert main(["report",str(SAMPLE)])==0
    assert capsys.readouterr().out==first
    payload=json.loads(first)
    assert payload["records"]==7
    assert sum(n for _,n in payload["channels"])==7

def test_timeline_and_wrong_range(capsys):
    rows,digest=read_records(SAMPLE)
    assert timeline(reversed(rows))==timeline(rows)
    assert len(list(filter_records(rows, start="2026-01-01T00:00:00Z",end="2026-01-01T00:00:00Z")))==1
    assert main(["timeline",str(SAMPLE),"--from","bad"])==2
    assert "Investigation failed" in capsys.readouterr().err

def test_rejects_invalid_input_and_preserves_existing_outputs(tmp_path,capsys):
    source=tmp_path/"bad.jsonl";source.write_text("null\n")
    assert main(["report",str(source)])==2
    assert capsys.readouterr().out==""
    raw=tmp_path/"raw.jsonl";raw.write_text("preserve")
    assert main(["pipeline",str(source),"--raw",str(raw),"--normalized",str(tmp_path/"normalized.jsonl")])==2
    assert raw.read_text()=="preserve"
