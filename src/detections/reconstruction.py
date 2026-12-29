"""Reconstruct evidence links from a validated event batch and its findings."""
from collections import defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re


EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
MILLISECOND = timedelta(milliseconds=1)


def _json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _number(value):
    if isinstance(value, str) and len(value) <= 20 and re.fullmatch(r"0[xX][a-fA-F0-9]+|[0-9]+", value):
        number = int(value, 16 if value.lower().startswith("0x") else 10)
        if number:
            return str(number)
    return ""


def _key(file, digest, record):
    return _json([file, (digest or "").lower(), record])


def reconstruct(events, findings):
    """Use source event times, retaining references to the exact supporting records."""
    index = defaultdict(list)
    for f in findings:
        for ref in f.event_references:
            index[_key(ref.source_file, ref.source_sha256, ref.record_id)].append(f)
    rows = []
    for e in events:
        if e["timestamp_utc"] and (e["record_id"] or "").strip() and e["event_id"]:
            ts = datetime.fromisoformat(e["timestamp_utc"].upper().replace("Z", "+00:00"))
            rows.append(((ts - EPOCH) // MILLISECOND, _key(e["source_file"], e["source_sha256"], e["record_id"]), e))
    processes, identities, boots = {}, {}, defaultdict(int)
    seen, output = set(), []

    def link(kind, basis, members):
        keys = [r[1] for r in members]
        digest = hashlib.sha256(_json([kind, *keys]).encode()).hexdigest()
        output.append(dict(id=kind+"."+digest[:24], kind=kind, host=host,
                           basis=basis, steps=[r[2] for r in members]))

    for time, key, e in sorted(rows, key=lambda item: item[:2]):
        host = (e["computer"] or "").strip().lower()
        if host in {"", "-", "unknown"} or key in seen:
            continue
        seen.add(key)
        kind = e["event_id"]
        if kind == "4608":
            boots[host] += 1
        scope = host, boots[host]
        data = e["event_data"]
        pid = _number(e["process_id"] or data.get("NewProcessId" if kind == "4688" else "ProcessId"))
        if kind == "4689":
            processes.pop((scope, pid), None)
            continue
        matches = index.get(key, [])
        rules = sorted(f.rule_id for f in matches)
        step = {k: e[k] for k in ("source_file", "source_sha256", "record_id", "timestamp_utc", "event_id")}
        step.update(pid=pid, image=e["process_path"], rule_ids=rules, finding_ids=sorted(f.id for f in matches))
        row = time, key, step
        if kind == "4688" and pid:
            parent_id = _number(e["parent_process_id"] or data.get("ParentProcessId") or data.get("ProcessId"))
            parent = processes.get((scope, parent_id))
            if parent and parent_id != pid and 0 < time-parent[0] <= 3600000:
                link("process_lineage", "Parent PID "+parent_id, [parent, row])
            processes[scope, pid] = row
        session = _number(data.get("TargetLogonId") if kind in {"4624","4634"}
                          else data.get("SubjectLogonId", data.get("LogonId")))
        sid = data.get("TargetUserSid") if kind == "4624" else data.get("SubjectUserSid", e["user_sid"])
        if session:
            basis = "Logon ID "+session
        elif isinstance(sid, str) and re.fullmatch(r"S-1-[0-9]+(-[0-9]+)+", sid.upper()) and sid.upper() not in {
                "S-1-0-0", "S-1-5-18", "S-1-5-19", "S-1-5-20"}:
            basis = "SID "+sid.upper()
        else:
            continue
        identity = scope, basis
        if kind in {"4634", "4647"}:
            identities.pop(identity, None)
            continue
        if not matches:
            continue
        state = identities.setdefault(identity, {})
        prev = state.get("last")
        if prev and 0 < time-prev[0] <= 300000 and prev[2]["source_sha256"].lower() != e["source_sha256"].lower():
            link("cross_source", basis, [prev, row])
        state["last"] = row
        login, execution = state.get("login"), state.get("execution")
        if "win-sec-0002" in rules:
            state.update(login=row, execution=None)
        elif {"win-sec-0003", "win-sec-0004"}.intersection(rules) and login and 0 < time-login[0] <= 1800000:
            state["execution"] = login, row
        elif {"win-sec-0005", "win-sec-0008", "win-sec-0012"}.intersection(rules) and execution:
            if execution[1][0] < time and time-execution[0][0] <= 3600000:
                link("attack_sequence", basis, [*execution, row])
    return output
