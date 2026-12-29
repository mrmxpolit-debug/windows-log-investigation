# Phase 3.3 evidence reconstruction

Choose one XML input or select several normalized JSONL files together in Evidence Intake. Open Correlations to filter the new relationships, expand their supporting records or export all links as JSONL. The API still limits each request to 10 MB. The original correlation list and its counts are separate. For larger batches, supply a combined normalized JSONL file to Python's run_offline_detection. The returned summary and optional summary JSON include reconstruction. The library functions expect validated records and findings from the same batch.

## Interpretation

Each result has a stable ID, kind, host, basis and ordered steps. Steps include event time, source digest, file, record, process information, rule IDs and finding IDs. Treat matches as investigative leads. The engines check supplied digests for format. They cannot establish the authenticity of a referenced file without the original evidence.

- Process lineage links a 4688 creation to the latest earlier creation for its parent PID on that host within one hour. Follow the referenced records across edges to trace generations. A 4689 exit clears a PID. A new 4688 replaces its previous generation. Missing exits or starts can make attribution uncertain.
- Cross-source matches require consecutive finding-bearing records with different digest values within five minutes on the same host and identity. Session ID takes precedence over SID. Decimal and hexadecimal IDs compare numerically. SID fallback excludes anonymous and built-in service identities. The results do not enumerate every possible pair.
- Potential attack sequences require successful login after failures (0002), execution (0003 or 0004) within 30 minutes, then account creation, task creation or log clearing (0005, 0008 or 0012) within one hour of login. The latest qualifying execution is used. All stages must be strictly ordered at millisecond resolution and have the same host and identity. A logoff ends its session. A 4608 startup starts a new host context.

Missing host, record ID or UTC time excludes a record from reconstruction. Input is sorted by event time and source identity. Repeated file, digest and record ID tuples count once. Shared accounts, reused sessions, incomplete logs and clock drift can produce false matches or hide chains. This is batch analysis. Separate invocations share no state.

## Reproducible performance check

Run from the repository root with dependencies installed. Choose a new output filename. The generator refuses to overwrite data.

```sh
python -m benchmarks.phase33 ../synthetic33.jsonl 5000
node --import tsx benchmarks/phase33.mjs ../synthetic33.jsonl
```

This creates 5,000 independent host scenarios, each with 7 relevant records and 14 background records. Both runs assert 15,000 findings and 20,000 links including 5,000 parent edges, 10,000 cross-source pairs and 5,000 chains. Compare the printed link digests. Python measures offline ingestion, validation, detection and reconstruction. Node also runs the pre-existing correlation pipeline. Both exclude data generation, hashing the result and UI rendering. Results are workload-specific and do not establish throughput on a single heavily active host or production hardware.
