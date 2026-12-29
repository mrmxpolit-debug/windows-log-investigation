# Phase 3.4 verification and delivery

Run the commands from the repository root with the dependencies in the README installed. Node 24, Bun 1.5 and Python 3.12 were used for the local checks.

```sh
npm run lint
npm test
python -m pytest -q -rs
python -m quality.evaluate
python -m quality.performance
python -m quality.package
```

## What CI checks

GitHub Actions runs on pushes, pull requests and manual dispatch. Linux and Windows build and exercise the dashboard, run pytest and score both engines. Windows installs pywin32. CI explicitly deselects only the local evidence presence test. Run the full pytest command locally with the two original log files in evidence/ for that check. No original logs belong in the package or CI. The Windows-only tests use mock inputs. They do not verify live collection on a real channel.

Linux also replays 105,000 synthetic records, checks counts and compares the complete ordered link digests. Each benchmark subprocess has a five-minute timeout. Elapsed time is reported for comparison. No host-independent latency target is assumed.

Verification publishes test and accuracy reports. After both systems succeed on a push or manual run, the delivery job checks the package checksum and publishes a commit-specific runtime ZIP. The workflow has read-only repository permissions. Deployment to a running service is outside this job.

## Detection evaluation

The cases in quality/cases.json contain a description, a synthetic review decision, ordered event IDs, expected rule suffixes and optional event fields. Each case runs on a separate synthetic host. Test changes to rules against the labels and review intentional differences before updating expectations.

The contract check expects the configured rules to match the specified cases and both engines to agree on each record and rule. It fails if a rule lacks coverage. The second score asks whether any alert would have sent the case for review. The review decisions include scenario context that the engines cannot infer from logs alone. A duplicate alert does not increase the review score.

All 12 rules agreed across both engines on 37 records in 28 cases. Of 14 review-worthy cases, 12 generated findings. Four of 14 benign cases also generated findings. Precision was 75%, recall 85.7%, F1 80% and accuracy 78.6%. Approved provisioning, maintenance, module activity and inventory explain the extra alerts. Service installation and account enablement were missed. The small, hand-labeled synthetic set tests specific behaviors. It cannot estimate real-world prevalence or production precision.

## Performance measurements

Three local runs per version used the Phase 3.3 benchmark on the same Linux environment and identical generated workload. The baseline commit was 23fdafa. Timing includes reading the batch and excludes generation and the final digest. Node also computes the existing correlation clusters. Compare each implementation to its own baseline.

| Engine | Baseline seconds | Phase 3.4 seconds | Median peak RSS in KiB, before and after |
| --- | --- | --- | --- |
| Python | 17.051, 17.161, 17.117 | 14.435, 15.028, 14.440 | 440404 → 441900 |
| Node | 4.784, 4.999, 4.671 | 1.854, 1.921, 1.818 | 565316 → 505556 |

Median elapsed time fell by 15.6% for Python and 61.2% for Node. Python used slightly more memory for its index. All 12 runs produced 15,000 findings and the same digest for 20,000 links. This batch contains 5,000 independent hosts. It does not measure the browser upload limit, sustained streaming, heavily skewed workloads or Windows performance.

The offline Python adapter indexes validated rows once. It narrows candidates only for a leading event-ID equality condition and uses the full deduplicated batch for other rules. Direct evaluation retains its input checks. Node prepares a fresh validated, deduplicated batch for every engine call. Rule timing excludes this shared preparation. Use whole-batch measurements for performance comparisons.
