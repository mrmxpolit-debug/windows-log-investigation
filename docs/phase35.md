# Phase 3.5 operations

## First start

Use a dedicated service account, Node 24 and a private persistent volume. From the repository root run `bun install --frozen-lockfile` and `npm run build`. With the released runtime ZIP, verify the supplied SHA256SUMS, extract it into a fresh directory, run the frozen install and use the included dist directory. The runtime archive does not include development tests.

Generate an independent random token for each active role in a secret manager. Inject them into the service environment. Tokens are 32–256 printable ASCII characters without spaces. Do not commit them, put them in URLs or use VITE-prefixed variables. For a temporary local run in Windows PowerShell, the following reads the analyst token without putting it in command history.

```powershell
$secret = Read-Host "Analyst token" -AsSecureString
$env:WLI_TOKEN = [System.Net.NetworkCredential]::new("", $secret).Password
try { npm start } finally { Remove-Item Env:WLI_TOKEN }
```

Open http://127.0.0.1:3000 and sign in with the same token. Production refuses to start without WLI_TOKEN. The sign-in page and static assets are public. API calls use Authorization Bearer headers. The dashboard holds the token in memory until reload or sign-out. These are shared role tokens. Sign-out clears the page session. Rotate a token and restart the process to revoke that token everywhere.

| Variable | Access |
| --- | --- |
| WLI_TOKEN | Required analyst, includes temporary analysis, export, saving and reading all cases |
| WLI_REVIEWER_TOKEN | Optional read-only access to all saved cases, downloads and read APIs |
| WLI_MONITOR_TOKEN | Optional status, metrics, storage and own role only |

The default host is loopback. Keep it behind an HTTPS reverse proxy for remote use. Do not expose the plain HTTP listener publicly. Apply per-user authentication, network filtering, request limits and TLS at the proxy. Set the proxy upload allowance and timeout to accommodate authorized batches. The server counts failed authentication by immediate peer and responds with 429 after 20 failures in a minute. Requests with valid credentials continue to work. Development without tokens runs only on loopback and has no saved-case routes. Use synthetic data in development.

## Storage and integrity

Set WLI_DATA_DIR outside the application tree. The default is .wli-data under the service user's home. On Unix the directory must have mode 0700, with 0600 for the key. Set explicit service-account ACLs on Windows. Use encrypted storage. The application does not encrypt files itself. Use one service process per store.

Set WLI_KEY_FILE to a protected, separately backed-up path outside the project before first use. The service creates a random 32-byte HMAC key when initializing an empty store. The fallback path is manifest.key in the data directory. Anyone who can modify both the store and its key could replace a manifest. Preserve the key across deployments. Missing or mismatched keys block startup on an initialized store.

Use Save and analyze for durable intake. Supply the independently recorded SHA-256 when available. Otherwise the service records its own baseline. It hashes the uploaded bytes and rechecks the input in the analysis process. It publishes the original, JSONL results and authenticated manifest together by renaming a staging directory. Verify integrity rechecks the manifest and both files. Downloads perform the same verification. Verification confirms the retained bytes against this baseline. Original EVTX hashes declared inside normalized rows still require independent evidence verification.

- POST /api/cases?name=sample.jsonl takes raw application/x-ndjson or application/xml with optional X-Evidence-SHA256.
- GET /api/cases lists up to 100 signed summaries. Follow next using the after query parameter.
- GET /api/cases/{id}/verify checks the stored case. The input and results endpoints under the same ID download the originals and derived records. Each result line has kind and data.
- The existing investigation and export endpoints remain temporary. Use the existing multi-file input to combine small normalized files. For a larger combined case, preserve per-record provenance in one normalized JSONL stream and retain original files separately.

One saved intake runs at a time. Limits are 128 MiB for UTF-8 JSONL, 10 MiB for XML, 200,000 nonblank records, 1,048,576 characters per JSONL line, 512 MiB for derived output and 180 seconds for analysis. Streaming bounds the upload buffer. The isolated analysis process still holds a validated batch in memory. Mixed batches report rejected counts. The complete input including rejected rows is retained when the case succeeds. A batch with no valid records fails. Split oversized batches with care because correlation does not span separate cases.

## Monitoring and recovery

- GET /api/live reports process liveness without authentication. Monitor authenticated /api/health for rule counts and /api/storage for volume state. Status 503 indicates a degraded check. Intake requires at least 768 MiB free before staging.
- GET /api/metrics returns process-local counters, uptime and resident memory. The monitor page refreshes every 15 seconds. Alert on integrityFailures, repeated failed or throttled requests, low disk space, or a failed readiness check. Forward alerts and audit logs to an independent system for durable retention.
- audit.jsonl records role, ID, time and operation. Publish and download entries record authorization before the final rename or transfer. The log is local, lacks per-person identity and is not tamper-proof.
- Stop new intake, wait for active to reach zero and stop the service before taking a consistent backup. Back up the data directory and preserve the key separately. Restore to an isolated location, check permissions and key configuration, start locally and verify all case IDs before returning to service.
- On an integrity error, preserve the suspect files, key, logs and backup. Investigate before restoring. Review abandoned .pending-* directories after an unclean shutdown. No automatic deletion or retention schedule is enabled. Document retention, access reviews and restore drills before handling real cases.
