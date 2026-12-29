# Phase 5 — Security and operational hardening

This milestone extends Phase 4 from the verified Phase 3 final baseline. It follows the security and operational hardening step in docs/roadmap.md. It is a controlled single-server deployment candidate, not an enterprise security certification.

## Access and service configuration

Legacy WLI_TOKEN, WLI_REVIEWER_TOKEN and WLI_MONITOR_TOKEN remain supported. Optionally use WLI_ACTORS_FILE with an application-external, private JSON registry. Every named actor has a unique identifier, one existing role (analyst/reviewer/monitor), and the lowercase SHA-256 digest of an independently generated high-entropy token. A registry can be used instead of legacy tokens if it contains an analyst. Do not reuse tokens between people or roles. Tokens must contain 32–256 printable ASCII characters. Restart the service after editing the registry or rotating tokens.

Example shape only (replace the digest with the actual digest, not this placeholder):

```json
[
  {"id":"analyst-1","role":"analyst","tokenSha256":"<64 lowercase hexadecimal characters>"}
]
```

Use a password manager to generate the token; compute its digest locally via Python's getpass and hashlib without putting the token in shell history. On Unix use mode 0600 and an owner-only directory; on Windows apply service-account-only ACLs. Do not include the registry, role tokens, evidence or key in Git, support logs or the release archive. Named token attribution is not MFA, SSO or legally verified identity. Reviewer is read-only, monitor may inspect metrics/health/storage and audit integrity but cannot see cases. Legacy actor IDs explicitly identify shared role access.

Production binds to loopback by default. A non-loopback HTTP listener now requires WLI_ALLOW_REMOTE_HTTP=1 and a protected deployment; use a TLS-terminating proxy, firewall and per-user authentication. Never expose the plain listener to the public internet. No deployment or TLS certificate is provisioned by this code.

## Threat model and controls

| Threat | Control and limitation |
|---|---|
| Unauthorized case access | Bearer digest matching, distinct roles and named actors, failed-auth throttling, no-store responses; no identity provider or per-case multi-tenant ACL |
| Tampered evidence or results | Signed manifests, SHA-256, verified reads, input/result count and size checks, symlink rejection; source declarations inside JSONL are not verified EVTX hashes |
| Tampered investigation decisions | Signed workspace and revision checks, authenticated actor IDs and explicit rationale; no independence of analyst assertions |
| Tampered local audit | HMAC chain, signed checkpoint, legacy prefix anchor, migration marker, serialized durable writes, startup and monitor verification; cannot defeat an administrator with key/store access or rollback of all trusted files |
| Malicious uploaded content | Bounded JSONL/XML and record limits, validation, isolated saved analysis worker with reduced inherited environment, bounded paged inspection; no malware execution or artifact carving |
| Spreadsheet formula injection | Prefix potentially active CSV cells; JSONL retains original values. Import CSV as text; do not trust spreadsheet behavior to authenticate evidence |
| Rule parsing/resource abuse | Declarative YAML/JSON only, file/count/depth/node limits, reject cyclic structures and unsafe symbolic links; administrators remain responsible for rule correctness |
| Availability/resource exhaustion | Request sizes, temporary-analysis/export record ceiling (50,000), saved intake and inspection serialization, child timeout, disk reserve, audit capacity; single process and bounded batches only |
| Infrastructure compromise | Private volume/key, external TLS and independent backups/log retention recommended; automated disaster recovery, managed encryption-at-rest and external monitoring not included |

## Audit integrity and recovery

The existing audit.jsonl is retained as a compatibility mirror; Phase 5 creates audit.v2.jsonl, audit.v2.head and audit.v2.initialized outside the project in the private case store. The initial legacy audit prefix is anchored. The signed journal records actor, role, case ID, operation, time and previous MAC, never tokens or note text. GET /api/audit verifies the entire chain and checkpoint; monitor dashboard surfaces status. Audit writes fail closed after a detected integrity failure. Full chain is checked at startup and on demand; an append also checks the live checkpoint and file length. A same-length edit can be missed until verification; schedule independent verification. A crash between append and checkpoint can leave an inconsistent store. Preserve files and recover from a known-good backup rather than deleting/truncating journal records. A privileged rollback of the whole key and store cannot be detected without an independently anchored checkpoint.

Keep the 64 MiB audit capacity below the cutoff and preserve/archive according to approved retention. The pilot stops audit writes rather than deleting records. Back up while stopped using the Phase 3.5 operations guide, preserving the entire data directory and manifest key securely and separately; the journal and checkpoint must stay together. Restore to an isolated private path, verify all case digests and GET /api/audit before opening service. No automatic retention or external upload is performed.

## Validation and release acceptance

- Use the frozen Bun lock and Python requirements. Run lint, build, complete Node HTTP tests, pytest, cross-engine evaluation, 105,000-event performance gate, package and checksum verification.
- Run the historical local-only original evidence check using `python -m quality.verify_evidence --evidence-dir evidence`. Do not upload private logs to public CI. Windows CI reads only the native System test channel, at most three records. The operator's Security and PowerShell channel permissions and original evidence remain separately gated.
- Review dependency advisories for the actual frozen versions before release. Advisory connectivity and results must be recorded, not inferred from build success. External HTTPS configuration, independently tested encryption, MFA/SSO, concurrent processing, user-specific authorization beyond role, independent security review and formal production acceptance remain open.
