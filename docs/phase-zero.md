# Phase 0 implementation and verification

## Pipeline

The browser selects one supported manifest. ZIP and folder imports share attachSources in frontend/app/archive.ts. Only eligible Python text beneath the selected directory is submitted. The ZIP reader checks entry paths, symlink flags, declared sizes and actual output sizes. The reader may reject an entire unsafe archive. Test, vendor, generated and recognized unsupported-language files have aggregate exclusions. Folder traversal prunes some directories before counting. These counts describe visible candidates, not every disk file. Folder handling depends on browser filesystem controls. Source discovery is bounded to 250 Python files, 256,000 bytes each and 2 MB total. ZIP limits remain 250 MB and 30,000 entries. Browser SHA-256 requires a secure context such as localhost and reads the archive into memory.

POST /api/scan accepts the existing manifest and optional python.files plus manifestPath, repositoryKey, archiveHash, gitSha and idempotencyKey. The latter two hashes identify a Git export or archive as asserted by the client. No remote Git clone or authenticated commit verification exists. The default repository namespace is the trimmed project label. Supply a stable distinct repositoryKey for projects sharing a name. The source digest covers submitted decoded text and relative paths. The snapshot also binds manifest content, repository identity, input provenance and exclusions. It does not represent a byte-for-byte retained original archive.

FastAPI validates input, parses inventory, starts a run, retrieves OSV details, invokes the existing limited Python analyzer, applies Risk Court and persists the report. The scan ID identifies the report payload. Each saved event has a separate revision ID. The progress token is an implicit replay key for uploads. Reusing an explicit key with different inputs returns 409. A fresh key requests a new event. Replays of failed requests with no saved scan can retry.

OSV uses full paginated queries, retries, per-scan coordinate deduplication and bounded batches. CHAINTRACE_OSV_BATCH_SIZE defaults to 4 and is bounded to 1-8. There is no current 50-advisory cutoff. The earlier limit is documented in advanced-zip-audit.md. Responses are refreshed on each new lookup. Malformed details retain incomplete findings and diagnostics. OSV status is independent of source analysis, advisory verification, mapping, exposure and remediation.

## Storage and lifecycle

backend/database.py enables foreign keys and calls backend/foundation.py for the additive migration. repositories owns snapshots. analysis_runs joins a snapshot to an exact revision and scan pair. run_findings keys package and advisory evidence within a run. evidence references that composite key. mapping_reviews mirrors the three existing curated mappings at migration time. It does not authorize new mappings. Legacy reports stay intact without invented source records.

Source text exists in memory for the active request. SQLite retains eligible decoded Python files locally for CHAINTRACE_RETENTION_HOURS (default 24, range 0-720). Zero disables new retention. Re-upload renews that snapshot. Refresh and reanalysis do not renew it. Startup and the scheduler clear expired bundles. Expired data is unavailable immediately to reanalysis. Metadata and evidence survive. The database is not encrypted by the application. Protect the host, volume and backups. SQLite logical removal does not guarantee physical erasure. Raw source is never returned by the new API.

GET /api/scans/{sid}/provenance accepts revision for an exact event and summary=true for lightweight polling. Without revision the latest event for that scan is returned. Full responses include run, findings and evidence. Join evidence.finding to findings.finding within the run. The run links version, configuration hash, time, coverage, warnings, errors and output scan. Source references use relative paths and line ranges. Only actual evidence is emitted. The catalog supports version constraints, aliases, symbol type, provenance and optional conditions. Existing operation checks remain authoritative.

POST /api/scans/{sid}/reanalyze accepts snapshotId and optionally idempotencyKey. A mismatch returns 409. Missing or expired source returns 410. The server verifies the retained digest before use. The previous baseline and reviews remain attached. Online scans refresh OSV pins. Offline inventories remain offline. The separate rescan endpoint reuses derived evidence without reparsing. Historical snapshots without input metadata require a new upload.

Upload and reanalysis runs move through PENDING and RUNNING to COMPLETED, PARTIAL, FAILED or CANCELLED. Review and refresh records are finalized in the save transaction. Incomplete stale runs older than one hour are marked failed by cleanup. This is recovery accounting, not process termination. There is no user cancellation endpoint, separate worker process or hard parser deadline. Invalid requests rejected before admission have no run. Production deployment still needs global concurrency, resource isolation and durable orchestration for long jobs. Nginx limits synchronous requests to 180 seconds of upstream inactivity.

## Verdict requirements

- Unknown requires an explicit limitation. Missing evidence, unsupported constructs and failed analysis cannot prove safety.
- Reachable requires supported static evidence with a matching reviewed operation. Runtime exposure remains unproven.
- Exposed requires verified exposure and relevant conditions.
- Dormant requires adequately complete negative evidence for the declared scope.
- Fixed requires verified remediation for the prior finding.

The existing automatic subset produces only Reachable or Unknown. Other decisions are reviewer assertions requiring a written rationale. Review evidence is labelled separately. The application cannot independently verify the truth of reviewer statements. Severity, package imports and advisory summaries do not establish reachability.

## Verification

51 unit tests passed. Production Next.js and Docker builds passed. Edge browser smoke tests passed with screenshots suppressed, including nested ZIP/folder parity, unsafe ZIP rejection, symlink exclusion and duplicate-click handling. The Docker dashboard used live OSV and the available 4,110-byte synthetic chaintrace-advanced-demo.zip. Archive SHA-256 matched an independent file digest. Revision 18 saved 7 Python files (991 source bytes), 25 pins, 167 active advisory records, 99 distinct findings and 309 evidence records. Revision 19 repeated the retained-source analysis. Both had 3 Reachable and 96 Unknown with VULNERABLE_SYMBOL_UNKNOWN, no failed lookups and one unsupported construct. Overall status was PARTIAL. SQLite foreign_key_check returned no violations. Historical scans were retained.

The 141 MB archive and matching scenario PDF were unavailable. The previously inspected Team Alt F4 Squad PDF describes architecture and demo screens only. Results do not validate a real production repository, native Git ingestion, or large archive performance. No full ReachEngine implementation was attempted. Phase 0 is verified for the tested local source-bearing workflow only.

