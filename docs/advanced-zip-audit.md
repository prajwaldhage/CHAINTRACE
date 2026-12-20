# Advanced ZIP execution audit

## Reproduction

The available Downloads/chaintrace-advanced-demo.zip (4,110 bytes) has SHA-256 d7003c146909b09cba5dab1c75063ae1cc1ae8a97196f80c07b0592f732be117. Its README identifies a synthetic static-analysis fixture. The real archive was selected in the running Docker dashboard through Edge. The browser selected bom.json, submitted 25 pinned packages and seven Python files to POST /api/scan and received HTTP 200. No repository code was imported or executed. Only package coordinates went to OSV. The archive README and the built-in fictional demo supplied no classifications.

## Before the repair

Line numbers here refer to git commit 025935d. The working tree also had earlier ChainMap edits that shifted backend/inventory.py by 21 lines at the time of investigation.

| Location | Behavior |
|---|---|
| backend/main.py:124 and backend/evidence.py:22-45 | The special demo loads bundled snapshots and inspects two embedded toy functions with a narrowly defined AST check. Other verdicts come from the snapshots. |
| frontend/app/archive.ts:42 and frontend/app/page.tsx:167-175 | ZIP discovery discarded Python source. The request carried manifest text and scan metadata. |
| backend/main.py:212-214, 234-265 | Manifest parsing and exact-version matching were followed by optional saved reviewer overrides. No ReachEngine, FlowTrace or independent Risk Court classification function ran. |
| backend/inventory.py:223-230, 244 (working copy 244-251, 265) | The shared cache stopped fetching details after 50 unique advisory IDs. Each output row started unknown. Records without details could not reliably merge by alias. |
| backend/main.py:135-138 and backend/engine.py:38-82 | Review validates and compares verdicts already on the rows. It cannot infer application execution from the dependency graph. |
| backend/main.py:382 | The call-graph export excluded every OSV row. |
| frontend/app/page.tsx:74, 359-371, 629 | Risk Court filters rows by status. The dashboard counts those rows. Neither assigned Unknown on its own. |

## Repaired execution path

1. frontend/app/archive.ts:38-50, 93-110 and frontend/app/page.tsx:204-222 collect supported Python files under the selected manifest directory. Limits are 250 files, 256000 bytes per file and 2 MB total. Tests, examples, virtual environments and vendored trees are excluded. A standalone manifest has no Python evidence.
2. backend/main.py:257-292 invokes backend/analysis.py:185. ReachEngine (line 89) parses source ASTs, resolves a limited set of absolute imports and traverses straight-line calls from public root-module functions. FlowTrace (line 72) propagates basic parameter and literal provenance. No arbitrary template evaluation occurs.
3. backend/inventory.py:231-330 uses the [OSV full query](https://google.github.io/osv.dev/post-v1-query/) and follows pagination. Withdrawn records are excluded. Explicit aliases merge within an exact component. The old 60-package rejection was removed. The manifest limit is 2,500 packages. CHAINTRACE_OSV_BATCH_SIZE defaults to four concurrent requests per scan and is clamped to 1-8. Each coordinate is fetched once per scan, with up to three attempts per page, at most 100 pages and numeric Retry-After support up to 30 seconds. Longer requested delays fail that lookup for a later scan. Failed coordinates appear under lookupFailures. Interrupted pagination retains earlier valid rows as incomplete.
4. backend/main.py:354 runs risk_court (backend/analysis.py:206) before reviewer overrides. Mappings at backend/analysis.py:17 require compatible package, version, advisory identity and actual operation. Recovery of a public API path supports static reachability only. No external input, running route, dormant code or remediation is inferred.
5. backend/database.py:35,90 persists summaries and snapshots. Derived paths and a source digest are retained instead of Python file contents. backend/main.py:297-310 reuses that evidence on scheduled refresh. Re-upload source after code changes. Historical snapshots without evidence cannot acquire it from OSV alone.

## Observed results

| SQLite revision | OSV status | Findings | Reachable | Unknown | Exposed / Dormant / Fixed |
|---|---|---:|---:|---:|---:|
| 5 | partial | 140 | 0 | 140 | 0 / 0 / 0 |
| 6 | complete | 99 | 3 | 96 | 0 / 0 / 0 |

Of 140 prior rows, 113 had no aliases, ranges or CVSS. The full lookup yielded 167 active records. Matching package, version and intersecting identifiers showed that 41 new findings each subsumed two prior rows and 58 matched one prior row each. All 140 were accounted for. No finding was counted as fixed by deduplication.

The three static matches were [CVE-2024-22195](https://github.com/advisories/GHSA-h5c8-rqwp-cp95) and [CVE-2024-34064](https://github.com/advisories/GHSA-h75v-3vvj-5mfj) through app.py:4 and services/reports.py:3-4 (Jinja2 xmlattr), and [CVE-2020-14343](https://github.com/advisories/GHSA-8q59-q68h-6hv4) through app.py:7 and services/shipping.py:3-4 (PyYAML FullLoader). The first path accepts a function argument. The second uses a literal. Neither demonstrates attacker control. The other 96 findings have no reviewed operation mapping in this implementation. One unsupported construct was recorded. This is a bounded static analysis, not a whole-program proof.

## Follow-up verification

The downloaded archive matches the SHA-256 above. The 141 MB archive and a corresponding expected-results PDF were not identified. Both copies of Team Alt F4 Squad.pdf had identical hashes. Pages 4-6 show architecture and the fictional dashboard. They do not specify expected verdicts for this archive. No scenario pass/fail comparison is available.

The existing backend/workspace.db also contains revisions 12 and 13 of this project, both pointing at the same package-only snapshot with 99 Unknown and no analysis object. The DB does not record which upload control produced that snapshot. The dashboard now warns about missing source coverage. Existing snapshots remain unchanged.

An isolated Edge run against the production frontend and FastAPI used the ZIP picker, live OSV and temporary SQLite. The API returned HTTP 200. All 25 pins completed, 7 Python files parsed, 0 skipped, 1 unsupported construct. The 167 active records yielded 99 findings, 3 with static paths and 96 with VULNERABLE_SYMBOL_UNKNOWN. The SQLite snapshot matched the HTTP response and the dashboard displayed the reason count. The new run reproduced revision 6. No new reachability mappings were added.

- backend/main.py:251-292 exposes temporary counts by upload token. The browser polls once a second. In-memory progress requires the same server process for upload and polling. Final diagnostics persist independently.
- backend/analysis.py:206 records mapping, static path status, input provenance and reason. backend/engine.py:49 includes version in finding identity. backend/main.py:145 adds diagnostics and snapshot timestamps. The revision creation time records each repeated scan.
- frontend/app/page.tsx:442,641,704 displays the selected reason, aggregate diagnostics and verdict counts. frontend/app/model.ts describes the JSON fields. frontend/app/archive.ts:39 excludes symlinks.
- tests/test_scan.py covers retries, interrupted pagination, multiple versions, review counts, more than 60 coordinates and progress cleanup. The production build, 43 unit tests and browser smoke suite passed. No automatic HTTP taint, complete unreachability proof or verified remediation detector was added.

The Docker browser rerun at http://localhost:3000 saved revision 16 to backend/workspace.db. Both the progress and scan requests returned HTTP 200. The persisted snapshot matched the API, with 99 findings, 3 Reachable and 96 Unknown. Previous records were retained. The reverse proxy has a 180-second read timeout for the synchronous scan request, so very large inventories can still exceed it.

For Docker, run `docker compose up -d --build` from the project root. For the standalone server use the commands below after stopping any previous server.

~~~powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s tests
.\start.ps1 -Rebuild
~~~

Open http://127.0.0.1:8795, choose Repositories and upload the ZIP again. Select bom.json for this fixture. Open Overview and expand Source analysis.

## Read-only verification

~~~sql
SELECT r.revision_id, r.scan_status, r.total, r.reachable_count, r.unknown_count,
       json_extract(s.body,'$.analysis.parsed') AS parsed,
       json_extract(s.body,'$.advisoryRecords') AS active_records
FROM revisions r JOIN scans s ON s.id=r.scan_id
WHERE r.project='chaintrace-advanced-demo'
ORDER BY r.revision_id DESC;

SELECT f.value ->> 'id', f.value ->> 'status', f.value -> 'path', f.value ->> 'rationale'
FROM revisions r JOIN scans s ON s.id=r.scan_id, json_each(s.body,'$.report.rows') f
WHERE r.revision_id=6 AND f.value ->> 'status' <> 'unknown';
~~~
