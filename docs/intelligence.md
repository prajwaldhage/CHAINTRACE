# ChainTrace intelligence integration

## Diagnosis and scope

backend/inventory.py:196 enriches OSV records with severity and ranges. It never supplied FIRST or CISA fields. backend/main.py:65 accepts optional scores, so missing data survived serialization as null. The previous evidence panel rendered dashes. backend/engine.py:91-104 computes the legacy number only for fixed findings or classified findings with CVSS, EPSS and KEV all present. Unknown therefore had no numeric priority even with a CVSS vector.

backend/analysis.py:17-21 contains three reviewed mapping entries. Its risk_court function at line 206 checks package, version and IDs against that collection. The Requests GHSA and CVE were already associated in revision 20. The collection contains no applicable Requests entry. No symbol was inferred from the advisory description. This change does not expand call analysis, entry points, dependency-internal analysis or mapping coverage.

## Data flow and persistence

backend/main.py calls backend/intelligence.py after OSV alias consolidation and before classification. Only normalized public CVE identifiers are sent to FIRST. No package list, repository source or private credentials are included. CISA receives a catalog download request. FIRST requests use at most 100 IDs and 2,000 characters of CVE parameters. Each request has an eight-second HTTP timeout, three total attempts for transient failures, bounded retry delays and numeric Retry-After support. Longer or unsupported retry delays stop that request.

The additive intelligence_cache table stores successful per-CVE FIRST results and one validated CISA catalog in backend/workspace.db. CHAINTRACE_EPSS_HOURS and CHAINTRACE_KEV_HOURS default to six hours each. Values from 0 through 168 are supported. A zero lifetime makes new entries immediately expire. A forced refresh bypasses the cache. Failures are not cached as valid answers. Existing scans remain historical.

GET /api/scans/{sid} returns report.rows[].intelligence, including canonical ID, per-CVE source, retrieval time for successful checks, probability, percentile, score date and KEV metadata. The existing run_findings.dimensions JSON stores the same intelligence and priority alongside static evidence. The package/version/advisory finding key stays unchanged. A single explicit OSV CVE becomes the canonical display ID. With multiple CVEs the OSV ID remains canonical, the highest available probability supplies the summary and any listed CVE sets KEV true. Per-CVE rows remain separate.

Missing scores are null. A successful empty FIRST result is NO_SCORE_AVAILABLE. Malformed results and failed requests produce API_ERROR. Unchecked historical EPSS fields are treated as NOT_CHECKED in the interface. An absent CVE gives NO_CVE_ASSIGNED. KEV is LISTED or NOT_LISTED only after catalog validation. Failure gives UNKNOWN. Catalog absence does not rule out exploitation.

## Review priority

The existing numeric score and release gate remain separate. The queue uses the highest applicable review tier. This is an internal triage convention, not an estimated probability.

| Input | Tier |
|---|---|
| Recorded fixed verdict | Low, overrides other factors |
| Exposed, KEV listed or CVSS at least 9 | Critical |
| Reachable, CVSS at least 7 or EPSS at least 50% | High |
| CVSS at least 4 or EPSS at least 10% | Medium |
| Other available numeric CVSS or EPSS | Low |
| No applicable evidence | Unassessed |

Missing values contribute no factor. A partial tier can increase when more evidence becomes available. The legacy score can still be null. Risk Court and the release gate continue to treat Unknown as inconclusive. New feed data never independently proves reachability, exposure or remediation.

## Operation

Run docker compose up -d --build from the repository root. In WatchTower choose the saved OSV revision. In Overview or Risk Court use Refresh Intelligence on a finding to refresh the entire inventory via POST /api/scans/{sid}/intelligence with an empty JSON object. This fetches OSV, bypasses feed caches, reuses the saved derived analysis and appends a revision. To parse retained source again, expand Latest analysis event in Overview and choose Reanalyze retained source. POST /api/scans/{sid}/reanalyze requires snapshotId and a retained matching bundle. Re-upload if expired.

Run python -B -m unittest discover -s tests and python -B -m tests.live_intelligence from the host environment. The latter contacts live FIRST and CISA. The production Docker image does not contain the tests directory.

See [the complete 21-finding comparison](intelligence-validation.md).
