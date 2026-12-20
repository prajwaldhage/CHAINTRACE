# ChainTrace development notes

Read docs/phase-zero.md for the tested ingestion and persistence contracts. The application uses FastAPI, Next.js and backend/workspace.db. Docker serves http://localhost:3000. The standalone launcher uses port 8795.

- Keep uploaded content inert. Never install, import or execute repository dependencies or source. Keep raw source out of logs, API responses and third-party requests.
- Repository labels and client-provided Git SHAs are assertions. Use explicit repositoryKey values for unrelated projects with the same label. Bind analysis to the immutable snapshot and the revision event.
- Preserve scans and revisions. Use additive SQLite migrations, foreign keys and a transaction for findings, evidence and the final run transition.
- An OSV match establishes package evidence only. Preserve Unknown and its reason when evidence is insufficient. A PARTIAL analysis can have a complete OSV lookup.
- Keep demonstration evidence and simulations separate from real uploads. Reviewed mappings remain defined in backend/analysis.py. The Phase 0 mapping table is a catalog, not a new resolver.
- The hourly job refreshes advisories using saved derived evidence. Explicit reanalysis requires retained source. Never silently substitute another revision.
- Run python -B -m unittest discover -s tests. After a production frontend build run python -B -m tests.browser with Edge available. Browser tests write screenshots by default.


## Run reporting

See docs/run-reports.md. The ReachEngine view reads Phase 0 events through backend/run_reports.py. Keep reporting read-only. Scope review records to a run, preserve separate check and verdict counts, and never substitute a zero for unavailable analysis. Export summaries without repository source or request identifiers.

## External intelligence

See docs/intelligence.md for the cache, per-CVE fields, manual refresh and review tiers. Keep public CVE lookups separate from source analysis. Do not convert API failure into a negative KEV check or missing probability into zero. Verify sources using the opt-in tests.live_intelligence module.
