# ReachEngine run reports

This read-only dashboard and FastAPI router report Phase 0 events. No new analyzer, call graph, mapping resolver, exposure model, FlowTrace producer, or Risk Court rules are included. The database schema is unchanged. See phase-zero.md for input limits, security assumptions, and retention.

Choose a scan in WatchTower, wait for Overview, then open ReachEngine. Identical content can have multiple events. The selector defaults to the latest event matching the current scan ID. Select the specific revision event when comparing repeated uploads, reviews and refreshes. An export summarizes the entire selected run regardless of table filters.

All endpoints below use GET under /api/reachability/runs.

| Suffix | Response |
|---|---|
| empty | Events, optionally filtered by scan |
| /{rid} | Event summary and aggregate coverage |
| /{rid}/status | Timestamps, module, analyzer version, source stage, retention availability and status |
| /{rid}/coverage | Stored metrics, independent check and verdict counts, warnings and failures |
| /{rid}/findings | Paginated existing reviews filtered by package, advisory (including aliases) and check |
| /{rid}/export | Same aggregate JSON as the event detail |

Both lists accept offset starting at zero and limit from 1 to 100, default 25. Check values are static_path, inconclusive and not_checked. Missing runs return 404. Invalid filter types and bounds return 422. No endpoint in this router returns raw source, graph paths, request keys or source bundles. Treat review text and project metadata as private. The API assumes the same trusted deployment as Phase 0.

Event duration measures elapsed time between persisted timestamps and can include advisory requests. It does not isolate parser performance. Lack of a check is not proof of unreachability. Review decisions can change final verdicts without changing recorded static checks. Entry-point totals and resolved call-site totals are unavailable.

## Verification

Docker and Edge reproduced revision 19's 99 stored findings, 3 static paths and 96 unchecked findings. Pagination, filtering, summary download and a 390px viewport were checked. The first results page took 0.39 seconds from navigation in a single local browser observation. No change to stored classifications or fresh real-repository analysis was part of this verification.

Run docker compose up -d --build and open http://localhost:3000/#ReachEngine. Run python -B -m unittest tests.test_foundation for report contract checks and python -B -m unittest discover -s tests for the complete unit suite. With local frontend/out built, run python -B -m tests.browser for Edge smoke tests.
