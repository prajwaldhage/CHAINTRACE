# SQLite scan revisions

## Implementation plan and storage

1. Create backend/workspace.db at FastAPI startup or the first database operation. On first initialization, copy saved scans from the prior CHAINTRACE_DATA directory (default on Windows is %LOCALAPPDATA%\ChainTraceLocal) through a read-only connection. Backfill one revision per available snapshot. The old database remains intact.
2. Store each distinct JSON review once in scans. Append a revisions row for every saved import, comparison, WatchTower change or rescan, including failed advisory lookups. Both writes commit or roll back together. Demos, simulations and rejected requests are previews or validation failures and do not create revisions.
3. Load WatchTower from GET /api/revisions, newest first. GET /api/scans still lists unique reports. GET /api/scans/{id} retrieves the full stored review. Use revisionId for a specific event and id for the underlying scan. A repeated identical scan has a new revision timestamp and the original snapshot timestamp.

The schema and transaction code live in [backend/database.py](../backend/database.py). Metadata includes source, project, base and head revisions, gate, scan status, component and finding counts. Counts represent finding rows. Offline and failed scans have no evaluated findings, so WatchTower displays N/A. The backend stores the parsed inventory and review, not uploaded ZIP binaries.

## Insert a revision

From the project root with the virtual environment activated, this creates a local offline inventory revision. It does not install or execute the dependency.

~~~python
from backend.main import scan, revisions

result = scan({
    "project": "Example",
    "commit": "build-1",
    "filename": "requirements.txt",
    "text": "requests==2.31.0",
    "online": False,
})
print(next(item for item in revisions() if item["id"] == result["id"]))
~~~

## Inspect stored data

Run the following SQL against backend/workspace.db. The first query returns one row per event. The second retrieves the full payload for the latest event.

~~~sql
SELECT revision_id, created, scan_description, source, scan_status,
       component_count, unknown_count, exposed_count, reachable_count,
       dormant_count, fixed_count, total, gate, scan_id
FROM revisions ORDER BY revision_id DESC;

SELECT s.body FROM scans s
JOIN revisions r ON r.scan_id = s.id
ORDER BY r.revision_id DESC LIMIT 1;
~~~

## Run and verify

Use .\start.ps1 -Rebuild for a fresh Windows build or docker compose up -d --build for the two-service deployment. Compose serves the exported frontend and proxies /api requests at http://127.0.0.1:3000. It mounts ./backend at /app/backend. The backend process must be able to write that directory for SQLite journal files. Keep the database out of source control. The signing key remains separate from scan records.

Use python -B -m unittest discover -s tests with the project environment. For the browser suite, build the frontend, run python examples/make_workshop.py, then python -B -m tests.browser with Edge installed. Tests write scan data to temporary directories.
