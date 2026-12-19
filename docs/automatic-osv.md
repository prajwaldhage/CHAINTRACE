# Automatic OSV checks

## Implementation plan

- Start an exact-version lookup on successful manifest selection in frontend/app/page.tsx. ZIPs and folders use their selected supported manifest. Choosing another manifest triggers a new scan. A standalone evidence file is not a package manifest.
- Run the hourly scheduler in FastAPI lifespan in backend/main.py. Derive deadlines from SQLite revision history. No schema changes or external cron job are required.
- Poll GET /api/live from frontend/app/live.tsx. Show a minutes-only countdown and the source table in Overview and Risk Court. Support one or many evidence-backed decisions in a single revision.

## Upload hook

The importer passes a Manifest to the upload callback. The following minimal client uses the same endpoint and defaults. Only package names and exact versions are sent to OSV. API callers may explicitly pass online: false to keep an inventory offline.

~~~ts
import { api } from "./model";

async function onManifestSelected(file: File, project: string, commit: string) {
  return api("scan", {
    filename: file.name,
    text: await file.text(),
    project,
    commit,
    online: true,
  });
}
~~~

## Scheduling

Run one backend worker per workspace, as configured in Docker Compose. The worker checks due jobs every ten seconds. A saved project, revision and manifest filename define one schedule. Each job uses the latest saved BOM for that identity. Files on disk are never reread. The first automatic check starts on upload. Subsequent checks are due one hour after the last persisted check. Manual review revisions do not postpone checks. Missed intervals coalesce to one catch-up check when the service restarts. Jobs run sequentially, so a slow provider may delay other jobs.

The following snippet illustrates the existing lifespan task. Do not run an additional scheduler.

~~~python
import asyncio
from backend.main import hourly_loop

async def run_scheduler(stop: asyncio.Event):
    await hourly_loop(stop)
~~~

## Live indicator

The component polls the backend every ten seconds and uses server timestamps to avoid browser clock drift. A simplified rendering for a healthy schedule is shown below.

~~~tsx
function Countdown({ now, due }: { now: string; due: string }) {
  const minutes = Math.max(0, Math.ceil((Date.parse(due) - Date.parse(now)) / 60000));
  return <span>Live | {minutes} min</span>;
}
~~~

A schedule with no exact versions is skipped. Idle indicates no eligible schedule. Offline indicates that the status endpoint cannot be reached. Partial and Retry identify incomplete and failed checks. The header follows the current active inventory, otherwise the next due workspace job.

## Review unknown findings

In Overview or Risk Court, select individual rows or All unknown in Finding records. Choose one category and supply evidence applicable to every selected row. Use separate batches for different conclusions. The source column shows the SQLite table and JSON location (scans.body, report.rows[index]). Provider identifies the upstream origin. Candidate fix is advisory guidance.

POST /api/scans/{id}/categorize accepts zero-based row positions scoped to that immutable snapshot. The server validates the entire selection and recomputes the release report. A stale OSV review returns HTTP 409. Decisions carry forward on hourly checks only for matching package name, version and advisory ID. Review decisions do not install patches, establish reachability automatically or edit original findings.

~~~json
{
  "ids": [0, 1],
  "status": "reachable",
  "evidence": "Replace with verified evidence for both selected records."
}
~~~
