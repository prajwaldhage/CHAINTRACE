# ChainTrace 2 — Development summary and handover

**Final scope:** ChainTrace helps developers review Python dependencies, compare security evidence across releases, understand reported paths and plan manual remediation. It does not modify an imported project or apply upgrades.

The main demonstration follows **orbit-parser 1.0.0**. The version stays the same, but the fictional application starts passing form data to the parser. ChainTrace flags the changed exposure, blocks the release under its local policy and generates a guide for the developer.

| Item | Location |
| --- | --- |
| Project root | `C:\Users\harsh\OneDrive\Desktop\CHAINTRACE` |
| Dashboard | [Local workspace](http://127.0.0.1:8795/) |
| Remediation guidance | [FixGuide](http://127.0.0.1:8795/#FixGuide) |
| Interactive API reference | [FastAPI docs](http://127.0.0.1:8795/docs) |
| Setup and operating instructions | [README.md](README.md) |
| Final application archive | [CHAINTRACE-Final.zip](CHAINTRACE-Final.zip) |

Local links work while the server is running. This summary was written after the application archive was assembled.

## Step 1 — Separate the new project from the old one

The first status check found a working application in the adjacent `Desktop\Chain` directory on port 8765. Its three passing tests belonged to that earlier project. After the project location was clarified, development continued in the separate `Desktop\CHAINTRACE` directory. The earlier project was left unchanged.

The new workspace went through two implementation stages.

| Stage | Port | Work completed |
| --- | --- | --- |
| Initial prototype | 8787 | Flask, browser JavaScript, SQLite history, JSON comparisons, exports and a basic dependency explorer |
| Final application | 8795 | Next.js frontend, FastAPI service, interactive graphs, signed reviews, advisory lookup and FixGuide |

The final server serves the compiled frontend from `frontend/out`. The old `static/` directory and prototype `history.db` remain separate. The final app does not import that history automatically.

## Step 2 — Build and validate the prototype

1. Created a Python 3.12 virtual environment using uv. Installed local copies of dependencies after the sandbox could not read linked cache files.
2. Added fictional [base.json](base.json) and [head.json](head.json) snapshots so the same release comparison could be repeated.
3. Implemented the first inventory parser, verdict comparison, priority calculation and release gate in [engine.py](backend/engine.py).
4. Added local review history, finding filters, evidence details, hypothetical resolution and JSON downloads.
5. Added a CycloneDX dependency explorer and comparison of two existing JUnit XML reports.
6. Verified the prototype with seven Python tests and headless Microsoft Edge checks. These were intermediate results, separate from final validation.

## Step 3 — Move to the final technology stack

Node.js and npm were initially unavailable on the system path. A project-local Node.js runtime was installed through the Python environment. The final build uses the following components.

| Layer | Implementation | Purpose |
| --- | --- | --- |
| User interface | Next.js 16, React 19, TypeScript | Eleven navigable dashboard views exported as static assets |
| Styling and controls | Tailwind CSS, custom CSS, Radix Slot, Lucide | Responsive layouts, reusable buttons and icons |
| Graphs | NetworkX and Cytoscape.js | Represent dependency relationships and display interactive graphs |
| API | Python 3.12, FastAPI, Pydantic, Uvicorn | Validate requests, run comparisons and serve the dashboard |
| Storage | SQLite and browser local storage | Save reviews locally and keep checklist progress per browser |
| Dependency data | Python packaging utilities, TOML, CycloneDX and HTTPX | Read manifests and optionally query OSV |
| Evidence | SHA-256, Ed25519 and defusedxml | Identify review content, sign passports and parse test reports |
| Quality checks | unittest, Playwright, Edge, Ruff and TypeScript | Exercise the engine, service, rendered UI and build |

The frontend package lock records the JavaScript dependency resolution. [requirements.txt](requirements.txt) lists the Python application dependencies and [requirements-dev.txt](requirements-dev.txt) adds browser and build tooling.

## Step 4 — Implement dependency inventory and ChainMap

[backend/inventory.py](backend/inventory.py) converts supported inputs into a common inventory.

1. The user chooses a folder or a single manifest. Folder mode finds supported manifests in the root and subfolders. Choose one file, check the suggested project and timestamp revision, then click Build inventory.
2. The parser reads `uv.lock`, `poetry.lock`, Python requirements with or without exact pins or CycloneDX JSON containing versioned PyPI components.
3. It normalizes package names and versions, creates package URLs and records declared dependency links.
4. The graph builder skips ambiguous or unresolved links and returns coverage notes. Exact pins alone produce a flat inventory.
5. ChainMap shows components and links. Selecting a node highlights its neighbors. Zoom and fit controls help inspect the graph.
6. Evidence vault can export the inventory as CycloneDX JSON.

The JSON request limit is 25 MB. The inventory supports up to 2,500 components. Lockfiles may include dependencies for multiple environments, so the graph may differ from a particular deployment.

## Step 5 — Add optional OSV advisory lookup

The repository form lets the user opt in to a public OSV lookup. This sends package names and versions to `api.osv.dev`. The application does not upload a whole repository for this lookup.

- The service submits a batch query and requests matching advisory details.
- It skips withdrawn records and checks matching PyPI ecosystem ranges for a higher fixed version.
- When available, it presents the smallest qualifying recorded fix boundary as a candidate. The developer still needs to check compatibility and other advisories.
- A package match receives an **unknown** application verdict. A package version alone cannot establish whether the application uses the affected operation.
- Online review is limited to 60 packages and up to 50 advisory detail records. An incomplete response or service failure is surfaced to the user.

A live query for the public sample `packaging==26.4` returned zero matches during development. Controlled test data covered positive matching and candidate selection. The empty live response only verified connectivity and the empty-result path.

## Step 6 — Compare revisions and detect Risk Awakening

The comparison engine accepts a base and head snapshot for the same project. Each snapshot contains a project name, revision identifier and findings. Each finding identifies a package, version, advisory ID, status and evidence path. Optional inputs include a candidate upgrade, CVSS, EPSS and KEV membership.

1. Validate the project, revision, package version, evidence and optional scoring inputs.
2. Match findings by normalized package name and advisory ID. Reject duplicate identities within a snapshot.
3. Treat missing supporting path evidence as unknown.
4. Flag an awakening when a dormant finding becomes reachable or exposed and its version string stays unchanged.
5. List findings missing from the head separately. Disappearance alone does not establish that a problem was fixed.
6. Sort awakenings first, then prioritize by score and apply the release policy.

### Worked example

| Field | Base | Head |
| --- | --- | --- |
| Fictional revision | `204f1dc` | `cf84b13` |
| Package | orbit-parser 1.0.0 | orbit-parser 1.0.0 |
| Advisory | DEMO-01 | DEMO-01 |
| Verdict | Dormant | Exposed |
| Evidence | No recorded route | Fictional import route passes the form to the parser |

The bundled example uses Python AST inspection of two fixed return expressions in [backend/evidence.py](backend/evidence.py). Imported application paths come from supplied reports. The application does not derive full call graphs or taint flows from arbitrary repositories.

## Step 7 — Calculate priority and the merge decision

The score is a prioritization heuristic. It does not estimate the probability that a particular deployment will be compromised.

| Input | Contribution |
| --- | --- |
| Reachable or exposed | 35 points |
| Exposed | 25 additional points |
| CVSS | 1.5 times the 0–10 value |
| EPSS | 15 times the 0–1 probability |
| KEV membership | 10 points when true |

For DEMO-01, the head score is **90.7 out of 100** from `35 + 25 + 1.5 × 9.8 + 15 × 0.4 + 10`. Fixed findings score zero. Unknown findings and non-fixed findings with incomplete scoring inputs remain unscored.

| Decision | Rule | CLI exit code |
| --- | --- | --- |
| Block | Any exposed finding or same-version awakening | 1 |
| Review | No block, but reachable, unknown, unscored, missing or empty findings | 2 |
| Pass | No block or review condition applies | 0 |

Execution failures can also return 1. Check the JSON report and error output before interpreting a failed CLI run. A pass applies only to the evidence supplied.

## Step 8 — Assemble the eleven dashboard views

The main navigation and review state live in [frontend/app/page.tsx](frontend/app/page.tsx). The graph component is in [graph.tsx](frontend/app/graph.tsx).

| View | What the user can do |
| --- | --- |
| Overview | See the active revision, gate, awakening summary, verdict totals and priority queue |
| Repositories | Import a manifest or compare two JSON snapshots, optionally attaching inventory |
| ChainMap | Explore declared dependencies and inspect neighboring components |
| Risk Court | Filter findings and inspect reported evidence and scoring inputs |
| Evidence paths | Switch between base and head evidence for the selected finding |
| Digital Twin | Model a verified upgrade, disabling affected routes or validating inputs without altering the saved review |
| FixGuide | Read manual remediation guidance, track verification and download a finding-specific guide |
| WatchTower | Browse locally saved reviews and reopen a previous comparison |
| MergeGuard | Inspect release decisions and missing evidence |
| Evidence vault | Export reports and verify locally signed passports |
| Copilot | Ask about evidence, priority, changes or candidate upgrades using local rules or an optional model |

The dashboard was tested on desktop and mobile widths. Screenshot inspection exposed a collision between the fixed verdict label and Tailwind positioning. Verdict classes were renamed and a browser regression check was added for overlapping overview cards.

## Step 9 — Replace automatic fixing with FixGuide

The original design included an experimental Docker-based test runner. After the scope changed to developer guidance, the runner and its two dedicated tests were removed. The final application retains comparison of existing test reports. Docker configuration remains available for hosting the application.

[frontend/app/guide.tsx](frontend/app/guide.tsx) implements the final workflow.

1. Select a finding and click **Open guide**.
2. Read the package, installed version, advisory, revision, verdict transition and priority.
3. Inspect a reported path when supported by the evidence. Otherwise, review the available notes and uncertainty.
4. Check any declared parent packages and the candidate version. If no candidate was supplied, consult the maintainer’s guidance.
5. Follow status-specific manual steps covering applicability, dependency constraints, release notes, compatibility, tests and rollout.
6. In **Terminal guide**, confirm the manager used by the actual checkout. Inspect the current dependency before applying a candidate on a branch. For an SBOM or ambiguous manifest, choose the manager explicitly. Each block has a copy button. ChainTrace never executes the commands.
7. Record four self-reported checks covering the environment, constraints, test results and fresh deployment evidence.
8. Download a text guide containing the evidence, terminal steps, recommended actions and current checklist state.

Command references are available for [pip install](https://pip.pypa.io/en/stable/cli/pip_install/), [uv locking and syncing](https://docs.astral.sh/uv/concepts/projects/sync/) and [Poetry update](https://python-poetry.org/docs/cli/#update).

Checklist progress is scoped to the browser, review, package, advisory and version. Switching findings keeps their progress separate. Resetting a checklist or completing every item leaves the stored verdict and merge gate unchanged.

FixGuide also reads coverage.py JSON in the browser and compares two JUnit XML reports through the API. These tools show recorded lines, failures, skipped tests, new failures and missing cases. The example after-report intentionally contains one failed test. Coverage and checklist entries do not independently verify a fix.

## Step 10 — Store reviews, sign evidence and expose the API

The API stores reviews in SQLite and uses a digest of the normalized input to identify repeated submissions. On Windows the default data directory is `%LOCALAPPDATA%\ChainTraceLocal`, outside the OneDrive project folder. Set `CHAINTRACE_DATA` to choose another private directory.

The database and local signing key are unencrypted. The key is created on first signing or verification. Keep the directory private. The service has no user authentication and is intended for loopback use.

| API | Purpose |
| --- | --- |
| `POST /api/scan` | Build an inventory and optionally query OSV |
| `POST /api/compare-commits` | Compare supplied base and head snapshots |
| `GET /api/scans` | List saved reviews |
| `GET /api/scans/{sid}` | Read a review or the special demo record |
| `GET /api/scans/{sid}/{section}` | Retrieve dependencies, findings, reported call paths, passport, SARIF or draft OpenVEX |
| `POST /api/verify` | Check a passport against the local workspace key |
| `POST /api/simulate` | Calculate a hypothetical review without saving it |
| `POST /api/remediate` | Compare uploaded JUnit results. The historical route name remains |
| `POST /api/summary` | Request an optional local Ollama summary |
| `GET /api/copilot/config` | Check whether Gemini is configured for this connection |
| `POST /api/copilot/gemini` | Explicitly request a cloud answer about a saved scan |

A signed passport binds the exported review to the local signing key. A modified payload fails verification. A valid signature cannot establish whether an upstream claim was accurate. Review draft exports before sharing them.

## Step 11 — Add monitoring, CI and deployment options

- **WatchTower.** [backend/watch.py](backend/watch.py) reads a baseline and monitors a local head snapshot for changes. While running, it compares each new snapshot to the previous one. The dashboard refreshes history every 30 seconds. The watcher must be started separately.
- **GitHub Actions.** [The workflow](.github/workflows/chaintrace.yml) runs tests and the frontend build. Its PR gate expects `release.json` on both revisions, runs the base revision’s engine and uploads a review artifact when available. No GitHub run was performed.
- **Copilot.** Open [Repository chat](http://localhost:3000/#Copilot). **Send** answers questions locally using the current scan, inventory, advisory aliases, verdicts and saved paths. Ask "Which packages have the most findings?", choose a finding and ask "How do I fix it with pip?" Follow-up questions use the current selection. The tab retains up to 40 turns in memory for the current conversation. Switching scans isolates the conversation. Clear chat or reload to discard it.
- **Optional model.** **Ask local model** sends the question, up to three previous turns and a bounded set of scan evidence to Ollama. Native runs use the local loopback address. Docker Compose uses `host.docker.internal:11434`. The model defaults to `llama3.2:3b` and can be set with `CHAINTRACE_MODEL`. No model is bundled. If Ollama is unavailable the app shows a local scan answer. The assistant has no shell access and cannot alter a verdict. Review generated answers against the saved evidence.
- **Docker.** [Dockerfile](Dockerfile) builds the frontend and packages the Python service. [compose.yaml](compose.yaml) maps the service to loopback port 8790 and stores data in a named volume. Docker and Ollama were unavailable for live validation.

### Optional Gemini answers in Copilot

**Send** stays local. Questions such as "what is meant by unknown finds" use the saved report to explain the verdict and summarize the reasons. **Ask local model** still uses Ollama.

1. Create a [Gemini API key](https://aistudio.google.com/apikey) and check model access and billing.
2. Set `GEMINI_API_KEY` in the root `.env` for Docker Compose. The backend uses the [Google Gen AI SDK](https://ai.google.dev/gemini-api/docs/quickstart). Override `CHAINTRACE_GEMINI_MODEL` to change the default `gemini-3.5-flash-lite`.
3. Run `docker compose up -d` at the repository root and refresh [Copilot](http://localhost:3000/#Copilot). For a native run, set the same environment variables in the process launching the backend, restart the server and access it through localhost.
4. **Ask Gemini** appears when a backend key is present. It sends the current question, up to three previous Gemini turns and selected report data to Gemini. The report may include project and revision identifiers, dependency names, advisory IDs, file paths and analysis notes. The app excludes source snapshots and earlier local-only chat messages. Review your data-sharing policy before using it. The key stays on the server. Keep this local dashboard behind the default loopback binding.
5. If Gemini is unavailable or rejects the request, the UI shows the local answer with a notice. To disable cloud requests, remove the key from the backend environment and restart it.

## Step 12 — Build, test and package the release

The validation results below were recorded during development. The documentation pass did not rerun the application suite.

| Check | Recorded result |
| --- | --- |
| Next.js production build and TypeScript | Passed |
| Final Python suite | 19 tests passed |
| Headless Edge workflow | All 11 views passed |
| FixGuide | Download contents, per-finding progress, reload persistence, reset and unchanged merge gate verified |
| Evidence handling | Tampered passport rejected and simulation left the saved review unchanged |
| Responsive layout | Final FixGuide width measured 390 pixels in a 390-pixel viewport |
| Python lint | Ruff checks passed |
| Local service | Dashboard returned HTTP 200 and the live FixGuide opened on port 8795 |
| Archive | The release files passed ZIP integrity checks, including guide source and compiled UI |

An earlier intermediate suite contained 19 tests. Two covered the retired Docker test runner. After the runner was removed, one more test was added for unversioned packages, bringing the total to 18. The later pyproject.toml import test brings the total to 19. Edge checks run separately against a temporary database.

The background server initially reported logging errors after its launching terminal detached. It was restarted with separate output and error logs. The local dashboard and API were then checked again.

The final ZIP contains application sources, compiled frontend assets, dependency manifests, examples, tests, deployment configuration and setup instructions. It excludes the virtual environment, installed JavaScript dependencies, caches, local databases, logs and signing keys. Use `CHAINTRACE-Final.zip` for the guidance-based release. `ChainTrace-2.zip` is an earlier build.

## Step 13 — Run and demonstrate the project

Open PowerShell from the project root. A fresh setup needs uv and internet access for dependency installation.

```powershell
.\start.ps1
```

After frontend source changes, rebuild with `.\start.ps1 -Rebuild`. If the environment and frontend export already exist, `.\.venv\Scripts\python.exe -m backend` starts the service directly. Use one server instance on port 8795.

1. Open the [dashboard](http://127.0.0.1:8795/) and choose **Load fictional demo**.
2. Select **orbit-parser** and compare Base and Head in **Evidence paths**.
3. Open **Digital Twin**, simulate a verified upgrade and compare the projected gate with the saved decision.
4. Open **FixGuide**, mark one checklist item and download the guide.
5. Import `examples/before.xml`, `examples/after.xml` and `examples/coverage.json` to demonstrate test evidence.
6. Download a signed passport in **Evidence vault** and verify it in the same workspace.
7. Use **Repositories** to compare `base.json` and `head.json` with `examples/uv.lock` attached. Open **ChainMap** and then return to the saved review through **WatchTower**.

Run these commands separately from the project root to reproduce the checks.

```powershell
.\.venv\Scripts\python.exe -m unittest discover -v
.\.venv\Scripts\python.exe -m tests.browser
.\.venv\Scripts\python.exe -m backend.engine base.json head.json
.\.venv\Scripts\python.exe -m backend.watch base.json head.json --once
```

The browser suite requires Microsoft Edge. The demo CLI intentionally returns 1 because the fictional release is blocked. The watcher command imports one review into local history.

## Final scope and limitations

ChainTrace supports a developer-led release review from dependency inventory through manual remediation planning. Its strongest demonstration is that a release decision can change while the package version stays constant.

Real application reachability and input-flow claims depend on supplied evidence. The application does not independently discover exploitable paths in arbitrary code, patch dependencies, execute imported repositories or certify remediation. Live Docker deployment, remote GitHub execution and Ollama inference remain unverified. These limits should be included in any project presentation.


## ZIP import and size limits

Open the root URL for Overview, then choose New review and Project ZIP. Choose the desired manifest if more than one is available. Click Build inventory. ZIP archives up to 250 MB and 30,000 entries are inspected in the browser. The selected manifest may be up to 20 MB uncompressed. The local API accepts JSON requests up to 25 MB including encoding overhead. Large project folders can also be selected directly. Package names without exact versions are inventoried without guessing versions or sending them to OSV.


## Repository selection and ChainMap

Choose Project folder, Project ZIP or Manifest. The selection panel shows the source,
manifest path and file size. For a multi-project folder, choose the desired manifest.
A selection stays available while navigating the dashboard. Select Build inventory
to store the parsed result in SQLite. After saving, Repositories shows the active
inventory and a shortcut to ChainMap. Reloading before submission clears local file access.

In addition to lockfiles, requirements and CycloneDX, pyproject.toml supports project.dependencies
and a Poetry package-name fallback. Only the selected manifest is read. Referenced
requirements files must be selected separately.

In ChainMap, search a name or version, filter packages, or select a package in the graph
or list. Required by follows incoming links and Depends on follows outgoing links.
Show path displays a shortest recorded route from a package with no recorded parents.
Focus on neighbors limits the map to direct links. The graph is paged for larger inventories.
Details use the full inventory. The download control exports the visible graph as PNG.
A flat inventory has dashed project membership lines and no inferred package dependencies. Load a lockfile or CycloneDX with dependency records
to see those connections. Finding highlights require matching package names and versions.


## Workshop acceptance test

Use [ChainTrace-Workshop.zip](ChainTrace-Workshop.zip) as a data-only fixture.
Generate another archive from [the reusable prompt](ChainTrace-Test-Prompt.md)
or reproduce the bundled one with `python examples/make_workshop.py`.

1. Open Repositories and select Project ZIP. Choose workshop/uv.lock.
2. Click Compare bundled revisions. This requires base.json and head.json alongside the manifest. It imports supplied evidence without a network lookup. Expect 8 packages, 9 declared links, 6 fictional findings, one awakening and a blocked release.
3. In ChainMap select studio-store and inspect Show path. Try studio-reader in Risk Court, Evidence paths and FixGuide. The fictional score is 90.7. Extract the archive to import before.xml, after.xml and coverage.json separately.
4. For a distinct public advisory lookup choose the same ZIP and select public-example/requirements.txt. Opt into OSV and click Build inventory. No installation is needed. The live results depend on the service and have unknown application exposure.

When the browser supports the directory picker, Project folder scans entries asynchronously and skips dependency and cache directories before entering them. The alternate picker uses the browser's built-in directory enumeration, which can take time before the page receives any results. If the system dialog stalls, select a single file or a ZIP instead. Matching snapshots are only read for the explicit bundled comparison.

Dashed lines show a project listing a package. Solid arrows are relationships from a single imported manifest. ChainMap does not infer links between unrelated saved repositories.
