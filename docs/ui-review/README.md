# ChainTrace frontend inventory

## Before implementation

Next.js 16.5.3, React 19, TypeScript, static export and Nginx. One App Router page at / uses hash navigation with twelve views. The root layout imports Tailwind and global CSS, and ChainMap imports its own CSS. No separate image assets or other pages were present in the application source. Generated .next, out, and node_modules are build inputs/outputs, not authored routes.

| Destination | Components, information and controls preserved |
|---|---|
| Overview | Workspace header, project/revision, live polling, new review, first import/demo, progress, OSV and source details, reanalysis, merge summary, verdict counts, notes, queue and evidence |
| Repositories | Importer, ZIP, directory handle, list, drag/drop and manifest selection, progress/cancel, saved inventory, revision and baseline, bundled reports, base/head imports and samples |
| ChainMap | ChainMap, network and network-canvas. d3-force canvas with search, filters, four layouts, themes, focus, hover, drag, zoom, pan, pins, labels, settings, fullscreen, PNG, inspector, paths, neighbors, package list and finding navigation |
| ReachEngine | RunReports, event selection and pagination, summary export, coverage, limitations, package/advisory/check filters, finding details |
| Risk Court | Shared queue, verdict filter, evidence, CVSS/EPSS/KEV and source links, refresh, guide, FindingReview, multi-select, category, scope and supporting evidence |
| Evidence paths | Base/head and finding selection, Cytoscape directed graph with neighbor focus, zoom and fit, demo snippets |
| Digital Twin | Finding and action selection, simulation, reset and comparison |
| FixGuide | Guide, advisory links, manual instructions, downloadable guide, persisted verification checklist, coverage upload, JUnit comparison |
| WatchTower | Revision timeline, totals, gates, history polling and snapshot navigation |
| MergeGuard | Release policy, gate, finding navigation, missing evidence and command |
| Evidence vault | Review and graph exports, signed passport upload and verification |
| Copilot | Finding selection, question and evidence explanations, optional model response |

ThreatIntel and FlowTrace are presented inside existing views. Remediation lives in FixGuide. No standalone settings, authentication or profile routes. There are inline disclosures and a ChainMap preferences popover. Shared controls include Button (CVA, Radix Slot, tailwind-merge), lucide-react, native forms and file pickers, LiveStatus, loading and error panels.

Workspace uses React state, effects, refs, memoization, hashchange and existing browser storage. model.ts wraps /api fetches and downloads. Integrations cover revisions, scan details and progress, live jobs, provenance, runs and findings, scan/rescan/reanalyze/intelligence, categorize, compare-commits, simulate, remediate, summary, exports and verify. archive.ts and folder.ts prepare uploads locally. No new state store or data service is required.

Baseline production build, Edge browser smoke tests and independent ChainMap browser tests passed. Both desktop and narrow layouts existed, with a menu below 850px. There is no configured frontend lint script. Baseline images were captured from the running Docker dashboard on revision 29.

## Implementation report

The 12 destinations above remain the complete navigation inventory. All 12 use the new shell and visual system. The reference supplied the peach frame, warm sidebar, white workspace, serif hierarchy, pastel accents and rounded forms. The overview uses the existing project, revision and live status in place of a user profile. The arcs in Risk Awakening are decorative, hidden from assistive technology and independent of the verdict. No chart series, profile details or findings were invented.

| Area | What changed |
|---|---|
| Shared workspace | Responsive sidebar, active destination marker, project and revision header, live badge, New review action, loading and error surfaces, keyboard focus and reduced motion |
| Overview | Aligned verdict counters, merge panel, mint analysis summary, expandable source and event details, priority queue with a sticky heading and the existing notes below the findings |
| Repositories | Native inputs with visible focus, tinted upload area and selection summaries, saved inventory and comparison panels |
| ChainMap | Softer node and edge palette, 300 ms fade timing, compact toolbar, search, inspector and both themes. The stored preference and default dark canvas remain intact. |
| ReachEngine | Revision selector, coverage metrics, report filters and expandable advisory rows |
| Risk Court | Paired queue and evidence views, severity colors, monospace identifiers, CVSS/EPSS/KEV measurements and a scrollable source table with bulk review fields |
| Evidence paths | Cytoscape colors, label fonts, zoom controls and highlighted snippet text |
| Digital Twin and Copilot | Shared finding picker, action forms, results and answer panels |
| FixGuide | Connected evidence steps, parent packages, highlighted remediation guidance, manual review and verification checklist, coverage and test output |
| WatchTower and MergeGuard | Revision and decision rows with distinct icons, gate badges and readable command blocks |
| Evidence vault | Grouped export actions, upload and verification controls |

### Files and design tokens

- `frontend/app/style.css` defines the shared tokens, responsive shell, cards, tables, inputs, navigation, evidence, reports, guidance, state styling and transitions. Desktop uses a 240 px sidebar, compact laptop layouts use 210 px and narrow screens retain the existing menu. The application has no collapsed desktop mode.
- `frontend/app/page.tsx`, `button.tsx`, `ornaments.tsx` and `code-block.tsx` provide presentation markup, shared button variants, decorative SVG geometry and text-only token highlighting. Existing lucide icons are used throughout.
- `frontend/app/map.css` styles file selection and imports. `chainmap.css` styles the dependency workspace. `network.ts` supplies canvas severity colors. `network-canvas.ts` and `graph.tsx` update visual properties while retaining d3-force and Cytoscape.
- `frontend/public/fonts/` contains Latin variable WOFF2 files for Fraunces, Inter and JetBrains Mono and their OFL licenses. The fonts are served locally with system fallbacks. No new package dependencies or external font requests.
- `docs/ui-review/` contains this audit, implementation report and selected screenshots. No backend, database, API client, package manifest, lockfile, Docker configuration or analysis code changes were required.

| Token group | Values |
|---|---|
| Paper, sidebar, card | #F5F1EB, #EEE7DD, #FFFFFF |
| Ink, secondary, muted text | #252522, #85827C, #65625D |
| Peach, teal, amber | #E9A58A, #70B9B3, #EAB64D |
| Critical, High, Medium, Low, Safe, Unknown | #B42332, #DF5948, #D99A28, #5489C7, #419B78, #92949B |
| Typography | Fraunces for headings and major numbers, Inter at 14 px for body text, JetBrains Mono for technical content |
| Geometry and motion | 18 px card radius, 10 px buttons, 22 px standard card padding, 170 ms hover, 220-250 ms reveals, 300 ms graph fades |

### Validation

| Check | Result |
|---|---|
| Production build | Next.js 16.5.3 with webpack, TypeScript and static export passed before and after. |
| Browser regression | The existing Edge suites in `tests/browser.py` and `tests/chainmap_browser.py` passed before and after. Test screenshot writes were suppressed to protect existing files. Review captures were made separately. |
| Navigation and content | Compared the original and final TypeScript syntax trees. The pages array, 315 nonempty JSX text nodes, 96 JSX event handlers and 25 API, fetch and download call expressions matched after whitespace normalization. No existing image files were replaced. |
| Saved data | Compared saved revision 29 in the running Docker app. The 12 views matched for headings, control inventory, displayed finding rows, verdict counters, evidence paths, metrics, graph caption and package index where present. The same seven distinct request method and URL pairs were observed during navigation. |
| Classification | 99 findings in each capture. Exposed 0, Reachable 3, Unknown 96, Dormant 0, Fixed 0. The saved graph showed 25 components and 27 declared links. These are observations from a saved revision, not a fresh OSV run. |
| Graph integrity | Graph source matched after excluding color, font and fade timing changes. Browser tests exercised direct and transitive links, versions, shortest paths, multiple parents, cycles, hover, focus, pan, zoom, drag, search, layouts, pins, themes, fullscreen, PNG and navigation. |
| Responsive | A first mobile run identified page overflow from the records table. After containing the table, all 12 views passed page-width checks at 1440x960, 1280x800, 768x1024 and 390x844 in Edge. |
| Accessibility | Verified Tab and Enter navigation, a 3 px visible focus outline, mobile menu, disclosure activation, reduced motion and loading of all three fonts. Sampled text contrast ranged from 4.53 to 15.37 against the corresponding surfaces. Verdict text pairs ranged from 5.74 to 6.32. |
| Regression suite | All 60 tests passed with `python -B -m unittest discover -s tests`. FastAPI emitted a Starlette TestClient deprecation warning about httpx. |
| Docker | `docker compose up -d --no-deps --build frontend` passed. The existing backend remained running. Browser checks used the rebuilt frontend at http://localhost:3000. |
| Limits | No lint script is configured. Browser checks used Chromium-based Edge, with no independent Safari, Firefox, physical device or screen reader certification. The comparisons cover the saved revision and tested flows, not every possible response or user action. |

### Screenshot comparisons

The same saved project revision was open in each pair. Live countdown values and force-directed positions can vary between captures.

| View | Original | Redesigned |
|---|---|---|
| Overview | [Before](before-overview.png) | [After](after-overview.png) |
| Mobile overview | [Before](before-mobile.png) | [After](after-mobile.png) |
| Repositories | [Before](before-repositories.png) | [After](after-repositories.png) |
| ChainMap | [Before](before-chainmap.png) | [After](after-chainmap.png) and [light theme](after-chainmap-light.png) |
| ReachEngine | [Before](before-reachengine.png) | [After](after-reachengine.png) |
| Risk Court | [Before](before-risk-court.png) | [After](after-risk-court.png) |
| FixGuide | [Before](before-fixguide.png) | [After](after-fixguide.png) |
