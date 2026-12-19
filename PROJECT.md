# CHAINTRACE --- Project Specification

> **Tagline:** Don't just detect vulnerabilities. Trace the risk. Verify
> the fix. Prevent the breach.

## 1. Project overview

CHAINTRACE is an exploitability-aware software supply-chain security
platform. It analyses dependencies and application source code to
determine whether known vulnerable package functions are reachable from
application entry points, whether untrusted data can flow to those
functions, and what evidence supports each finding.

Unlike a package-version-only report, CHAINTRACE aims to provide
application-contextual triage, explainable evidence, and verified
remediation workflows.

**Hackathon problem:** Technex-26 CSI Hackathon, Problem Statement 5 ---
Software Supply Chain Security / exploitability-aware vulnerability
reachability and triage.

**Initial implementation scope:** Python repositories. Broader language
support is a future extension, not an MVP claim.

## 2. Problem statement

Modern applications rely on direct and transitive third-party
dependencies. Vulnerability scanners can identify packages whose
installed versions match known advisories, but package presence alone
does not establish whether the vulnerable code is used by the
application.

This creates several problems:

-   Large volumes of alerts with limited application context.
-   Difficulty distinguishing reachable vulnerabilities from unused
    vulnerable code.
-   Limited visibility into whether attacker-controlled input reaches a
    vulnerable function.
-   Unclear reasoning behind prioritization and remediation decisions.
-   Risk of unnecessary or disruptive dependency upgrades.
-   Existing dormant findings can become reachable after an application
    code change without any dependency version changing.

CHAINTRACE addresses these gaps through dependency intelligence, static
reachability analysis, supported data-flow analysis, conservative
triage, and remediation verification.

## 3. Product goals

1.  Inventory project dependencies, including transitive dependencies.
2.  Match installed package versions to known vulnerability advisories.
3.  Map supported advisories to vulnerable functions or symbols.
4.  Build a function-level call graph for supported Python constructs.
5.  Identify paths from application entry points to vulnerable
    functions.
6.  Identify supported untrusted-data flows from sources to vulnerable
    sinks.
7.  Produce evidence-backed, conservative vulnerability verdicts.
8.  Prioritize findings using documented security and exposure signals.
9.  Recommend minimal-impact remediation candidates.
10. Verify candidate fixes using isolated tests and rescanning.
11. Export machine-readable SBOM, SARIF, and OpenVEX outputs.
12. Detect risk changes between commits, especially when a dormant
    vulnerability becomes reachable.

## 4. Non-goals for the hackathon MVP

-   Proving that an application is completely secure.
-   Supporting every programming language or framework.
-   Perfect whole-program analysis of reflection, runtime code
    generation, monkey-patching, or arbitrary dynamic dispatch.
-   Automatically applying dependency upgrades without developer
    approval.
-   Running untrusted repository code on the host.
-   Training a custom machine-learning model.
-   Treating an LLM response as authoritative security evidence.

## 5. Target users

-   Application developers who need actionable dependency vulnerability
    reports.
-   Application security engineers who need reachability and data-flow
    evidence.
-   DevSecOps teams who want security checks in CI/CD.
-   Engineering leads who need remediation prioritization and
    change-impact visibility.

## 6. Core concepts

### 6.1 Software Bill of Materials (SBOM)

An inventory of software components used by an application, including
package identity and version. CHAINTRACE should support
CycloneDX-compatible SBOM generation or import.

### 6.2 Direct and transitive dependencies

-   **Direct:** A package explicitly declared by the project.
-   **Transitive:** A package introduced through another dependency.

The dependency graph should preserve parent relationships so a developer
can see why a component is present.

### 6.3 Vulnerability advisory

A machine-readable or curated record describing an affected package,
ecosystem, affected version range, fixed version information, severity,
references, and potentially vulnerable symbols.

### 6.4 Reachability

Whether a supported execution path exists from an application entry
point to a vulnerable function in the analysed source and dependency
model.

### 6.5 Taint/data-flow analysis

Tracking whether untrusted data from a source, such as an HTTP request
or uploaded file, can propagate to a vulnerable sink.

### 6.6 Evidence passport

A structured record that captures the advisory, component/version,
repository revision, vulnerable symbol, source locations, call path,
data-flow evidence, analysis limitations, tool versions, verdict, and
remediation state.

## 7. Verdict model

  -----------------------------------------------------------------------
  Verdict                 Definition              Suggested handling
  ----------------------- ----------------------- -----------------------
  `EXPOSED`               A supported path to a   Highest-priority
                          vulnerable sink and     investigation and
                          untrusted data flow are remediation
                          identified, with        
                          relevant vulnerability  
                          conditions sufficiently 
                          supported.              

  `REACHABLE`             A supported path to a   Prioritize
                          vulnerable sink exists, investigation and patch
                          but exploitability      planning
                          conditions are          
                          incomplete or not       
                          established.            

  `DORMANT`               No path was found       Monitor; do not claim
                          within the declared     universally safe
                          scope, and analysis     
                          completed sufficiently  
                          for supported           
                          constructs.             

  `UNKNOWN`               Analysis is incomplete, Manual review; do not
                          ambiguous, unsupported, suppress as safe
                          or has unresolved       
                          dynamic behaviour.      
  -----------------------------------------------------------------------

**Critical rule:** Absence of evidence is not automatically evidence of
absence. Unresolved dynamic dispatch, imports, reflection, callbacks, or
unsupported constructs must be represented as uncertainty.

## 8. Proposed ecosystem modules

### 8.1 ChainMap --- Dependency intelligence

Responsibilities: - Accept a Git repository, supported archive, or local
CLI input. - Identify supported manifests and lockfiles. - Resolve or
import dependency information. - Identify direct and transitive
dependencies. - Generate/import SBOM. - Preserve dependency parent
relationships.

Initial package-manager scope should be explicitly chosen based on
available time and tested fixtures.

### 8.2 ThreatIntel --- Vulnerability intelligence

Responsibilities: - Query OSV and supported advisory sources. - Match
package ecosystem, name, and installed version to affected ranges. -
Capture fixed versions, severity, references, and source provenance. -
Optionally enrich findings with CVSS, EPSS, and CISA KEV information. -
Retain missing or stale data as missing/stale rather than inventing
values.

### 8.3 ReachEngine --- Function-level reachability

Responsibilities: - Parse supported Python source using AST. - Identify
functions, imports, call expressions, and supported entry points. -
Resolve local and supported imported symbols. - Build a directed call
graph. - Find paths from entry points to mapped vulnerable functions. -
Record unresolved edges and unsupported constructs.

### 8.4 FlowTrace --- Data-flow intelligence

Responsibilities: - Define supported taint sources, propagation rules,
sanitizers, and sinks. - Track supported flows from untrusted input to
vulnerable calls. - Store source, propagation steps, sink, and source
locations. - Clearly report incomplete or unsupported flow analysis.

### 8.5 RiskCourt --- Evidence-based triage

Responsibilities: - Combine advisory, dependency, reachability, and
taint evidence. - Assign one of the four verdicts. - Produce a
human-readable rationale linked to structured evidence. - Calculate a
transparent prioritization heuristic. - Keep verdict policy
deterministic and testable.

### 8.6 FixLab --- Remediation and verification

Responsibilities: - Identify candidate fixed versions from advisory
metadata. - Check dependency constraints and known compatibility
constraints. - Prefer the smallest viable update that addresses the
finding. - Run project tests in an isolated sandbox when enabled. -
Rescan after the candidate change. - Mark a fix as verified only when
the expected advisory is no longer applicable and required checks pass.

### 8.7 MergeGuard --- CI/CD integration

Responsibilities: - Compare findings across pull requests or commits. -
Detect newly introduced vulnerabilities and newly reachable paths. -
Apply configurable policies for blocking or warning. - Attach concise
evidence to CI results.

### 8.8 WatchTower --- Continuous monitoring

Responsibilities: - Re-evaluate projects when advisory data or source
revisions change. - Maintain a risk timeline. - Notify users when
previously dormant or unknown findings change status. - Keep a record of
why a finding changed.

### 8.9 Differentiating features

**Risk Awakening Detector:** Compare analysis results across commits.
Detect when a previously dormant or unresolved vulnerable function
becomes reachable, even if dependency versions remain unchanged.

**Evidence Passport:** Give each finding a structured, reproducible
evidence bundle tied to a repository revision and tool versions.

**Vulnerability Digital Twin:** Allow users to explore hypothetical
graph or remediation changes. Clearly label results as simulated; do not
alter the actual finding until a real change is tested and rescanned.

**Runtime Witness:** Optionally record function execution during
controlled test runs. Runtime observation can confirm that a path
executed, but failure to observe a path does not prove it is impossible.

**Minimum Fix Optimizer:** Explore shared dependency upgrades that can
address multiple findings while minimizing dependency changes, subject
to compatibility and test results.

## 9. End-to-end workflow

``` mermaid
flowchart TD
    A[Repository / ZIP / CI event] --> B[Validate and ingest]
    B --> C[Dependency resolution]
    C --> D[SBOM and dependency graph]
    D --> E[Advisory matching]
    E --> F[Vulnerable symbol mapping]
    F --> G[Source parsing and entry-point discovery]
    G --> H[Call graph construction]
    H --> I[Reachability analysis]
    I --> J[Taint and exploit-condition analysis]
    J --> K{Evidence sufficient?}
    K -->|No / ambiguous| L[UNKNOWN]
    K -->|No path, sufficient scope| M[DORMANT]
    K -->|Path + relevant untrusted flow| N[EXPOSED]
    K -->|Path, conditions incomplete| O[REACHABLE]
    L --> P[Evidence store and triage]
    M --> P
    N --> P
    O --> P
    P --> Q[Remediation candidates]
    Q --> R[Isolated tests and rescan]
    R --> S[Developer review / PR]
    S --> T[Commit comparison and monitoring]
```

## 10. System architecture

``` mermaid
flowchart TB
    subgraph Input
        GH[Git repository]
        ZIP[ZIP / local CLI]
        CI[CI/CD event]
    end

    ORCH[FastAPI scan orchestrator]

    subgraph Analysis_Engine
        CM[ChainMap]
        TI[ThreatIntel]
        RE[ReachEngine]
        FT[FlowTrace]
    end

    RC[RiskCourt: deterministic verdict and prioritization]
    DB[(Evidence store: PostgreSQL / SQLite)]

    subgraph Action_Layer
        FL[FixLab]
        MG[MergeGuard]
        WT[WatchTower]
    end

    subgraph Presentation
        UI[Next.js dashboard]
        AI[Evidence-grounded AI Copilot]
        OUT[SBOM / SARIF / OpenVEX]
    end

    GH --> ORCH
    ZIP --> ORCH
    CI --> ORCH
    ORCH --> CM
    CM --> TI
    TI --> RE
    RE --> FT
    FT --> RC
    RC <--> DB
    DB --> FL
    DB --> MG
    DB --> WT
    DB --> UI
    DB --> AI
    DB --> OUT
    FL --> ORCH
    MG --> ORCH
    WT --> ORCH
```

## 11. Technology stack

  -----------------------------------------------------------------------
  Layer                   Proposed technology     Purpose
  ----------------------- ----------------------- -----------------------
  Frontend                Next.js, TypeScript     Dashboard and workflows

  Styling                 Tailwind CSS, component Consistent UI
                          library                 

  Graph visualization     Cytoscape.js            Dependency and call
                                                  graphs

  Backend                 Python, FastAPI         API and orchestration

  Parsing                 Python AST              Initial source analysis

  Graph algorithms        NetworkX                Call graph traversal

  Advisory intelligence   OSV API                 Vulnerability matching

  SBOM                    CycloneDX tooling /     Component inventory
                          Syft                    

  Taint analysis          Semgrep rules / custom  Source-to-sink analysis
                          supported rules         

  Runtime observation     Python profiling /      Controlled execution
                          pytest instrumentation  evidence

  Persistence             SQLite initially;       Scan and evidence
                          PostgreSQL-compatible   storage
                          design                  

  Testing                 Pytest                  Unit and integration
                                                  tests

  CI/CD                   GitHub Actions          Pull-request checks

  Optional jobs           Redis + RQ              Background scans if
                                                  needed

  Optional AI             Hosted LLM              Explanation and
                                                  evidence-grounded Q&A
  -----------------------------------------------------------------------

The stack is a proposal. Keep only tools that are installed, configured,
tested, and useful to the current implementation.

## 12. Suggested repository structure

``` text
chaintrace/
├── CLAUDE.md
├── PROJECT.md
├── README.md
├── frontend/
│   ├── app/
│   ├── components/
│   └── lib/
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── api/
│   │   ├── core/
│   │   ├── schemas/
│   │   ├── models/
│   │   ├── services/
│   │   ├── exporters/
│   │   ├── sandbox/
│   │   └── persistence/
│   └── tests/
├── advisory_data/
│   └── vulnerable_symbols.json
├── demo_apps/
│   ├── before/
│   └── after/
├── docs/
├── scripts/
├── .github/
│   └── workflows/
└── docker-compose.yml
```

## 13. Suggested API

  Method   Endpoint                                 Purpose
  -------- ---------------------------------------- --------------------------------
  `POST`   `/api/scans`                             Create a scan
  `GET`    `/api/scans/{scan_id}`                   Scan status and summary
  `GET`    `/api/scans/{scan_id}/components`        Dependency inventory
  `GET`    `/api/scans/{scan_id}/findings`          Triage findings
  `GET`    `/api/scans/{scan_id}/graph`             Dependency/call graph data
  `GET`    `/api/findings/{finding_id}/evidence`    Evidence passport
  `POST`   `/api/repositories/compare`              Compare commits
  `POST`   `/api/simulations`                       Run a hypothetical simulation
  `POST`   `/api/remediations`                      Create a remediation candidate
  `GET`    `/api/scans/{scan_id}/exports/sarif`     Export SARIF
  `GET`    `/api/scans/{scan_id}/exports/openvex`   Export OpenVEX

All endpoints should use typed schemas, input validation, consistent
errors, and authorization appropriate to deployment.

## 14. Risk prioritization model

A prototype may calculate a transparent heuristic:

`Priority = 0.35A + 0.25T + 0.15S + 0.15E + 0.10K`

Where: - `A` = reachability evidence score, 0--100. - `T` =
untrusted-data exposure score, 0--100. - `S` = CVSS severity normalized
to 0--100. - `E` = EPSS likelihood expressed on a documented 0--100
scale. - `K` = known-exploitation indicator, such as CISA KEV
membership, mapped to a documented value.

These weights are initial prototype assumptions, not validated
probabilities. Preserve the raw values, explain the calculation, and
calibrate against labelled test data before making strong claims.
Missing values must not silently be treated as zero. Verdict and
priority are separate: an `UNKNOWN` finding must remain visible for
review.

## 15. User interface

Suggested navigation:

1.  Overview
2.  Repositories
3.  Dependency Explorer
4.  Attack Paths
5.  Risk Triage
6.  Risk Timeline
7.  Digital Twin
8.  FixLab
9.  CI/CD Guard
10. Evidence Vault
11. AI Copilot

The dashboard should show: - total components and direct/transitive
breakdown, - advisory findings by verdict, - exposed and reachable
paths, - unknown and unsupported analysis counts, - newly awakened risks
across commits, - remediation status, - scan coverage and limitations.

Never mix mock data with live scan results without a clear label.

## 16. MVP scope and build priority

### P0 --- Core problem statement

-   Repository ingestion and safe archive handling.
-   Dependency parsing and SBOM.
-   Real OSV advisory matching.
-   A small, curated vulnerable-symbol mapping set.
-   Python AST parsing.
-   Basic entry-point and call-graph analysis.
-   Basic supported taint analysis.
-   Conservative four-state triage.
-   Evidence records and finding explanations.
-   OpenVEX and SARIF export.
-   A usable dashboard for findings and paths.

### P1 --- Hackathon differentiators

-   Risk Awakening Detector using before/after commit comparison.
-   Evidence Passport.
-   FixLab candidate upgrade and isolated test verification.
-   Interactive attack-path graph.

### P2 --- Stretch goals

-   Digital Twin simulations.
-   GitHub pull-request integration.
-   Runtime Witness.
-   Evidence-grounded AI Copilot.
-   Continuous advisory monitoring.
-   Signed evidence bundles.
-   Organization-wide blast-radius analysis.

Do not sacrifice correctness of P0 to add superficial P2 screens.

## 17. Demo plan

Use a controlled, intentionally vulnerable fixture repository.

1.  Scan the fixture and show dependency inventory and advisory matches.
2.  Select a finding and show the vulnerable symbol and call path.
3.  Show source-to-sink evidence where supported.
4.  Show the verdict and why the evidence supports it.
5.  Compare a `before` and `after` commit where a new endpoint makes an
    existing vulnerable function reachable, while dependency versions
    remain unchanged.
6.  Show the Risk Awakening alert.
7.  Generate a candidate dependency fix.
8.  Run tests in an isolated environment.
9.  Rescan and show whether the advisory is resolved.
10. Export the evidence and machine-readable report.

Use measured results from the actual fixture. Do not invent scan counts,
accuracy, speed, or test pass rates for the final presentation.

## 18. Evaluation and success metrics

Evaluate with labelled fixture repositories covering: - vulnerable
dependency present but no supported call path, - reachable vulnerable
function, - untrusted source-to-sink flow, - reachable path without
established taint, - dynamic import or `getattr` ambiguity, -
unsupported framework or construct, - newly reachable path after a
commit, - successful and unsuccessful remediation candidates.

Track: - precision and recall for supported labelled cases, -
false-positive and false-negative counts, - percentage of findings
assigned `UNKNOWN`, - unresolved call-edge count, - analysis coverage, -
scan duration, - remediation test pass/fail rate, - number of findings
whose verdict changes across commits.

## 19. Security and privacy requirements

-   Treat source repositories and archives as untrusted.
-   Prevent archive path traversal and decompression/resource
    exhaustion.
-   Do not execute scanned code during static analysis.
-   Run tests only in disposable, restricted sandboxes.
-   Disable sandbox network access by default.
-   Do not mount secrets or host credentials.
-   Use non-root execution and CPU, memory, process, and time limits.
-   Avoid logging source contents or secrets unnecessarily.
-   Validate Git URLs and prevent server-side request forgery if remote
    fetching is supported.
-   Apply access control to repositories, scans, and evidence.
-   Clearly state retention and deletion behaviour.

## 20. Risks and limitations

  -----------------------------------------------------------------------
  Risk                                Mitigation
  ----------------------------------- -----------------------------------
  Dynamic dispatch and reflection     Preserve unresolved edges; use
                                      `UNKNOWN`

  Incomplete vulnerable-symbol        Curated, version-specific mappings
  mappings                            with provenance

  False confidence from no observed   Treat runtime non-observation as
  runtime path                        inconclusive

  Advisory data unavailable or stale  Display source and freshness;
                                      retain unknown status

  False positives in call graph       Keep edge provenance and confidence

  Incompatible upgrades               Check constraints, run tests,
                                      rescan

  Malicious repository input          Safe parsing and isolated execution

  LLM hallucinations                  Ground explanations in stored
                                      evidence; no LLM verdict authority

  Over-scoped MVP                     Prioritize P0 and one strong
                                      differentiator
  -----------------------------------------------------------------------

## 21. Definition of done

The MVP is ready for demonstration when a supported Python fixture can
be ingested; dependencies and advisories are matched; at least one
curated vulnerable symbol is traced through a call graph; verdicts
distinguish `EXPOSED`, `REACHABLE`, `DORMANT`, and `UNKNOWN`; evidence
is visible; a before/after commit comparison can demonstrate risk
awakening; and reports can be exported.

All claims shown to judges must be backed by reproducible runs and
labelled test fixtures.

## 22. One-line positioning

**CHAINTRACE turns dependency vulnerability alerts into
application-specific, evidence-backed security decisions --- and
verifies that the fix actually works.**
