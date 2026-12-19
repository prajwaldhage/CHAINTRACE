# CLAUDE.md --- CHAINTRACE Engineering Instructions

## 1. Project identity

**Project:** CHAINTRACE\
**Purpose:** An exploitability-aware software supply-chain security
platform for dependency intelligence, function-level reachability
analysis, evidence-based vulnerability triage, and verified remediation.

**Product principle:** Do not equate an installed vulnerable package
with an exploitable vulnerability. Every security verdict must be
supported by traceable evidence and explicit analysis scope.

## 2. What we are building

CHAINTRACE accepts a source repository or supported project archive and:

1.  Discovers direct and transitive dependencies.
2.  Produces or imports an SBOM.
3.  Matches dependency versions against vulnerability advisories.
4.  Maps supported advisories to vulnerable functions or symbols.
5.  Builds a function-level call graph for supported languages.
6.  analyses reachability from application entry points to vulnerable
    functions.
7.  Performs supported taint/data-flow checks for untrusted input
    reaching vulnerable sinks.
8.  Assigns a conservative, evidence-backed verdict and remediation
    priority.
9.  Recommends minimal-impact fixes and verifies them through isolated
    tests and rescanning.
10. Exports machine-readable findings and evidence.

The initial implementation should prioritize **Python repositories**. Do
not claim universal language support.

## 3. Core engineering rules

### 3.1 Evidence before conclusions

-   Never fabricate a CVE, package version, vulnerable symbol, source
    location, call path, taint flow, test result, or remediation result.
-   Keep raw scanner/advisory data separate from derived analysis.
-   Every finding should retain provenance: source, timestamp where
    available, tool/version, repository revision, and analysis scope.
-   Store file paths, line numbers, symbols, call paths, and unresolved
    edges when available.
-   Distinguish facts from heuristics and model-generated explanations.
-   LLM output must never independently determine a security verdict.

### 3.2 Conservative verdicts

Use these verdicts consistently:

-   `EXPOSED`: A supported call path from an application entry point to
    a vulnerable sink is identified, untrusted data flow is identified,
    and relevant vulnerability conditions are sufficiently supported.
-   `REACHABLE`: A supported call path to the vulnerable sink is
    identified, but exploitability conditions are incomplete or not
    established.
-   `DORMANT`: No path was found within the declared analysis scope, and
    the analysis completed sufficiently for the supported constructs.
    This is not a universal proof of safety.
-   `UNKNOWN`: Analysis is incomplete, unsupported, ambiguous, or has
    unresolved dynamic behavior.

Never convert `UNKNOWN` into `DORMANT` merely because a scanner did not
find a path. Never treat an unobserved runtime path as proof that a path
cannot execute.

### 3.3 Scope and language limitations

-   Make supported languages, frameworks, package managers, and
    constructs explicit.
-   Start with Python and a deliberately limited set of frameworks and
    package managers.
-   Handle dynamic imports, `getattr`, reflection, monkey-patching,
    decorators, callbacks, and generated code conservatively.
-   If symbol resolution or dynamic dispatch cannot be resolved, record
    an unresolved edge and downgrade certainty.
-   Do not claim complete interprocedural or whole-program analysis
    unless implemented and tested.

### 3.4 Security of repository analysis

Treat all uploaded repositories, archives, dependency metadata, and
source files as untrusted input.

-   Do not execute repository code during static analysis.
-   Validate archive paths and prevent path traversal during extraction.
-   Enforce upload size, file count, depth, and processing-time limits.
-   Run any tests or dynamic instrumentation in an isolated sandbox.
-   Sandbox defaults: no network, no secrets, non-root user, read-only
    source mount where practical, CPU/memory/time limits, and disposable
    filesystem.
-   Never expose host credentials, environment variables, Docker socket,
    or privileged host mounts to scanned code.
-   Avoid shell command construction from user-controlled strings.
    Prefer argument arrays and safe libraries.
-   Redact secrets from logs and reports.

## 4. Preferred architecture

Use a modular monolith for the hackathon MVP. Keep module boundaries
clean so workers can be separated later.

### Backend

-   Python + FastAPI
-   Pydantic request/response schemas
-   SQLAlchemy or a similarly explicit persistence layer
-   SQLite for local/demo development; PostgreSQL-compatible schema for
    deployment
-   NetworkX for graph representation and traversal
-   Python `ast` for initial static parsing
-   OSV API/client for advisory matching
-   CycloneDX-compatible SBOM generation/import
-   SARIF and OpenVEX export modules
-   Pytest for tests

### Frontend

-   Next.js + TypeScript
-   Tailwind CSS and a consistent component system
-   Cytoscape.js for dependency/call graph visualization
-   Accessible loading, empty, error, and unsupported-analysis states

### Optional integrations

-   Semgrep for supported taint rules
-   Syft for SBOM generation where available
-   GitHub API/Actions for repository and pull-request workflows
-   Redis/RQ only if asynchronous job processing is needed
-   LLM provider only for explanations and evidence-grounded Q&A

Do not add infrastructure merely for appearance. A working local demo is
more valuable than a distributed architecture that does not run.

## 5. Suggested backend module boundaries

``` text
backend/
  app/
    main.py
    api/
    core/
      config.py
      logging.py
      security.py
    schemas/
    models/
    services/
      scan_orchestrator.py
      repository_ingestion.py
      dependency_resolver.py
      sbom_service.py
      advisory_service.py
      symbol_mapping.py
      call_graph.py
      taint_analysis.py
      triage_engine.py
      risk_diff.py
      remediation_planner.py
      verification.py
    exporters/
      cyclonedx.py
      sarif.py
      openvex.py
    sandbox/
    persistence/
  tests/
```

Keep parsing, analysis, verdict policy, persistence, and presentation
separate. Avoid putting all logic in API route handlers.

## 6. Data model expectations

At minimum, represent:

-   `Repository`: repository identity, source type, revision/commit,
    supported ecosystem.
-   `Scan`: status, timestamps, tool versions, analysis scope, errors,
    and summary.
-   `Component`: package name, ecosystem, version, direct/transitive
    status, dependency parent.
-   `Advisory`: identifier, affected version range, fixed versions,
    severity, references, source.
-   `VulnerableSymbol`: package/version applicability, symbol identity,
    advisory mapping provenance.
-   `EntryPoint`: framework, route/handler/function, source location.
-   `CallEdge`: caller, callee, resolution status, source location, edge
    type.
-   `DataFlowEvidence`: source, propagation steps, sink,
    confidence/limitations.
-   `Finding`: advisory-component relationship, verdict, priority,
    rationale, evidence references.
-   `Remediation`: candidate version/change, compatibility constraints,
    test results, verification state.
-   `EvidenceRecord`: immutable or append-only record of the evidence
    supporting a finding.

Use stable identifiers. Avoid storing only preformatted prose when
structured evidence can be retained.

## 7. Analysis pipeline

Implement the pipeline as explicit, observable stages:

1.  Ingest repository/archive.
2.  Validate and safely extract input.
3.  Identify ecosystem and manifests/lockfiles.
4.  Resolve dependencies or import a supplied SBOM.
5.  Generate/normalize SBOM.
6.  Query advisory sources and match affected versions.
7.  Map advisories to supported vulnerable symbols.
8.  Parse source and identify entry points.
9.  Build call graph and record unresolved edges.
10. Trace supported untrusted data flows.
11. Evaluate verdicts using deterministic rules.
12. Generate remediation candidates.
13. Optionally run isolated tests and rescan.
14. Persist evidence and export reports.

Each stage must report status, duration, warnings, and errors. Partial
analysis must be visible to users.

## 8. Risk prioritization

Do not present a heuristic score as a scientifically validated
probability.

A prototype may use a documented weighted score combining: -
reachability evidence, - untrusted-data exposure, - CVSS severity, -
EPSS likelihood, - known-exploitation information such as CISA KEV.

Keep raw inputs and normalized values. Make weights configurable and
document that the score is a prioritization heuristic. Missing data must
remain missing; it must not silently become zero. `UNKNOWN` findings
require review regardless of a low numeric score.

## 9. API and UI expectations

Use versioned, typed API contracts. Suggested endpoints:

-   `POST /api/scans`
-   `GET /api/scans/{scan_id}`
-   `GET /api/scans/{scan_id}/components`
-   `GET /api/scans/{scan_id}/findings`
-   `GET /api/scans/{scan_id}/graph`
-   `GET /api/findings/{finding_id}/evidence`
-   `POST /api/repositories/compare`
-   `POST /api/simulations`
-   `POST /api/remediations`
-   `GET /api/scans/{scan_id}/exports/sarif`
-   `GET /api/scans/{scan_id}/exports/openvex`

The UI should clearly distinguish: - confirmed evidence, - heuristic
inference, - unsupported constructs, - unresolved paths, - partial scan
results, - simulated outcomes, - verified remediation outcomes.

Do not show simulated data as live scan results. Demo fixtures must be
visibly labelled.

## 10. Testing requirements

Add tests for: - dependency parsing and direct/transitive
relationships, - advisory version-range matching, - vulnerable-symbol
mapping, - call graph construction, - direct and indirect calls, -
dynamic import and `getattr` uncertainty, - taint source-to-sink
propagation, - verdict policy, especially `UNKNOWN` versus `DORMANT`, -
risk diff across commits, - SARIF/OpenVEX schema validity, - archive
path traversal and resource limits, - sandbox isolation assumptions, -
remediation verification and failed tests.

Maintain small, labelled fixture repositories with expected outcomes.
Include negative cases and ambiguous cases, not only easy positive
examples.

## 11. Development workflow

Before implementing a feature:

1.  Read the existing code and current project documentation.
2.  Identify the module boundary and data contract.
3.  Confirm whether the requested behaviour is in MVP scope.
4.  Add or update tests.
5.  Implement the smallest complete slice.
6.  Run formatting, linting, type checks, and tests available in the
    repository.
7.  Update documentation and examples.

When modifying code: - Prefer small, reviewable changes. - Avoid
unrelated refactors. - Do not introduce placeholder success responses. -
Do not swallow exceptions silently. - Log actionable errors without
leaking secrets. - Keep configuration in environment variables and
provide a safe `.env.example`. - Pin or constrain dependencies
appropriately. - Do not commit credentials, tokens, private
repositories, or generated secrets.

## 12. Definition of done

A feature is not done merely because its UI exists.

It is done when: - the backend behaviour is implemented, - inputs are
validated, - outputs are typed and documented, - evidence and
limitations are retained, - tests cover normal, negative, and ambiguous
cases, - errors are visible and actionable, - the UI accurately
represents the backend result, - security implications have been
considered.

## 13. Product language

Use precise wording: - Say "no path found within the analysed scope,"
not "safe." - Say "runtime path observed," not "exploitable," unless
exploit conditions are established. - Say "candidate fix," until tests
and rescanning verify it. - Say "analysis incomplete" when unsupported
constructs prevent a conclusion. - Never claim CHAINTRACE guarantees
security or detects every vulnerability.
