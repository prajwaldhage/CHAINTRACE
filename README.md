<div align="center">

# ChainTrace

### Software Supply Chain Intelligence & Exploitability-Aware Triage Platform

**Don't just detect vulnerabilities. Trace the risk. Verify the fix. Prevent the breach.**

[![Problem Statement](https://img.shields.io/badge/Problem%20Statement-R5-blue?style=for-the-badge)](https://github.com/)
[![Event](https://img.shields.io/badge/Hackathon-Technex--26%20CSI-orange?style=for-the-badge)](https://github.com/)
[![Stack](https://img.shields.io/badge/Stack-Next.js%20%7C%20FastAPI%20%7C%20Python%20AST-green?style=for-the-badge)](https://github.com/)
[![Exports](https://img.shields.io/badge/Standards-CycloneDX%20%7C%20OpenVEX%20%7C%20SARIF-purple?style=for-the-badge)](https://github.com/)

</div>

---

## Project Information

- **Project Name:** ChainTrace
- **Problem Statement:** R5

### Team Members

| # | Name | Email |
| :-: | :--- | :--- |
| 1 | **Prajwal Dhage** | psdhage1@gmail.com |
| 2 | **Harsh Singh** | harshsinghx707@gmail.com |
| 3 | **Tanish Dhage** | tanishdhage93@gmail.com |
| 4 | **Vansh Tarwani** | tarwanivansh2009@gmail.com |

---

## Table of Contents

- [Project Information](#project-information)
- [Problem Statement](#problem-statement)
- [Real-World Impact](#real-world-impact)
- [Solution: ChainTrace](#solution-chaintrace)
  - [Core Lifecycle](#core-lifecycle)
  - [The 8 Core Modules](#the-8-core-modules)
  - [Unique Differentiators](#unique-differentiators)
  - [Verdict Classification System](#verdict-classification-system)
- [System Architecture Diagram](#system-architecture-diagram)
- [Functional Block Diagram](#functional-block-diagram)
- [Risk Scoring Algorithm](#risk-scoring-algorithm)
- [Technology Stack](#technology-stack)
- [Project Structure](#project-structure)
- [API Reference](#api-reference)
- [Getting Started](#getting-started)
- [Demo Scenario: Traditional Scanner vs. ChainTrace](#demo-scenario-traditional-scanner-vs-chaintrace)
- [Limitations & Scope](#limitations--scope)

---

## Problem Statement

### Exploitability-Aware Software Supply-Chain Reachability and Vulnerability Triage

Modern applications rely on extensive ecosystems of direct and transitive open-source packages. Conventional scanners flag packages by version or manifest matches without determining whether vulnerable code can actually be reached during execution, causing alert fatigue, delayed remediation of exploitable weaknesses and unnecessary upgrades that risk breaking dependent systems.

The challenge is to develop an exploitability-aware analysis and vulnerability-triage solution that analyses dependency graphs, call paths and data flows from untrusted entry points to vulnerable library functions, distinguishes reachable risks from dormant dependencies, generates verifiable, machine-readable justifications and prioritizes minimal-impact remediation.

---

## Real-World Impact

Traditional version-based scanners treat every installed vulnerable package as an immediate emergency. In real engineering teams, this leads to:

1. **Severe Alert Fatigue:** Hundreds of CVEs flood dashboards for libraries whose vulnerable functions are never imported or called.
2. **Delayed Remediation of Real Threats:** Genuinely exploitable vulnerabilities get buried beneath low-risk noise from dormant transitive dependencies.
3. **Breaking Upgrades:** Developers blindly bump major dependency versions to silence alerts, risking production regressions and broken APIs.
4. **Silent Risk Awakening:** Code changes in a new commit can expose an already-installed dormant vulnerability without changing any dependency version — completely invisible to manifest-only scanners.

**ChainTrace** shifts security from noisy manifest matching to **evidence-backed, exploitability-aware triage**, helping teams focus first on real threats, preserve stability with minimal-impact upgrades, and generate auditable compliance reports (OpenVEX, SARIF, CycloneDX SBOM).

---

## Solution: ChainTrace

**ChainTrace** is a closed-loop **Software Supply Chain Security Ecosystem** built around deterministic static analysis, graph traversal, taint tracking, and verifiable evidence generation.

### Core Lifecycle

| Traditional Scanner | ChainTrace |
| :--- | :--- |
| `Scan → Detect → Report → End` | `Discover → Trace → Prioritize → Simulate → Fix → Verify → Prevent → Monitor` |

---

### The 8 Core Modules

| Module | Name | Responsibility |
| :-: | :--- | :--- |
| **01** | **ChainMap** | Parses repositories, lockfiles, and manifests to map direct & transitive dependencies and generate CycloneDX SBOMs. |
| **02** | **ThreatIntel** | Aggregates OSV.dev, GitHub Advisory Database, CVSS, FIRST EPSS, CISA KEV, and curated vulnerable-function symbol mappings. |
| **03** | **ReachEngine** | Builds Python AST-based call graphs and runs BFS/DFS traversal from public entry points to vulnerable library functions. |
| **04** | **FlowTrace** | Tracks untrusted data flow (sources → propagation → sinks) using taint analysis rules to distinguish external exposure from trusted constants. |
| **05** | **RiskCourt** | Issues deterministic, evidence-backed verdicts (`Exposed`, `Reachable`, `Dormant`, `Unknown`, `Fixed`) with confidence and reasoning. |
| **06** | **FixLab** | Evaluates candidate upgrades (patch/minor/major) and recommends the smallest compatible upgrade verified via isolated tests. |
| **07** | **MergeGuard** | Acts as a CI/CD pull-request gate to catch newly introduced vulnerabilities or newly reachable dormant risks before merge. |
| **08** | **WatchTower** | Continuously monitors advisories, dependency updates, and commit diffs to flag risk regressions over time. |

---

### Unique Differentiators

1. **Risk Awakening Detector**
   - Compares call graphs and taint results across two Git commits.
   - Detects when a previously **dormant** vulnerability becomes **reachable/exposed** purely due to new application code — even when dependency versions remain unchanged.
2. **Vulnerability Digital Twin (What-If Simulator)**
   - Allows developers to simulate upgrading a package, disabling an endpoint, or adding input validation in a read-only sandbox before modifying real code.
3. **Proof-Carrying Security Verdicts (Evidence Passport)**
   - Every verdict is backed by machine-readable evidence containing the CVE/GHSA ID, package version, commit hash, entry point, call path, file/line numbers, analysis limitations, and scanner version. Exportable as **OpenVEX** and **SARIF**.
4. **Runtime Witness (Hybrid Verification)**
   - Combines static call-graph analysis with optional controlled test instrumentation (`sys.setprofile` + `pytest`) to cross-check observed execution paths.
5. **Minimum Fix Optimizer**
   - Identifies the smallest set of parent/direct dependency upgrades that resolves the maximum number of transitive vulnerabilities.
6. **AI Security Copilot (Explanation Layer Only)**
   - Answers natural-language questions strictly from existing graph and evidence records. **Security verdicts are always deterministic — never hallucinated by AI.**

---

### Verdict Classification System

| Verdict | Meaning | Recommended Action |
| :--- | :--- | :--- |
| **Exposed** | Reachable from a public entry point with untrusted data flow or confirmed exposure conditions. | **Fix immediately** |
| **Reachable** | Static call path exists from a root-module entry point to the vulnerable function; external input not yet proven. | **Investigate & patch** |
| **Dormant** | Vulnerable package is declared/installed, but no execution path exists within the analyzed scope. | **Monitor / deprioritize** |
| **Unknown** | Incomplete call graph, dynamic/lazy import, or missing advisory-to-symbol mapping. Never falsely marked safe. | **Manual review** |
| **Fixed** | Previously detected vulnerability is no longer present after upgrade or remediation. | **Verified safe** |

---

## System Architecture Diagram

```mermaid
flowchart TB
    subgraph INPUT["1. Ingestion Layer"]
        A1["Git Repository / ZIP Upload"]
        A2["Lockfiles & Manifests<br/>(requirements.txt, bom.json)"]
    end

    subgraph CORE["2. ChainTrace Analysis Core"]
        B1["ChainMap<br/>Dependency Graph & SBOM"]
        B2["ThreatIntel<br/>OSV + CVSS + EPSS + KEV<br/>+ Symbol Mapping"]
        B3["ReachEngine<br/>Python AST & Call Graph"]
        B4["FlowTrace<br/>Taint & Data-Flow Analysis"]
    end

    subgraph DECISION["3. Triage & Evidence Engine"]
        C1["RiskCourt<br/>Deterministic Verdict Engine"]
        C2["Evidence Store<br/>(SQLite / PostgreSQL)"]
        C3["Risk Awakening Detector<br/>(Commit Diff Analyzer)"]
    end

    subgraph ACTION["4. Remediation, Automation & UI"]
        D1["FixLab & Digital Twin<br/>What-If Simulation & Upgrade Plan"]
        D2["Evidence Vault<br/>OpenVEX / SARIF / CycloneDX"]
        D3["MergeGuard & WatchTower<br/>CI/CD Gate & Monitoring"]
        D4["Next.js Dashboard &<br/>Evidence-Backed AI Copilot"]
    end

    A1 --> B3
    A2 --> B1
    B1 --> B2
    B2 --> B3
    B3 --> B4
    B1 --> C1
    B2 --> C1
    B3 --> C1
    B4 --> C1
    C1 --> C2
    C2 --> C3
    C2 --> D1
    C2 --> D2
    C2 --> D3
    C2 --> D4
```

---

## Functional Block Diagram

```text
+-------------------+     +-----------------------+     +------------------------+
|  Source Code /    |     |  ChainMap             |     |  ThreatIntel           |
|  ZIP / Git Repo   |---->|  - Parse manifests    |---->|  - Query OSV.dev       |
|  & Lockfiles      |     |  - Build dep graph    |     |  - Enrich CVSS/EPSS    |
+-------------------+     |  - Generate SBOM      |     |  - Map vuln symbols    |
                          +-----------------------+     +-----------+------------+
                                                                    |
                                                                    v
+-------------------+     +-----------------------+     +------------------------+
|  RiskCourt        |     |  FlowTrace            |     |  ReachEngine           |
|  - Assign verdict |<----|  - Trace sources      |<----|  - Parse Python AST    |
|  - Compute score  |     |  - Track propagation  |     |  - Resolve imports     |
|  - Log evidence   |     |  - Check sinks        |     |  - BFS/DFS call paths  |
+---------+---------+     +-----------------------+     +------------------------+
          |
          +-------------------------------+-------------------------------+
          |                               |                               |
          v                               v                               v
+-------------------+           +-------------------+           +-------------------+
|  FixLab / Twin    |           |  Evidence Vault   |           |  Dashboard &      |
|  - Min upgrade    |           |  - OpenVEX JSON   |           |  AI Copilot       |
|  - What-if preview|           |  - SARIF report   |           |  - ChainMap UI    |
|  - Re-scan verify |           |  - Evidence JSON  |           |  - Risk Awakening |
+-------------------+           +-------------------+           +-------------------+
```

---

## Risk Scoring Algorithm

ChainTrace first classifies every finding using **deterministic evidence rules**, then ranks findings using a normalized (0–100) weighted priority heuristic:

$$R = 0.35A + 0.25T + 0.15S + 0.15E + 0.10K$$

| Variable | Meaning | Weight |
| :-: | :--- | :-: |
| **$A$** | Reachability Score (static path confidence) | `0.35` |
| **$T$** | Untrusted Data Exposure (taint flow score) | `0.25` |
| **$S$** | Normalized CVSS Severity | `0.15` |
| **$E$** | FIRST EPSS Exploitation Probability | `0.15` |
| **$K$** | Known Exploitation Indicator (CISA KEV) | `0.10` |

> **Safety Rule:** Findings with `Unknown` evidence (e.g., missing vulnerable-function mapping or dynamic imports) are surfaced separately for manual review and are **never** treated as zero risk.

---

## Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend** | Next.js, TypeScript, Tailwind CSS, shadcn/ui, Cytoscape.js, Recharts |
| **Backend** | Python, FastAPI |
| **Static & Graph Analysis** | Python `ast`, Jedi, NetworkX, Semgrep (taint rules) |
| **Dependency & Vulnerability Intel** | pip / CycloneDX SBOM, OSV.dev API, GitHub Advisories, EPSS, KEV |
| **Runtime Verification** | `sys.setprofile`, `pytest` (optional controlled sandbox) |
| **Database & Jobs** | SQLite / PostgreSQL, Docker Compose |
| **AI Copilot (Optional)** | Gemini API (`google-genai`), OpenAI, or local Ollama (`llama3.2:3b`) |
| **Security Exports** | CycloneDX SBOM, OpenVEX, SARIF |

---

## Project Structure

```text
CHAINTRACE/
├── frontend/                  # Next.js dashboard, ChainMap, ReachEngine, Digital Twin, Copilot UI
├── backend/                   # FastAPI server, AST analyzer, OSV matcher, RiskCourt & exporters
│   ├── main.py
│   └── Dockerfile
├── docs/                      # Architecture explanations & UI review assets
├── examples/                  # Sample demo repositories for reachability testing
├── tests/                     # Automated test suites
├── docker-compose.yml         # Full-stack orchestration (frontend + backend)
├── .env.example               # Environment variable template
├── requirements.txt           # Python dependencies
└── README.md
```

---

## API Reference

| Method | Endpoint | Description |
| :-: | :--- | :--- |
| `POST` | `/api/scan` | Upload a repository ZIP / manifest and trigger a new scan |
| `GET` | `/api/scans/{id}` | Retrieve scan status, metrics, and coverage summary |
| `GET` | `/api/scans/{id}/dependencies` | Get the resolved direct/transitive dependency graph |
| `GET` | `/api/scans/{id}/call-graph` | Fetch the static AST call graph |
| `GET` | `/api/scans/{id}/findings` | List classified OSV findings with verdicts and scores |
| `GET` | `/api/findings/{id}/evidence` | Retrieve full evidence passport & call paths |
| `POST` | `/api/compare-commits` | Detect **Risk Awakening** between two scans/commits |
| `POST` | `/api/simulate` | Run read-only **Digital Twin** what-if remediation simulation |
| `GET` | `/api/export/vex` | Export machine-readable OpenVEX report |
| `GET` | `/api/export/sarif` | Export SARIF report for CI/CD integration |

---

## Getting Started

### Prerequisites
- [Docker Desktop](https://www.docker.com/products/docker-desktop/)
- Optional: Gemini API Key (from Google AI Studio) or local Ollama (`llama3.2:3b`) for AI Copilot

### Setup & Run

1. **Clone the repository**
   ```bash
   git clone https://github.com/<your-username>/CHAINTRACE.git
   cd CHAINTRACE
   ```

2. **Configure environment variables**
   Copy `.env.example` to `.env` and add your preferred Copilot provider:
   ```env
   GEMINI_API_KEY=your_gemini_api_key_here
   CHAINTRACE_GEMINI_MODEL=gemini-3.8-flash
   # Optional local fallback
   CHAINTRACE_MODEL=llama3.2:3b
   ```

3. **Start the platform with Docker Compose**
   ```bash
   docker compose up -d --build
   ```

4. **Open the dashboard**
   - Frontend UI: `http://localhost:3000`
   - Backend API: `http://localhost:8000`

---

## Demo Scenario: Traditional Scanner vs. ChainTrace

When scanning a multi-module Python repository containing outdated dependencies:
- **Traditional Scanner:** Flags every outdated package equally as an urgent alert (high alert fatigue).
- **ChainTrace:**
  - Separates **Exposed** (active external exposure) and **Reachable** (proven static call path, e.g., `app.py -> services/shipping.py -> yaml.load`) findings from **Dormant** (unused) packages.
  - Explicitly flags advisories lacking verified symbol mappings as **`Unknown`** (`VULNERABLE_SYMBOL_UNKNOWN`) rather than falsely claiming they are safe.
  - Enables **what-if remediation simulation** so teams verify fixes without mutating saved verdicts.

---

## Limitations & Scope

- **Language Focus:** The prototype targets the **Python** ecosystem using a subset AST static analyzer (`python-subset-1`).
- **Dynamic Dispatch:** Reflection, lazy imports, or unsupported statements are explicitly recorded as limitations and classified as `Unknown` rather than ignored.
- **Vulnerable Symbol Mappings:** Function-level reachability checks rely on curated, reviewed advisory-to-symbol mappings; unmapped advisories remain `Unknown` for manual review.
- **Deterministic Verdicts:** All security verdicts are produced by deterministic analysis rules. The AI Copilot only explains existing evidence records.

---

<div align="center">

**Built for Technex-26 CSI Hackathon — Problem Statement R5**

*ChainTrace — Trace the risk. Verify the fix. Prevent the breach.*

</div>