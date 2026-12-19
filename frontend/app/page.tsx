"use client";
import type { Manifest } from "./archive";
import { Importer, type Source } from "./importer";
import { ChainMap } from "./chainmap";
import { useEffect, useState, useMemo, useRef } from "react";
import {
  Activity,
  LoaderCircle,
  ShieldAlert, CircleHelp, Moon, CircleCheck, Box, FileClock, FileCode2, Info,
  Boxes,
  ShieldCheck,
  FolderGit2,
  GitCompare,
  Network,
  ScanEye,
  FlaskConical,
  Clock3,
  Archive,
  MessagesSquare,
  LayoutDashboard,
  ArrowUpRight,
  GitBranch,
  Upload,
  ChevronRight,
  Menu,
  Download,
  ArrowRight,
  Radio,
  AlertTriangle,
  Layers3,
  Route,
} from "lucide-react";
import { CodeBlock } from "./code-block";
import { Mark, Orbit } from "./ornaments";
import { RunReports } from "./run-reports";
import { Graph } from "./graph";
import {
  api,
  percentage,
  save,
  states,
  explain,
  type Scan,
  type Entry,
  type Row,
  type Report,
} from "./model";
import { LiveStatus, FindingReview } from "./live";
import { Guide } from "./guide";
import { Button } from "./button";

const pages = [
  "Overview",
  "Repositories",
  "ChainMap",
  "Risk Court",
  "Evidence paths",
  "Digital Twin",
  "FixGuide",
  "WatchTower",
  "MergeGuard",
  "Evidence vault",
  "Copilot",
  "ReachEngine",
];
const icons = [
  LayoutDashboard,
  FolderGit2,
  Network,
  ScanEye,
  Route,
  Boxes,
  FlaskConical,
  Activity,
  ShieldCheck,
  Archive,
  MessagesSquare,
  Activity,
];
const verdictIcons = [ShieldAlert, Route, CircleHelp, Moon, CircleCheck];
const opt = { variant: "outline" as const };
const badge = (s: string) => <span className={"tag state-" + s}>{s}</span>;
const count = (rs: Row[], s: string) => rs.filter((r) => r.status === s).length;
function upload(title: string, accept: string, fn: (f: File) => void) {
  return (
    <label>
      {title}
      <input
        type="file"
        accept={accept}
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) fn(f);
        }}
      />
    </label>
  );
}
const empty: Scan = {
  id: "",
  source: "No review selected",
  created: "",
  base: { findings: [] },
  head: { findings: [] },
  report: {
    project: "Local workspace",
    head: "New review",
    base: "",
    rows: [],
    missing: [],
    gate: "review",
  },
};
export default function Workspace() {
  const [data, set] = useState<Scan>(),
    [history, setHistory] = useState<Entry[]>([]),
    [requested, go] = useState(0),
    [active, pick] = useState(0),
    [filter, choose] = useState("all"),
    [menu, toggle] = useState(false);
  const [busy, wait] = useState(false),
    [error, fail] = useState(""),
    [notice, tell] = useState("");
  const [project, projectName] = useState(""),
    [commit, revision] = useState(""),
    [manifest, file] = useState<Manifest>(),
    [baseline, prior] = useState("");
  const scanLock = useRef(false);
  const [pending, setPending] = useState<{
    project: string;
    revision: string;
    file: string;
    phase: "preparing" | "checking";
    sources?: number;
    progress?: string;
    token?: string;
  }>();
  const scanning = !!pending;
  const token = pending?.token;
  useEffect(() => {
    if (!token) return;
    let closed = false;
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      try {
        const state = await api("scan-progress/" + token);
        if (closed || !state.stage) return;
        const progress = state.stage === "osv"
          ? `Python files selected: ${state.selected}. OSV packages checked: ${state.processed}/${state.total}. Active records: ${state.records}. Failed lookups: ${state.failures}.`
          : state.stage === "intelligence" ? "Checking FIRST EPSS and CISA KEV..."
          : state.stage === "analysis" ? "Analyzing selected Python source."
            : state.stage === "classification"
            ? `Reviewing evidence for ${state.findings} findings.`
            : state.stage === "source"
              ? `Checking source coverage for ${state.dependencies} dependencies.`
              : "Reading dependency inventory.";
        setPending(current => current && current.token === token ? {...current, progress} : current);
      } catch {
        // The upload request reports final errors independently of progress polling.
      } finally {
        if (!closed) timer = setTimeout(poll, 1000);
      }
    }
    timer = setTimeout(poll, 400);
    return () => { closed = true; clearTimeout(timer); };
  }, [token]);
  const [base, a] = useState<File>(),
    [head, b] = useState<File>(),
    [before, c] = useState<File>(),
    [after, d] = useState<File>();
  const [witness, witnessText] = useState(""),
    [assistant, answer] = useState("");
  const [question, ask] = useState("Why this verdict?"),
    [sim, projected] = useState<Report>(),
    [action, edit] = useState("upgrade"),
    [test, result] = useState<any>(),
    [old, flip] = useState(false);
  const tab = data === empty && ![0, 1, 7].includes(requested) ? 0 : requested;
  const [source, setSource] = useState<Source>();
  const [reading, readingState] = useState(false);
  function clearManifest() {
    file(undefined);
    setSource(undefined);
    prior("");
  }
  function changeSource(next?: Source, selected?: Manifest) {
    fail("");
    tell("");
    const suggested = (s?: Source) =>
      s?.kind === "Folder"
        ? s.name
        : s?.kind === "ZIP"
          ? s.name.replace(/\.zip$/i, "")
          : "Local project";
    if (!next) {
      if (project === suggested(source)) projectName("");
      if (commit.startsWith("local-")) revision("");
      clearManifest();
      return;
    }
    setSource(next);
    file(selected);
    if (selected) {
      const name = !project.trim() || project === suggested(source) ? suggested(next) : project.trim();
      const revisionName = !commit.trim() || commit.startsWith("local-")
        ? "local-" + new Date(selected.lastModified || Date.now()).toISOString().slice(0,19).replaceAll(":", "-")
        : commit.trim();
      projectName(name);
      revision(revisionName);
      void scanUpload(selected, name, revisionName, next === source ? baseline : "");
    }
  }

  async function scanUpload(selected: Manifest, name: string, revisionName: string, baseId: string, apply = false) {
    if (scanLock.current) return;
    scanLock.current = true;
    const target = { project: name, revision: revisionName, file: selected.name };
    setPending({ ...target, phase: "preparing" });
    try {
      if (apply) navigate(0);
      await run(async () => {
        const text = await selected.text();
        const python = await selected.pythonSources?.();
        const progressToken = Array.from(crypto.getRandomValues(new Uint8Array(16)),
          value => value.toString(16).padStart(2, "0")).join("");
        setPending({ ...target, phase: "checking", token: progressToken, sources: Object.keys(python?.files ?? {}).length });
        const scan: Scan = await api("scan", {
          filename: selected.name.toLowerCase(), text, python, progressToken,
          archiveHash: selected.archiveHash,
          manifestPath: selected.webkitRelativePath.split("/").slice(1).join("/") || selected.name,
          project: name, commit: revisionName, baseline: baseId, online: true,
        });
        set(scan);
        select(0);
        choose("all");
        result(undefined);
        const size = scan.bom?.components.length ?? 0;
        tell("Inventory saved. " + size + (size === 1 ? " package imported. " : " packages imported. ") +
          scanSummary(scan.scanStatus!, scan.report.rows.length) + ". " +
          (scan.notes?.filter(n => /skipped|failed/i.test(n)).join(" ") || ""));
        await refresh();
      });
    } finally {
      scanLock.current = false;
      setPending(undefined);
    }
  }
  function navigate(index: number) {
    if (active < 0 && index !== 3) {
      select(0);
      choose("all");
    }
    go(index);
    toggle(false);
    window.location.hash = pages[index];
    window.scrollTo(0, 0);
  }
  async function run(fn: () => Promise<void>) {
    wait(true);
    fail("");
    tell("");
    try {
      await fn();
    } catch (e) {
      fail(e instanceof Error ? e.message : "Request failed");
    } finally {
      wait(false);
    }
  }
  function select(i: number) {
    pick(i);
    answer("");
    witnessText("");
    projected(undefined);
    flip(false);
  }
  function load(s: Scan) {
    clearManifest();
    projectName("");
    revision("");
    prior("");
    a(undefined);
    b(undefined);
    c(undefined);
    d(undefined);
    set(s);
    select(0);
    choose("all");
    result(undefined);
    tell("");
    fail("");
  }
  function scanSummary(status: string, total: number) {
    if (status === "not_scanned") return "Not scanned";
    if (status === "failed") return "Scan failed";
    if (status === "partial") return "Partial scan: " + total + " matches";
    return total ? total + " OSV " + (total === 1 ? "finding" : "findings") : "No known vulnerabilities found";
  }
  const refresh = async () => setHistory(await api("revisions"));
  useEffect(() => {
    function sync() {
      go(
        Math.max(0, pages.indexOf(decodeURIComponent(location.hash.slice(1)))),
      );
    }
    sync();
    window.addEventListener("hashchange", sync);
    run(async () => {
      const list = await api("revisions");
      setHistory(list);
      if (list.length) load(await api("scans/" + list[0].id));
      else if (
        location.hash === "#FixGuide" &&
        sessionStorage.getItem("ct:demo") === "yes"
      )
        load(await api("scans/demo"));
      else {
        load(empty);
        if (!location.hash) navigate(0);
      }
    });
    const timer = setInterval(
      () => refresh().catch(() => fail("Local server unavailable")),
      30000,
    );
    return () => {
      clearInterval(timer);
      window.removeEventListener("hashchange", sync);
    };
  }, []);
  const r = data?.report,
    rows = r?.rows || [],
    f = rows[active],
    demo = data?.source === "Fictional demo",
    id = demo ? "demo" : data?.id;
  const [origin, setOrigin] = useState<{available:boolean; run?: {scan:string; status:string; revision:number; id:string}; evidenceCount:number}>();
  useEffect(() => {
    if (!data?.snapshot) return;
    let current = true;
    const update = () => api("scans/" + data.id + "/provenance?summary=true")
      .then(value => { if (current) setOrigin(value); })
      .catch(() => { if (current) setOrigin(undefined); });
    update();
    const timer = setInterval(update, 60000);
    return () => { current = false; clearInterval(timer); };
  }, [data?.id]);
  const graph = useMemo(() => {
    if (tab === 4) {
      const record =
        old
          ? data?.base.findings.find(
              (x) => x.id === f?.id && x.name === f?.name && x.version === f?.version,
            )
          : f;
      const p = record?.source === "OSV" && record.reachability !== "static_path"
        ? [] : record?.path || [];
      return {
        nodes: p.map((label, i) => ({ id: String(i), label })),
        edges: p.slice(1).map((_, i) => [String(i), String(i + 1)]),
      };
    }
    return { nodes: [], edges: [] };
  }, [tab, data, old, f]);
  if (!data || !r) return <main>{error || "Loading release evidence…"}</main>;
  const awake = rows.filter((x) => x.awake);
  const parentDir = (f: Manifest) =>
    f.webkitRelativePath.slice(0, -f.name.length);
  const bundled =
    source?.reports?.filter(
      (x) => manifest && parentDir(x) === parentDir(manifest),
    ) || [];
  const start = bundled.find((f) => f.name.toLowerCase() === "base.json");
  const end = bundled.find((f) => f.name.toLowerCase() === "head.json");
  async function submit(attached = false) {
    await run(async () => {
      if (attached && (!start || !end || start.size + end.size > 4000000))
        throw Error("Choose two reports with a combined size under 4 MB.");
      const shared = manifest
        ? { filename: manifest.name.toLowerCase(), text: await manifest.text() }
        : {};
      const scan = await api("compare-commits", {
        ...shared,
        base: JSON.parse(await (attached ? start! : base!).text()),
        head: JSON.parse(await (attached ? end! : head!).text()),
      });
      load(scan);
      navigate(0);
      await refresh();
    });
  }
  const picker = (
    <select
      aria-label="Finding"
      value={active}
      onChange={(e) => select(+e.target.value)}
    >
      {rows.map((x, i) => (
        <option key={i} value={i}>
          {x.name} · {x.id}
        </option>
      ))}
    </select>
  );
  const list = (
    <article className="queue">
      <div className="line">
        <h2>Priority queue</h2>
        <select
          aria-label="Filter"
          value={filter}
          onChange={(e) => {
            const v = e.target.value;
            choose(v);
            select(rows.findIndex((x) => v === "all" || x.status === v));
          }}
        >
          {["all", ...states].map((s) => (
            <option key={s} value={s}>
              {s === "all" ? "All verdicts" : s}
            </option>
          ))}
        </select>
      </div>
      <div className="queueRows">
        <div className="row heading">
          <span>PACKAGE / ADVISORY</span>
          <span>VERDICT</span>
          <span>PRIORITY</span>
        </div>
        {rows.map((x, i) =>
          filter === "all" || filter === x.status ? (
            <button
              key={i}
              className={"row " + (i === active ? "selected" : "")}
              aria-pressed={i === active}
              onClick={() => select(i)}
            >
              <span className="packageName">
                <span aria-hidden="true" className={"packageIcon tint-" + (x.name.charCodeAt(0) % 5)}><Box /></span>
                <b>{x.name}</b>
                <small>
                  {x.id} · {x.version}
                </small>
              </span>
              {badge(x.status)}
              <b className="priority" data-level={x.priority?.level}>{x.priority?.level ?? x.score ?? "Unrated"}</b>
            </button>
          ) : null,
        )}
        {!rows.some((x) => filter === "all" || filter === x.status) && (
          <p>No findings for this selection.</p>
        )}
      </div>
    </article>
  );
  const detail =
    filter !== "all" && f?.status !== filter ? (
      <article>Choose a verdict with a matching finding.</article>
    ) : f ? (
      <article className="findingDetail">
        <div className="line">
          <h2>Finding evidence</h2>
          {badge(f.status)}
        </div>
        <h3>
          {f.name} <small>@{f.version}</small>
        </h3>
        <small>{[f.id, ...(f.aliases ?? [])].join(" / ")}</small>
        {f.source === "OSV" && <small>Severity: {f.severity ?? "Unknown"}</small>}
        {f.reasonCode && <small style={{overflowWrap: "anywhere"}}>{f.reasonCode}</small>}
        {f.symbol && <small>{f.symbol} · {f.reachability} · {f.dataFlow}</small>}
        {f.rationale && <p>{f.rationale}</p>}
        {f.analysisStatus === "reviewed" && <div>
          <strong>Reviewer decision / {f.status}</strong>
          <p>Automatic assessment: {f.dimensions?.automaticVerdict ?? "unrecorded"}. {f.dimensions?.automaticExplanation}</p>
          {f.status === "dormant" && <p>No automated proof of unreachability was recorded.</p>}
          {f.status === "exposed" && <p>No automated external-input chain was recorded.</p>}
          <small>Reviewer scope: {f.dimensions?.review?.scope || "Unspecified"}</small>
          <small>Assumptions: {f.dimensions?.review?.assumptions || "Unspecified"}</small>
        </div>}
        {f.dimensions?.conflictingReview && <p>Prior {f.dimensions.conflictingReview} review conflicts with current evidence and was withheld.</p>}
        {f.dimensions?.flowStatus && <details>
          <summary>Assessment limits</summary>
          <p>{f.dimensions.scope}</p>
          <small>Entry point: {f.dimensions.entryPointStatus}</small>
          <small>Input assessment: {f.dimensions.flowStatus}</small>
          <small>Negative reachability: {f.dimensions.negativeStatus}</small>
        </details>}
        {f.source === "OSV" && <small>{f.reachability === "static_path" ? "Static path" : "Package evidence only"}</small>}
        <div className="trail">
          {f.path.map((x, i) => (
            <div key={i}>
              <i />
              {x}
            </div>
          ))}
        </div>
        <div className="metrics">
          <span>
            CVSS<b>{f.cvss ?? "Unavailable"}</b>
          </span>
          <span>
            EPSS<b>{f.epss != null ? percentage(f.epss) :
              f.intelligence?.epssStatus === "NO_CVE_ASSIGNED" ? "No CVE" :
              f.intelligence?.epssStatus === "API_ERROR" ? "Check failed" :
              f.intelligence?.epssStatus === "NO_SCORE_AVAILABLE" ? "No score" : "Not checked"}</b>
          </span>
          <span>
            KEV<b>{f.kev != null ? (f.kev ? "Listed" : "Not listed") :
              f.intelligence?.kevStatus === "UNKNOWN" ? "Check failed" :
              f.intelligence?.kevStatus === "NO_CVE_ASSIGNED" ? "No CVE" : "Not checked"}</b>
          </span>
        </div>
        {f.priority && <p><strong>{f.priority.level} review priority</strong> / {f.priority.factors.join(", ")}</p>}
        {f.source === "OSV" && <>
          <small>{f.symbol ? "Curated mapping" : "Affected operation not verified"} / {f.reachability === "static_path" ? "Static path recorded" : "Reachability analysis incomplete"}</small>
          {f.intelligence?.cves.map(({cve,epss,kev}) => <div className="my-3" key={cve}>
            <strong>{cve}</strong>
            <small><a className="underline" href={"https://api.first.org/data/v1/epss?cve="+encodeURIComponent(cve)} target="_blank" rel="noreferrer">FIRST EPSS</a>
              {epss.probability != null && epss.percentile != null
                ? " " + percentage(epss.probability) + " / Percentile " + percentage(epss.percentile) + " / " + epss.date
                : epss.status === "API_ERROR" ? " check failed" : " unavailable"}</small>
            <small><a className="underline" href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noreferrer">CISA KEV</a>
              {kev.status === "LISTED" ? " listed" : kev.status === "NOT_LISTED" ? " not listed" : " check failed"}
              {kev.version && " / Catalog " + kev.version}</small>
            {kev.entry && <p>{kev.entry.requiredAction} {kev.entry.dueDate}</p>}
          </div>)}
          {f.kev === false && <small>Absence from KEV does not rule out exploitation.</small>}
        </>}
        <div className="actions">
          {data.source === "OSV" && <Button {...opt} disabled={busy} onClick={() => run(async () => {
            const updated: Scan = await api("scans/" + data.id + "/intelligence", {});
            load(updated);
            select(Math.max(0, updated.report.rows.findIndex(item => item.name === f.name && item.version === f.version && item.id === f.id)));
            await refresh();
          })}>Refresh Intelligence</Button>}
          <Button {...opt} onClick={() => navigate(4)}>
            Evidence paths
          </Button>
          <Button onClick={() => navigate(6)}>
            Open guide <ArrowUpRight />
          </Button>
        </div>
      </article>
    ) : (
      <article>
        <h2>Review coverage</h2>
        <p>No findings reported. Confirm coverage before release.</p>
        <Button onClick={() => navigate(2)}>Explore inventory</Button>
      </article>
    );
  return (
    <div className="shell">
      <aside className={menu ? "open" : ""}>
        <div className="brand">
          <Mark />
          CHAINTRACE
        </div>
        <nav>
          {[0,1,2,11,3,4,5,6,7,8,9,10].map(i => {
            const p = pages[i];
            const Icon = icons[i];
            return (
              <div key={p}>
                {[0, 11, 7].includes(i) && (
                  <small>
                    {i === 0
                      ? "WORKSPACE"
                      : i === 11
                        ? "ANALYSIS"
                        : "OPERATIONS"}
                  </small>
                )}
                <button
                  disabled={data === empty && ![0, 1, 7].includes(i)}
                  aria-current={tab === i ? "page" : undefined}
                  className={tab === i ? "current" : ""}
                  onClick={() => navigate(i)}
                >
                  <Icon />
                  {p}
                </button>
              </div>
            );
          })}
        </nav>
        <button
          className="local"
          onClick={() =>
            run(async () => {
              load(await api("scans/demo"));
              sessionStorage.setItem("ct:demo", "yes");
              navigate(0);
            })
          }
        >
          <Radio /> Load fictional demo
        </button>
      </aside>
      <div className="content">
        <header>
          <button
            className="hamb"
            aria-label="Menu" aria-expanded={menu}
            onClick={() => toggle(!menu)}
          >
            <Menu />
          </button>
          <div className="breadcrumb">
            <GitBranch />
            <b>{pending?.project ?? r.project}</b>
            <ChevronRight />
            <code>{pending?.revision ?? r.head}</code>
          </div>
          <span className="source">{scanning ? "OSV" : data.source}</span>
          <LiveStatus scanId={data.id} scanning={scanning} onUpdate={next => {
            if (busy || reading) return;
            set(next);
            select(0);
            choose("all");
            void refresh().catch(() => fail("Local server unavailable"));
          }}/>
          <Button className="newReview" onClick={() => navigate(1)}>
            <Upload />
            New review
          </Button>
        </header>
        <main data-view={tab} className={tab === 0 && data !== empty && !scanning ? "dashboard" : ""}>
          <div className="line title" key={tab}>
            <div>
              <small>
                RELEASE SECURITY &nbsp; / &nbsp;{" "}
                {String(tab + 1).padStart(2, "0")}
              </small>
              <h1>{tab === 0 ? "Release overview" : pages[tab]}</h1>
            </div>
          </div>
          {pending && (
            <div className="revisionProgress" role="status" aria-live="polite" aria-atomic="true">
              <LoaderCircle aria-hidden="true" />
              <div>
                <strong>{pending.phase === "preparing" ? "Preparing revision for OSV…" : "OSV scan in progress…"}</strong>
                <div>{pending.project} · {pending.revision} · {pending.file}</div>
                {pending.phase === "checking" && <small>{pending.sources
                  ? `Checking package versions and static evidence from ${pending.sources} Python files.`
                  : "Package matching only. No Python files supplied."}</small>}
                <small>{pending.progress || "Results will appear automatically when the scan finishes."}</small>
              </div>
            </div>
          )}
          {busy && !scanning && <p role="status">Processing evidence…</p>}
          {error && <p role="alert">{error}</p>}
          {notice && (
            <p className="success">
              {notice}{" "}
              {tab === 1 && data.bom ? (
                <button onClick={() => navigate(0)}>View scan results</button>
              ) : tab === 0 && data.bom && (
                <button onClick={() => navigate(2)}>
                  View ChainMap &rarr;
                </button>
              )}
            </p>
          )}
          {tab === 0 && !scanning && data === empty && (
            <>
              <section className="hero welcome">
                <Orbit />
                <strong>
                  <Layers3 /> Local workspace
                </strong>
                <h2>Start your first review</h2>
                <p className="intro">
                  Import a project ZIP, folder or dependency manifest. Your
                  saved reviews will appear here.
                </p>
                <div className="actions">
                  <Button
                    variant="outline"
                    className="!px-4"
                    onClick={() => navigate(1)}
                  >
                    <Upload />
                    Import project
                  </Button>
                  <button
                    onClick={() =>
                      run(async () => {
                        load(await api("scans/demo"));
                        sessionStorage.setItem("ct:demo", "yes");
                      })
                    }
                  >
                    Explore sample <ArrowRight />
                  </button>
                </div>
              </section>
              <article className="mt-5">
                <h2>How it works</h2>
                <p>1. Select a local project and choose its dependency file.</p>
                <p>2. Build the inventory and explore packages in ChainMap.</p>
                <p>
                  3. OSV checks exact versions at upload and hourly.
                </p>
              </article>
            </>
          )}
          {tab === 0 && !scanning && data !== empty && (
            <>
              {data.scanStatus && (
                <article className="scanCard" aria-live="polite">
                  <div className="scanIntro">
                    <h2>{scanSummary(data.scanStatus, rows.length)}</h2>
                    <p>OSV matches package versions. Static paths show which operations can be called, without proving exploitation.</p>
                  </div>
                  {data.source === "OSV" && !data.analysis?.parsed && (
                    <p>No parsed Python source in this revision. Upload the project ZIP to include source evidence. Hourly OSV checks reuse the saved evidence.</p>
                  )}
                  {data.snapshot && origin?.run && origin.run.scan === data.id && (
                    <details>
                      <summary><FileClock />Latest analysis event #{origin.run.revision} / {origin.run.status} / Source {origin.available ? "retained" : "unavailable"}</summary>
                      <p>{data.snapshot.manifestPath} / {data.snapshot.bytes} source bytes / {origin.evidenceCount} evidence records</p>
                      <p>Snapshot {data.snapshot.snapshotId.slice(0,16)} / Run {origin.run.id.slice(0,12)}</p>
                      {Object.entries(data.snapshot.excluded).map(([key,n]) => <small key={key}>{key} excluded: {n} </small>)}
                      {!origin.available && <p>Upload the repository again to analyze source for a new revision.</p>}
                      {origin.available && <Button disabled={busy} onClick={() => run(async () => {
                        load(await api("scans/" + data.id + "/reanalyze", {snapshotId: data.snapshot?.snapshotId}));
                        await refresh();
                      })}>Reanalyze retained source</Button>}
                    </details>
                  )}
                  {data.diagnostics && <details>
                    <summary><FileCode2 />Source analysis · {data.diagnostics.parsed} files parsed · {data.diagnostics.classified} of {rows.length} classified</summary>
                    <p>{data.diagnostics.discovered} Python files found · {data.diagnostics.skipped} skipped · {data.diagnostics.dependencies} dependencies · {data.diagnostics.records} active OSV records</p>
                    <p>{data.diagnostics.mapped} findings mapped · {data.diagnostics.checks} checked for reachability · {data.diagnostics.paths} with paths · {data.diagnostics.flows} with input provenance</p>
                      {data.diagnostics.reviewerDecisions != null && <p>{data.diagnostics.reviewerDecisions} reviewer decisions</p>}
                      {data.diagnostics.limitations?.map((x,i) => <p key={i} className="break-all">
                        {x.file}:{x.line} / {x.scope} / Unsupported {x.construct}
                      </p>)}
                      {(data.diagnostics.unsupported ?? 0) > (data.diagnostics.limitations?.length ?? 0) &&
                        <p>Some unsupported constructs have no saved locations.</p>}
                    {Object.entries(data.diagnostics.unknownReasons).map(([code, n]) =>
                      <p key={code} style={{overflowWrap: "anywhere"}}>{n} Unknown · {code}</p>)}
                    {data.lookupFailures?.map(x => <p key={x.name + "@" + x.version}>
                      {x.name}@{x.version} · {x.code} · {x.reason}
                    </p>)}
                  </details>}
                  {data.source === "Inventory" && data.bom?.components.some(c => c.version) && <Button disabled={busy}
                    onClick={() => run(async () => {
                      load(await api("scans/" + data.id + "/rescan", {}));
                      await refresh();
                    })}>
                    Enable hourly OSV checks
                  </Button>}
                </article>
              )}
              <section className="hero">
                <Orbit />
                <div className="line">
                  <strong>
                    <Activity /> Risk Awakening
                  </strong>
                  {badge(r.gate)}
                </div>
                <h2>
                  {awake.length
                    ? awake.length +
                      " same-version risk " +
                      (awake.length === 1 ? "change" : "changes")
                    : "No same-version awakening recorded"}
                </h2>
                <div className="line">
                  <span>
                    {awake[0]
                      ? awake[0].name +
                        " @ " +
                        awake[0].version +
                        " · dormant → " +
                        awake[0].status
                      : r.base + " → " + r.head}
                  </span>
                  <button onClick={() => navigate(8)}>
                    View merge decision <ArrowRight />
                  </button>
                </div>
              </section>
              <div className="stats">
                {states.map((s, index) => {
                  const Icon = verdictIcons[index];
                  return (
                    <button
                      key={s}
                      className={"state-" + s}
                      onClick={() => {
                        choose(s);
                        const i = rows.findIndex((x) => x.status === s);
                        select(i);
                        navigate(3);
                      }}
                    >
                      <span>
                        {s}
                        <Icon />
                      </span>
                      <strong>{["not_scanned", "failed"].includes(data.scanStatus ?? "") ? "N/A" : count(rows, s)}</strong>
                    </button>
                  );
                })}
              </div>
            </>
          )}
          {data !== empty && ((tab === 0 && !scanning) || tab === 3) && (
            <div className="split findings">
              {list}
              {detail}
            </div>
          )}
          {tab === 0 && !scanning && !!data.notes?.length && (
            <section className="notes">
              {data.notes.map(x => <p key={x}><Info />{x}</p>)}
            </section>
          )}
          {((tab === 0 && !scanning) || tab === 3) && data !== empty && (
            <FindingReview key={data.id} scan={data} busy={busy} save={body => run(async () => {
              const saved = await api("scans/" + data.id + "/categorize", body);
              set(saved);
              select(0);
              choose("all");
              tell("Review saved as a new revision.");
              await refresh();
            })}/>
          )}
          {tab === 1 && (
            <>
              <div className="split">
                <article>
                  <h2>Repository inventory</h2>
                  {data.bom && !demo && !source && (
                    <div className="selection saved">
                      <small>SAVED INVENTORY</small>
                      <b>
                        {r.project} &middot; {r.head}
                      </b>
                      <div>
                        {data.bom.components.length} packages{" "}
                        {data.manifestName && " \u00b7 " + data.manifestName}
                      </div>
                      <button onClick={() => navigate(2)}>
                        Open ChainMap &rarr;
                      </button>
                    </div>
                  )}
                  <p>ZIP and folder imports send eligible Python files under the selected manifest directory to this ChainTrace server for static analysis and temporary retention (default 24 hours). OSV receives exact package names and versions. FIRST receives CVE IDs. CISA supplies its public catalog.</p>
                  <Importer
                    busy={busy || reading}
                    source={source}
                    manifest={manifest}
                    onChange={changeSource}
                    onBusy={readingState}
                  />
                  {reading && <p role="status">Reading project files...</p>}
                  <p>
                    Choose a ZIP, folder or Python manifest. We look in
                    subfolders and send the selected manifest to this local
                    app. Project and revision are editable. The default revision
                    uses the file modification time.
                  </p>
                  <label>
                    Project
                    <input
                      value={project}
                      placeholder="team / project"
                      onChange={(e) => {
                        projectName(e.target.value);
                        prior("");
                      }}
                    />
                  </label>
                  <label>
                    Revision
                    <input
                      value={commit}
                      placeholder="Commit or release tag"
                      onChange={(e) => revision(e.target.value)}
                    />
                  </label>
                  <label>
                    Compare against
                    <select
                      value={baseline}
                      onChange={(e) => prior(e.target.value)}
                    >
                      <option value="">No baseline</option>
                      {history
                        .filter((h) => h.project === project)
                        .map((h) => (
                          <option key={h.revisionId} value={h.id}>
                            {h.commit} (#{h.revisionId})
                          </option>
                        ))}
                    </select>
                  </label>
                  {manifest && (
                    <Button disabled={scanning || busy || reading || !project.trim() || !commit.trim()}
                      onClick={() => scanUpload(manifest, project.trim(), commit.trim(), baseline, true)}>
                      Apply revision settings
                    </Button>
                  )}
                  {manifest && (!project.trim() || !commit.trim()) && (
                    <p>Enter both project and revision to continue.</p>
                  )}
                </article>
                <article>
                  <h2>Compare snapshots</h2>
                  {manifest && start && end && bundled.length === 2 && (
                    <div className="selection">
                      <b>Release evidence found</b>
                      <p>
                        Compare base.json and head.json alongside{" "}
                        {manifest.name}. This uses the supplied verdicts and
                        saves a local review without contacting OSV.
                      </p>
                      <Button
                        disabled={busy || reading}
                        onClick={() => submit(true)}
                      >
                        Compare bundled revisions
                      </Button>
                    </div>
                  )}
                  <p>
                    Import two ChainTrace JSON reports for the same project. An
                    optional manifest selected alongside them attaches
                    inventory.
                  </p>
                  <div className="fileChoices">
                    {["Base JSON", "Head JSON"].map((title, i) => (
                      <label key={title}>
                        <Upload />
                        {title}
                        <input
                          type="file"
                          aria-label={title}
                          accept=".json"
                          disabled={busy}
                          onChange={(e) => {
                            const f = e.target.files?.[0];
                            if (f) (i ? b : a)(f);
                            e.target.value = "";
                          }}
                        />
                      </label>
                    ))}
                  </div>
                  {(base || head) && (
                    <div className="selection">
                      <div>
                        Base &middot; {base?.name || "Waiting for file"}
                      </div>
                      <div>
                        Head &middot; {head?.name || "Waiting for file"}
                      </div>
                      <button
                        onClick={() => {
                          a(undefined);
                          b(undefined);
                        }}
                      >
                        Clear reports
                      </button>
                    </div>
                  )}
                  <Button
                    disabled={busy || reading || !base || !head}
                    onClick={() => submit()}
                  >
                    <GitCompare />
                    Compare revisions
                  </Button>
                  <div className="actions">
                    {["base", "head"].map((k) => (
                      <Button
                        key={k}
                        {...opt}
                        onClick={() =>
                          run(async () => save((await api("scans/demo"))[k], k))
                        }
                      >
                        Sample {k}
                      </Button>
                    ))}
                  </div>
                  <hr />
                  <p>
                    {history.length} saved reviews across{" "}
                    {new Set(history.map((x) => x.project)).size} projects.
                  </p>
                  <Button {...opt} onClick={() => navigate(7)}>
                    Open history
                  </Button>
                </article>
              </div>
            </>
          )}
          {tab === 11 && <RunReports key={data.id} scan={data.id} history={() => navigate(7)} />}
          {tab === 2 && (
            <ChainMap
              key={data.id}
              data={data}
              onFinding={(index, destination) => {
                choose("all");
                select(index);
                navigate(destination);
              }}
              onImport={() => navigate(1)}
            />
          )}
          {tab === 4 && (
            <article>
              <div className="line">
                <h2>Reported evidence sequence</h2>
                {tab === 4 && rows.length > 0 && picker}
              </div>
              {tab === 4 && (
                <div className="actions">
                  {["Base", "Head"].map((k, i) => (
                    <Button
                      key={k}
                      variant={old === (i === 0) ? "default" : "outline"}
                      onClick={() => flip(i === 0)}
                    >
                      {k}
                    </Button>
                  ))}
                  {demo && active === 0 && (
                    <CodeBlock>{data.snippets?.[old ? 0 : 1]}</CodeBlock>
                  )}
                </div>
              )}
              {graph.nodes.length ? (
                <Graph {...graph} />
              ) : (
                <p>No graph supplied for this revision.</p>
              )}
            </article>
          )}
          {[5, 6, 10].includes(tab) && (
            <article>
              {f ? (
                <>
                  <div className="line">
                    {picker}
                    {badge(f.status)}
                  </div>
                  {tab === 5 && (
                    <>
                      <h2>What if this change works?</h2>
                      <p>
                        Models one finding assuming full coverage. The saved
                        verdict stays unchanged.
                      </p>
                      <select
                        aria-label="Scenario"
                        value={action}
                        onChange={(e) => {
                          edit(e.target.value);
                          projected(undefined);
                        }}
                      >
                        <option value="upgrade">Verified upgrade</option>
                        <option value="disable">
                          Disable all affected routes
                        </option>
                        <option value="validate">
                          Validate all untrusted inputs
                        </option>
                      </select>
                      <div className="actions">
                        <Button
                          onClick={() =>
                            run(async () =>
                              projected(
                                await api("simulate", {
                                  id,
                                  changes: [{ name: f.name, version: f.version, id: f.id, action }],
                                }),
                              ),
                            )
                          }
                        >
                          Simulate
                        </Button>
                        <Button {...opt} onClick={() => projected(undefined)}>
                          Reset
                        </Button>
                      </div>
                      {sim && (
                        <p>
                          Projected gate {badge(sim.gate)} · Exposed{" "}
                          {count(rows, "exposed")} →{" "}
                          {count(sim.rows, "exposed")} · Selected verdict{" "}
                          {
                            sim.rows.find(
                              (x) => x.name === f.name && x.id === f.id && x.version === f.version,
                            )?.status
                          }
                        </p>
                      )}
                    </>
                  )}
                  {tab === 6 && (
                    <Guide
                      key={JSON.stringify([data.id, f.name, f.version, f.id])}
                      data={data}
                      f={f}
                      open={() => {
                        flip(false);
                        navigate(4);
                      }}
                    />
                  )}
                  {tab === 10 && (
                    <>
                      <h2>Evidence assistant</h2>
                      <p>
                        Local rule-based answers about verdicts, changes,
                        priority and fixes.
                      </p>
                      <input
                        aria-label="Question"
                        value={question}
                        onChange={(e) => {
                          ask(e.target.value);
                          answer("");
                        }}
                      />
                      <p className="answer">{explain(f, question)}</p>
                      <p>
                        Optional local AI summary sends this finding and your
                        question to Ollama on this computer. Generated text
                        cannot change a verdict.
                      </p>
                      <Button
                        disabled={busy}
                        onClick={() =>
                          run(async () =>
                            answer(
                              (
                                await api("summary", {
                                  id,
                                  name: f.name,
                                  advisory: f.id, version: f.version,
                                  question,
                                })
                              ).text,
                            ),
                          )
                        }
                      >
                        Ask local model
                      </Button>
                      {assistant && <p className="answer">{assistant}</p>}
                    </>
                  )}
                </>
              ) : (
                <p>No finding selected.</p>
              )}
            </article>
          )}
          {tab === 6 && (
            <article>
              <h2>Runtime Witness</h2>
              <p>
                Import coverage.py JSON to check recorded line execution.
                Coverage alone cannot prove input flow or a fix.
              </p>
              {upload("Coverage JSON", ".json", (file) =>
                run(async () => {
                  const obj = JSON.parse(await file.text());
                  const lines = Object.entries(obj.files).map(
                    ([name, info]: [string, any]) => {
                      if (!Array.isArray(info.executed_lines))
                        throw Error("Invalid coverage data");
                      return (
                        name +
                        " · " +
                        info.executed_lines.length +
                        " lines executed · " +
                        info.executed_lines.slice(0, 50).join(", ")
                      );
                    },
                  );
                  witnessText(lines.join("\n") || "No file coverage supplied");
                }),
              )}
              {witness && <pre>{witness}</pre>}
              <hr />
              <h2>Test comparison</h2>
              <p>
                Import JUnit results from separate runs. Confirm the revision
                for each report.
              </p>
              {upload("Before XML", ".xml", c)}
              {upload("After XML", ".xml", d)}
              <Button
                disabled={!before || !after || busy}
                onClick={() =>
                  run(async () =>
                    result(
                      await api("remediate", {
                        before: await before!.text(),
                        after: await after!.text(),
                      }),
                    ),
                  )
                }
              >
                Compare tests
              </Button>
              {test && <CodeBlock>{JSON.stringify(test, null, 2)}</CodeBlock>}
            </article>
          )}
          {tab === 7 && (
            <article>
              <h2>Review timeline</h2>
              <p>
                Local history refreshes every 30 seconds. New imports appear
                here.
              </p>
              {history.map((h) => (
                <button
                  className="history"
                  key={h.revisionId}
                  onClick={() =>
                    run(async () => {
                      load(await api("scans/" + h.id));
                      navigate(0);
                    })
                  }
                >
                  <Clock3 />
                  <span>
                    {h.project} · {h.commit}
                    <small>
                      #{h.revisionId} | {h.scanDescription}
                    </small>
                    <small>
                      {new Date(h.created).toLocaleString()} · {h.scanStatus && !["evidence", "unrecorded"].includes(h.scanStatus) ? scanSummary(h.scanStatus, h.total) : h.total + " findings"}
                    </small>
                    <small>
                      {h.componentCount} components | {["failed", "not_scanned", "unrecorded"].includes(h.scanStatus ?? "")
                        ? "Unknown N/A | Exposed N/A"
                        : "Unknown " + h.unknownCount + " | Exposed " + h.exposedCount}
                    </small>
                  </span>
                  {badge(h.gate)}
                  <ChevronRight />
                </button>
              ))}
              {!history.length && <p>No imports yet.</p>}
            </article>
          )}
          {tab === 8 && (
            <article>
              <div className="line">
                <h2>
                  {r.base} → {r.head}
                </h2>
                {badge(r.gate)}
              </div>
              <p>
                Exposed findings and same-version awakenings block release.
                Unknown, reachable, unscored, missing or empty results require
                review.
              </p>
              {rows.map((x, i) => (
                <button
                  className="history"
                  key={i}
                  onClick={() => {
                    choose("all");
                    select(i);
                    navigate(3);
                  }}
                >
                  {x.awake ? <AlertTriangle /> : <GitBranch />}
                  {x.name} · {x.id} {badge(x.status)}
                </button>
              ))}
              {r.missing.map((x) => (
                <p key={x.join("/")}>Missing evidence · {x.join(" / ")}</p>
              ))}
              <pre>python -m backend.engine base.json head.json</pre>
            </article>
          )}
          {tab === 9 && (
            <article>
              <h2>Export review</h2>
              <p>
                Signatures attest to the local review contents. Confirm the
                origin of imported claims before sharing.
              </p>
              <div className="actions">
                {["passport", "sarif", "vex", "dependencies", "findings"].map(
                  (x, i) => (
                    <Button
                      key={x}
                      {...opt}
                      disabled={x === "dependencies" && !data.bom}
                      onClick={() =>
                        run(async () =>
                          save(await api("scans/" + id + "/" + x), x),
                        )
                      }
                    >
                      <Download />
                      {
                        [
                          "Signed passport",
                          "SARIF",
                          "Draft OpenVEX",
                          "CycloneDX",
                          "Findings",
                        ][i]
                      }
                    </Button>
                  ),
                )}
              </div>
              <hr />
              {upload("Verify passport with the local key", ".json", (file) =>
                run(async () => {
                  await api("verify", JSON.parse(await file.text()));
                  tell("Signature verified with this workspace key.");
                }),
              )}
              <small>Snapshot digest</small>
              <code>{data.id}</code>
            </article>
          )}
        </main>
      </div>
    </div>
  );
}
