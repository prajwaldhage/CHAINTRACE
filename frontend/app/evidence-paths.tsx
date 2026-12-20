"use client";
import { useMemo, useState } from "react";
import { ArrowRight, GitBranch, GitCompare, Route } from "lucide-react";
import { Graph } from "./graph";
import { CodeBlock } from "./code-block";
import { api, type Entry, type Scan } from "./model";
import { network } from "./network";
import {
  compareLanes,
  evidenceLane,
  packageLane,
  pairFindings,
  type Side,
} from "./paths";
import "./paths.css";

export function EvidencePaths({
  data,
  active,
  history,
  onFinding,
}: {
  data: Scan;
  active: number;
  history: Entry[];
  onFinding: (index: number) => void;
}) {
  // A comparison selected here is temporary. Keep the scan and release gate untouched.
  const [prior, setPrior] = useState<Scan>();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const options = useMemo(() => {
    // A scan can back multiple history entries. Expose each distinct result once.
    const seen = new Set([data.id]);
    return history.filter((h) => {
      if (h.project !== data.report.project || seen.has(h.id)) return false;
      seen.add(h.id);
      return true;
    });
  }, [data, history]);
  const pairs = useMemo(() => pairFindings(data, prior), [data, prior]);
  const [baseOnly, chooseBase] = useState<number>();
  const index = baseOnly ?? Math.max(0, active);
  const pair = pairs[index] ?? pairs[0];
  const [view, change] = useState<Side | "Compare">(
    pair?.Head ? "Head" : "Base",
  );
  const [links, showLinks] = useState(false);
  const inventory = useMemo(
    () => ({
      Head: data.bom ? network(data) : undefined,
      Base: prior?.bom ? network(prior) : undefined,
    }),
    [data, prior],
  );
  const revisions = useMemo(
    () => ({
      Base: evidenceLane(data, "Base", pair?.Base, prior),
      Head: evidenceLane(data, "Head", pair?.Head),
    }),
    [data, pair, prior],
  );
  const visible = useMemo(
    () =>
      view === "Compare" ? [revisions.Base, revisions.Head] : [revisions[view]],
    [revisions, view],
  );
  const hasPath = visible.some((lane) => lane.steps.length > 0);
  const showPackages = !hasPath || links;
  const lanes = useMemo(
    () =>
      showPackages
        ? visible.map((l) => packageLane(l, inventory[l.side]))
        : visible,
    [showPackages, visible, inventory],
  );
  const hasGraph = lanes.some((lane) => lane.steps.length > 0);
  async function loadBase(id: string) {
    setLoading(true);
    setError("");
    try {
      const scan: Scan | undefined = id
        ? await api("scans/" + encodeURIComponent(id))
        : undefined;
      if (
        scan &&
        (scan.report.project !== data.report.project ||
          (scan.snapshot?.repositoryId &&
            data.snapshot?.repositoryId &&
            scan.snapshot.repositoryId !== data.snapshot.repositoryId))
      ) {
        throw new Error(
          "The selected scan belongs to a different project or repository.",
        );
      }
      setPrior(scan);
      chooseBase(undefined);
      change(scan ? "Compare" : data.report.rows.length ? "Head" : "Base");
      showLinks(false);
    } catch (e) {
      setError(
        e instanceof Error ? e.message : "Could not load the saved revision.",
      );
    } finally {
      setLoading(false);
    }
  }
  const picker =
    options.length && data.source !== "Fictional demo" ? (
      <label className="epBaseline">
        Compare with
        <select
          aria-label="Base revision"
          disabled={loading}
          value={prior?.id ?? ""}
          onChange={(e) => loadBase(e.target.value)}
        >
          <option value="">Saved baseline / {data.report.base}</option>
          {options.map((h) => (
            <option key={h.revisionId} value={h.id}>
              #{h.revisionId} / {h.commit}
            </option>
          ))}
        </select>
        {loading && <small role="status">Loading revision...</small>}
        {prior && (
          <small>Preview only. The saved review stays unchanged.</small>
        )}
        {error && <small role="alert">{error}</small>}
      </label>
    ) : null;
  if (!pair)
    return (
      <article>
        <h2>Reported evidence sequence</h2>
        {picker}
        <p>No findings were supplied for either revision.</p>
      </article>
    );
  const comparison = compareLanes(revisions.Base, revisions.Head);
  const match = pair.Head ?? pair.Base!;
  const snippet =
    data.source === "Fictional demo" &&
    match.id === data.head.findings[0]?.id &&
    match.name === data.head.findings[0]?.name &&
    match.version === data.head.findings[0]?.version;
  return (
    <section className="ep">
      <div className="epTop">
        <h2>Reported evidence sequence</h2>
        <select
          aria-label="Finding"
          value={index}
          onChange={(e) => {
            const i = Number(e.target.value);
            const next = pairs[i];
            if (next.Head) {
              chooseBase(undefined);
              onFinding(i);
            } else chooseBase(i);
            if (view !== "Compare" && !next[view])
              change(next.Head ? "Head" : "Base");
            showLinks(false);
          }}
        >
          {pairs.map(({ Head, Base, changedVersion }, i) => {
            const r = Head ?? Base!;
            return (
              <option key={i} value={i}>
                {r.name} &middot; {r.id} &middot;{" "}
                {changedVersion ? Base?.version + " -> " : ""}
                {r.version}
                {!Head ? " (Base only)" : ""}
              </option>
            );
          })}
        </select>
      </div>
      {picker}
      {prior &&
        (!prior.snapshot?.repositoryId || !data.snapshot?.repositoryId) && (
          <p className="epWarning">
            Same project name. Repository identity could not be verified for
            both scans.
          </p>
        )}
      <div className="epRevisions">
        {(["Base", "Head"] as const).map((side) => {
          const { row, steps, kind } = revisions[side];
          const scanId = side === "Head" ? data.id : prior?.id;
          const commit =
            side === "Head"
              ? data.report.head
              : (prior?.report.head ?? data.report.base);
          return (
            <button
              key={side}
              className="epRevision"
              data-side={side}
              aria-label={side}
              aria-pressed={view === side}
              onClick={() => {
                change(side);
                showLinks(false);
              }}
            >
              <span className="epLine">
                <GitBranch />
                {side}
                <code>
                  {commit}
                  {scanId && (
                    <span title={scanId}> / {scanId.slice(0, 8)}</span>
                  )}
                </code>
              </span>
              <span className="epLine">
                {row && (
                  <span className={"tag state-" + row.status}>
                    {row.status}
                  </span>
                )}
                {row && <code>@{row.version}</code>}
                <small>
                  {kind}
                  {steps.length ? " / " + steps.length + " steps" : ""}
                </small>
              </span>
            </button>
          );
        })}
        <button
          className="epCompare"
          aria-pressed={view === "Compare"}
          onClick={() => {
            change("Compare");
            showLinks(false);
          }}
        >
          <GitCompare />
          Compare
        </button>
      </div>
      {pair.changedVersion && (
        <p className="epMessage">
          Version changed &middot; {pair.Base!.version} <ArrowRight />{" "}
          {pair.Head!.version}. Same package and advisory, different versions.
        </p>
      )}
      {view === "Compare" && <p className="epMessage">{comparison.message}</p>}
      {hasGraph ? (
        <div className="epPanel">
          <div className="epBar">
            <div className="epLine">
              <Route />
              <b>{showPackages ? "Package links" : "Code evidence"}</b>
            </div>
            {hasPath && (
              <div className="epToggle">
                <button aria-pressed={!links} onClick={() => showLinks(false)}>
                  Path
                </button>
                <button aria-pressed={links} onClick={() => showLinks(true)}>
                  Package links
                </button>
              </div>
            )}
          </div>
          <Graph
            lanes={lanes}
            difference={
              view === "Compare" && !showPackages
                ? comparison.difference
                : undefined
            }
          />
          <div className="epNote">
            {showPackages ? (
              <>
                {!hasPath && "No recorded code path. "}Dashed links associate
                packages with findings.
                {lanes.some((l) => l.steps.length > 2) &&
                  " Solid arrows show the shortest declared dependency route in each available inventory."}{" "}
                These links do not establish code execution.
                {!inventory.Base &&
                  visible.some((l) => l.side === "Base" && l.row) &&
                  " Base inventory links are unavailable."}
              </>
            ) : (
              <>
                Arrows follow the recorded sequence. Static paths do not prove
                runtime execution or external input.
                {view === "Compare" && " Each revision is shown independently."}
              </>
            )}
          </div>
        </div>
      ) : (
        <article>
          <h3>{visible[0].kind}</h3>
          <p>
            {visible[0].kind === "No baseline selected"
              ? "Choose another saved revision above when available, or set a baseline in Repositories when creating a revision."
              : "This finding was not recorded on this side. Its absence does not establish a fix."}
          </p>
        </article>
      )}
      <div className="epDetails">
        {visible.map(({ row, side, kind, notes }) => (
          <article key={side}>
            <div className="epLine">
              <h3>{side} evidence</h3>
              <small>{kind}</small>
            </div>
            {row ? (
              <>
                <code>
                  {row.name}@{row.version} / {row.id}
                </code>
                {row.rationale && <p>{row.rationale}</p>}
                {row.symbol && (
                  <small>
                    Recorded symbol &middot; <code>{row.symbol}</code>
                  </small>
                )}
                {row.dataFlow && (
                  <small>
                    Input assessment &middot; <code>{row.dataFlow}</code>
                  </small>
                )}
                {row.reasonCode && (
                  <small>
                    Reason &middot; <code>{row.reasonCode}</code>
                  </small>
                )}
                {notes.map((note, i) => (
                  <p key={i}>{note}</p>
                ))}
                {snippet && data.snippets && (
                  <CodeBlock>
                    {data.snippets[side === "Base" ? 0 : 1]}
                  </CodeBlock>
                )}
              </>
            ) : (
              <p>No evidence available for this revision.</p>
            )}
          </article>
        ))}
      </div>
    </section>
  );
}
