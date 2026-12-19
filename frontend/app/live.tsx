import { useEffect, useRef, useState } from "react";
import { api, type Scan } from "./model";
import { Button } from "./button";

type Job = { id: string; due: string; checking: boolean; status: string; track: string };

export function LiveStatus({ scanId, scanning, onUpdate }: {
  scanId: string;
  scanning: boolean;
  onUpdate: (scan: Scan) => void;
}) {
  const [label, show] = useState("Connecting");
  const update = useRef(onUpdate);
  update.current = onUpdate;
  useEffect(() => {
    let stopped = false;
    let timer: ReturnType<typeof setTimeout>;
    let track = "";
    async function poll() {
      try {
        const { now, jobs }: { now: string; jobs: Job[] } = await api("live");
        if (stopped) return;
        const current = jobs.find(j => j.id === scanId || j.track === track);
        if (current) {
          track = current.track;
          if (current.id !== scanId) {
            const next = await api("scans/" + current.id);
            if (!stopped) update.current(next);
          }
        }
        const job = current ?? jobs.sort((a,b) => Date.parse(a.due)-Date.parse(b.due))[0];
        if (!stopped) {
          if (!job) show("Idle");
          else {
            const minutes = Math.max(0, Math.ceil((Date.parse(job.due)-Date.parse(now))/60000));
            const state = job.checking ? "Checking" : job.status === "failed" ? "Retry" :
              job.status === "partial" ? "Partial" : minutes ? "Live" : "Due";
            show(state + " | " + minutes + " min");
          }
        }
      } catch {
        if (!stopped) show("Offline");
      }
      if (!stopped) timer = setTimeout(poll, 10000);
    }
    void poll();
    return () => { stopped = true; clearTimeout(timer); };
  }, [scanId, scanning]);
  return <span className="liveStatus" data-active={scanning || /^(Live|Checking)/.test(label)}
    title="Hourly OSV checks for the current inventory or next scheduled inventory">
    {scanning ? "Live | Checking" : label}
  </span>;
}

export function FindingReview({ scan, busy, save }: {
  scan: Scan;
  busy: boolean;
  save: (body: { ids: number[]; status: string; evidence: string; scope:string; assumptions:string }) => void;
}) {
  const rows = scan.report.rows;
  const unknown = rows.flatMap((r,i) => r.status === "unknown" ? [i] : []);
  const [ids, select] = useState<number[]>([]);
  const [status, setStatus] = useState("");
  const [evidence, note] = useState("");
  const [scope, setScope] = useState("");
  const [assumptions, setAssumptions] = useState("");
  if (!rows.length || scan.source === "Fictional demo") return null;
  return <article className="findingReview">
    <h2>Finding records</h2>
    <p>{unknown.length} unknown of {rows.length}. Select findings that share the same evidence.</p>
    <div style={{overflowX:"auto"}}>
      <table>
        <thead><tr>
          <th><label><input type="checkbox" disabled={!unknown.length || busy}
            checked={!!unknown.length && ids.length === unknown.length}
            onChange={e => select(e.target.checked ? unknown : [])}/> All unknown</label></th>
          <th>Package</th><th>Advisory</th><th>Source table</th><th>Provider</th><th>Status</th><th>Candidate fix</th>
        </tr></thead>
        <tbody>{rows.map((r,i) => <tr key={i}>
          <td><input type="checkbox" aria-label={"Select " + r.name + " " + r.id}
            disabled={busy || r.status !== "unknown"} checked={ids.includes(i)}
            onChange={e => select(e.target.checked ? [...ids,i] : ids.filter(n => n !== i))}/></td>
          <td>{r.name} {r.version}</td><td>{r.id}</td>
          <td><code>scans.body</code><small>report.rows[{i}]</small></td>
          <td>{r.source || scan.source}</td><td>{r.status}</td><td>{r.upgrade ?? "Unknown"}</td>
        </tr>)}</tbody>
      </table>
    </div>
    {!!unknown.length && <>
      <label>Review category
        <select value={status} onChange={e => setStatus(e.target.value)}>
          <option value="">Select category</option>
          {["reachable","exposed","dormant","fixed"].map(s => <option key={s}>{s}</option>)}
        </select>
      </label>
      <label>Evidence for every selected finding
        <textarea value={evidence} maxLength={2000} onChange={e => note(e.target.value)}
          placeholder="Record a verified code path, mitigation or deployed fix."/>
      </label>
      {status === "dormant" && <p>Document the affected operation, boundaries, entry points reviewed and independent evidence ruling out paths. A missing path alone is insufficient.</p>}
      {status === "exposed" && <p>Reference independently verified exposure evidence, applicable conditions and mitigation review. A public function argument alone is insufficient.</p>}
      <label>Review scope<input value={scope} maxLength={600} onChange={e => setScope(e.target.value)}/></label>
      <label>Assumptions and limitations<input value={assumptions} maxLength={600} onChange={e => setAssumptions(e.target.value)}/></label>
      <p>This records a reviewer decision. It does not upgrade dependencies.</p>
      <Button disabled={busy || !ids.length || !status || !evidence.trim()}
        onClick={() => save({ids, status, evidence, scope, assumptions})}>Categorize selected ({ids.length})</Button>
    </>}
  </article>;
}
