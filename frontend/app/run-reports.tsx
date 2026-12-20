import { useEffect, useState } from "react";
import { api, save, type Scan } from "./model";
import { Button } from "./button";

type Run = {
  id: string;
  revision: number;
  module: string;
  started: string;
  status: string;
  sourceStage?: string;
  durationSeconds: number | null;
  analyzerVersion: string;
  snapshot: string;
};
type Page<T> = { items: T[]; total: number };
type Report = {
  run: Run;
  coverage: {
    metrics?: Scan["diagnostics"];
    checks: Record<string, number>;
    verdicts: Record<string, number>;
    warnings: string[];
  };
};
type Item = {
  id: string; package: string; advisory: string; aliases: string[];
  check: string; verdict: string; reason: string;
  flowStatus?: string; negativeStatus?: string; priority?: {level:string}; automatic?: string; explanation: string; status: string;
};

const base = "reachability/runs";
const labels: Record<string,string> = {
  static_path: "Static path", inconclusive: "Inconclusive", not_checked: "Not checked",
};

function useReport<T>(path: string) {
  const [result, set] = useState<{path: string; value?: T; error?: string}>();
  useEffect(() => {
    let active = true;
    if (path) api(path).then(value => {
      if (active) set({path, value});
    }).catch(error => {
      if (active) set({path, error: String(error)});
    });
    return () => { active = false; };
  }, [path]);
  return result?.path === path ? result : undefined;
}

function Pager({offset, total, move}: {offset:number; total:number; move:(n:number)=>void}) {
  return <div className="line">
    <Button variant="outline" disabled={!offset} onClick={() => move(offset-25)}>Previous</Button>
    <small>{total ? offset+1 : 0} to {Math.min(offset+25,total)} of {total}</small>
    <Button variant="outline" disabled={offset+25>=total} onClick={() => move(offset+25)}>Next</Button>
  </div>;
}

export function RunReports({scan, history}: {scan: string; history:()=>void}) {
  const [offset, move] = useState(0);
  const [selected, choose] = useState("");
  const list = useReport<Page<Run>>(base+"?scan="+encodeURIComponent(scan)+"&offset="+offset);
  const current = selected || list?.value?.items[0]?.id;
  const report = useReport<Report>(current ? base+"/"+current : "");
  return <div className="grid gap-4 min-w-0">
    <article>
      <div className="line">
        <h2>Recorded analysis</h2>
        <Button variant="outline" onClick={history}>Choose another scan</Button>
      </div>
      {list?.error ? <p role="alert">{list.error}</p> : !list?.value ? <p>Loading runs...</p> :
        !list.value.total ? <p>No analysis runs were recorded for this scan. Select a saved repository upload.</p> :
        <label>Revision event
          <select value={current} onChange={e => choose(e.target.value)}>
            {list.value.items.map(r => <option key={r.id} value={r.id}>
              #{r.revision} / {r.module} / {new Date(r.started).toLocaleString()}
            </option>)}
          </select>
        </label>}
      {list?.value && list.value.total>25 && <Pager offset={offset} total={list.value.total} move={n=>{move(n);choose("");}}/>}
    </article>
    {report?.error && <article role="alert">{report.error}</article>}
    {report?.value && <RunDetail key={report.value.run.id} report={report.value}/>}
  </div>;
}

function RunDetail({report}: {report: Report}) {
  const {run,coverage} = report;
  const m = coverage.metrics;
  const [offset, move] = useState(0);
  const [filters, set] = useState({package:"",advisory:"",check:""});
  const query = new URLSearchParams({...filters,offset:String(offset)});
  if (!filters.check) query.delete("check");
  const result = useReport<Page<Item>>(base+"/"+run.id+"/findings?"+query);
  const update = (field:string, value:string) => {move(0);set({...filters,[field]:value});};
  return <>
    <article>
      <div className="line">
        <h2>Run #{run.revision} / {run.status}</h2>
        <Button variant="outline" onClick={()=>save(report,"analysis-"+run.id)}>Export summary</Button>
      </div>
      <p>{run.analyzerVersion} / Source {run.sourceStage ?? "unrecorded"} / Event duration {run.durationSeconds === null ? "unavailable" : run.durationSeconds+" s"}</p>
      {m && <div className="grid grid-cols-2 md:grid-cols-4 gap-3 my-4">
        {Object.entries({"Findings":m.findings,"Checks recorded":m.checks,"Static paths":coverage.checks.static_path ?? 0,"Unknown verdicts":coverage.verdicts.unknown ?? 0}).map(([label,n]) =>
          <div key={label} className="border rounded-xl p-3"><small>{label}</small><strong className="block text-2xl">{n}</strong></div>)}
      </div>}
      {m && <p>{m.parsed} Python files parsed / {m.skipped} skipped / {m.mapped} findings with reviewed mappings</p>}
      <p>Static paths are recorded by the limited Python analyzer. Missing checks do not establish that code is unreachable. Reviewer decisions can differ from automatic verdicts.</p>
      <details><summary>Coverage and limitations</summary>
        {Object.entries(m?.unknownReasons ?? {}).map(([key,n])=><p key={key} className="break-all">{key} ({n})</p>)}
        {m && <p>{m.flows} findings with input provenance. No automated taint or negative reachability proof was recorded.</p>}
        {Object.entries(m?.flowStatuses ?? {}).map(([key,n])=><small key={key}>Input assessment / {key} ({n})</small>)}
        {m?.limitations?.map((x,i)=><p className="break-all" key={i}>Unsupported {x.construct} / {x.file}:{x.line} / {x.scope}</p>)}
        {coverage.warnings.map((note,i)=><p key={i}>{note}</p>)}
        <small className="break-all">Snapshot {run.snapshot}</small>
      </details>
    </article>
    <article className="min-w-0">
      <h2>Finding reviews</h2>
      <div className="grid md:grid-cols-3 gap-3 my-4">
        <label>Package<input maxLength={160} value={filters.package} onChange={e=>update("package",e.target.value)}/></label>
        <label>Advisory or alias<input maxLength={160} value={filters.advisory} onChange={e=>update("advisory",e.target.value)}/></label>
        <label>Static check<select value={filters.check} onChange={e=>update("check",e.target.value)}>
          <option value="">All checks</option>
          {Object.entries(labels).map(([k,v])=><option key={k} value={k}>{v}</option>)}
        </select></label>
      </div>
      {result?.error ? <p role="alert">{result.error}</p> : !result?.value ? <p>Loading findings...</p> : <>
        {!result.value.total && <p>No findings match this selection.</p>}
        {result.value.items.map(item=><details key={item.id} className="py-3 border-t break-words">
          <summary className="cursor-pointer">
            <strong>{item.package.replace("pkg:pypi/","")}</strong> / {item.advisory} / {labels[item.check] ?? "Unrecorded"} / <span className={"tag state-"+item.verdict}>{item.verdict}</span>
          </summary>
          <p>{item.aliases.join(" / ")}</p>
          <p>{item.explanation}</p>
          {item.flowStatus && <small>Input assessment: {item.flowStatus} / Negative reachability: {item.negativeStatus}</small>}
          <small className="break-all">{item.reason} / {item.status} / Automatic verdict {item.automatic ?? "unrecorded"} / Priority {item.priority?.level ?? "unrated"}</small>
        </details>)}
        <Pager offset={offset} total={result.value.total} move={move}/>
      </>}
    </article>
  </>;
}
