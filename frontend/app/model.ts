export function percentage(value: number) {
  return (value * 100).toLocaleString("en-US", {maximumFractionDigits: 7}) + "%";
}
export type Row = {
  priority?: {level:string; factors:string[]};
  intelligence?: {
    canonical:string; epssStatus:string; kevStatus:string; epssCve?:string;
    cves: {cve:string; epss:{status:string; probability?:number; percentile?:number; date?:string};
      kev:{status:string; version?:string; entry?:{requiredAction?:string; dueDate?:string}}}[];
  };
  name: string;
  id: string;
  version: string;
  path: string[];
  rationale?: string;
  reasonCode?: string;
  analysisStatus?: string;
  dimensions?: {
    scope?: string; automaticReason?: string; automaticExplanation?: string;
    automaticVerdict?: string; flowStatus?: string; negativeStatus?: string;
    conflictingReview?: string; entryPointStatus?: string;
    review?: {scope?: string; assumptions?: string};
  };
  reachability?: string;
  dataFlow?: string;
  analyzedAt?: string;
  symbol?: string;
  previous: string;
  status: string;
  awake: boolean;
  score: number | null;
  upgrade?: string;
  cvss?: number | null;
  aliases?: string[];
  source?: string;
  severity?: string;
  epss?: number;
  kev?: boolean;
};
export type Report = {
  rows: Row[];
  gate: string;
  missing: string[][];
  head: string;
  base: string;
  project: string;
};
export type Scan = {
  id: string;
  report: Report;
  source: string;
  scanStatus?: string;
  created: string;
  head: { findings: Row[] };
  base: { findings: Row[] };
  notes?: string[];
  lookupFailures?: {name: string; version: string; code: string; reason: string}[];
  snapshot?: { repositoryId?: string; snapshotId: string; manifestPath: string; bytes: number; excluded: Record<string,number> };
  analysis?: { parsed: number };
  diagnostics?: {
    discovered: number; parsed: number; skipped: number; dependencies: number;
    records: number; findings: number; mapped: number; checks: number;
    limitations?: {file:string; line:number; scope:string; construct:string}[];
    unsupported?: number; reviewerDecisions?: number;
    negativeStatuses?: Record<string, number>; flowStatuses?: Record<string, number>;
    paths: number; flows: number; classified: number; unknownReasons: Record<string, number>;
  };
  snippets?: string[];
  manifestName?: string;
  projectDependencies?: string[];
  bom?: {
    components: { name: string; version?: string; purl: string }[];
    dependencies: { ref: string; dependsOn: string[] }[];
  };
};
export type Entry = {
  revisionId: number;
  scanDescription: string;
  unknownCount: number;
  exposedCount: number;
  componentCount: number;
  id: string;
  project: string;
  gate: string;
  commit: string;
  total: number;
  scanStatus?: string;
  created: string;
};
export const states = ["exposed", "reachable", "unknown", "dormant", "fixed"];
export async function api(path: string, body?: unknown) {
  const res = await fetch(
    "/api/" + path,
    body
      ? {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        }
      : { cache: "no-store" },
  );
  const data = await res.json();
  if (!res.ok)
    throw Error(
      typeof data.detail === "string" ? data.detail : "Check your input files.",
    );
  return data;
}
export function save(data: unknown, name: string) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(
    new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }),
  );
  a.download = name + ".json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
export function explain(r: Row, question: string) {
  if (/fix|upgrade|patch/i.test(question))
    return r.upgrade
      ? "Candidate " +
          r.upgrade +
          ". Verify compatibility and re-import the updated evidence before clearing this finding."
      : "No candidate version was supplied.";
  if (/score|priority/i.test(question) && r.priority)
    return r.priority.level + " review priority. " + r.priority.factors.join(", ");
  if (/score|priority/i.test(question))
    return r.score == null
      ? "Insufficient evidence for a score."
      : "Priority " +
          r.score +
          "/100. Reachability contributes up to 35, input exposure 25, severity 15, EPSS 15 and KEV 10. Fixed findings score zero.";
  if (/change|wake|awak/i.test(question))
    return (
      r.previous +
      " → " +
      r.status +
      (r.awake
        ? " at the same version. This triggers a merge block."
        : ". No same-version awakening recorded.")
    );
  return (
    r.id +
    " is marked " +
    r.status +
    ". " +
    (r.path.join(" → ") || "No supporting path provided.") +
    " Review this evidence before release."
  );
}
