"use client";
import { useState } from "react";
import { Download, Route, ClipboardCheck } from "lucide-react";
import { Button } from "./button";
import { Row, Scan } from "./model";

const meaning: Record<string, string> = {
  exposed:
    "The report says external input reaches the affected operation. Prioritize containment and review before release.",
  reachable:
    "The reported call sequence reaches the operation. Whether untrusted input reaches it is unresolved.",
  dormant:
    "The report found no active route in the reviewed configuration. A change in callers or configuration can change this verdict.",
  unknown:
    "The evidence does not establish application exposure. Confirm package identity and collect supporting evidence before deciding.",
  fixed:
    "The report marks this issue fixed. Confirm the deployed artifact and retain the supporting evidence.",
};
const normalize = (s: string) => s.toLowerCase().replace(/[-_.]+/g, "-");
export function Guide({
  data,
  f,
  open,
}: {
  data: Scan;
  f: Row;
  open: () => void;
}) {
  const key =
    "chaintrace:guide:v1:" + JSON.stringify([data.id, f.name, f.id, f.version]);
  const [checked, set] = useState<number[]>(() => {
    try {
      const a = JSON.parse(localStorage.getItem(key) || "[]");
      return Array.isArray(a) ? a : [];
    } catch {
      return [];
    }
  });
  const [warning, warn] = useState(false);
  function update(next: number[]) {
    set(next);
    try {
      localStorage.setItem(key, JSON.stringify(next));
      warn(false);
    } catch {
      warn(true);
    }
  }
  const { project, head, base } = data.report;
  const name = normalize(f.name);
  const component = data.bom?.components.find(
    (c) => normalize(c.name) === name && c.version === f.version,
  );
  const parents = component
    ? data
        .bom!.dependencies.filter((d) => d.dependsOn.includes(component.purl))
        .map((d) => d.ref)
    : [];
  const path =
    (data.source !== "OSV" || !!f.symbol) &&
    ["reachable", "exposed"].includes(f.status) &&
    f.path.length > 1;
  const evidence = path ? "Reported path" : "Evidence notes";
  const fixed = f.status === "fixed";
  const candidate = fixed
    ? "Confirm deployed version"
    : f.upgrade
      ? "Candidate " + f.upgrade
      : "No candidate supplied";
  const steps = [
    "Check " +
      f.id +
      " against the publisher’s affected versions for " +
      f.name +
      " " +
      f.version +
      ". Confirm the revision and deployment configuration.",
    ...(f.status === "exposed"
      ? [
          "If the feature is in use, coordinate a temporary restriction with its owner while the update is reviewed.",
        ]
      : []),
    ...(f.status === "unknown"
      ? [
          "Request a reviewed call trace or configuration record. Keep the finding open while exposure is uncertain.",
        ]
      : []),
    ...(f.status === "dormant"
      ? [
          "Record which feature or configuration keeps this path inactive and revisit it when callers change.",
        ]
      : []),
    parents.length
      ? "Review the version constraints of the listed parent packages. If one prevents an update, look for a compatible parent release."
      : "Check the project manifest and lockfile to determine whether this dependency is direct or transitive.",
    fixed
      ? "Compare the installed artifact with the reviewed lockfile and confirm the original issue is covered by the release notes."
      : f.upgrade
        ? "Check the release notes for " +
          f.upgrade +
          " and all applicable advisories. If compatible, update the declaring dependency on a separate branch and regenerate the lockfile using the project’s package manager."
        : "Consult the maintainer’s advisory for a supported release or documented mitigation. If none is available, record an owner and a review date.",
    "Review supported Python versions, API changes and the lockfile diff. Run the affected feature’s tests and the full regression suite before rollout.",
  ];
  const checks = [
    "Confirmed package, advisory and affected environment",
    "Reviewed dependency constraints and release notes",
    "Recorded test results for the affected feature and regressions",
    "Verified the deployed version and collected fresh review evidence",
  ];
  const summary =
    f.previous +
    " → " +
    f.status +
    (f.awake ? " · same-version awakening" : "");
  function download() {
    const body = [
      "ChainTrace • FixGuide",
      project + " · " + base + " → " + head,
      data.source + " · " + data.id,
      f.name + " @ " + f.version + " · " + f.id,
      summary,
      "Priority " + (f.priority?.level ?? f.score ?? "unscored"),
      meaning[f.status],
      candidate,
      "",
      evidence,
      ...f.path.map((s, i) => i + 1 + ". " + s),
      ...(!f.path.length ? ["No evidence provided."] : []),
      "Parents",
      ...(parents.length ? parents : ["No parent link supplied."]),
      "",
      "Manual review",
      ...steps.map((s, i) => i + 1 + ". " + s),
      "",
      "Self-reported verification",
      ...checks.map((s, i) => (checked.includes(i) ? "[x] " : "[ ] ") + s),
      "Checklist progress does not change the verdict or merge decision.",
    ].join("\n");
    const a = document.createElement("a");
    a.href = URL.createObjectURL(
      new Blob([body], { type: "text/plain;charset=utf-8" }),
    );
    a.download =
      "FixGuide-" + name + "-" + f.id.replace(/[^a-z0-9_-]/gi, "_") + ".txt";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  }
  return (
    <div className="guide">
      <div className="line">
        <h2>
          {f.name} <small>@ {f.version}</small>
        </h2>
        <Button onClick={download}>
          <Download />
          Download guide
        </Button>
      </div>
      <small>
        {f.id} · {head} · {summary} · Priority {f.priority?.level ?? f.score ?? "unscored"}
      </small>
      <p>{meaning[f.status]}</p>
      <div className="split">
        <div>
          <h3>{evidence}</h3>
          {path ? (
            <>
              <div className="trail">
                {f.path.map((s, i) => (
                  <div key={i}>
                    <i />
                    {s}
                  </div>
                ))}
              </div>
              <Button variant="outline" onClick={open}>
                <Route />
                View reported path
              </Button>
            </>
          ) : (
            <p>
              {f.path.join(" · ") || "No supporting evidence provided."} No
              execution path established here.
            </p>
          )}
          {data.source === "OSV" && (
            <a
              className="underline"
              href={"https://osv.dev/vulnerability/" + encodeURIComponent(f.id)}
              target="_blank"
              rel="noreferrer"
            >
              Read OSV advisory
            </a>
          )}
          {parents.length > 0 && (
            <>
              <h3>Declared parents</h3>
              {parents.map((p) => (
                <code className="block" key={p}>
                  {p}
                </code>
              ))}
            </>
          )}
          <div className="answer">
            <b>{candidate}</b>
            <br />
            {fixed
              ? "Retain release evidence."
              : "Confirm compatibility before making changes."}
          </div>
        </div>
        <div>
          <h3>Manual remediation</h3>
          <ol className="list-decimal pl-5 space-y-3 mt-3">
            {steps.map((s) => (
              <li key={s}>{s}</li>
            ))}
          </ol>
        </div>
      </div>
      <hr />
      <div className="line">
        <h2 className="flex items-center gap-2">
          <ClipboardCheck />
          Verification checklist
        </h2>
        <b>
          {checked.length} of {checks.length} reviewed
        </b>
      </div>
      {checks.map((s, i) => (
        <label key={s} className="cursor-pointer">
          <input
            type="checkbox"
            checked={checked.includes(i)}
            onChange={(e) =>
              update(
                e.target.checked
                  ? [...checked, i]
                  : checked.filter((n) => n !== i),
              )
            }
          />
          {s}
        </label>
      ))}
      <small>
        {warning
          ? "Browser storage unavailable. Progress is temporary."
          : "Progress stays in this browser for this finding and revision."}{" "}
        Checks never change the verdict or merge decision.
      </small>
      {checked.length > 0 && (
        <Button variant="outline" className="mt-3" onClick={() => update([])}>
          Reset checklist
        </Button>
      )}
    </div>
  );
}
