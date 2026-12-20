import type { Row, Scan } from "./model";
import { coordinate, root, type Network } from "./network";

export type Side = "Base" | "Head";
export type Pair = { Base?: Row; Head?: Row; changedVersion?: boolean };
export type Step = {
  id: string;
  side: Side;
  label: string;
  role: string;
  order: number;
  link?: string;
};
export type Lane = {
  side: Side;
  row?: Row;
  steps: Step[];
  kind: string;
  notes: string[];
};

const group = (row: Row) =>
  JSON.stringify([row.name.toLowerCase().replace(/[-_.]+/g, "-"), row.id]);

// Preserve report order for links from Risk Court. Only compare different
// versions when a single candidate remains on each side of the same advisory.
export function pairFindings(data: Scan, prior?: Scan) {
  const pairs: Pair[] = data.report.rows.map((Head) => ({ Head }));
  const remaining = new Map<string, Map<string, Row>>();
  for (const row of prior?.head.findings ?? data.base.findings) {
    const key = group(row);
    if (!remaining.has(key)) remaining.set(key, new Map());
    remaining.get(key)!.set(row.version, row);
  }
  const unmatched = new Map<string, Pair[]>();
  for (const pair of pairs) {
    const row = pair.Head!;
    const key = group(row);
    const versions = remaining.get(key);
    const match = versions?.get(row.version);
    if (match) {
      pair.Base = match;
      versions!.delete(row.version);
    } else {
      if (!unmatched.has(key)) unmatched.set(key, []);
      unmatched.get(key)!.push(pair);
    }
  }
  for (const [key, versions] of remaining) {
    const candidates = unmatched.get(key);
    if (versions.size === 1 && candidates?.length === 1) {
      candidates[0].Base = [...versions.values()][0];
      candidates[0].changedVersion = true;
    } else {
      for (const Base of versions.values()) pairs.push({ Base });
    }
  }
  return pairs;
}

export function evidenceLane(
  data: Scan,
  side: Side,
  row?: Row,
  prior?: Scan,
): Lane {
  const steps: Step[] = [];
  const notes: string[] = [];
  const lane = (kind: string) => ({ side, row, steps, kind, notes });
  if (!row) {
    if (
      side === "Base" &&
      !prior &&
      !data.base.findings.length &&
      data.report.base === "No baseline"
    )
      return lane("No baseline selected");
    return lane("No matching finding");
  }
  const isStatic = row.reachability === "static_path";
  const imported =
    !row.reachability &&
    row.source !== "OSV" &&
    (side === "Base" && prior ? prior.source : data.source) !== "OSV" &&
    (row.status === "exposed" || row.status === "reachable");
  // The storage field can also contain package-match text or reviewer notes.
  // Never bridge a missing step or interpret an advisory description as a call.
  if (
    (isStatic || imported) &&
    row.path.length &&
    row.path.every((label) => label.trim())
  ) {
    row.path.forEach((label, index) => {
      const role =
        row.path.length === 1
          ? "Recorded step"
          : index === 0
            ? "Start"
            : index === row.path.length - 1
              ? "End"
              : "Step";
      steps.push({
        id: side + index,
        side,
        label,
        role,
        order: index + 1,
        link: index
          ? isStatic
            ? "Static call"
            : "Reported sequence"
          : undefined,
      });
    });
    return lane(isStatic ? "Static path" : "Reported sequence");
  }
  notes.push(...row.path.filter((label) => label.trim()));
  return lane("No recorded code path");
}

// Use only the inventory from the displayed revision and its shortest declared
// path, which excludes its dashed layout-only edges to inventory roots.
export function packageLane(lane: Lane, network?: Network): Lane {
  const { side, row } = lane;
  if (!row) return lane;
  const steps: Step[] = [];
  function add(label: string, role: string, link?: string) {
    steps.push({
      id: side + steps.length,
      label,
      side,
      role,
      link,
      order: steps.length + 1,
    });
  }
  if (network) {
    const matches = network.packages.filter(
      (v) =>
        v.id.startsWith("pkg:pypi/") &&
        v.version &&
        coordinate(v.name, v.version) === coordinate(row.name, row.version),
    );
    if (matches.length === 1) {
      for (const id of network.path(matches[0].id).slice(0, -1)) {
        const v = network.vertices.get(id)!;
        add(
          v.name + (v.version ? "@" + v.version : ""),
          id === root ? "Project" : "Dependency",
          steps.length ? "Depends on" : undefined,
        );
      }
    }
  }
  add(
    row.name + "@" + row.version,
    "Package",
    steps.length ? "Depends on" : undefined,
  );
  add(row.id, "Advisory", "Finding");
  return { ...lane, kind: "Package links", steps };
}

export function compareLanes(
  base: Lane,
  head: Lane,
): { message: string; difference?: number } {
  if (!base.row || !head.row)
    return {
      message: "Both revisions need a matching finding to compare paths.",
    };
  if (!base.steps.length || !head.steps.length)
    return { message: "A code path is missing on one or both sides." };
  if (base.kind !== head.kind)
    return {
      message: "Different evidence types. Review each sequence separately.",
    };
  const left = base.steps,
    right = head.steps;
  for (let i = 0; i < Math.max(left.length, right.length); i++) {
    if (left[i]?.label !== right[i]?.label)
      return {
        message: "First difference at step " + (i + 1) + ".",
        difference: i + 1,
      };
  }
  return { message: "Same recorded sequence." };
}
