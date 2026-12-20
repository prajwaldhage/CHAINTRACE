import type { Scan, Row } from "./model";
import type { SimulationNodeDatum } from "d3-force";

export const root = "project";
export const colors = {
  Critical: "#b42332",
  High: "#df5948",
  Medium: "#d99a28",
  Low: "#5489c7",
  Clear: "#419b78",
  Unknown: "#92949b",
};
export type Risk = keyof typeof colors;
export const risks = Object.keys(colors) as Risk[];
export function severity(row: Row): Risk {
  const label = risks.find(
    (r) => r.toLowerCase() === row.severity?.toLowerCase(),
  );
  if (label && label !== "Clear") return label;
  const n = row.cvss;
  return n == null || n === 0
    ? "Unknown"
    : n >= 9
      ? "Critical"
      : n >= 7
        ? "High"
        : n >= 4
          ? "Medium"
          : "Low";
}
export type Vertex = SimulationNodeDatum & {
  id: string;
  name: string;
  version?: string;
  x: number;
  y: number;
  parents: string[];
  children: string[];
  hits: number[];
  level?: number;
  risk: Risk;
  checked: boolean;
  radius: number;
  text: string;
};
export type Edge = { source: Vertex; target: Vertex; dashed: boolean };
export const coordinate = (name: string, version: string) =>
  name.toLowerCase().replace(/[-_.]+/g, "-") + "@" + version;
export function network(data: Scan) {
  const vertices = new Map<string, Vertex>();
  const links: Edge[] = [];
  function add(id: string, name: string, version?: string) {
    const n: Vertex = {
      id,
      name,
      version,
      x: 0,
      y: 0,
      parents: [],
      children: [],
      hits: [],
      risk: "Unknown",
      checked: false,
      radius: 10,
      text: "",
    };
    vertices.set(id, n);
    return n;
  }
  const project = add(root, data.report.project);
  project.level = 0;
  project.radius = 21;
  const refs = new Map<string, Vertex>();
  for (const c of data.bom?.components ?? []) {
    const v = add(c.purl, c.name, c.version);
    if (c.version && c.purl.startsWith("pkg:pypi/"))
      refs.set(coordinate(c.name, c.version), v);
  }
  const rows = data.report.rows;
  rows.forEach((r, i) => refs.get(coordinate(r.name, r.version))?.hits.push(i));
  const packages = [...vertices.values()].slice(1);
  const direct = new Set(data.projectDependencies);
  const seen = new Set<string>();
  for (const { ref, dependsOn } of data.bom?.dependencies ?? []) {
    const a = vertices.get(ref);
    if (!a) continue;
    for (const target of dependsOn) {
      const b = vertices.get(target);
      const key = JSON.stringify([ref, target]);
      if (!b || seen.has(key)) continue;
      seen.add(key);
      a.children.push(target);
      b.parents.push(ref);
      links.push({ source: a, target: b, dashed: false });
    }
  }
  const queue = [project];
  for (const v of packages) {
    if (direct.has(v.id)) {
      v.level = 1;
      queue.push(v);
      project.children.push(v.id);
      v.parents.push(root);
      links.push({ source: project, target: v, dashed: false });
    }
  }
  // Without a recorded project link, use only structural roots for path searches.
  for (let i = 0; i < queue.length; i++) {
    const a = queue[i];
    for (const id of a.children) {
      const b = vertices.get(id)!;
      if (b.level !== undefined) continue;
      b.level = a.level! + 1;
      queue.push(b);
    }
  }
  const declared = links.length;
  for (const v of packages) {
    if (!v.parents.length)
      links.push({ source: project, target: v, dashed: true });
    const findings = v.hits.map((i) => rows[i]);
    v.checked = !!v.version && data.scanStatus === "complete";
    const active = findings.filter((r) => r.status !== "fixed");
    v.risk = active.length
      ? active
          .map(severity)
          .sort((a, b) => risks.indexOf(a) - risks.indexOf(b))[0]
      : !findings.length && v.checked
        ? "Clear"
        : "Unknown";
    v.radius =
      (v.level === 1 ? 12 : v.level ? 8 : 10) +
      Math.min(6, Math.log2(1 + v.parents.length + v.children.length) * 1.4);
    v.text = [
      v.id,
      v.name,
      v.version,
      ...findings.flatMap((r) => [r.id, ...(r.aliases ?? [])]),
    ]
      .join(" ")
      .toLowerCase();
  }
  function path(id: string) {
    if (!id) return [];
    const todo = [id],
      next = new Map<string, string>(),
      visited = new Set([id]);
    let start = "";
    for (let i = 0; i < todo.length; i++) {
      const a = vertices.get(todo[i])!;
      if (
        a.id === root ||
        (!a.parents.length && a.children.length && !vertices.get(id)?.level)
      ) {
        start = a.id;
        break;
      }
      for (const parent of a.parents)
        if (!visited.has(parent)) {
          visited.add(parent);
          todo.push(parent);
          next.set(parent, a.id);
        }
    }
    const result: string[] = [];
    for (let cur = start; cur; cur = next.get(cur) ?? "") result.push(cur);
    return result;
  }
  return { vertices, project, packages, links, declared, path };
}
export type Network = ReturnType<typeof network>;
export function role(v: Vertex) {
  return v.id === root
    ? "Project"
    : v.level === 1
      ? "Direct"
      : v.level
        ? "Transitive"
        : !v.parents.length && v.children.length
          ? "Top-level"
          : v.parents.length
            ? "Linked"
            : "Inventory";
}
export const defaults = {
  size: 100,
  thickness: 1.3,
  distance: 140,
  charge: 520,
  motion: 100,
  labels: true,
  depth: 0,
};
export type Settings = typeof defaults;
