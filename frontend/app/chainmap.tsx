"use client";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  Plus,
  Minus,
  Maximize,
  Minimize,
  Download,
  Sun,
  Moon,
  Pause,
  Play,
  Scan,
  RotateCcw,
  SlidersHorizontal,
  Tags,
  Search,
  X,
  Pin,
  ArrowUpRight,
  Network as GraphIcon,
  Boxes,
  ChevronRight,
  Route,
} from "lucide-react";
import type { Scan as Review } from "./model";
import {
  colors,
  defaults,
  network,
  risks,
  role,
  root,
  severity,
  type Vertex,
} from "./network";
import { mount } from "./network-canvas";
import "./chainmap.css";

const sliders = [
  ["size", "Node size", 60, 160, 5],
  ["thickness", "Link thickness", 0.5, 4, 0.1],
  ["charge", "Repulsion", 50, 1800, 25],
  ["distance", "Link distance", 65, 280, 5],
  ["motion", "Animation intensity", 0, 150, 10],
  ["depth", "Dependency depth", 0, 20, 1],
] as const;
const filters = {
  all: "All dependencies",
  Direct: "Direct",
  Transitive: "Transitive",
  reported: "Vulnerable",
  linked: "With links",
  unversioned: "Version unknown",
  exposed: "Exposed",
  reachable: "Reachable",
  unknown: "Unknown reachability",
  dormant: "Dormant",
  fixed: "Fixed",
};
const legend = (key: string) => (key === "Clear" ? "No known findings" : key);
export function ChainMap({
  data,
  onFinding,
  onImport,
}: {
  data: Review;
  onFinding: (index: number, destination: number) => void;
  onImport: () => void;
}) {
  const graph = useMemo(() => network(data), [data]);
  const { packages, vertices, links, project, declared } = graph;
  const rows = data.report.rows;
  const [id, select] = useState(""),
    [query, search] = useState(""),
    [filter, filterBy] = useState("all");
  const [layout, arrange] = useState("force"),
    [scope, show] = useState("all"),
    [panel, settings] = useState(false);
  const [options, configure] = useState(defaults),
    [paused, pause] = useState(false),
    [full, fullscreen] = useState(false);
  const [dark, theme] = useState(
    () => localStorage.getItem("chainmap-theme") !== "light",
  );
  const [pinned, pins] = useState(new Set<string>()),
    [page, move] = useState(0);
  const shell = useRef<HTMLDivElement>(null),
    canvas = useRef<HTMLCanvasElement>(null),
    tip = useRef<HTMLDivElement>(null);
  const renderer = useRef<ReturnType<typeof mount> | null>(null);
  const selected = vertices.get(id);
  const path = useMemo(() => graph.path(id), [graph, id]);
  const route = useMemo(() => (scope === "path" ? path : []), [scope, path]);
  function choose(key: string) {
    select(key);
    show("all");
    settings(false);
    if (!key) {
      search("");
      renderer.current?.fit();
    }
  }
  function jump(key: string) {
    if (key === root) {
      choose("");
      return;
    }
    choose(key);
    if (scope !== "all") show("neighbors");
    search("");
    filterBy("all");
    move(0);
    if (options.depth) configure({ ...options, depth: 0 });
    requestAnimationFrame(() => renderer.current?.focus(key));
  }
  function reset() {
    choose("");
    filterBy("all");
    move(0);
    configure(defaults);
    pause(false);
    arrange("force");
    pins(new Set());
    renderer.current?.reset();
  }
  const allowed = useMemo(
    () =>
      packages.filter((n) => {
        if (options.depth && (n.level == null || n.level > options.depth))
          return false;
        if (filter === "all" || filter === role(n)) return true;
        if (filter === "linked")
          return !!(n.parents.length + n.children.length);
        if (filter === "unversioned") return !n.version;
        if (filter === "reported")
          return n.hits.some((i) => rows[i].status !== "fixed");
        if (risks.some((r) => r === filter)) return n.risk === filter;
        return n.hits.some((i) => rows[i].status === filter);
      }),
    [packages, rows, filter, options.depth],
  );
  const matches = useMemo(
    () => allowed.filter((n) => n.text.includes(query.trim().toLowerCase())),
    [allowed, query],
  );
  const found = query.trim() ? (matches[0]?.id ?? "") : "";
  const hasMatches = matches.length > 0;
  const neighborhood = scope === "neighbors" ? selected : undefined;
  const visible = useMemo(() => {
    if (!hasMatches) return [];
    if (neighborhood) {
      const keys = new Set([
        neighborhood.id,
        ...neighborhood.parents,
        ...neighborhood.children,
      ]);
      return [project, ...allowed.filter((v) => keys.has(v.id))];
    }
    return [project, ...allowed];
  }, [allowed, hasMatches, neighborhood, project]);
  const visibleLinks = useMemo(() => {
    const shown = new Set(visible);
    return links.filter((e) => shown.has(e.source) && shown.has(e.target));
  }, [visible, links]);
  const list =
    scope === "all"
      ? matches
      : scope === "path"
        ? path.filter((k) => k !== root).map((k) => vertices.get(k)!)
        : visible.filter((n) => n !== project);
  const slice = list.slice(page * 80, page * 80 + 80);
  useEffect(() => {
    if (!canvas.current || !tip.current) return;
    const instance = mount(canvas.current, tip.current, graph, choose);
    renderer.current = instance;
    const escape = (e: KeyboardEvent) => {
      if (e.key === "Escape") choose("");
    };
    const resize = () =>
      fullscreen(document.fullscreenElement === shell.current);
    window.addEventListener("keydown", escape);
    document.addEventListener("fullscreenchange", resize);
    return () => {
      instance.destroy();
      renderer.current = null;
      window.removeEventListener("keydown", escape);
      document.removeEventListener("fullscreenchange", resize);
    };
  }, [graph]);
  useEffect(() => {
    renderer.current?.update({
      nodes: visible,
      layout,
      options,
      dark,
      paused,
      selected: id,
      route,
      search: found,
    });
  }, [visible, layout, options, dark, paused, id, route, found]);
  function scopeTo(mode: string) {
    show(mode);
    search("");
    filterBy("all");
    move(0);
    if (options.depth) configure({ ...options, depth: 0 });
    if (mode !== "path") requestAnimationFrame(() => renderer.current?.fit());
  }
  function tool(
    label: string,
    Icon: typeof Plus,
    fn: () => void,
    pressed?: boolean,
  ) {
    return (
      <button
        title={label}
        aria-label={label}
        aria-pressed={pressed}
        onClick={fn}
      >
        <Icon />
      </button>
    );
  }
  function neighbors(ids: string[], title: string) {
    return (
      <div className="neighbors">
        <b>
          {title} ({ids.length})
        </b>
        {ids.length ? (
          ids.map((key) => (
            <button key={key} onClick={() => jump(key)}>
              {vertices.get(key)?.name} {vertices.get(key)?.version}
              <ChevronRight />
            </button>
          ))
        ) : (
          <small>None recorded</small>
        )}
      </div>
    );
  }
  function inspector(v: Vertex) {
    const labels = [...new Set(v.hits.map((i) => rows[i].status))];
    return (
      <>
        <div className="cmLine">
          <small>PACKAGE DETAILS</small>
          <div>
            {tool(
              pinned.has(id) ? "Unpin package" : "Pin package",
              Pin,
              () => {
                renderer.current?.pin(v);
                const next = new Set(pinned);
                if (next.has(id)) next.delete(id);
                else next.add(id);
                pins(next);
              },
              pinned.has(id),
            )}
            {tool("Clear focus", X, () => choose(""))}
          </div>
        </div>
        <h2>{v.name}</h2>
        <code>
          {v.version ?? "Version unknown"} ·{" "}
          {v.id.startsWith("pkg:pypi/") ? "PyPI" : v.id.split("/")[0].slice(4)}
        </code>
        <div className="cmMeta">
          <span>{role(v)}</span>
          <span>Depth {v.level ?? "unknown"}</span>
        </div>
        <p>
          {v.name} has {v.parents.length} recorded parent
          {v.parents.length === 1 ? "" : "s"} and {v.children.length} direct{" "}
          {v.children.length === 1 ? "dependency" : "dependencies"}.
        </p>
        <button
          className="cmAction"
          onClick={() => scopeTo(scope === "all" ? "neighbors" : "all")}
        >
          {scope === "all" ? "Focus on neighbors" : "Show full map"}
        </button>
        {path.length > 0 ? (
          <div className="depPath">
            <b>Shortest recorded path</b>
            {path[0] !== root && (
              <small style={{ display: "block" }}>
                From a recorded top-level package
              </small>
            )}
            <p>{path.map((k) => vertices.get(k)!.name).join(" → ")}</p>
            <button onClick={() => scopeTo("path")}>
              <Route /> Show path
            </button>
          </div>
        ) : (
          <p>
            No verified dependency path. Inventory membership alone does not
            establish a dependency.
          </p>
        )}
        {path.length > 0 && (
          <small>
            Dependency links alone do not establish code reachability.
          </small>
        )}
        <details open key={id}>
          <summary>Explore dependencies</summary>
          {neighbors(v.parents, "Required by")}
          {neighbors(v.children, "Depends on")}
        </details>
        <div className="cmLine">
          <b>Findings · {v.hits.length || (v.checked ? "0" : "Unknown")}</b>
          <small>{labels.join(", ") || "Reachability unknown"}</small>
        </div>
        {!v.hits.length && (
          <p>
            {v.checked
              ? "No known findings for this version."
              : "No matching evidence available."}
          </p>
        )}
        {v.hits.map((i) => {
          const f = rows[i];
          return (
            <div className="cmFinding" key={i}>
              <strong>
                <i style={{ background: colors[severity(f)] }} />
                {severity(f)} · CVSS {f.cvss ?? "unknown"}
              </strong>
              <p>{[f.id, ...(f.aliases ?? [])].join(" · ")}</p>
              <small>
                EPSS{" "}
                {f.epss == null ? "unknown" : (f.epss * 100).toFixed(2) + "%"} ·
                KEV {f.kev == null ? "unknown" : f.kev ? "listed" : "unlisted"}
              </small>
              <small>
                Verdict: {f.status} · Fix: {f.upgrade ?? "unknown"}
              </small>
              {["Risk Court", "Evidence Paths", "FixGuide"].map((name, j) => (
                <button
                  key={name}
                  onClick={() => {
                    if (document.fullscreenElement)
                      void document.exitFullscreen();
                    onFinding(i, [3, 4, 6][j]);
                  }}
                >
                  Open {name} <ArrowUpRight />
                </button>
              ))}
            </div>
          );
        })}
      </>
    );
  }
  if (!packages.length)
    return (
      <article>
        <h2>Inventory needed</h2>
        <p>
          Attach a manifest, lockfile or CycloneDX file to explore dependencies.
        </p>
        <button onClick={onImport}>Import a manifest</button>
      </article>
    );
  return (
    <div className="cm" data-theme={dark ? "dark" : "light"} ref={shell}>
      <div className="cmBar">
        <div className="cmSearch">
          <Search />
          <input
            type="search"
            aria-label="Search packages"
            placeholder="Package, version, CVE or GHSA"
            value={query}
            onKeyDown={(e) => {
              if (e.key === "Enter" && found) jump(found);
            }}
            onChange={(e) => {
              select("");
              show("all");
              search(e.target.value);
              move(0);
            }}
          />
        </div>
        <select
          aria-label="Filter packages"
          value={filter}
          onChange={(e) => {
            select("");
            show("all");
            filterBy(e.target.value);
            move(0);
          }}
        >
          {Object.entries(filters).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
          <optgroup label="Highest active severity">
            {risks.map((k) => (
              <option key={k} value={k}>
                {legend(k)}
              </option>
            ))}
          </optgroup>
        </select>
        <select
          aria-label="Graph layout"
          value={layout}
          onChange={(e) => arrange(e.target.value)}
        >
          <option value="force">Force-directed</option>
          <option value="tree">Hierarchical</option>
          <option value="circle">Radial</option>
          <option value="risk">Risk clusters</option>
        </select>
        {tool(dark ? "Light theme" : "Dark theme", dark ? Sun : Moon, () => {
          theme(!dark);
          localStorage.setItem("chainmap-theme", dark ? "light" : "dark");
        })}
      </div>
      <div className="cmBody">
        <div className="cmStage">
          <div className="canvas">
            <canvas
              ref={canvas}
              aria-label="Dependency network. Select packages from the package list for keyboard access."
            />
            <div className="cmTip" ref={tip} hidden />
            <div className="cmTools">
              {tool("Zoom in", Plus, () => renderer.current?.scale(1.3))}
              {tool("Zoom out", Minus, () => renderer.current?.scale(0.77))}
              {tool("Fit graph", Scan, () => renderer.current?.fit())}
              {tool("Reset map", RotateCcw, reset)}
              {tool(
                full ? "Exit fullscreen" : "Fullscreen",
                full ? Minimize : Maximize,
                () => {
                  if (full) void document.exitFullscreen();
                  else void shell.current?.requestFullscreen();
                },
              )}
              {tool(
                paused ? "Resume physics" : "Pause physics",
                paused ? Play : Pause,
                () => pause(!paused),
                paused,
              )}
              {tool(
                "Toggle package labels",
                Tags,
                () => configure({ ...options, labels: !options.labels }),
                options.labels,
              )}
              {tool("Download graph", Download, () =>
                renderer.current?.exportPNG(),
              )}
              {tool(
                "Graph settings",
                SlidersHorizontal,
                () => settings(!panel),
                panel,
              )}
            </div>
            {panel && (
              <div className="cmPrefs">
                <div className="cmLine">
                  <b>Graph settings</b>
                  {tool("Close settings", X, () => settings(false))}
                </div>
                {sliders.map(([key, name, min, max, step]) => (
                  <label key={key}>
                    {name}
                    <output>
                      {key === "depth" && !options.depth ? "All" : options[key]}
                    </output>
                    <input
                      type="range"
                      aria-label={name}
                      min={min}
                      max={
                        key === "depth"
                          ? Math.max(1, ...packages.map((n) => n.level ?? 0))
                          : max
                      }
                      step={step}
                      value={options[key]}
                      disabled={key === "depth" && !project.children.length}
                      title={
                        key === "depth" && !project.children.length
                          ? "No verified project root links"
                          : name
                      }
                      onChange={(e) => {
                        configure({ ...options, [key]: +e.target.value });
                        if (key === "depth") {
                          select("");
                          show("all");
                          move(0);
                        }
                      }}
                    />
                  </label>
                ))}
                <label>
                  <input
                    type="checkbox"
                    checked={options.labels}
                    onChange={() =>
                      configure({ ...options, labels: !options.labels })
                    }
                  />{" "}
                  Show package labels
                </label>
              </div>
            )}
            {!matches.length && (
              <div className="cmEmpty">
                No packages match.{" "}
                <button onClick={reset}>Reset filters</button>
              </div>
            )}
            <div className="cmCaption">
              <GraphIcon />
              {packages.length} components · {declared} declared links
            </div>
          </div>
          <div className="cmLegend">
            {risks.map((k) => (
              <span key={k}>
                <i style={{ background: colors[k] }} />
                {legend(k)}
              </span>
            ))}
          </div>
        </div>
        <section className="cmSide" key={id} aria-label="Package inspector">
          {selected ? (
            inspector(selected)
          ) : (
            <>
              <div className="cmLine">
                <small>PROJECT INVENTORY</small>
                <Boxes />
              </div>
              <h2>{project.name}</h2>
              <div className="cmNumbers">
                <div>
                  <strong>{packages.length}</strong>Packages
                </div>
                <div>
                  <strong>
                    {packages.reduce((a, n) => a + n.hits.length, 0)}
                  </strong>
                  Findings
                </div>
              </div>
              <div className="cmLine">
                <b>Packages</b>
                <small>{matches.length} visible</small>
              </div>
              <p>
                Hover to trace links. Click a package to inspect its
                neighborhood.
              </p>
              <div className="cmIndex">
                {slice.map((n) => (
                  <button key={n.id} onClick={() => jump(n.id)}>
                    <i style={{ background: colors[n.risk] }} />
                    {n.name}
                    <code>{n.version ?? "—"}</code>
                    <span>{n.hits.length || (n.checked ? "0" : "—")}</span>
                    <ChevronRight />
                  </button>
                ))}
              </div>
              <p>
                {declared
                  ? "Arrows show declared dependencies. A dependency path does not prove code reachability."
                  : "Relationships unresolved. Dashed lines show inventory membership only. Import a lockfile or CycloneDX for declared links."}
              </p>
            </>
          )}
        </section>
      </div>
      <div className="cmFooter">
        <div className="cmLine">
          <small>
            Showing {slice.length} of {list.length} packages ·{" "}
            {visibleLinks.filter((l) => l.dashed).length} inventory lines
          </small>
          {list.length > 80 && (
            <div>
              <button disabled={!page} onClick={() => move(page - 1)}>
                Previous
              </button>{" "}
              <button
                disabled={(page + 1) * 80 >= list.length}
                onClick={() => move(page + 1)}
              >
                Next
              </button>
            </div>
          )}
        </div>
        <div className="packageList">
          {slice.map((n) => (
            <button
              aria-pressed={n.id === id}
              key={n.id}
              onClick={() => jump(n.id)}
            >
              {n.name} <small>{n.version ?? "Unversioned"}</small>
            </button>
          ))}
        </div>
        <small>
          Node fill: purple project · blue direct · teal transitive · slate
          unresolved · gray unscanned. Rings show severity. Dashed lines are
          membership only.
        </small>
        <details>
          <summary>Component list</summary>
          {packages.map((n) => (
            <p key={n.id}>{n.id}</p>
          ))}
        </details>
        {data.notes?.map((note) => (
          <small key={note}>{note}</small>
        ))}
      </div>
    </div>
  );
}
