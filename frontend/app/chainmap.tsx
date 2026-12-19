"use client";
import { useEffect, useMemo, useRef, useState } from "react";
import type { Core } from "cytoscape";
import {
  Maximize2,
  Plus,
  Minus,
  Download,
  Network,
  ArrowRight,
  Search,
} from "lucide-react";
import type { Scan } from "./model";

type Package = NonNullable<Scan["bom"]>["components"][number];
const normalize = (name: string) => name.toLowerCase().replace(/[-_.]+/g, "-");
function analyze(data: Scan) {
  const nodes = new Map((data.bom?.components ?? []).map((c) => [c.purl, c]));
  const incoming = new Map<string, string[]>(),
    outgoing = new Map<string, string[]>();
  const findings = new Map<string, number[]>();
  const refs = new Map<string, string>();
  for (const [id, c] of nodes) {
    incoming.set(id, []);
    outgoing.set(id, []);
    findings.set(id, []);
    if (c.version) refs.set(normalize(c.name) + "@" + c.version, id);
  }
  data.report.rows.forEach((r, i) => {
    const ref = refs.get(normalize(r.name) + "@" + r.version);
    if (ref) findings.get(ref)?.push(i);
  });
  const edges: { source: string; target: string }[] = [];
  for (const { ref, dependsOn } of data.bom?.dependencies ?? []) {
    if (!nodes.has(ref)) continue;
    for (const target of new Set(dependsOn)) {
      if (!nodes.has(target)) continue;
      edges.push({ source: ref, target });
      outgoing.get(ref)!.push(target);
      incoming.get(target)!.push(ref);
    }
  }
  return {
    nodes,
    edges,
    incoming,
    outgoing,
    findings,
    all: Array.from(nodes.values()),
  };
}
function trace(start: string, links: Map<string, string[]>) {
  const seen = new Set([start]),
    queue = [start],
    prev = new Map<string, string>();
  for (let i = 0; i < queue.length; i++) {
    for (const id of links.get(queue[i]) ?? []) {
      if (seen.has(id)) continue;
      seen.add(id);
      queue.push(id);
      prev.set(id, queue[i]);
    }
  }
  return prev;
}
const limit = 80;
export function ChainMap({
  data,
  onFinding,
  onImport,
}: {
  data: Scan;
  onFinding: (i: number) => void;
  onImport: () => void;
}) {
  const { all, nodes, edges, incoming, outgoing, findings } = useMemo(
    () => analyze(data),
    [data],
  );
  const flat = edges.length === 0;
  const [query, search] = useState(""),
    [filter, filterBy] = useState("all"),
    [layout, arrange] = useState(edges.length ? "tree" : "circle");
  const [id, select] = useState(""),
    [scope, show] = useState("all"),
    [page, move] = useState(0);
  const map = useRef<Core | null>(null),
    box = useRef<HTMLDivElement>(null);
  const [ready, setReady] = useState(false),
    [failed, setFailed] = useState(false);
  const [hover, hint] = useState("");
  const item = nodes.get(id);
  const parents = incoming.get(id) ?? [],
    children = outgoing.get(id) ?? [];
  const up = useMemo(() => trace(id, incoming), [incoming, id]);
  const down = useMemo(() => trace(id, outgoing), [outgoing, id]);
  const path = useMemo(() => {
    const root = [...up.keys()].find((x) => !incoming.get(x)?.length);
    const chain: string[] = [];
    for (let x = root; x; x = up.get(x)) chain.push(x);
    return chain;
  }, [up, incoming]);
  function role(c: Package) {
    if (!incoming.get(c.purl)?.length && !outgoing.get(c.purl)?.length)
      return "isolated";
    if (!incoming.get(c.purl)?.length) return "root";
    if (!outgoing.get(c.purl)?.length) return "leaf";
    return "middle";
  }
  const matches = useMemo(
    () =>
      all.filter((c) => {
        const text = (
          c.name +
          " " +
          (c.version || "") +
          " " +
          c.purl
        ).toLowerCase();
        return (
          text.includes(query.trim().toLowerCase()) &&
          (filter === "all" ||
            (filter === "unversioned" && !c.version) ||
            (filter === "reported" && findings.get(c.purl)?.length) ||
            (filter === "linked" &&
              (incoming.get(c.purl)?.length || outgoing.get(c.purl)?.length)))
        );
      }),
    [all, query, filter, findings, incoming, outgoing],
  );
  const focusId = scope === "all" ? "" : id;

  const route = scope === "route" ? path : null;
  const visible = useMemo(() => {
    const subset =
      scope === "route"
        ? route
        : scope === "near"
          ? [
              focusId,
              ...(incoming.get(focusId) || []),
              ...(outgoing.get(focusId) || []),
            ]
          : null;
    const ids = subset
      ? Array.from(new Set(subset))
      : matches.map((c) => c.purl);
    const list = ids.slice(page * limit, (page + 1) * limit);
    if (subset && focusId && !list.includes(focusId)) list.unshift(focusId);
    const set = new Set(list);
    const displayed = edges.filter(
      (e) =>
        set.has(e.source) &&
        set.has(e.target) &&
        (!route || route[route.indexOf(e.source) + 1] === e.target),
    );
    return { list, displayed, total: ids.length };
  }, [scope, focusId, matches, edges, page, route, incoming, outgoing]);
  function pick(ref: string) {
    if (scope === "route" || !visible.list.includes(ref)) {
      show("near");
      move(0);
    } else if (scope === "near") move(0);
    select(ref);
    hint("");
  }
  function reset() {
    select("");
    show("all");
    search("");
    filterBy("all");
    move(0);
    hint("");
  }
  useEffect(() => {
    let cancelled = false;
    setReady(false);
    setFailed(false);
    if (!box.current || !visible.list.length) return;
    import("cytoscape")
      .then(({ default: cy }) => {
        if (cancelled || !box.current) return;
        const g = cy({
          container: box.current,
          minZoom: 0.05,
          maxZoom: 3,
          boxSelectionEnabled: false,
          elements: [
            ...visible.list.map((ref) => {
              const c = nodes.get(ref)!;
              return {
                data: {
                  id: ref,
                  label: c.name + "\n" + (c.version || "Unversioned"),
                  color: findings.get(ref)?.length
                    ? "#c26316"
                    : role(c) === "isolated"
                      ? "#576886"
                      : role(c) === "root"
                        ? "#5844cd"
                        : "#007d79",
                },
              };
            }),
            ...visible.displayed.map((e) => ({ data: e })),
            ...(flat
              ? [
                  {
                    classes: "inventory",
                    data: {
                      id: "project",
                      label: "Project inventory",
                      color: "#4338a3",
                    },
                  },
                  ...visible.list.map((target) => ({
                    classes: "membership",
                    data: { source: "project", target },
                  })),
                ]
              : []),
          ],
          layout: { name: "preset" },
          style: [
            {
              selector: "node",
              style: {
                shape: "round-rectangle",
                width: 148,
                height: 54,
                "background-color": "#ffffff",
                "border-width": 2,
                "border-color": "data(color)",
                label: "data(label)",
                "text-wrap": "wrap",
                "text-max-width": "136px",
                "font-size": 14,
                "font-weight": 600,
                "text-valign": "center",
                color: "#172641",
              },
            },
            {
              selector: "edge",
              style: {
                width: 2,
                "curve-style": "bezier",
                "target-arrow-shape": "triangle",
                "target-arrow-color": "#375680",
                "line-color": "#627fa5",
                "arrow-scale": 1.25,
              },
            },
            {
              selector: "node.inventory",
              style: {
                "background-color": "#37307d",
                color: "#fff",
                "font-size": 14,
              },
            },
            {
              selector: "edge.membership",
              style: {
                "line-style": "dashed",
                "target-arrow-shape": "none",
                "line-color": "#7d79b6",
                width: 2,
              },
            },
            { selector: ".dim", style: { opacity: 0.4 } },
            {
              selector: "node.chosen",
              style: {
                "background-color": "#242d59",
                color: "#ffffff",
                "border-color": "#8f88fc",
                "border-width": 4,
              },
            },
            {
              selector: "edge.incoming",
              style: {
                "line-color": "#6851d4",
                "target-arrow-color": "#6851d4",
                width: 3,
              },
            },
            {
              selector: "edge.outgoing",
              style: {
                "line-color": "#008880",
                "target-arrow-color": "#008880",
                width: 3,
              },
            },
          ],
        });
        map.current = g;
        const style =
          layout === "tree" && visible.displayed.length
            ? "breadthfirst"
            : layout === "circle"
              ? "circle"
              : "grid";
        g.layout({
          name: style,
          directed: true,
          padding: 34,
          avoidOverlap: true,
          spacingFactor: 1.1,
          fit: true,
        } as import("cytoscape").LayoutOptions).run();
        if (flat && style === "circle") {
          const count = visible.list.length;
          const radius = Math.max(240, count * 32);
          g.getElementById("project").position({ x: 0, y: 0 });
          visible.list.forEach((ref, i) => {
            const a = (2 * Math.PI * i) / count;
            g.getElementById(ref).position({
              x: radius * Math.cos(a),
              y: radius * Math.sin(a),
            });
          });
        }
        // Rectangular labels need less vertical separation than horizontal space.
        if (style === "circle" || style === "breadthfirst") {
          const positions = g.nodes().map((n) => ({ ...n.position() }));
          let factor = 0.6;
          for (const a of positions)
            for (const b of positions) {
              const dy = Math.abs(a.y - b.y);
              if (dy > 0 && Math.abs(a.x - b.x) < 164)
                factor = Math.max(factor, Math.min(1, 82 / dy));
            }
          g.nodes().positions((n, i) => ({
            x: positions[i].x,
            y: positions[i].y * factor,
          }));
        }
        const fit = () => {
          g.resize();
          g.fit(undefined, 32);
          if (g.zoom() > 1.2) {
            g.zoom(1.2);
            g.center();
          }
        };
        fit();
        const observer = new ResizeObserver(() => {
          if (!cancelled) fit();
        });
        observer.observe(box.current);
        g.on("destroy", () => observer.disconnect());
        g.on("tap", "node", (e) =>
          e.target.id() === "project" ? reset() : pick(e.target.id()),
        );
        g.on("tap", (e) => {
          if (e.target === g) {
            select("");
            show("all");
            move(0);
          }
        });
        g.on("mouseover", "node", (e) =>
          hint(nodes.get(e.target.id())?.purl ?? ""),
        );
        g.on("mouseover", "edge", (e) =>
          hint(
            flat
              ? "Listed in " +
                  data.report.project +
                  " · " +
                  nodes.get(e.target.target().id())?.name
              : nodes.get(e.target.source().id())?.name +
                  " depends on " +
                  nodes.get(e.target.target().id())?.name,
          ),
        );
        g.on("mouseout", () => hint(""));
        setReady(true);
      })
      .catch(() => {
        if (!cancelled) setFailed(true);
      });
    return () => {
      cancelled = true;
      map.current?.destroy();
      map.current = null;
    };
  }, [visible, layout, nodes, findings]);
  useEffect(() => {
    const g = map.current;
    if (!g || !ready) return;
    g.batch(() => {
      g.elements().removeClass("dim chosen incoming outgoing");
      const n = g.getElementById(id);
      if (!id || !n.length) return;
      n.addClass("chosen");
      if (scope === "all" && n.degree() > 0)
        g.elements().difference(n.closedNeighborhood()).addClass("dim");
      n.incomers("edge").addClass("incoming");
      n.outgoers("edge").addClass("outgoing");
    });
  }, [ready, id, scope]);
  function zoom(scale: number) {
    const g = map.current;
    if (!g) return;
    if (!scale) {
      g.fit(undefined, 32);
      return;
    }
    g.zoom({
      level: g.zoom() * scale,
      renderedPosition: { x: g.width() / 2, y: g.height() / 2 },
    });
  }
  function related(ids: string[], label: string) {
    return (
      <div className="neighbors">
        <b>
          {label} · {ids.length}
        </b>
        {ids.length ? (
          ids.map((x) => (
            <button key={x} onClick={() => pick(x)}>
              {nodes.get(x)?.name}{" "}
              <small>{nodes.get(x)?.version || "Unversioned"}</small>
              <ArrowRight />
            </button>
          ))
        ) : (
          <small>None recorded in this inventory.</small>
        )}
      </div>
    );
  }
  if (!all.length)
    return (
      <article>
        <h2>Inventory needed</h2>
        <p>
          Attach a lockfile, requirements file or CycloneDX inventory to explore
          dependencies.
        </p>
        <button onClick={onImport}>Import a manifest</button>
      </article>
    );
  return (
    <article className="chain">
      <div className="line">
        <h2>Dependency graph</h2>
        <small>
          {all.length} components · {edges.length} declared links
        </small>
      </div>
      <p>
        {edges.length
          ? "An arrow from A to B means A declares B as a dependency. Select a package to follow the links."
          : "Dashed lines connect this project to packages in its inventory. "
            "{all.length > 0
              ? "Import a lockfile (uv.lock, poetry.lock) or CycloneDX to show solid dependency arrows between packages."
              : "Import requirements.txt or a lockfile to explore dependencies."}"
      </p>
      <div className="mapTools">
        <div>
          <Search />
          <input
            aria-label="Search packages"
            placeholder="Search by package or version"
            type="search"
            value={query}
            onChange={(e) => {
              search(e.target.value);
              move(0);
              select("");
              show("all");
            }}
          />
        </div>
        <select
          aria-label="Filter packages"
          value={filter}
          onChange={(e) => {
            filterBy(e.target.value);
            move(0);
            select("");
            show("all");
          }}
        >
          <option value="all">All packages</option>
          <option value="linked">With links</option>
          <option value="unversioned">Version unknown</option>
          <option value="reported">With findings</option>
        </select>
        <select
          aria-label="Graph layout"
          value={layout}
          onChange={(e) => arrange(e.target.value)}
        >
          <option value="grid">Grid</option>
          <option value="tree" disabled={!edges.length}>
            Hierarchy
          </option>
          <option value="circle">Circle</option>
        </select>
        <button onClick={reset}>Reset map</button>
      </div>
      <div className="mapArea">
        <div>
          <div className="mapBox">
            <div ref={box} className="canvas" />
            {(!visible.list.length || failed) && (
              <div className="noMap">
                {failed
                  ? "Graph unavailable. Explore the package list below."
                  : "No packages match. Try another search or reset the map."}
              </div>
            )}
            <div className="controls">
              {[
                ["Zoom in", Plus, 1.3],
                ["Zoom out", Minus, 0.75],
                ["Fit graph", Maximize2, 0],
              ].map(([label, Icon, scale]: any) => (
                <button
                  key={label}
                  title={label}
                  aria-label={label}
                  disabled={!ready}
                  onClick={() => zoom(scale)}
                >
                  <Icon />
                </button>
              ))}
              <button
                aria-label="Download graph"
                title="Download graph"
                disabled={!ready}
                onClick={() => {
                  if (map.current) {
                    const a = document.createElement("a");
                    a.href = map.current.png({
                      bg: "#fff",
                      full: true,
                      maxWidth: 2400,
                      maxHeight: 2000,
                    });
                    a.download = "chainmap.png";
                    a.click();
                  }
                }}
              >
                <Download />
              </button>
            </div>
          </div>
          <div className="line">
            <small>
              {hover ||
                "Showing " +
                  visible.list.length +
                  " of " +
                  visible.total +
                  " packages · " +
                  (flat
                    ? visible.list.length + " inventory lines"
                    : visible.displayed.length + " visible links")}
            </small>
            {visible.total > limit && (
              <div>
                <button
                  disabled={!page}
                  onClick={() => {
                    select(scope === "all" ? "" : id);
                    move(page - 1);
                  }}
                >
                  Previous
                </button>
                <button
                  disabled={(page + 1) * limit >= visible.total}
                  onClick={() => {
                    select(scope === "all" ? "" : id);
                    move(page + 1);
                  }}
                >
                  Next
                </button>
                {visible.total > (page + 1) * limit && (
                  <small className="hint">
                    Some links connect to packages on other pages
                  </small>
                )}
              </div>
            )}
          </div>
          <div className="mapLegend">
            <span>Top level</span>
            <span>Dependency</span>
            <span>No links</span>
            <span>Reported finding</span>
          </div>
          <div className="packageList">
            {visible.list.map((ref) => (
              <button
                key={ref}
                aria-pressed={id === ref}
                onClick={() => pick(ref)}
              >
                {nodes.get(ref)?.name}{" "}
                <small>{nodes.get(ref)?.version || "Unversioned"}</small>
              </button>
            ))}
          </div>
        </div>
        <div className="inspector">
          {item ? (
            <>
              <small>SELECTED PACKAGE</small>
              <h2>{item.name}</h2>
              <code>{item.version || "Version unknown"}</code>
              <p>
                {item.name} has {parents.length} recorded parent{" "}
                {parents.length === 1 ? "package" : "packages"} and{" "}
                {children.length} direct{" "}
                {children.length === 1 ? "dependency" : "dependencies"}.{" "}
                {down.size > children.length &&
                  "It also depends indirectly on " +
                    (down.size - children.length) +
                    " other packages."}
              </p>
              {!item.version && (
                <p>
                  OSV matching needs an exact version. Import a lockfile or
                  pinned requirements.
                </p>
              )}
              {findings.get(id)?.map((i) => (
                <button
                  key={i}
                  className="findingLink"
                  onClick={() => onFinding(i)}
                >
                  {data.report.rows[i].id} · {data.report.rows[i].status} ↗
                </button>
              ))}
              {path.length > 0 && (
                <div className="depPath">
                  <b>Shortest recorded path</b>
                  <p>{path.map((x) => nodes.get(x)?.name).join(" → ")}</p>
                  <button
                    onClick={() => {
                      search("");
                      filterBy("all");
                      show("route");
                      move(0);
                    }}
                  >
                    Show path
                  </button>
                </div>
              )}
              {!path.length && parents.length > 0 && (
                <p>
                  No top-level path was found. The recorded links may contain a
                  cycle.
                </p>
              )}
              {parents.length + children.length > 0 && (
                <button
                  className="focus"
                  onClick={() => {
                    search("");
                    filterBy("all");
                    show(scope === "near" ? "all" : "near");
                    move(0);
                  }}
                >
                  {scope === "near" ? "Show full map" : "Focus on neighbors"}
                </button>
              )}
              {related(parents, "Required by")}
              {related(children, "Depends on")}
            </>
          ) : (
            <>
              <Network />
              <h3>Explore a package</h3>
              <p>
                Click a node or choose its name below the graph. Drag nodes to
                arrange the view. Scroll to zoom.
              </p>
              <b>How to read this map</b>
              <p>
                Top-level packages have outgoing links and no recorded parents.
                Isolated packages have no recorded links.
              </p>
              <p>
                Orange marks a matching finding for the same version. Other
                colors describe relationships only.
              </p>
            </>
          )}
        </div>
      </div>
      <details>
        <summary>Component list</summary>
        {all.map((c) => (
          <p key={c.purl}>{c.purl}</p>
        ))}
      </details>
      {data.notes?.map((note) => (
        <small key={note}>{note}</small>
      ))}
      {data.bom && data.bom.dependencies && (
        <small className="omitted-links">
          {data.bom.notes?.find(
            (n) => n.startsWith("links omitted") || n.startsWith("omitted")
          ) || ""}</small
      )}
    </article>
  );
}
