"use client";
import { useEffect, useRef, useState } from "react";
import type { Core, NodeSingular } from "cytoscape";
import {
  Download,
  Maximize,
  Minimize,
  Minus,
  Plus,
  Scan,
  RotateCcw,
} from "lucide-react";
import type { Lane, Step } from "./paths";

const colors = { Base: "#a44d29", Head: "#196961" };
function caption(step: Step, compare: boolean) {
  const prefix = (compare ? step.side + " " : "") + step.order;
  const short = (s: string) =>
    s.length <= 23 ? s : s.slice(0, 8) + "..." + s.slice(-12);
  const label = step.label.replace(/\s+/g, " ");
  const location = / \((.+:\d+)\)$/.exec(label);
  const name = location ? label.slice(0, location.index) : label;
  return [
    prefix + " / " + step.role,
    short(
      location && name.length > 23
        ? name.slice(name.lastIndexOf(".") + 1)
        : name,
    ),
    ...(location ? [short(location[1])] : []),
  ].join("\n");
}

export function Graph({
  lanes,
  difference,
}: {
  lanes: Lane[];
  difference?: number;
}) {
  const box = useRef<HTMLDivElement>(null);
  const shell = useRef<HTMLDivElement>(null);
  const graph = useRef<Core | null>(null);
  const [selected, select] = useState("");
  const [full, fullscreen] = useState(false);
  const [vertical, arrange] = useState(false);
  const [error, fail] = useState("");
  const [ready, setReady] = useState(false);
  const shown = lanes.filter((lane) => lane.steps.length);
  const steps = shown.flatMap((lane) => lane.steps);
  const current = steps.find((step) => step.id === selected);
  const active = shown.find((lane) => lane.side === current?.side);

  useEffect(() => {
    const update = () =>
      fullscreen(document.fullscreenElement === shell.current);
    document.addEventListener("fullscreenchange", update);
    return () => document.removeEventListener("fullscreenchange", update);
  }, []);

  useEffect(() => {
    if (!box.current) return;
    const el = box.current;
    let live = true;
    let observer: ResizeObserver | undefined;
    setReady(false);
    fail("");
    select("");
    import("cytoscape")
      .then(({ default: cy }) => {
        if (!live) return;
        const groups = lanes.filter((lane) => lane.steps.length);
        const elements = groups.flatMap(({ steps, side }) =>
          steps.flatMap((step, index) => {
            const node = {
              data: {
                id: step.id,
                surface: step.order === difference ? "#fff0c4" : "#ffffff",
                color: colors[side],
                label: caption(step, lanes.length > 1),
                stepIndex: index,
                side,
                tint: side === "Head" ? "#e5f4f0" : "#fbe7db",
              },
            };
            return index
              ? [
                  node,
                  {
                    data: {
                      source: steps[index - 1].id,
                      target: step.id,
                      color: colors[side],
                      link: step.link,
                    },
                  },
                ]
              : [node];
          }),
        );
        const g = cy({
          container: el,
          elements,
          layout: { name: "preset", fit: false },
          minZoom: 0.03,
          maxZoom: 3,
          boxSelectionEnabled: false,
          autounselectify: true,
          style: [
            {
              selector: "node",
              style: {
                "background-color": "data(surface)",
                "border-color": "data(color)",
                "border-width": 2,
                width: 184,
                height: 78,
                shape: "round-rectangle",
                label: "data(label)",
                "font-family": "JetBrains Mono, Consolas, monospace",
                "font-size": 12,
                "font-weight": 600,
                "line-height": 1.55,
                "text-wrap": "wrap",
                "text-valign": "center",
                color: "#302d28",
                "underlay-color": "#705b46",
                "underlay-opacity": 0.06,
                "underlay-padding": 5,
                "underlay-shape": "round-rectangle",
              },
            },
            {
              selector: "edge",
              style: {
                "curve-style": "straight",
                "target-arrow-shape": "triangle",
                "arrow-scale": 1.35,
                width: 2.2,
                "line-color": "data(color)",
                "target-arrow-color": "data(color)",
              },
            },
            {
              selector: 'edge[link = "Finding"]',
              style: { "line-style": "dashed" },
            },
            { selector: ".fade", style: { opacity: 0.24 } },
            {
              selector: "node.focused",
              style: {
                "background-color": "data(tint)",
                "border-width": 3,
                "underlay-color": "data(color)",
                "underlay-opacity": 0.12,
                "underlay-padding": 8,
              },
            },
            { selector: "edge.focused", style: { width: 3.8 } },
          ],
        });
        graph.current = g;
        let pinned = "";
        function focus(id: string) {
          g.batch(() => {
            g.elements().removeClass("fade focused");
            if (!id) return;
            const node = g.getElementById(id);
            g.elements().difference(node.closedNeighborhood()).addClass("fade");
            node.addClass("focused").connectedEdges().addClass("focused");
          });
        }
        g.on("mouseover", "node", (e) => focus(e.target.id()));
        g.on("mouseout", "node", () => focus(pinned));
        g.on("tap", (e) => {
          pinned = e.target === g || !e.target.isNode() ? "" : e.target.id();
          focus(pinned);
          select(pinned);
        });
        function position() {
          const stacked = vertical !== el.clientWidth < 510;
          g.resize();
          g.nodes().positions((node: NodeSingular) => {
            const side = groups.findIndex(
              (lane) => node.data("side") === lane.side,
            );
            const index = node.data("stepIndex");
            const count = groups[side].steps.length;
            const along = (index - (count - 1) / 2) * (stacked ? 126 : 257);
            const across =
              groups.length > 1
                ? side * (stacked ? 240 : 165)
                : count > 2 && index % 2
                  ? stacked
                    ? 36
                    : -80
                  : 0;
            return stacked ? { x: across, y: along } : { x: along, y: across };
          });
          g.fit(g.elements(), 32);
          if (g.zoom() > 1.2) {
            g.zoom(1.2);
            g.center();
          }
        }
        position();
        observer = new ResizeObserver(position);
        observer.observe(el);
        setReady(true);
      })
      .catch(() => {
        if (live)
          fail(
            "The graph could not load. The recorded steps are listed alongside it.",
          );
      });
    return () => {
      live = false;
      observer?.disconnect();
      graph.current?.destroy();
      graph.current = null;
    };
  }, [lanes, vertical, difference]);

  function zoom(scale: number) {
    const g = graph.current;
    if (!g) return;
    if (!scale) {
      g.emit("tap");
      g.fit(g.elements(), 32);
      if (g.zoom() > 1.2) {
        g.zoom(1.2);
        g.center();
      }
    } else
      g.zoom({
        level: g.zoom() * scale,
        renderedPosition: { x: g.width() / 2, y: g.height() / 2 },
      });
  }
  function jump(step: Step) {
    const g = graph.current;
    if (!g) return;
    const node = g.getElementById(step.id);
    node.emit("tap");
    if (g.zoom() < 0.85) g.zoom(1);
    const point = node.renderedPosition();
    if (
      point.x < 110 ||
      point.x > g.width() - 110 ||
      point.y < 52 ||
      point.y > g.height() - 52
    )
      g.center(node);
  }
  function download() {
    if (!graph.current) return;
    const a = document.createElement("a");
    a.download = "evidence-path.png";
    a.href = graph.current.png({
      full: true,
      bg: "#faf9f6",
      maxWidth: 4096,
      maxHeight: 4096,
    });
    a.click();
  }
  return (
    <div className="epGraph" ref={shell}>
      <div className="epStage">
        <div className="epTools">
          <button
            aria-label="Zoom in"
            title="Zoom in"
            disabled={!ready}
            onClick={() => zoom(1.3)}
          >
            <Plus />
          </button>
          <button
            aria-label="Zoom out"
            title="Zoom out"
            disabled={!ready}
            onClick={() => zoom(0.77)}
          >
            <Minus />
          </button>
          <button
            aria-label="Fit graph"
            title="Fit graph"
            disabled={!ready}
            onClick={() => zoom(0)}
          >
            <Scan />
          </button>
          <button
            aria-label="Switch layout"
            title="Switch layout"
            aria-pressed={vertical}
            onClick={() => arrange(!vertical)}
          >
            <RotateCcw />
          </button>
          <button
            aria-label="Download graph"
            title="Download graph"
            disabled={!ready}
            onClick={download}
          >
            <Download />
          </button>
          <button
            aria-label={full ? "Exit fullscreen" : "Fullscreen"}
            title={full ? "Exit fullscreen" : "Fullscreen"}
            onClick={async () => {
              try {
                if (full) await document.exitFullscreen();
                else await shell.current?.requestFullscreen();
              } catch {
                fail("Fullscreen unavailable in this browser.");
              }
            }}
          >
            {full ? <Minimize /> : <Maximize />}
          </button>
        </div>
        <div className="epCanvas" ref={box} aria-hidden="true" />
        {!ready && !error && <small role="status">Drawing evidence...</small>}
        {error && <small role="alert">{error}</small>}
        <div className="epLegend">
          {shown.map(({ side }) => (
            <span key={side} style={{ color: colors[side] }}>
              {side}
            </span>
          ))}
          {difference && <span className="epDiff">First difference</span>}
          <small>
            {steps.length} nodes / {steps.length - shown.length} links
          </small>
        </div>
      </div>
      <section className="epInspector" aria-label="Path inspector">
        <h3>Path inspector</h3>
        {current && active ? (
          <div className="epFocus" aria-live="polite">
            <small>
              {current.side} / {current.role} {current.order}
            </small>
            <code>{current.label}</code>
            {current.link && <small>Incoming &middot; {current.link}</small>}
            {active.steps[current.order] && (
              <small>
                Outgoing &middot; {active.steps[current.order].link}
              </small>
            )}
          </div>
        ) : (
          <p>Select a node to isolate its neighbors.</p>
        )}
        {shown.map(({ side, steps, kind }) => (
          <section key={side}>
            <b>
              {side} &middot; {kind}
            </b>
            {steps.map((step) => (
              <button
                className="epStep"
                data-difference={step.order === difference}
                key={step.id}
                aria-pressed={selected === step.id}
                onClick={() => jump(step)}
              >
                <span style={{ color: colors[side] }}>{step.order}</span>
                <code>{step.label}</code>
              </button>
            ))}
          </section>
        ))}
      </section>
    </div>
  );
}
