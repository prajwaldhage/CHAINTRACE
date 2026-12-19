"use client";
import { useEffect, useRef, useState } from "react";
import type { Core } from "cytoscape";
import { Minus, Plus, Maximize2 } from "lucide-react";
export type NodeInfo = { id: string; label: string };
export function Graph({
  nodes,
  edges,
}: {
  nodes: NodeInfo[];
  edges: string[][];
}) {
  const box = useRef<HTMLDivElement>(null),
    graph = useRef<Core | null>(null);
  const [selected, set] = useState("");
  useEffect(() => {
    let live = true;
    import("cytoscape").then(({ default: cy }) => {
      if (!box.current || !live) return;
      const g = cy({
        container: box.current,
        elements: [
          ...nodes.map((n) => ({ data: n })),
          ...edges.map(([source, target]) => ({ data: { source, target } })),
        ],
        layout: {
          name: "breadthfirst",
          directed: true,
          padding: 50,
          spacingFactor: 1.4,
        },
        style: [
          {
            selector: "node",
            style: {
              "background-color": "#267e76",
              "border-color": "#d8eee9",
              "border-width": 5,
              width: 21,
              height: 21,
              label: "data(label)",
              "font-size": 11,
              "font-family": "JetBrains Mono, Consolas, monospace",
              "text-valign": "bottom",
              "text-margin-y": 6,
              color: "#252522",
            },
          },
          {
            selector: "edge",
            style: {
              "curve-style": "bezier",
              width: 1.6,
              "line-color": "#9bb1ac",
              "target-arrow-color": "#9bb1ac",
              "target-arrow-shape": "triangle",
            },
          },
          {
            selector: ":selected",
            style: { "background-color": "#df5948", "border-color": "#ffd9cb" },
          },
          { selector: ".fade", style: { opacity: 0.16 } },
        ],
      });
      graph.current = g;
      g.on("tap", "node", (e) => {
        const n = e.target;
        g.elements()
          .removeClass("fade")
          .difference(n.closedNeighborhood())
          .addClass("fade");
        set(
          n.id() +
            " · " +
            n.outgoers("node").length +
            " downstream · " +
            n.incomers("node").length +
            " upstream",
        );
      });
    });
    return () => {
      live = false;
      graph.current?.destroy();
      graph.current = null;
    };
  }, [nodes, edges]);
  function adjust(scale: number) {
    const g = graph.current;
    if (!g) return;
    if (!scale) {
      g.elements().removeClass("fade").unselect();
      g.fit(undefined, 50);
      set("");
      return;
    }
    g.zoom({
      level: g.zoom() * scale,
      renderedPosition: { x: g.width() / 2, y: g.height() / 2 },
    });
  }
  return (
    <>
      <div className="canvas" ref={box} />
      <div className="flex flex-wrap items-center gap-2">
        <button aria-label="Zoom in" onClick={() => adjust(1.3)}>
          <Plus />
        </button>
        <button aria-label="Zoom out" onClick={() => adjust(0.75)}>
          <Minus />
        </button>
        <button aria-label="Fit graph" onClick={() => adjust(0)}>
          <Maximize2 />
        </button>
        <small>{selected || "Select a node to isolate its neighbors."}</small>
      </div>
    </>
  );
}
