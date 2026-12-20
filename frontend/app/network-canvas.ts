import {
  forceSimulation,
  forceLink,
  forceManyBody,
  forceCollide,
  forceX,
  forceY,
} from "d3-force";
import {
  colors,
  risks,
  root,
  role,
  type Network,
  type Vertex,
  type Settings,
  type Edge,
} from "./network";

export type Display = {
  nodes: Vertex[];
  layout: string;
  options: Settings;
  dark: boolean;
  paused: boolean;
  selected: string;
  route: string[];
  search: string;
};
export function mount(
  canvas: HTMLCanvasElement,
  tip: HTMLDivElement,
  g: Network,
  pick: (id: string) => void,
) {
  const ctx = canvas.getContext("2d")!;
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const sim = forceSimulation<Vertex>([]).stop().velocityDecay(0.43);
  let view: Display,
    links: Edge[] = [],
    w = 0,
    h = 0,
    frame = 0,
    hover = "",
    drag: Vertex | undefined;
  const bins = new Map<number, Vertex[]>();
  const bucket = (a: number, b: number) =>
    Math.floor(a / 64) + 65536 * Math.floor(b / 64);
  let pinnedBeforeDrag = false;
  let down = false,
    moved = false,
    px = 0,
    py = 0,
    dx = 0,
    dy = 0,
    autofit = true,
    entered = performance.now();
  let zoom = 1,
    x = 0,
    y = 0,
    goal = { zoom, x, y };
  const opacity = new Map<string, number>(),
    edgeOpacity = new Map<Edge, number>();
  const positions = new Map<string, [number, number]>();
  const r = (n: Vertex) => (n.radius * view.options.size) / 100;
  const screen = (n: Vertex) => [n.x * zoom + x, n.y * zoom + y];
  const request = () => {
    if (!frame) frame = requestAnimationFrame(draw);
  };
  function fit(group = view.nodes, instant = false) {
    if (!group.length) return;
    let l = Infinity,
      t = l,
      b = -l,
      right = -l;
    for (const n of group) {
      l = Math.min(l, n.x - r(n));
      right = Math.max(right, n.x + r(n));
      t = Math.min(t, n.y - r(n));
      b = Math.max(b, n.y + r(n));
    }
    const z = Math.max(
      0.015,
      Math.min(
        1.5,
        Math.max(80, w - 150) / (right - l),
        Math.max(100, h - 170) / (b - t),
      ),
    );
    goal = {
      zoom: z,
      x: w / 2 - ((l + right) * z) / 2,
      y: h / 2 - ((t + b) * z) / 2 + 8,
    };
    if (instant) {
      zoom = z;
      x = goal.x;
      y = goal.y;
    }
    request();
  }
  function focus(id: string) {
    const n = g.vertices.get(id);
    if (!n) return;
    autofit = false;
    const z = Math.max(zoom, 1.12);
    goal = { zoom: z, x: w / 2 - n.x * z, y: h / 2 - n.y * z };
    request();
  }
  function scale(factor: number, cx = w / 2, cy = h / 2) {
    autofit = false;
    const z = Math.min(5, Math.max(0.015, goal.zoom * factor));
    goal = {
      zoom: z,
      x: cx - ((cx - goal.x) * z) / goal.zoom,
      y: cy - ((cy - goal.y) * z) / goal.zoom,
    };
    request();
  }
  function seed() {
    g.packages.forEach((v, i) => {
      const a = i * 2.39996 + 0.45,
        d = 105 * Math.sqrt(1 + i * 0.48);
      v.x = d * Math.cos(a);
      v.y = d * Math.sin(a);
      v.vx = v.vy = 0;
      v.fx = v.fy = null;
    });
    g.project.fx = g.project.x = 0;
    g.project.fy = g.project.y = 0;
  }
  seed();
  function physics() {
    const { nodes, layout, options: o } = view;
    const free = layout === "force",
      d = o.distance;
    const groups = new Map<string, Vertex[]>();
    const depth = new Map<string, number>();
    const q = [g.project, ...g.packages.filter((v) => !v.parents.length)];
    q.forEach((v) => depth.set(v.id, v === g.project ? 0 : 1));
    for (let i = 0; i < q.length; i++)
      for (const key of q[i].children) {
        if (!depth.has(key)) {
          depth.set(key, depth.get(q[i].id)! + 1);
          q.push(g.vertices.get(key)!);
        }
      }
    for (const n of nodes) {
      if (n.id === root) continue;
      const key =
        layout === "risk" ? n.risk : String(n.level ?? depth.get(n.id) ?? 1);
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key)!.push(n);
    }
    positions.clear();
    let index = 0;
    for (const [key, group] of groups) {
      const count = group.length;
      group.forEach((n, i) => {
        const angle = (2 * Math.PI * i) / count - Math.PI / 2;
        const ring = Math.max(d * Number(key), (count * 105) / (2 * Math.PI));
        let a = 0,
          b = 0;
        if (layout === "tree") {
          a = (i - (count - 1) / 2) * Math.max(120, d);
          b = Number(key) * d;
        }
        if (layout === "circle") {
          a = ring * Math.cos(angle);
          b = ring * Math.sin(angle);
        }
        if (layout === "risk") {
          const u = (index * 2 * Math.PI) / groups.size - Math.PI / 2;
          const radius = groups.size === 1 ? 0 : d * 1.55;
          const spread =
            groups.size === 1
              ? Math.max(d, count * 18)
              : count === 1
                ? 0
                : Math.max(56, count * 17);
          a = radius * Math.cos(u) + spread * Math.cos(angle);
          b = radius * Math.sin(u) + spread * Math.sin(angle);
        }
        positions.set(n.id, [a, b]);
      });
      index++;
    }
    sim
      .stop()
      .force("link", null)
      .nodes(nodes)
      .force(
        "charge",
        forceManyBody<Vertex>()
          .strength(-o.charge * (free ? 1 : 0.25))
          .distanceMax(650),
      )
      .force(
        "link",
        forceLink<Vertex, Edge>(links)
          .distance((e) => {
            // Give otherwise identical membership springs a stable, varied rest length.
            if (!e.dashed) return d;
            const hash = Array.from(e.target.id).reduce(
              (value, c) => (Math.imul(value, 31) + c.charCodeAt(0)) >>> 0,
              0,
            );
            return d * (0.82 + (hash % 73) / 100);
          })
          .strength((e) => (free ? (e.dashed ? 0.24 : 0.48) : 0.015)),
      )
      .force(
        "collision",
        forceCollide<Vertex>()
          .radius((n) =>
            Math.max(r(n) + 18, Math.min(74, n.name.length * 3.6 + 19)),
          )
          .iterations(nodes.length > 400 ? 1 : 2),
      )
      .force(
        "x",
        forceX<Vertex>((n) => positions.get(n.id)?.[0] ?? 0).strength(
          free ? 0.02 : 0.6,
        ),
      )
      .force(
        "y",
        forceY<Vertex>((n) => positions.get(n.id)?.[1] ?? 0).strength(
          free ? 0.075 : 0.6,
        ),
      )
      .alphaDecay(nodes.length > 400 ? 0.1 : 0.055)
      .alpha(0.92);
    if (!view.paused || layout !== "force") {
      if (reduced || !o.motion || view.paused)
        sim.tick(nodes.length > 400 ? 50 : 125).alpha(0);
      else if (nodes.length < 300) sim.tick(3);
    }
    request();
  }
  function update(next: Display) {
    const old = view;
    view = next;
    const changed = !old || next.nodes !== old.nodes;
    if (changed) {
      const visible = new Set(view.nodes);
      links = g.links.filter(
        (e) => visible.has(e.source) && visible.has(e.target),
      );
      hover = "";
      tip.hidden = true;
    }
    if (
      changed ||
      old.layout !== next.layout ||
      old.options.distance !== next.options.distance ||
      old.options.charge !== next.options.charge ||
      old.options.size !== next.options.size
    ) {
      autofit = true;
      physics();
      fit(view.nodes, !old);
    }
    if (next.search && (old?.search !== next.search || changed))
      focus(next.search);
    if (next.route.length && next.route !== old?.route) {
      autofit = false;
      fit(next.route.map((id) => g.vertices.get(id)!));
    }
    request();
  }
  let last = 0;
  function draw(now: number) {
    frame = 0;
    if (!view || !w || !h) return;
    const { nodes, dark, options: o, selected, route } = view;
    const motion = !reduced && o.motion > 0,
      big = nodes.length > 350;
    const dt = Math.min(32, now - last || 16);
    last = now;
    let more = false;
    if (!view.paused && sim.alpha() > 0.002) {
      sim.tick(big ? 1 : 2);
      if (autofit) fit(nodes);
      else if (view.search && !down) focus(view.search);
      more = true;
    }
    const ease = motion ? Math.min(1, dt / ((75 * o.motion) / 100)) : 1;
    x += (goal.x - x) * ease;
    y += (goal.y - y) * ease;
    zoom += (goal.zoom - zoom) * ease;
    if (
      Math.abs(goal.zoom - zoom) > 0.001 ||
      Math.abs(goal.x - x) + Math.abs(goal.y - y) > 0.2
    )
      more = true;
    const appear = motion ? Math.min(1, Math.max(0, (now - entered) / 350)) : 1;
    if (appear < 1) more = true;
    const active = selected || hover || view.search;
    const path = route.length > 0;
    const bright = new Set(path ? route : [active]);
    const pathEdges = new Set(
      route.slice(1).map((id, i) => route[i] + "|" + id),
    );
    const lit = (e: Edge) =>
      path
        ? pathEdges.has(e.source.id + "|" + e.target.id)
        : e.source.id === active || e.target.id === active;
    if (active && !path)
      for (const e of links)
        if (lit(e)) {
          bright.add(e.source.id);
          bright.add(e.target.id);
        }
    function fade<T>(store: Map<T, number>, key: T, to: number) {
      const from = store.get(key) ?? 1;
      const step = motion ? dt / 300 : 1;
      const v =
        from + Math.sign(to - from) * Math.min(step, Math.abs(to - from));
      if (v !== to) more = true;
      store.set(key, v);
      return v;
    }
    const bg = dark ? "#232826" : "#faf9f6",
      ink = dark ? "#fbf8f1" : "#252522",
      accent = dark ? "#92ded2" : "#176f66";
    ctx.globalAlpha = 1;
    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, w, h);
    const wash = ctx.createRadialGradient(
      w / 2,
      h / 2,
      0,
      w / 2,
      h / 2,
      Math.max(w, h) * 0.65,
    );
    wash.addColorStop(0, dark ? "#293d3a" : "#e1f3ed");
    wash.addColorStop(1, bg);
    ctx.fillStyle = wash;
    ctx.fillRect(0, 0, w, h);
    ctx.fillStyle = dark ? "#ffffff18" : "#645d5221";
    for (let i = x % 23; i < w; i += 23)
      for (let j = y % 23; j < h; j += 23) ctx.fillRect(i, j, 1.35, 1.35);
    const z = Math.min(1.55, Math.pow(zoom, 0.72));
    const size = (n: Vertex) => Math.max(2, r(n) * z);
    for (const e of links) {
      const [ax, ay] = screen(e.source),
        [bx, by] = screen(e.target);
      const hot = !!active && lit(e);
      if (
        big &&
        (Math.max(ax, bx) < 0 ||
          Math.min(ax, bx) > w ||
          Math.max(ay, by) < 0 ||
          Math.min(ay, by) > h)
      )
        continue;
      const a = fade(edgeOpacity, e, active && !hot ? 0.07 : 1);
      ctx.globalAlpha = a * appear;
      ctx.strokeStyle = hot ? accent : dark ? "#829e98" : "#9bb1ac";
      ctx.lineWidth = o.thickness * (hot ? 1.9 : 1);
      ctx.setLineDash(e.dashed ? [4, 6] : path && hot && motion ? [10, 4] : []);
      ctx.lineDashOffset = path && hot && motion ? -now / 45 : 0;
      if (path && hot && motion && !big && !view.paused) more = true;
      const angle = Math.atan2(by - ay, bx - ax);
      ctx.beginPath();
      if (e.source === e.target)
        ctx.arc(
          ax + size(e.source),
          ay - size(e.source),
          size(e.source),
          0,
          Math.PI * 2,
        );
      else {
        ctx.moveTo(ax, ay);
        ctx.lineTo(bx, by);
      }
      ctx.stroke();
      if (!e.dashed && zoom > 0.22 && e.source !== e.target) {
        const tx = bx - Math.cos(angle) * (size(e.target) + 7),
          ty = by - Math.sin(angle) * (size(e.target) + 7);
        ctx.fillStyle = ctx.strokeStyle;
        ctx.beginPath();
        ctx.moveTo(tx, ty);
        for (const offset of [-0.45, 0.45])
          ctx.lineTo(
            tx - 9 * Math.cos(angle + offset),
            ty - 9 * Math.sin(angle + offset),
          );
        ctx.fill();
      }
    }
    ctx.setLineDash([]);
    bins.clear();
    const labels: Vertex[] = [];
    for (const n of nodes) {
      const [cx, cy] = screen(n);
      const hot = bright.has(n.id),
        isRoot = n.id === root;
      const alpha = fade(opacity, n.id, active && !hot ? 0.15 : 1);
      if (cx < -100 || cy < -100 || cx > w + 100 || cy > h + 100) continue;
      const key = bucket(cx, cy);
      if (!bins.has(key)) bins.set(key, []);
      bins.get(key)!.push(n);
      ctx.globalAlpha = alpha * appear;
      const color = isRoot
        ? "#e77c55"
        : !n.checked && !n.hits.length
          ? "#a59c8c"
          : n.level && n.level > 1
            ? "#38a29a"
            : n.level === 1
              ? "#5489c7"
              : "#6880a5";
      const ring = isRoot ? color : colors[n.risk];
      const boost =
        1 + 0.17 * (1 - fade(opacity, "hover:" + n.id, n.id === hover ? 0 : 1));
      const radius = size(n) * boost;
      const circle = (v: number) => {
        ctx.beginPath();
        ctx.arc(cx, cy, v, 0, Math.PI * 2);
      };
      if (!big && (isRoot || n.hits.length || hot)) {
        ctx.shadowColor = ring + "88";
        ctx.shadowBlur = isRoot ? 24 : 12;
      }
      circle(radius);
      ctx.fillStyle = color;
      ctx.fill();
      ctx.shadowBlur = 0;
      if (n.id === hover) {
        ctx.fillStyle = "#ffffff44";
        ctx.fill();
      }
      if (isRoot && radius > 10) {
        ctx.fillStyle = "white";
        ctx.beginPath();
        for (let i = 0; i < 6; i++) {
          const angle = (Math.PI * i) / 3;
          ctx.lineTo(
            cx + radius * 0.43 * Math.sin(angle),
            cy + radius * 0.43 * Math.cos(angle),
          );
        }
        ctx.fill();
      }
      if (!isRoot && zoom > 0.13) {
        circle(radius + 3);
        ctx.strokeStyle = ring;
        ctx.lineWidth = 2.6;
        ctx.stroke();
      }
      if ((hot && active) || (n.fx != null && !isRoot)) {
        circle(radius + 7);
        ctx.strokeStyle = n.id === selected || n.id === hover ? ink : accent;
        ctx.lineWidth = n.id === selected ? 2.7 : 1.5;
        ctx.stroke();
      }
      if (
        (hot && (!big || zoom > 0.38 || n.id === active)) ||
        (o.labels && (isRoot || zoom > (big ? 0.8 : 0.43)))
      )
        labels.push(n);
    }
    ctx.textAlign = "center";
    ctx.lineWidth = 4;
    ctx.lineJoin = "round";
    const boxes: number[][] = [];
    labels.sort((a, b) => Number(bright.has(b.id)) - Number(bright.has(a.id)));
    for (const n of labels) {
      const [cx, cy] = screen(n),
        hot = bright.has(n.id),
        isRoot = n.id === root;
      const ty = cy + size(n) + 23;
      const title = n.name.length > 28 ? n.name.slice(0, 26) + "…" : n.name;
      ctx.font =
        (isRoot || hot ? "bold 13" : "600 12") + "px Inter, Segoe UI, sans-serif";
      const half = ctx.measureText(title).width / 2 + 4;
      if (
        !hot &&
        !isRoot &&
        boxes.some(
          ([l, t, r]) =>
            cx + half > l && cx - half < r && Math.abs(t - ty) < 19,
        )
      )
        continue;
      boxes.push([cx - half, ty, cx + half]);
      ctx.globalAlpha = (opacity.get(n.id) ?? 1) * appear;
      ctx.strokeStyle = bg;
      ctx.strokeText(title, cx, ty);
      ctx.fillStyle = ink;
      ctx.fillText(title, cx, ty);
      if (zoom > 1.65 && n.version) {
        ctx.font = "11px monospace";
        ctx.fillText(n.version, cx, ty + 15);
      }
    }
    ctx.globalAlpha = 1;
    if (more) request();
  }
  function hit(a: number, b: number) {
    let nearest: Vertex | undefined,
      dist = Infinity;
    const key = bucket(a, b);
    for (let j = -1; j <= 1; j++)
      for (let i = -1; i <= 1; i++)
        for (const n of bins.get(key + i + j * 65536) ?? []) {
          const [cx, cy] = screen(n),
            d = (cx - a) ** 2 + (cy - b) ** 2;
          if (d < dist && d < (r(n) * Math.min(1.55, zoom ** 0.72) + 7) ** 2) {
            dist = d;
            nearest = n;
          }
        }
    return nearest;
  }
  function tooltip(n: Vertex | undefined, a = 0, b = 0) {
    const prior = hover;
    hover = n?.id ?? "";
    canvas.style.cursor = n ? "pointer" : "grab";
    tip.hidden = !n;
    if (n) {
      if (prior !== hover)
        tip.textContent =
          n.name +
          " " +
          (n.version ?? "") +
          "\n" +
          (n.id === root
            ? "Project inventory"
            : role(n) + " · " + n.risk + " · " + n.hits.length + " findings");
      tip.style.left =
        Math.max(4, Math.min(w - tip.offsetWidth - 8, a + 16)) + "px";
      tip.style.top = Math.max(4, b - tip.offsetHeight - 14) + "px";
    }
    if (prior !== hover) request();
  }
  canvas.onpointerdown = (e) => {
    if (down) return;
    canvas.setPointerCapture(e.pointerId);
    down = true;
    moved = false;
    px = e.offsetX;
    py = e.offsetY;
    drag = hit(px, py);
    if (drag) {
      pinnedBeforeDrag = drag.fx != null;
      dx = drag.x - (px - x) / zoom;
      dy = drag.y - (py - y) / zoom;
    }
  };
  canvas.onpointermove = (e) => {
    const a = e.offsetX,
      b = e.offsetY;
    if (!down) {
      tooltip(hit(a, b), a, b);
      return;
    }
    if (!canvas.hasPointerCapture(e.pointerId)) return;
    if (!moved && Math.hypot(a - px, b - py) < 3) return;
    moved = true;
    autofit = false;
    tip.hidden = true;
    goal = { zoom, x, y };
    if (drag) {
      drag.x = (a - x) / zoom + dx;
      drag.y = (b - y) / zoom + dy;
      drag.vx = drag.vy = 0;
      {
        drag.fx = drag.x;
        drag.fy = drag.y;
      }
      if (!view.paused && !reduced && view.options.motion) sim.alpha(0.33);
    } else {
      x += a - px;
      y += b - py;
      goal = { zoom, x, y };
    }
    px = a;
    py = b;
    request();
  };
  canvas.onpointerup = (e) => {
    if (!canvas.hasPointerCapture(e.pointerId)) return;
    if (!moved) pick(drag?.id === root ? "" : (drag?.id ?? ""));
    if (drag && !pinnedBeforeDrag) drag.fx = drag.fy = null;
    drag = undefined;
    down = false;
    tooltip(undefined);
  };
  canvas.onpointercancel = () => {
    if (drag && !pinnedBeforeDrag) drag.fx = drag.fy = null;
    drag = undefined;
    down = false;
    tooltip(undefined);
  };
  canvas.onpointerleave = () => {
    if (!down) tooltip(undefined);
  };
  canvas.onwheel = (e) => {
    e.preventDefault();
    scale(Math.exp(-Math.sign(e.deltaY) * 0.16), e.offsetX, e.offsetY);
  };
  const resize = new ResizeObserver(() => {
    w = canvas.clientWidth;
    h = canvas.clientHeight;
    const ratio = Math.min(2, devicePixelRatio);
    canvas.width = w * ratio;
    canvas.height = h * ratio;
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    if (view) fit(view.nodes, true);
  });
  resize.observe(canvas);
  return {
    update,
    scale,
    focus,
    fit: () => {
      autofit = true;
      fit();
    },
    reset: () => {
      seed();
      autofit = true;
      physics();
      fit();
    },
    pin(n: Vertex) {
      n.fx = n.fx == null ? n.x : null;
      n.fy = n.fx == null ? n.y : null;
      request();
    },
    exportPNG() {
      const a = document.createElement("a");
      a.download = "chainmap.png";
      a.href = canvas.toDataURL();
      a.click();
    },
    destroy() {
      resize.disconnect();
      sim.stop();
      cancelAnimationFrame(frame);
      canvas.onwheel =
        canvas.onpointermove =
        canvas.onpointerup =
        canvas.onpointerdown =
        canvas.onpointercancel =
        canvas.onpointerleave =
          null;
    },
  };
}
