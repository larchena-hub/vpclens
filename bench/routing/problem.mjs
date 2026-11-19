// Build a routing problem from dumped geometry: obstacles (leaf nodes + their labels) and pinned endpoints.
export const LABEL_H = 18;
export function build(geo, opts = {}) {
  const byId = {}; geo.nodes.concat(geo.boxes).forEach((n) => (byId[n.id] = n));
  const isBox = (id) => geo.boxes.some((b) => b.id === id);
  const c = (n) => ({ x: (n.x1 + n.x2) / 2, y: (n.y1 + n.y2) / 2 });
  const lw = (n) => Math.min(130, Math.max(n.x2 - n.x1, 7 * String(n.label || "").split("\n")[0].length));
  const obstacles = geo.nodes.map((n) => { const cx = (n.x1 + n.x2) / 2, w = Math.max(n.x2 - n.x1, lw(n));
    return { id: n.id, x1: cx - w / 2, y1: n.y1, x2: cx + w / 2, y2: n.y2 + (opts.labels === false ? 0 : LABEL_H), core: n }; });
  const edges = geo.edges.filter((e) => e.visible && e.type !== "hop");
  // endpoint for a box: point on the border facing the other end; spread multiple ports along the side
  const ports = {}; // boxId|side -> list of {edge, other}
  function sideOf(b, p) {
    if (p.x >= b.x1 && p.x <= b.x2) return p.y < b.y1 ? "top" : p.y > b.y2 ? "bottom" : (p.y < c(b).y ? "top" : "bottom");
    if (p.y >= b.y1 && p.y <= b.y2) return p.x < b.x1 ? "left" : "right";
    const dx = p.x < b.x1 ? b.x1 - p.x : p.x - b.x2, dy = p.y < b.y1 ? b.y1 - p.y : p.y - b.y2;
    return dy >= dx * 0.6 ? (p.y < b.y1 ? "top" : "bottom") : (p.x < b.x1 ? "left" : "right");
  }
  const reqs = edges.map((e) => ({ e, s: byId[e.source], t: byId[e.target] }));
  const ends = [];
  reqs.forEach((r) => {
    ["s", "t"].forEach((k) => {
      const n = r[k], o = r[k === "s" ? "t" : "s"];
      if (isBox(n.id)) {
        // other end inside this box (e.g. vpc -> its own gateway)? attach on inside of top border
        const oc = c(o), inside = oc.x > n.x1 && oc.x < n.x2 && oc.y > n.y1 && oc.y < n.y2;
        const side = inside ? "top" : sideOf(n, oc);
        (ports[n.id + "|" + side] = ports[n.id + "|" + side] || []).push({ r, k, oc, side, n });
      } else {
        r[k + "p"] = { x: c(n).x, y: c(n).y, node: n.id };
      }
    });
  });
  Object.values(ports).forEach((list) => {
    const { side, n } = list[0]; const horiz = side === "top" || side === "bottom";
    list.sort((a, b) => (horiz ? a.oc.x - b.oc.x : a.oc.y - b.oc.y));
    const L = horiz ? n.x2 - n.x1 : n.y2 - n.y1, step = Math.min(24, (L - 40) / (list.length + 1));
    const mid = horiz ? c(n).x : c(n).y;
    list.forEach((it, i) => {
      const off = (i - (list.length - 1) / 2) * step;
      // prefer the point closest to the other end, clamped inside the side
      let pos = horiz ? Math.min(n.x2 - 20, Math.max(n.x1 + 20, it.oc.x)) : Math.min(n.y2 - 20, Math.max(n.y1 + 20, it.oc.y));
      if (opts.spread !== false) pos = mid + off + (pos - mid) * 0.0;
      const p = side === "top" ? { x: pos, y: n.y1 } : side === "bottom" ? { x: pos, y: n.y2 } : side === "left" ? { x: n.x1, y: pos } : { x: n.x2, y: pos };
      it.r[it.k + "p"] = { ...p, side, box: n.id };
    });
  });
  return { obstacles, reqs, byId };
}
