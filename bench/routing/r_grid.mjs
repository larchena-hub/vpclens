// grid-router (MIT) adapter: pads are tiny boxes at the ports; edges sharing an end merge into one bus tree
import { routeGrid } from "grid-router";
export async function init() {}
function parseD(d) { const n = d.match(/-?\d+(\.\d+)?/g).map(Number); const pts = []; for (let i = 0; i + 1 < n.length; i += 2) pts.push({ x: n[i], y: n[i + 1] }); return pts; }
export function router(P) {
  const o = P.opt; const boxes = new Map(); let X1 = 1e9, Y1 = 1e9, X2 = -1e9, Y2 = -1e9;
  const add = (id, r) => { boxes.set(id, { l: r.x1, t: r.y1, r: r.x2, b: r.y2, cx: (r.x1 + r.x2) / 2, cy: (r.y1 + r.y2) / 2 }); X1 = Math.min(X1, r.x1); Y1 = Math.min(Y1, r.y1); X2 = Math.max(X2, r.x2); Y2 = Math.max(Y2, r.y2); };
  P.obstacles.forEach((ob) => add(ob.id, ob));
  const pad = (p) => { const id = "pad:" + p.x + "," + p.y; const off = { top: [0, -4], bottom: [0, 4], left: [-4, 0], right: [4, 0] }[p.dir]; if (!boxes.has(id)) add(id, { x1: p.x + off[0] - 1, y1: p.y + off[1] - 1, x2: p.x + off[0] + 1, y2: p.y + off[1] + 1 }); return id; };
  const edges = P.conns.map((c) => ({ id: c.id, source: pad(c.b), target: pad(c.a), bus: o.bus ? "b" : c.id }));
  if (P.bounds) { X1 = Math.min(X1, P.bounds.x1); Y1 = Math.min(Y1, P.bounds.y1); X2 = Math.max(X2, P.bounds.x2); Y2 = Math.max(Y2, P.bounds.y2); }
  const ox = X1 - 24, oy = Y1 - 24; // router works in a 0-based canvas
  const shifted = new Map(); boxes.forEach((b, k) => shifted.set(k, { l: b.l - ox, r: b.r - ox, t: b.t - oy, b: b.b - oy, cx: b.cx - ox, cy: b.cy - oy }));
  const res = routeGrid(shifted, edges, X2 - ox + 24, Y2 - oy + 24, { res: o.res || 8 });
  const out = {};
  if (process.env.DBG) console.log(res.conns.map(c=>c.id).slice(0,5), edges.map(e=>e.id).slice(0,5));
  res.conns.forEach((c) => { c.id = c.id.replace(/^e:/, ""); if (!P.conns.find((k) => k.id === c.id)) return; const pts = parseD(c.d).map((p) => ({ x: p.x + ox, y: p.y + oy })).reverse(); const cn = P.conns.find((k) => k.id === c.id); pts.unshift({ x: cn.a.x, y: cn.a.y }); pts.push({ x: cn.b.x, y: cn.b.y }); out[c.id] = pts; });
  return out;
}
