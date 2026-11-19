// VPC Lens layout scorecard: how well the map is placed and wired, 0–100.
// usage: node score.mjs '<layout options json>' demo sample big [--detail]
import fs from "fs"; import { createRequire } from "module";
const require = createRequire(import.meta.url); const PCB = require("./pcb.js");
const A = await import("./r_avoid4.mjs"); await A.init();

const segs = (p) => { const s = []; for (let i = 0; i < p.length - 1; i++) s.push([p[i], p[i + 1], i]); return s; };
const isH = (a, b) => Math.abs(a.y - b.y) < 0.5, isV = (a, b) => Math.abs(a.x - b.x) < 0.5;
const len = (a, b) => Math.hypot(b.x - a.x, b.y - a.y);
const inter = (a1, a2, b1, b2) => Math.max(a1, b1) < Math.min(a2, b2) - 0.5;
function segRect(a, b, r, pad = 1) {
  const x1 = r.x1 + pad, y1 = r.y1 + pad, x2 = r.x2 - pad, y2 = r.y2 - pad;
  let t0 = 0, t1 = 1; const dx = b.x - a.x, dy = b.y - a.y, P = [-dx, dx, -dy, dy], Q = [a.x - x1, x2 - a.x, a.y - y1, y2 - a.y];
  for (let i = 0; i < 4; i++) { if (P[i] === 0) { if (Q[i] < 0) return false; } else { const t = Q[i] / P[i]; if (P[i] < 0) { if (t > t1) return false; if (t > t0) t0 = t; } else { if (t < t0) return false; if (t < t1) t1 = t; } } }
  return (t1 - t0) * Math.hypot(dx, dy) > 0.5;
}
function crossPt(a, b, c, d) {
  const r = (b.x - a.x) * (d.y - c.y) - (b.y - a.y) * (d.x - c.x); if (Math.abs(r) < 1e-9) return null;
  const t = ((c.x - a.x) * (d.y - c.y) - (c.y - a.y) * (d.x - c.x)) / r, u = ((c.x - a.x) * (b.y - a.y) - (c.y - a.y) * (b.x - a.x)) / r;
  const ta = t * len(a, b), ub = u * len(c, d);
  if (ta <= 0.5 || ta >= len(a, b) - 0.5 || ub <= 0.5 || ub >= len(c, d) - 0.5) return null;
  return { x: a.x + t * (b.x - a.x), y: a.y + t * (b.y - a.y) };
}
const rOv = (p, q, m = 0) => p.x1 < q.x2 + m && q.x1 < p.x2 + m && p.y1 < q.y2 + m && q.y1 < p.y2 + m;
const sc = (x, scale) => Math.exp(-Math.max(0, x) / scale); // 1 = perfect, decays with x

export function score(model, L, o) {
  const pitch = o.pitch || 10, icon = o.icon || 38, h = icon / 2, R = L.raw, D = {};
  const by = {}; model.nodes.forEach((n) => (by[n.id] = n));
  const anc = (id) => { const out = []; let n = by[id]; while (n && n.parent && by[n.parent]) { out.push(n.parent); n = by[n.parent]; } return out; };
  const leaves = model.nodes.filter((n) => L.pos[n.id] && !L.rect[n.id]);
  const icons = leaves.map((n) => ({ id: n.id, x1: L.pos[n.id].x - h, y1: L.pos[n.id].y - h, x2: L.pos[n.id].x + h, y2: L.pos[n.id].y + h }));
  const labels = leaves.map((n) => { const p = L.pos[n.id], w = (L.labelW || L.layout.labelW || {})[n.id] || icon; return { id: n.id, x1: p.x + h + 4, y1: p.y - 10, x2: p.x + h + (o.labelGap || 8) + w, y2: p.y + 10 }; });
  const boxes = Object.keys(L.rect).filter((id) => by[id]).map((id) => ({ id, parent: by[id] && by[id].parent, ...L.rect[id] }));
  const edges = model.edges.filter((e) => R[e.id] && R[e.id].length > 1);
  const E = Math.max(1, edges.length);
  const bad = (k, s) => { (D[k] = D[k] || []).push(s); };

  // ---------- connections ----------
  let hits = 0, overlap = 0, tight = 0, crossings = 0, cramped = 0, jogs = 0, bends = 0, detour = 0, borderRun = 0, extraCross = 0, crowd = 0;
  edges.forEach((e) => {
    const p = R[e.id], S = segs(p), ends = new Set([e.source, e.target, ...anc(e.source), ...anc(e.target)]);
    icons.forEach((r) => { if (!ends.has(r.id) && S.some(([a, b]) => segRect(a, b, r))) { hits++; bad("through icon", e.id + " × " + r.id); } });
    labels.forEach((r) => { if (!ends.has(r.id) && S.some(([a, b]) => segRect(a, b, r))) { hits++; bad("through label", e.id + " × " + r.id + " label"); } });
    bends += p.length - 2;
    const man = Math.abs(p[0].x - p[p.length - 1].x) + Math.abs(p[0].y - p[p.length - 1].y);
    const L2 = S.reduce((s, [a, b]) => s + len(a, b), 0); detour += Math.max(0, L2 / Math.max(man, 40) - 1);
    // Z-jogs: a short middle segment whose two turns go opposite ways
    for (let i = 1; i < p.length - 2; i++) { const a = p[i - 1], b = p[i], c = p[i + 1], d = p[i + 2];
      const sl = len(b, c); if (sl >= 2 * pitch) continue;
      const t1 = Math.sign((b.x - a.x) * (c.y - b.y) - (b.y - a.y) * (c.x - b.x)), t2 = Math.sign((c.x - b.x) * (d.y - c.y) - (c.y - b.y) * (d.x - c.x));
      if (t1 && t2 && t1 !== t2) { jogs++; bad("z-jog", e.id + " @" + Math.round(b.x) + "," + Math.round(b.y)); } }
    boxes.forEach((bx) => S.forEach(([a, b]) => {
      [[bx.x1, bx.y1, bx.x2, bx.y1], [bx.x1, bx.y2, bx.x2, bx.y2]].forEach(([x1, y1, x2]) => { if (isH(a, b) && Math.abs(a.y - y1) < 3) borderRun += Math.max(0, Math.min(Math.max(a.x, b.x), x2) - Math.max(Math.min(a.x, b.x), x1)); });
      [[bx.x1, bx.y1, bx.y2], [bx.x2, bx.y1, bx.y2]].forEach(([x1, y1, y2]) => { if (isV(a, b) && Math.abs(a.x - x1) < 3) borderRun += Math.max(0, Math.min(Math.max(a.y, b.y), y2) - Math.max(Math.min(a.y, b.y), y1)); });
    }));
    let need = 0, got = 0; boxes.forEach((bx) => { if (anc(e.source).includes(bx.id) !== anc(e.target).includes(bx.id)) need++; });
    boxes.forEach((bx) => { if (bx.id === e.source || bx.id === e.target) return; const W = [[{ x: bx.x1, y: bx.y1 }, { x: bx.x2, y: bx.y1 }], [{ x: bx.x1, y: bx.y2 }, { x: bx.x2, y: bx.y2 }], [{ x: bx.x1, y: bx.y1 }, { x: bx.x1, y: bx.y2 }], [{ x: bx.x2, y: bx.y1 }, { x: bx.x2, y: bx.y2 }]];
      S.forEach(([a, b]) => W.forEach(([c, d]) => { if (crossPt(a, b, c, d)) got++; })); });
    if (got > need) { extraCross += got - need; bad("extra boundary crossing", e.id); }
  });
  const bendPts = (p) => p.slice(1, -1);
  for (let i = 0; i < edges.length; i++) for (let j = i + 1; j < edges.length; j++) {
    const ea = edges[i], eb = edges[j], P = R[ea.id], Q = R[eb.id];
    // ports: two traces ending on the same point of the same node
    [[P[0], Q[0]], [P[0], Q[Q.length - 1]], [P[P.length - 1], Q[0]], [P[P.length - 1], Q[Q.length - 1]]].forEach(([u, v]) => { if (len(u, v) < 3) { crowd++; bad("shared port", ea.id + " / " + eb.id); } });
    segs(P).forEach(([a, b]) => segs(Q).forEach(([c, d]) => {
      if (isH(a, b) && isH(c, d)) { const g = Math.abs(a.y - c.y), lo = Math.max(Math.min(a.x, b.x), Math.min(c.x, d.x)), hi = Math.min(Math.max(a.x, b.x), Math.max(c.x, d.x)), ol = Math.max(0, hi - lo);
        if (g <= 2) { overlap += ol; if (ol > 1) bad("overlap", ea.id + " / " + eb.id + " " + Math.round(ol) + "px"); } else if (g < pitch - 1) { tight += ol; if (ol > 20) bad("lanes too close", ea.id + " / " + eb.id + " gap " + g.toFixed(1) + " len " + Math.round(ol) + " at " + Math.round(Math.min(a.x,b.x)) + "," + Math.round(Math.min(a.y,b.y)) + (isH(a,b)?" H":" V")); } }
      else if (isV(a, b) && isV(c, d)) { const g = Math.abs(a.x - c.x), lo = Math.max(Math.min(a.y, b.y), Math.min(c.y, d.y)), hi = Math.min(Math.max(a.y, b.y), Math.max(c.y, d.y)), ol = Math.max(0, hi - lo);
        if (g <= 2) { overlap += ol; if (ol > 1) bad("overlap", ea.id + " / " + eb.id + " " + Math.round(ol) + "px"); } else if (g < pitch - 1) { tight += ol; if (ol > 20) bad("lanes too close", ea.id + " / " + eb.id + " gap " + g.toFixed(1) + " len " + Math.round(ol) + " at " + Math.round(Math.min(a.x,b.x)) + "," + Math.round(Math.min(a.y,b.y)) + (isH(a,b)?" H":" V")); } }
      const x = crossPt(a, b, c, d); if (!x) return; crossings++;
      // a bridge needs straight track on one of the two traces: a bend within chamfer+radius+2 of the crossing on both is cramped
      const near = (pts) => bendPts(pts).some((q) => len(q, x) < (o.chamfer || 6) + 5 + 2);
      if (near(P) && near(Q)) { cramped++; bad("cramped crossing", ea.id + " × " + eb.id + " @" + Math.round(x.x) + "," + Math.round(x.y)); }
    }));
  }
  // drawn bridges: hops must not touch a neighbouring parallel lane or a bend
  const B = PCB.bridges(L.routes, 5);

  // ---------- placement ----------
  let boxOverlap = 0, outside = 0, labelClash = 0, gwOff = 0, gwN = 0, slack = 0, slackN = 0;
  for (let i = 0; i < boxes.length; i++) for (let j = i + 1; j < boxes.length; j++) {
    const a = boxes[i], b = boxes[j]; if (anc(a.id).includes(b.id) || anc(b.id).includes(a.id)) continue;
    if (rOv(a, b, (o.gutterMin || 40) / 2)) { boxOverlap++; bad("boxes too close", a.id + " / " + b.id); }
  }
  leaves.concat(boxes.map((b) => by[b.id])).forEach((n) => { const par = n && n.parent && L.rect[n.parent]; if (!par) return;
    const r = L.rect[n.id] || { x1: L.pos[n.id].x - h, y1: L.pos[n.id].y - h, x2: L.pos[n.id].x + h, y2: L.pos[n.id].y + h };
    if (r.x1 < par.x1 + 4 || r.y1 < par.y1 + 4 || r.x2 > par.x2 - 4 || r.y2 > par.y2 - 4) { outside++; bad("child outside parent", n.id); } });
  labels.forEach((lb) => {
    icons.forEach((ic) => { if (ic.id !== lb.id && rOv(lb, ic, 2)) { labelClash++; bad("label clash", lb.id + " / " + ic.id); } });
    labels.forEach((l2) => { if (l2.id > lb.id && rOv(lb, l2, 2)) { labelClash++; bad("label clash", lb.id + " / " + l2.id); } });
    const par = L.rect[by[lb.id].parent]; if (par && lb.x2 > par.x2 - 4) { labelClash++; bad("label leaves box", lb.id); }
  });
  // gateways over the middle of what they serve
  leaves.filter((n) => /igw|nat|vgw|eigw/.test(n.type)).forEach((g) => {
    const xs = edges.filter((e) => e.source === g.id || e.target === g.id).map((e) => (e.source === g.id ? e.target : e.source)).filter((id) => L.pos[id] || L.rect[id])
      .filter((id) => anc(id).includes(by[g.id].parent) || by[id].parent === by[g.id].parent)
      .map((id) => (L.pos[id] ? L.pos[id].x : (L.rect[id].x1 + L.rect[id].x2) / 2));
    if (!xs.length) return; const mx = xs.reduce((s, v) => s + v, 0) / xs.length;
    gwN++; const d = Math.abs(L.pos[g.id].x - mx); gwOff += d; if (d > 200) bad("gateway off-centre", g.id + " " + Math.round(d) + "px");
  });
  // boxes much bigger than their content
  boxes.filter((b) => by[b.id] && by[b.id].type === "subnet").forEach((b) => {
    const kids = leaves.filter((n) => n.parent === b.id); const area = (b.x2 - b.x1) * (b.y2 - b.y1);
    const need = Math.max(1, kids.length) * (o.cellW || 184) * (o.cellH || 72);
    slack += Math.max(0, area / (need + 220 * 60) - 1.5); slackN++;
  });
  const all = boxes.concat(icons, labels); const X1 = Math.min(...all.map((r) => r.x1)), X2 = Math.max(...all.map((r) => r.x2)), Y1 = Math.min(...all.map((r) => r.y1)), Y2 = Math.max(...all.map((r) => r.y2));
  const top = boxes.filter((b) => !b.parent || !L.rect[b.parent]);
  const used = top.reduce((s, b) => s + (b.x2 - b.x1) * (b.y2 - b.y1), 0) + leaves.filter((n) => !n.parent || !L.rect[n.parent]).length * 200 * 60;
  const density = used / ((X2 - X1) * (Y2 - Y1));
  const aspect = (X2 - X1) / (Y2 - Y1), want = o.aspect || 1.6, aspectErr = Math.abs(Math.log(aspect / want));
  // alignment: icons sharing a row or column with another icon in the same box (the circuit-board look)
  const aligned = leaves.filter((n) => leaves.some((m) => m !== n && m.parent === n.parent && (Math.abs(L.pos[m.id].x - L.pos[n.id].x) < 1 || Math.abs(L.pos[m.id].y - L.pos[n.id].y) < 1))).length;
  const multi = leaves.filter((n) => leaves.some((m) => m !== n && m.parent === n.parent)).length;

  const raw = { edges: edges.length, hits, overlapPx: Math.round(overlap), tightPx: Math.round(tight), crossings, crossPerEdge: +(crossings / E).toFixed(2), cramped, bridges: B.__count, squeezedBridges: B.__small, jogs,
    bendsPerEdge: +(bends / E).toFixed(2), detour: +(detour / E).toFixed(2), borderRunPx: Math.round(borderRun), extraCross, sharedPorts: crowd,
    boxTooClose: boxOverlap, outside, labelClash, gwOffPx: gwN ? Math.round(gwOff / gwN) : 0, slack: +(slackN ? slack / slackN : 0).toFixed(2), density: +density.toFixed(2), aspect: +aspect.toFixed(2), aligned: multi ? +(aligned / multi).toFixed(2) : 1 };
  // weights: connections 60, placement 40
  const parts = {
    "no traces through icons/labels": [10, sc(hits, 0.7)],
    "no overlapping traces": [10, sc(raw.overlapPx, 20)],
    "lanes keep their spacing": [4, sc(raw.tightPx, 60)],
    "few crossings": [8, sc(raw.crossPerEdge, 0.8)],
    "crossings have room for a bridge": [4, sc(cramped, 1.2)],
    "bridges drawn full size": [4, sc(B.__small, 1)],
    "no z-jogs": [6, sc(jogs, 2)],
    "few bends": [4, sc(raw.bendsPerEdge - 2, 2)],
    "short, direct traces": [4, sc(raw.detour - 0.3, 0.6)],
    "traces don't run along borders": [3, sc(raw.borderRunPx, 40)],
    "one crossing per boundary": [3, sc(extraCross, 1)],
    "boxes don't touch or nest wrongly": [8, sc(boxOverlap + outside, 0.5)],
    "labels clear": [8, sc(labelClash, 0.7)],
    "gateways above what they serve": [6, sc(raw.gwOffPx - 40, 120)],
    "boxes fit their content": [5, sc(raw.slack, 0.8)],
    "compact (little dead space)": [5, Math.min(1, density / 0.55)],
    "fits the screen shape": [4, sc(aspectErr - 0.15, 0.35)],
    "icons on a grid": [4, raw.aligned],
  };
  let total = 0, conn = 0, place = 0, i = 0; const card = {};
  Object.entries(parts).forEach(([k, [w, v]]) => { const pts = w * v; total += pts; if (i++ < 10) conn += pts; else place += pts; card[k] = +pts.toFixed(1) + "/" + w; });
  return { total: +total.toFixed(1), connections: +conn.toFixed(1), placement: +place.toFixed(1), raw, card, detail: D };
}

if (process.argv[1] && process.argv[1].endsWith("score.mjs")) {
  const args = process.argv.slice(2), detail = args.includes("--detail"); const cfg = JSON.parse(args[0] || "{}");
  const names = args.slice(1).filter((a) => !a.startsWith("--"));
  const rows = [];
  for (const name of names) {
    const model = JSON.parse(fs.readFileSync(name + ".model.json")); model.edges = model.edges.filter((e) => e.type !== "sg_ref");
    const ne = model.edges.length;
    const opt = { bus: false, crossPen: ne > 45 ? 0 : 150, segPen: 40, refineMax: 1000, relax: ne > 120 ? 0 : ne > 45 ? 1 : 2, swapBudget: ne > 45 ? 250 : 400, aspect: 1.6, ...cfg };
    const t0 = performance.now(); const L = PCB.layout(model, A.router, opt); const ms = Math.round(performance.now() - t0);
    const s = score(model, L, L.opt); rows.push([name, s, ms]);
    console.log(`${name.padEnd(7)} ${String(ms).padStart(5)}ms  TOTAL ${s.total}  (connections ${s.connections}/60, placement ${s.placement}/40)`);
    if (args.includes("--svg")) await markSvg(name, model, L, s);
    if (detail) { console.log(JSON.stringify(s.raw)); Object.entries(s.card).forEach(([k, v]) => console.log("   ", v.padStart(8), k)); Object.entries(s.detail).forEach(([k, v]) => console.log("   -", k, v.length, v.slice(0, 5).join("; "))); }
  }
  if (rows.length > 1) console.log("MEAN", (rows.reduce((s, r) => s + r[1].total, 0) / rows.length).toFixed(1));
}
// marked SVG for eyeballing: node score.mjs '{}' demo --svg
export async function markSvg(name, model, L, s) {
  const { svg } = await import("./metrics.mjs");
  const geo = { nodes: [], boxes: [], edges: model.edges };
  model.nodes.forEach((n) => { if (L.rect[n.id]) geo.boxes.push({ id: n.id, type: n.type, parent: n.parent, label: n.label, pub: n.public, ...L.rect[n.id] });
    else if (L.pos[n.id]) { const p = L.pos[n.id]; geo.nodes.push({ id: n.id, type: n.type, parent: n.parent, label: n.label, x1: p.x - 19, y1: p.y - 19, x2: p.x + 19, y2: p.y + 19, labelRight: true }); } });
  let mk = "";
  Object.entries(s.detail).forEach(([k, v]) => v.forEach((t) => { const m = /@(-?\d+),(-?\d+)/.exec(t); if (m) mk += `<circle cx="${m[1]}" cy="${m[2]}" r="14" fill="none" stroke="${k === "z-jog" ? "#e00" : "#f80"}" stroke-width="3"/>`; }));
  const B = PCB.bridges(L.routes, 5); const R2 = {}; Object.keys(L.routes).forEach((id) => (R2[id] = B[id]));
  fs.writeFileSync(`score-${name}.svg`, svg(geo, R2, name + " " + s.total, mk));
}
