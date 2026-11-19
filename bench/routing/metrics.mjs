// Geometry metrics for routed orthogonal edges on a compound graph.
const EPS = 2;
const segs = (pts) => { const s = []; for (let i = 0; i < pts.length - 1; i++) s.push([pts[i], pts[i + 1]]); return s; };
const len = (a, b) => Math.hypot(b.x - a.x, b.y - a.y);
function segRect(a, b, r) { // does segment a-b pass through rect interior (shrunk by 1)
  const x1 = r.x1 + 1, y1 = r.y1 + 1, x2 = r.x2 - 1, y2 = r.y2 - 1;
  // Liang–Barsky
  let t0 = 0, t1 = 1; const dx = b.x - a.x, dy = b.y - a.y;
  const p = [-dx, dx, -dy, dy], q = [a.x - x1, x2 - a.x, a.y - y1, y2 - a.y];
  for (let i = 0; i < 4; i++) { if (p[i] === 0) { if (q[i] < 0) return false; } else { const t = q[i] / p[i]; if (p[i] < 0) { if (t > t1) return false; if (t > t0) t0 = t; } else { if (t < t0) return false; if (t < t1) t1 = t; } } }
  return t1 - t0 > 1e-6 && (t1 - t0) * Math.hypot(dx, dy) > 0.5;
}
function cross(a, b, c, d) { // proper crossing of two segments
  const o = (p, q, r) => Math.sign((q.x - p.x) * (r.y - p.y) - (q.y - p.y) * (r.x - p.x));
  const o1 = o(a, b, c), o2 = o(a, b, d), o3 = o(c, d, a), o4 = o(c, d, b);
  return o1 * o2 < 0 && o3 * o4 < 0;
}
function collinearOverlap(a, b, c, d, tol = EPS) { // axis-aligned only
  const h1 = Math.abs(a.y - b.y) < 0.5, h2 = Math.abs(c.y - d.y) < 0.5, v1 = Math.abs(a.x - b.x) < 0.5, v2 = Math.abs(c.x - d.x) < 0.5;
  if (h1 && h2 && Math.abs(a.y - c.y) <= tol) { const lo = Math.max(Math.min(a.x, b.x), Math.min(c.x, d.x)), hi = Math.min(Math.max(a.x, b.x), Math.max(c.x, d.x)); return Math.max(0, hi - lo); }
  if (v1 && v2 && Math.abs(a.x - c.x) <= tol) { const lo = Math.max(Math.min(a.y, b.y), Math.min(c.y, d.y)), hi = Math.min(Math.max(a.y, b.y), Math.max(c.y, d.y)); return Math.max(0, hi - lo); }
  return 0;
}
function borderRun(a, b, r) { // length running along a rect border
  const S = [[{ x: r.x1, y: r.y1 }, { x: r.x2, y: r.y1 }], [{ x: r.x1, y: r.y2 }, { x: r.x2, y: r.y2 }], [{ x: r.x1, y: r.y1 }, { x: r.x1, y: r.y2 }], [{ x: r.x2, y: r.y1 }, { x: r.x2, y: r.y2 }]];
  return S.reduce((s, [c, d]) => s + collinearOverlap(a, b, c, d, 4), 0);
}
function borderCrossings(a, b, r) {
  const S = [[{ x: r.x1, y: r.y1 }, { x: r.x2, y: r.y1 }], [{ x: r.x1, y: r.y2 }, { x: r.x2, y: r.y2 }], [{ x: r.x1, y: r.y1 }, { x: r.x1, y: r.y2 }], [{ x: r.x2, y: r.y1 }, { x: r.x2, y: r.y2 }]];
  return S.reduce((s, [c, d]) => s + (cross(a, b, c, d) ? 1 : 0), 0);
}
export function measure(geo, routes) {
  const byId = {}; geo.nodes.concat(geo.boxes).forEach((n) => (byId[n.id] = n));
  const anc = (id) => { const o = []; let n = byId[id]; while (n && n.parent) { o.push(n.parent); n = byId[n.parent]; } return o; };
  const m = { edges: 0, nodeHits: 0, labelHits: 0, borderRun: 0, extraBoxCross: 0, edgeCross: 0, overlap: 0, overlapForeign: 0, bends: 0, length: 0, worst: [] };
  const R = Object.entries(routes).filter(([, p]) => p && p.length > 1);
  R.forEach(([id, pts]) => {
    const e = geo.edges.find((x) => x.id === id); if (!e) return; m.edges++;
    const ends = new Set([e.source, e.target, ...anc(e.source), ...anc(e.target)]);
    const S = segs(pts); m.bends += Math.max(0, pts.length - 2); S.forEach(([a, b]) => (m.length += len(a, b)));
    geo.nodes.forEach((n) => { if (ends.has(n.id)) return; if (S.some(([a, b]) => segRect(a, b, n))) { m.nodeHits++; m.worst.push(id + " through " + n.label); }
      const lr = n.labelRight ? { x1: n.x2 + 8, x2: n.x2 + 8 + Math.min(128, 6.6 * String(n.label).length), y1: (n.y1 + n.y2) / 2 - 8, y2: (n.y1 + n.y2) / 2 + 8 } : { x1: (n.x1 + n.x2) / 2 - 50, x2: (n.x1 + n.x2) / 2 + 50, y1: n.y2 + 4, y2: n.y2 + 20 };
      if (!ends.has(n.id) && S.some(([a, b]) => segRect(a, b, lr))) m.labelHits++; });
    geo.boxes.forEach((bx) => { S.forEach(([a, b]) => (m.borderRun += borderRun(a, b, bx))); });
    // box crossings vs. the minimum the hierarchy requires
    const sa = new Set(anc(e.source).concat(byId[e.source] && geo.boxes.includes(byId[e.source]) ? [] : [])), ta = new Set(anc(e.target));
    let need = 0; geo.boxes.forEach((bx) => { const inS = anc(e.source).includes(bx.id), inT = anc(e.target).includes(bx.id); if (inS !== inT) need++; });
    let got = 0; geo.boxes.forEach((bx) => { if (bx.id === e.source || bx.id === e.target) return; S.forEach(([a, b]) => (got += borderCrossings(a, b, bx))); });
    m.extraBoxCross += Math.max(0, got - need);
  });
  for (let i = 0; i < R.length; i++) for (let j = i + 1; j < R.length; j++) {
    const ea = geo.edges.find((x) => x.id === R[i][0]), eb = geo.edges.find((x) => x.id === R[j][0]);
    const share = ea.source === eb.source || ea.target === eb.target || ea.source === eb.target || ea.target === eb.source;
    segs(R[i][1]).forEach(([a, b]) => segs(R[j][1]).forEach(([c, d]) => { if (cross(a, b, c, d)) m.edgeCross++; const o = collinearOverlap(a, b, c, d); m.overlap += o; if (!share) m.overlapForeign += o; }));
  }
  ["borderRun", "overlap", "overlapForeign", "length"].forEach((k) => (m[k] = Math.round(m[k])));
  m.worst = m.worst.slice(0, 6);
  return m;
}
const X = (t) => String(t).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
export function svg(geo, routes, title, extra = "") {
  const all = geo.nodes.concat(geo.boxes); let X1 = Math.min(...all.map((n) => n.x1)) - 60, Y1 = Math.min(...all.map((n) => n.y1)) - 60, X2 = Math.max(...all.map((n) => n.x2)) + 60, Y2 = Math.max(...all.map((n) => n.y2)) + 80;
  const W = X2 - X1, H = Y2 - Y1; let s = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${X1} ${Y1 - 30} ${W} ${H + 30}" width="${W}" height="${H + 30}" style="background:#fbfaf7;font-family:sans-serif">`;
  s += `<defs><pattern id="h" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(-45)"><line x1="0" y1="0" x2="0" y2="7" stroke="#d8d4ca" stroke-width="1.5"/></pattern></defs>`;
  s += `<text x="${X1 + 10}" y="${Y1 - 10}" font-size="20" font-weight="700">${title}</text>`;
  const depth = (b) => { let d = 0, n = b; while (n.parent) { d++; n = geo.boxes.find((x) => x.id === n.parent) || {}; } return d; };
  geo.boxes.slice().sort((a, b) => depth(a) - depth(b)).forEach((b) => (s += `<rect x="${b.x1}" y="${b.y1}" width="${b.x2 - b.x1}" height="${b.y2 - b.y1}" fill="${b.pub ? "url(#h)" : "#fbfaf7"}" stroke="#1b1f24" stroke-width="${b.type === "vpc" ? 2 : 1.5}" ${b.ext ? 'stroke-dasharray="4 3"' : ""}/><text x="${b.x1 + 8}" y="${b.y1 + 14}" font-size="11" font-weight="700">${X((b.label || "").split("\n")[0])}</text>`));
  const col = { route: "#1b1f24", internet: "#1b1f24", peering: "#0072b2", tgw: "#009e73", lb_target: "#cc79a7", sg_ref: "#999" };
  const wid = { internet: 3, route: 1.5 };
  Object.entries(routes).forEach(([id, pts]) => { if (!pts) return; const e = geo.edges.find((x) => x.id === id); if (!e) return;
    s += `<polyline points="${pts.map((p) => p.x + "," + p.y).join(" ")}" fill="none" stroke="${col[e.type] || "#1b1f24"}" stroke-width="${wid[e.type] || 1.5}" stroke-linejoin="round" ${e.type === "peering" ? 'stroke-dasharray="8 3 2 3"' : ""}/>`; });
  geo.nodes.forEach((n) => (s += `<rect x="${n.x1}" y="${n.y1}" width="${n.x2 - n.x1}" height="${n.y2 - n.y1}" fill="#fff" stroke="#c96" stroke-width="1"/>${n.labelRight ? `<text x="${n.x2 + 8}" y="${(n.y1 + n.y2) / 2 + 4}" font-size="11">${X(n.label)}</text>` : `<text x="${(n.x1 + n.x2) / 2}" y="${n.y2 + 13}" font-size="10" text-anchor="middle">${X(n.label)}</text>`}`));
  return s + extra + "</svg>";
}
