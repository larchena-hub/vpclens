// libavoided-js (MIT, pure JS) adapter
import { routeEdges } from "libavoided-js";
export async function init() {}
export function router(P) {
  const o = P.opt;
  const obstacles = P.obstacles.map((ob) => ({ id: ob.id, x: ob.x1, y: ob.y1, width: ob.x2 - ob.x1, height: ob.y2 - ob.y1 }));
  if (P.bounds) { const b = P.bounds, t = 6; [[b.x1 - t, b.y1 - t, b.x2 + t, b.y1], [b.x1 - t, b.y2, b.x2 + t, b.y2 + t], [b.x1 - t, b.y1, b.x1, b.y2], [b.x2, b.y1, b.x2 + t, b.y2]].forEach((w, i) => obstacles.push({ id: "wall" + i, x: w[0], y: w[1], width: w[2] - w[0], height: w[3] - w[1] })); }
  const D = { top: "up", bottom: "down", left: "left", right: "right" };
  const edges = P.conns.map((c) => ({ id: c.id, sourceId: c.a.shape, targetId: c.b.shape, sourcePoint: { x: c.a.x, y: c.a.y }, targetPoint: { x: c.b.x, y: c.b.y }, sourceDirection: D[c.a.dir], targetDirection: D[c.b.dir] }));
  const res = routeEdges({ obstacles, edges }, { obstacleMargin: o.buffer, edgeSpacing: o.pitch, bendPenalty: o.segPen ?? 40, crossingPenalty: o.crossPen ?? 0 });
  const out = {};
  res.edges.forEach((r) => { const s = r.sections[0]; out[r.id] = [s.startPoint, ...s.bendPoints, s.endPoint]; });
  return out;
}
