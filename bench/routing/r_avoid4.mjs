// libavoid adapter, v4: exclusive pins normally; in bus mode identical ports share one pin and paths to a common end merge
import { AvoidLib } from "libavoid-js";
let Av = null;
export async function init() { if (!Av) { await AvoidLib.load("/tmp/rt/node_modules/libavoid-js/dist/libavoid.wasm"); Av = AvoidLib.getInstance(); } return Av; }
export function router(P) {
  const o = P.opt;
  const R = new Av.Router(Av.OrthogonalRouting);
  R.setRoutingParameter(Av.shapeBufferDistance, o.buffer);
  R.setRoutingParameter(Av.idealNudgingDistance, o.pitch);
  R.setRoutingParameter(Av.segmentPenalty, o.segPen ?? 40);
  if (o.crossPen) R.setRoutingParameter(Av.crossingPenalty, o.crossPen);
  if (o.sharedPen) R.setRoutingParameter(Av.fixedSharedPathPenalty, o.sharedPen);
  R.setRoutingOption(Av.nudgeOrthogonalSegmentsConnectedToShapes, o.nudgeShapes ?? false);
  R.setRoutingOption(Av.nudgeSharedPathsWithCommonEndPoint, !o.bus);
  if (o.unify) R.setRoutingOption(Av.performUnifyingNudgingPreprocessingStep, true);
  if (o.touch) R.setRoutingOption(Av.nudgeOrthogonalTouchingColinearSegments, true);
  if (o.penEnds) R.setRoutingOption(Av.penaliseOrthogonalSharedPathsAtConnEnds, true);
  const mk = (r) => new Av.ShapeRef(R, new Av.Rectangle(new Av.Point(r.x1, r.y1), new Av.Point(r.x2, r.y2)));
  const shapes = {}, geom = {};
  P.obstacles.forEach((ob) => { shapes[ob.id] = mk(ob); geom[ob.id] = ob; });
  if (P.bounds) { const b = P.bounds, t = 6;
    const W = { "wall:top": { x1: b.x1 - t, y1: b.y1 - t, x2: b.x2 + t, y2: b.y1 }, "wall:bottom": { x1: b.x1 - t, y1: b.y2, x2: b.x2 + t, y2: b.y2 + t }, "wall:left": { x1: b.x1 - t, y1: b.y1, x2: b.x1, y2: b.y2 }, "wall:right": { x1: b.x2, y1: b.y1, x2: b.x2 + t, y2: b.y2 } };
    Object.entries(W).forEach(([k, r]) => { shapes[k] = mk(r); geom[k] = r; }); }
  const DIR = { top: Av.ConnDirUp, bottom: Av.ConnDirDown, left: Av.ConnDirLeft, right: Av.ConnDirRight };
  let cls = 10; const pins = {};
  const end = (p) => {
    const g = geom[p.shape], sh = shapes[p.shape];
    if (!sh) return new Av.ConnEnd(new Av.Point(p.x, p.y));
    const key = p.shape + "@" + p.x + "," + p.y + p.dir;
    let id = o.bus ? pins[key] : null;
    if (!id) {
      id = cls++; if (o.bus) pins[key] = id;
      const ox = Math.max(0, Math.min(g.x2 - g.x1, p.x - g.x1)), oy = Math.max(0, Math.min(g.y2 - g.y1, p.y - g.y1));
      const pin = new Av.ShapeConnectionPin(sh, id, ox, oy, false, 0, DIR[p.dir]); pin.setExclusive(!o.bus);
    }
    return new Av.ConnEnd(sh, id);
  };
  const conns = P.conns.map((c) => [c, new Av.ConnRef(R, end(c.a), end(c.b))]);
  R.processTransaction();
  const out = {};
  conns.forEach(([c, cr]) => { const pl = cr.displayRoute(), pts = []; for (let i = 0; i < pl.size(); i++) { const p = pl.get_ps(i); pts.push({ x: p.x, y: p.y }); }
    pts[0] = { x: c.a.x, y: c.a.y }; pts[pts.length - 1] = { x: c.b.x, y: c.b.y }; out[c.id] = pts; });
  Av.destroy(R);
  return out;
}
