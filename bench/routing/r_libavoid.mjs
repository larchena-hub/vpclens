import { AvoidLib } from "libavoid-js";
let A = null;
export async function init() { if (!A) { await AvoidLib.load("/tmp/rt/node_modules/libavoid-js/dist/libavoid.wasm"); A = AvoidLib.getInstance(); } return A; }
let DIRF = null;
export async function route(P, o = {}) {
  const Av = await init(); DIRF = { top: Av.ConnDirUp, bottom: Av.ConnDirDown, left: Av.ConnDirLeft, right: Av.ConnDirRight };
  const R = new Av.Router(Av.OrthogonalRouting);
  const P_ = (k) => Av[k] !== undefined ? Av[k] : null;
  R.setRoutingParameter(Av.shapeBufferDistance, o.buffer ?? 10);
  R.setRoutingParameter(Av.idealNudgingDistance, o.nudge ?? 8);
  R.setRoutingParameter(Av.segmentPenalty, o.segment ?? 50);
  if (o.crossing) R.setRoutingParameter(Av.crossingPenalty, o.crossing);
  if (o.shared) R.setRoutingParameter(Av.fixedSharedPathPenalty, o.shared);
  R.setRoutingOption(Av.nudgeOrthogonalSegmentsConnectedToShapes, true);
  
  
  
  if (o.penShared) R.setRoutingOption(Av.penaliseOrthogonalSharedPathsAtConnEnds, true);
  const shapes = {};
  P.obstacles.forEach((ob, i) => { shapes[ob.id] = new Av.ShapeRef(R, new Av.Rectangle(new Av.Point(ob.x1, ob.y1), new Av.Point(ob.x2, ob.y2))); });
  (o.extraObstacles || []).forEach((ob) => new Av.ShapeRef(R, new Av.Rectangle(new Av.Point(ob.x1, ob.y1), new Av.Point(ob.x2, ob.y2))));
  P.obstacles.forEach((ob) => { const pin = new Av.ShapeConnectionPin(shapes[ob.id], 1, 0.5, 0.5, true, 0, Av.ConnDirAll); pin.setExclusive(false); });
  const conns = {};
  P.reqs.forEach((r) => {
    const end = (p) => {
      if (p.node) return new Av.ConnEnd(shapes[p.node], 1);
      // port on a box border: a 2px stub shape with a directional pin (point+direction ConnEnd isn't bound in libavoid-js)
      const d = { top: [0, -1], bottom: [0, 1], left: [-1, 0], right: [1, 0] }[p.side] || [0, 0];
      const sh = new Av.ShapeRef(R, new Av.Rectangle(new Av.Point(p.x, p.y), 2, 2));
      const pin = new Av.ShapeConnectionPin(sh, 2, 0.5 + d[0] * 0.5, 0.5 + d[1] * 0.5, true, 0, o.dirs === false ? Av.ConnDirAll : DIRF[p.side]);
      pin.setExclusive(false);
      return new Av.ConnEnd(sh, 2);
    };
    // connect to node shapes through a centre pin (classId 1)
    conns[r.e.id] = new Av.ConnRef(R, end(r.sp), end(r.tp));
  });
  R.processTransaction();
  const out = {};
  Object.entries(conns).forEach(([id, c]) => { const pl = c.displayRoute(); const pts = []; for (let i = 0; i < pl.size(); i++) { const p = pl.get_ps(i); pts.push({ x: p.x, y: p.y }); } out[id] = pts; });
  return out;
}
