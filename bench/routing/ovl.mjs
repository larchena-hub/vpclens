import fs from "fs"; import { createRequire } from "module"; const require = createRequire(import.meta.url); const PCB = require("./pcb.js");
const A = await import("./r_avoid4.mjs"); await A.init();
const name = process.argv[2]; const cfg = JSON.parse(process.argv[3] || '{"bus":false,"crossPen":150,"relax":2}');
const model = JSON.parse(fs.readFileSync(name + ".model.json")); model.edges = model.edges.filter((e) => e.type !== "sg_ref");
const L = PCB.layout(model, A.router, cfg); const R = L.raw;
const segs = (p) => p.slice(0, -1).map((a, i) => [a, p[i + 1]]);
const ids = Object.keys(R);
for (let i = 0; i < ids.length; i++) for (let j = i + 1; j < ids.length; j++) for (const [a, b] of segs(R[ids[i]])) for (const [c, d] of segs(R[ids[j]])) {
  const h = Math.abs(a.y - b.y) < .5 && Math.abs(c.y - d.y) < .5 && Math.abs(a.y - c.y) <= 2, v = Math.abs(a.x - b.x) < .5 && Math.abs(c.x - d.x) < .5 && Math.abs(a.x - c.x) <= 2;
  let o = 0; if (h) o = Math.min(Math.max(a.x, b.x), Math.max(c.x, d.x)) - Math.max(Math.min(a.x, b.x), Math.min(c.x, d.x)); if (v) o = Math.min(Math.max(a.y, b.y), Math.max(c.y, d.y)) - Math.max(Math.min(a.y, b.y), Math.min(c.y, d.y));
  if (o > 0.5) { const E = (id) => model.edges.find((e) => e.id === id); console.log(ids[i], ids[j], h ? "H" : "V", Math.round(o), JSON.stringify([a, b, c, d].map((p) => [Math.round(p.x), Math.round(p.y)])), E(ids[i]).source + ">" + E(ids[i]).target, E(ids[j]).source + ">" + E(ids[j]).target); }
}
