import fs from "fs"; import { createRequire } from "module"; const require = createRequire(import.meta.url); const PCB = require("./pcb.js");
const A = await import("./r_avoid4.mjs"); await A.init();
const [, , name, cfg, ...ids] = process.argv; const model = JSON.parse(fs.readFileSync(name + ".model.json")); model.edges = model.edges.filter((e) => e.type !== "sg_ref");
const ne = model.edges.length;
const L = PCB.layout(model, A.router, { bus: false, crossPen: ne > 45 ? 0 : 150, segPen: 40, refineMax: 1000, relax: ne > 45 ? 1 : 2, swapBudget: 400, aspect: 1.6, ...JSON.parse(cfg) });
ids.forEach((id) => { const e = model.edges.find((x) => x.id === id); console.log(id, e.source, "->", e.target, JSON.stringify(L.raw[id].map((p) => [Math.round(p.x), Math.round(p.y)]))); });
