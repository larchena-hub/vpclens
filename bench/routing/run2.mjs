import fs from "fs"; import { createRequire } from "module"; import { measure, svg } from "./metrics.mjs";
const require = createRequire(import.meta.url); const PCB = require("./pcb.js");
const [, , adapter, cfgJson, ...names] = process.argv; const cfg = JSON.parse(cfgJson || "{}");
const A = await import("./r_" + adapter + ".mjs"); await A.init();
for (const name of names) {
  const model = JSON.parse(fs.readFileSync(name + ".model.json"));
  model.edges = model.edges.filter((e) => e.type !== "sg_ref");
  const t0 = performance.now(); const L = PCB.layout(model, A.router, cfg); const ms = Math.round(performance.now() - t0);
  // geometry in metrics format
  const geo = { nodes: [], boxes: [], edges: model.edges.map((e) => ({ ...e, visible: true })) };
  model.nodes.forEach((n) => { if (L.rect[n.id]) geo.boxes.push({ id: n.id, type: n.type, parent: n.parent, label: n.label + (n.cidr ? "  " + n.cidr : ""), pub: n.public, ext: !!(n.attrs && n.attrs.external), ...L.rect[n.id] });
    else if (L.pos[n.id]) { const p = L.pos[n.id]; geo.nodes.push({ id: n.id, type: n.type, parent: n.parent, label: n.label, x1: p.x - 19, y1: p.y - 19, x2: p.x + 19, y2: p.y + 19, labelRight: true }); } });
  const m = measure(geo, L.raw); const tag = (cfg.tag || adapter);
  console.log(tag.padEnd(14), name.padEnd(7), String(ms).padStart(5) + "ms", JSON.stringify(m));
  fs.writeFileSync(`out-${name}-${tag}.svg`, svg(geo, L.routes, `${name} — ${tag}`, (L.junctions||[]).map(j=>`<rect x="${j.x-3}" y="${j.y-3}" width="6" height="6" fill="#1b1f24"/>`).join("")));
  fs.writeFileSync(`geo-${name}-${tag}.json`, JSON.stringify(geo));
}
