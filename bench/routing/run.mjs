import fs from "fs"; import { measure, svg } from "./metrics.mjs"; import { build } from "./problem.mjs";
const [, , routerName, cfgJson, ...names] = process.argv;
const cfg = JSON.parse(cfgJson || "{}");
const mod = await import("./r_" + routerName + ".mjs");
for (const name of names) {
  const geo = JSON.parse(fs.readFileSync(name + ".geo.json"));
  const P = build(geo, cfg);
  const t0 = performance.now(); const routes = await mod.route(P, cfg, geo); const ms = Math.round(performance.now() - t0);
  const m = measure(geo, routes);
  const tag = cfg.tag || routerName;
  console.log(tag.padEnd(16), name.padEnd(7), ms + "ms", JSON.stringify(m));
  fs.writeFileSync(`out-${name}-${tag}.svg`, svg(geo, routes, `${name} — ${tag}`));
  fs.writeFileSync(`routes-${name}-${tag}.json`, JSON.stringify(routes));
}
