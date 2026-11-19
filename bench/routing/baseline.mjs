import fs from "fs"; import { measure, svg } from "./metrics.mjs";
for (const name of process.argv.slice(2)) {
  const geo = JSON.parse(fs.readFileSync(name + ".geo.json"));
  const routes = {}; geo.edges.forEach((e) => { if (e.visible && e.type !== "hop") routes[e.id] = e.pts; });
  console.log(name, JSON.stringify(measure(geo, routes)));
  fs.writeFileSync(`out-${name}-baseline.svg`, svg(geo, routes, name + " — baseline (cytoscape taxi)"));
}
