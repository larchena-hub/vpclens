# Routing bench

This is a dev-only harness, used to choose the map router. The results are in [docs/ROUTING.md](../../docs/ROUTING.md).

```bash
npm i libavoid-js@0.4.5 libavoided-js grid-router          # in this folder
cp ../../vpclens/viewer/drafting.js pcb.js                 # the layout engine under test
python3 dumpm.py demo sample                              # model JSON from built reports demo.html / sample.html
node run2.mjs avoid4 '{"tag":"bus","bus":true,"crossPen":150,"relax":2}' demo sample
python3 png.py out-demo-bus.svg                           # or rsvg-convert
```

- `metrics.mjs` scores the routes on node hits, border runs, extra boundary crossings, crossings, bends and length.
- `ovl.mjs` lists overlapping trace pairs for one model.
- `score.mjs` is the layout scorecard (0–100): `node score.mjs '{}' demo sample big --detail --svg` prints the
  per-criterion points and the worst offenders, and writes `score-<map>.svg` with jogs and cramped crossings circled.
- `dbg_ov.mjs` prints the raw polylines of a few edges, with `"debugStraighten":true` explaining rejected moves.
- `r_*.mjs` are the router adapters: libavoid (flat and hierarchical), libavoided-js and grid-router.
- `node_modules` and the output files (`out-*`, `routes-*`, `geo-*`) are not committed.
