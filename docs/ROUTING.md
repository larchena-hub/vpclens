# Map layout and routing ("chip traces")

The map is laid out and wired like a circuit board:

- every box and icon sits on an 8px grid, and the gutters between subnets are sized by the traces that pass through them;
- connections are orthogonal traces that only run in those gutters and never pass through an icon or a label;
- a trace crosses a boundary once, at a door, at a right angle;
- traces that share a route run side by side in their own lanes, 10px apart, and never overlap;
- where two traces cross, one hops over the other with a small bridge, on straight track;
- every bend has a 45° chamfer.

The code is in `vpclens/viewer/drafting.js` (placement and hierarchy, plain ES5). The per-container router is
[libavoid](https://github.com/mjwybrow/adaptagrams) compiled to WebAssembly by
[libavoid-js](https://github.com/Aksem/libavoid-js). Both are embedded in the report, so it stays one offline file.

## How it works

1. **Placement.** The layout follows AWS structure:
   - Each VPC has a gateway row, then a routing channel, then a grid of AZ columns × subnet tiers (public, app, data).
   - All subnets in a column share a width, and all subnets in a row share a height.
   - Each gateway sits above the barycentre of the subnets that route to it, so most traces drop straight down.
     Gateways in one row are placed by weighted least squares with a minimum spacing: one that serves a single AZ
     column (a NAT gateway) weighs more than one that serves every subnet (an S3 endpoint), so it stays above its column.
   - Internet-facing VPCs go on the top row. Rows wrap to the viewport's aspect ratio.
   - Peering and transit-gateway connectors sit in free space between the VPCs they join. A spiral search keeps
     them off boxes and labels.
   - Inside a subnet, resources are laid out in a grid with their labels to the right of the icon, like part
     designators on a schematic. Load balancers and NAT gateways go on the bottom row, nearest the subnets that use them.
2. **Hierarchical routing.**
   - Each edge is split at every boundary it has to cross: resource → subnet door → VPC door → … → target.
   - Each container is then routed on its own, with only its direct children (plus labels and its own title) as
     obstacles, and walls on its own border.
   - So a trace never wanders through an unrelated subnet, and never runs along a border.
3. **Doors and ports.**
   - Each crossing point on a box border gets a "door". Resources get ports on their icon border, never on the
     label side.
   - Doors on one side are ordered by where their far end lies (fewer crossings) and spaced two grid steps apart.
   - A relaxation pass then slides each door to where its trace actually goes, removing the little Z-jogs.
4. **Lanes, not overlaps.**
   - Every trace gets its own door and its own port; libavoid nudges parallel segments apart to the trace pitch
     (10px), including paths that share an endpoint.
   - An icon side holds `floor((38 − 6) / pitch) + 1` ports; extra traces move to the free (left) side instead of
     stacking on one point.
   - After routing a container, collinear overlap is measured. If any remains (usually segments pinned to a port),
     the container is routed again with libavoid's shape-segment nudging on, and the result with less overlap wins.
   - Attack paths: when several are shown, all their hops are routed together with a 14px pitch, so each attack
     gets its own coloured lane through shared gateways.
   - Port swapping: when two traces leave the same side of the same resource and then cross each other, their
     ports are swapped and the container re-routed; the swap is kept if there are fewer crossings. This is what
     untangles several attack lanes arriving at one gateway. It runs on the last pass only, with a time budget.
5. **Clean-up after routing.**
   - Lane repair: a run lying on (or closer than a lane width to) another trace's run is moved over by one to three
     lane widths, if it stays clear of icons, labels, titles and borders, keeps its boundary crossings, and adds at
     most a few crossings. libavoid's nudging solver gives up when a channel is over-full; this guarantees no overlap.
   - Straightening: a short sideways step between two parallel runs (a Z-jog) is removed by moving one run onto the
     other's line, under the same checks; a run that ends on a port slides the port along the icon side.
6. **Bridges.**
   - Every crossing gets exactly one hop (radius 5px, 6px for attack lanes), like a line jump on a wiring diagram.
     The more horizontal trace goes over, unless it has less than about 12px of straight track on either side of the
     crossing and the other trace has more, then the other one goes over. Diagonal (chamfered) runs work too.
   - Hops closer together than a hop width merge into one flat-topped bridge over the whole bundle.
   - A corner next to a crossing is left square instead of chamfered, so the hop sits on straight track.
   - Bridges are recomputed when edge types are toggled, so they only appear over traces that are visible.
7. **Gutter sizing.**
   - After a first routing pass, the most traces side by side at any point of each gutter is counted (traces the
     router stacked on one line still count separately). Gutters are widened to
     `(lanes + 1) × pitch + 2 × buffer`, then everything is placed and routed again.
8. **Rendering.**
   - Each polyline (with chamfers) becomes a Cytoscape `segments` edge: bend points relative to the line between the
     two node centres, with exact endpoints.
   - Attack-path hops follow the same traces: an existing edge's route where one exists, otherwise the hop is
     routed on demand on the current layout.
   - Attack-surface mode re-places and re-routes only the visible part of the graph.
   - If WebAssembly is unavailable, the viewer falls back to the previous layout with simple elbow edges.

## Scorecard

`bench/routing/score.mjs` scores a layout from 0 to 100: 60 points for connections, 40 for placement.

| Criterion | Points | Measured as |
|---|---|---|
| No traces through icons or labels | 10 | segments entering a non-endpoint icon or label |
| No overlapping traces | 10 | px of two traces on one line (within 2px) |
| Lanes keep their spacing | 4 | px of parallel runs closer than the 10px pitch |
| Few crossings | 8 | crossings per connection |
| Crossings have room for a bridge | 4 | crossings with a bend near them on both traces |
| Bridges drawn full size | 4 | hops shrunk, or within 12px of a bend |
| No Z-jogs | 6 | short sideways steps between two parallel runs |
| Few bends | 4 | bends per connection beyond two |
| Short, direct traces | 4 | length over Manhattan distance |
| Traces don't run along borders | 3 | px along a box border |
| One crossing per boundary | 3 | boundary crossings beyond what the nesting needs |
| Boxes don't touch or nest wrongly | 8 | sibling boxes closer than half a gutter; children outside parents |
| Labels clear | 8 | labels overlapping icons, labels or their box edge |
| Gateways above what they serve | 6 | mean distance from a gateway to the subnets it serves |
| Boxes fit their content | 5 | subnet area beyond what its resources need |
| Compact | 5 | box area / drawing area |
| Fits the screen shape | 4 | aspect ratio against the viewport |
| Icons on a grid | 4 | icons sharing a row or column with a neighbour |

| Map | Before (lanes v2) | After (v3) |
|---|---|---|
| demo (34 nodes, 28 connections) | 76.5 | **86.9** |
| sample (23 connections) | 70.7 | **86.4** |
| big (79 nodes, 62 connections) | 64.0 | **64.3** |

On the demo and sample maps all hard criteria are now perfect: no overlaps, no lanes closer than the pitch, no
Z-jogs, no cramped crossings, no hits, no border runs. The big synthetic map stays around 64. Most of the lost points
there come from its wiring rather than the layout: every subnet routes to an IGW, a NAT gateway and an S3 endpoint,
which means about three crossings per connection whatever the order. In the remaining gaps a few lanes are squeezed
to 4–6px.

## Options evaluated

The test bench is in `bench/routing/` (not shipped). It measures, for each candidate:

- **node hits:** traces through an icon that isn't an endpoint
- **border run:** px of a trace running along a box border
- **extra boundary crossings:** crossings beyond what the hierarchy needs
- **crossings, bends and total length**

| Router (demo / sample) | Node hits | Border run (px) | Extra crossings | Crossings | Bends | Time |
|---|---|---|---|---|---|---|
| Before: Cytoscape `taxi` | 12 / 14 | 463 / 0 | 40 / 28 | 16 / 15 | 44 / 42 | — |
| libavoid, flat (all icons as obstacles) | 1 / 0 | 0 / 146 | 36 / 20 | 24 / 29 | 43 / 45 | 50 / 10 ms |
| [libavoided-js](https://www.npmjs.com/package/libavoided-js) (MIT, pure JS) in the hierarchy | 1 / 2 | 3895 / 4613 | 17 / 12 | 6 / 25 | 55 / 47 | 1.5 s / 0.5 s |
| [grid-router](https://www.npmjs.com/package/grid-router) (MIT, A* with buses) in the hierarchy | 0 / 0 | 594 / 300 | 0 / 0 | 25 / 23 | 338 / 296 | 95 / 61 ms |
| libavoid in the hierarchy | 0 / 0 | 0 / 0 | 0 / 0 | 18 / 37 | 105 / 83 | 182 / 122 ms |
| libavoid in the hierarchy, with merged buses (v1) | 0 / 0 | 0 / 0 | 0 / 0 | 17 / 20 | 97 / 75 | 172 / 94 ms |
| libavoid in the hierarchy, separate lanes + bridges (v2) | 0 / 0 | 0 / 0 | 0 / 0 | 18 / 34 | 104 / 81 | 190 / 120 ms |
| **v2 + port swapping, lane repair, straightening (shipped)** | **0 / 0** | **0 / 0** | **0 / 0** | **19 / 20** | **82 / 67** | **270 / 110 ms** |

The bus version merged traces on purpose, which read as overlapping lines where several attacks shared a route.
The shipped version has **zero collinear overlap** on both maps (and on the 79-resource map): shared routes become
parallel lanes, and the extra crossings that lanes create are drawn as bridges.

Bends go up on purpose: traces now follow gutters instead of cutting across boxes. libavoided-js and grid-router
were both rejected:

- **libavoided-js** often failed to route around obstacles and was the slowest.
- **grid-router** produced many small wiggles at the ports and ran traces along borders.

Also considered but not used:

- **ELK.js layered with orthogonal routing** (EPL-2.0) would replace our AWS-structured placement with a generic
  layered one.
- **obstacle-router** is a pure-TypeScript libavoid port under the same LGPL licence; the WebAssembly original is
  the reference implementation.
- **Dagre** does no obstacle-aware orthogonal routing.

Effort scales with graph size, because crossing avoidance and door relaxation are the costly passes. Measured in
headless Chromium:

- the demo: about 200 ms
- a 79-resource, 62-connection, three-VPC synthetic account: about 700 ms (crossing penalty off, one relaxation
  pass and a 250 ms port-swapping budget above 45 connections)

libavoid's nudging solver signals infeasible constraints with C++ exceptions (thousands per large route). They
are cheap normally, but with a debugger attached (DevTools open, or a Playwright/CDP session) each throw is far
slower, and the same large map takes about 5 s. That only affects people profiling the page.

## Licence

libavoid-js is LGPL-2.1-or-later. It is vendored as a separate library, with the WebAssembly binary unmodified: `vendor/libavoid.js` plus
`vendor/libavoid.wasm`, with the licence in `vendor/LICENSE-libavoid.txt`. Two lines of the JavaScript glue are changed:
the ES-module export is replaced by a global so it can be inlined, and the exception helper throws a plain
`WebAssembly.Exception` without building a message and stack trace for each throw (the solver throws often). Anyone can swap in another build and re-render a report.
