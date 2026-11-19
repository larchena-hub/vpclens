/* Drafting Line layout + "chip trace" routing for VPC Lens.
   Placement is structural (account > VPC > gateway row / bus / AZ x tier grid > subnet > resources), snapped to an
   8px grid, with routing gutters sized from the traces that need them. Routing is hierarchical: every edge is split at
   the borders it must cross, and each container is routed on its own with its direct children as obstacles, so traces
   only ever run in gutters and cross a boundary once, at a "door", at right angles. The per-container router is an
   orthogonal obstacle-avoiding router with nudging (libavoid). Plain ES5 so it can be inlined into the viewer. */
(function (root) {
  "use strict";
  var G = 8;
  function ext(t) { for (var i = 1; i < arguments.length; i++) for (var k in arguments[i]) t[k] = arguments[i][k]; return t; }
  function snap(v) { return Math.round(v / G) * G; }
  function defaults(o) {
    o = o || {};
    var d = { icon: 38, cellW: 184, cellH: 72, labelGap: 8, subHead: 44, subPad: 16, subBottom: 12, vpcHead: 56, vpcPad: 24, gwRowH: 88,
      busMin: 24, gutterMin: 40, gapVpc: 160, pitch: 10, buffer: 12, labelH: 16, labelChar: 6.6, labelMax: 128, chamfer: 6, routeIters: 2 };
    for (var k in o) d[k] = o[k];
    return d;
  }
  var GW_ORDER = { igw: 0, eigw: 1, vgw: 2, nat: 3, vpce: 4, tgw: 5, pcx: 6 };
  var TYPE_ORDER = { instance: 0, ecs: 0, lambda: 1, rds: 2, eni: 3, vpce: 7, lb: 8, nat: 9 };

  function tierOf(n) {
    if (n.public) return 0;
    var s = (n.label + " " + JSON.stringify(n.tags || {})).toLowerCase();
    if (/\b(data|db|database|rds|storage|persist|cache|isolated)\b|-data|-db\b/.test(s)) return 2;
    return 1;
  }
  function gridCols(n) { return n <= 3 ? Math.max(1, n) : n <= 8 ? 4 : n <= 15 ? 5 : Math.ceil(Math.sqrt(n * 1.8)); }

  /* ------------------------------------------------------------------ model helpers */
  function index(model, vis) {
    var by = {}, kids = {};
    var inV = function (n) { return !vis || vis[n.id]; };
    model.nodes.forEach(function (n) { if (inV(n)) by[n.id] = n; });
    model.nodes.forEach(function (n) { if (by[n.id] && n.parent && by[n.parent]) (kids[n.parent] = kids[n.parent] || []).push(n); });
    var isBox = function (id) { var n = by[id]; return !!n && (n.type === "vpc" || n.type === "subnet") ; };
    var parentOf = function (id) { var n = by[id]; return n && n.parent && by[n.parent] ? n.parent : null; };
    var chain = function (id) { var o = []; var p = parentOf(id); while (p) { o.push(p); p = parentOf(p); } return o; };
    return { by: by, kids: function (id) { return kids[id] || []; }, isBox: isBox, parentOf: parentOf, chain: chain };
  }

  /* ------------------------------------------------------------------ placement */
  function place(model, opt, I, gut) {
    var o = opt, pos = {}, rect = {}, labelW = {};
    var lw = function (n) { var t = String(n.label || "").split("\n")[0]; return Math.min(o.labelMax, Math.max(o.icon, t.length * o.labelChar)); };
    model.nodes.forEach(function (n) { if (I.by[n.id]) labelW[n.id] = lw(n); });
    var edgesBy = {}; model.edges.forEach(function (e) { if (I.by[e.source] && I.by[e.target]) { (edgesBy[e.source] = edgesBy[e.source] || []).push(e); (edgesBy[e.target] = edgesBy[e.target] || []).push(e); } });
    var leafKids = function (id) { return I.kids(id).filter(function (k) { return !I.isBox(k.id) || !I.kids(k.id).length && k.type !== "subnet" && k.type !== "vpc"; }); };

    function subnetBox(sn) {
      var kids = I.kids(sn.id).filter(function (k) { return !I.kids(k.id).length; }).sort(function (a, b) { return ((TYPE_ORDER[a.type] != null ? TYPE_ORDER[a.type] : 9) - (TYPE_ORDER[b.type] != null ? TYPE_ORDER[b.type] : 9)) || String(a.label).localeCompare(String(b.label)); });
      var cols = gridCols(kids.length), rows = Math.ceil(kids.length / cols);
      // wide enough for the title plus a clear doorway beside it on the top edge
      var head = Math.max(140, (sn.titleW || (String(sn.label).length + (sn.cidr ? String(sn.cidr).length + 2 : 0)) * 7.8) + 12 + o.buffer + 64);
      var w = snap(Math.max(kids.length ? cols * o.cellW + 2 * o.subPad : 184, head));
      var h = snap(kids.length ? o.subHead + rows * o.cellH + o.subBottom : 64);
      var box = { node: sn, w: w, h: h, place: function (x, y) {
        var w = box.w, h = box.h;
        rect[sn.id] = { x1: x, y1: y, x2: x + w, y2: y + h };
        var ox = x + (w - cols * o.cellW) / 2;
        kids.forEach(function (k, i) { var c = i % cols, r = Math.floor(i / cols); pos[k.id] = { x: snap(ox + c * o.cellW + 16 + o.icon / 2), y: snap(y + o.subHead + r * o.cellH + o.icon / 2 + 8) }; });
      } };
      return box;
    }
    function vpcBox(v) {
      var kids = I.kids(v.id);
      var subnets = kids.filter(function (k) { return k.type === "subnet" || I.kids(k.id).length; });
      var gws = kids.filter(function (k) { return subnets.indexOf(k) < 0; });
      var azs = []; subnets.forEach(function (s) { var a = s.az || "~"; if (azs.indexOf(a) < 0) azs.push(a); }); azs.sort();
      var tiers = []; subnets.forEach(function (s) { var t = tierOf(s); if (tiers.indexOf(t) < 0) tiers.push(t); }); tiers.sort();
      var cells = {}; subnets.forEach(function (s) { var k = tiers.indexOf(tierOf(s)) + "|" + azs.indexOf(s.az || "~"); (cells[k] = cells[k] || []).push(subnetBox(s)); });
      Object.keys(cells).forEach(function (k) { cells[k].sort(function (a, b) { return String(a.node.cidr || a.node.label).localeCompare(String(b.node.cidr || b.node.label), undefined, { numeric: true }); }); });
      var g = gut[v.id] || {};
      // gutters: columns 0..n (left edge, between, right edge), rows: bus above row 0, then between rows
      var gx = function (i) { return snap(Math.max(o.gutterMin, ((g.col || {})[i] || 0))); };
      var gy = function (i) { return snap(Math.max(i === 0 ? o.busMin : o.gutterMin, ((g.row || {})[i] || 0))); };
      var colW = azs.map(function () { return 0; }), rowH = tiers.map(function () { return 0; });
      Object.keys(cells).forEach(function (k) {
        var p = k.split("|"), r = +p[0], c = +p[1], list = cells[k];
        colW[c] = Math.max(colW[c], Math.max.apply(null, list.map(function (b) { return b.w; })));
        rowH[r] = Math.max(rowH[r], list.reduce(function (a, b) { return a + b.h; }, 0) + (list.length - 1) * o.gutterMin);
      });
      var gridW = colW.reduce(function (a, b) { return a + b; }, 0); for (var i = 0; i <= azs.length; i++) gridW += gx(i);
      var gridH = rowH.reduce(function (a, b) { return a + b; }, 0); for (var j = 0; j < tiers.length; j++) gridH += gy(j);
      gridH += gy(tiers.length); // bottom gutter
      var gwW = gws.length * o.cellW + 2 * o.vpcPad;
      var headW = (String(v.label).length + 22) * 7 + 2 * o.vpcPad;
      var w = snap(Math.max(gridW, gwW, headW, subnets.length ? 0 : 240));
      var h = snap(o.vpcHead + (gws.length ? o.gwRowH : 0) + (subnets.length ? gridH : 24));
      return { node: v, w: w, h: h, gws: gws, place: function (x, y) {
        rect[v.id] = { x1: x, y1: y, x2: x + w, y2: y + h };
        var gx0 = x + (w - gridW) / 2, top = y + o.vpcHead + (gws.length ? o.gwRowH : 0);
        var colX = [], acc = gx0 + gx(0); colW.forEach(function (cw, i) { colX[i] = acc; acc += cw + gx(i + 1); });
        var rowY = [], accy = top + gy(0); rowH.forEach(function (rh, i) { rowY[i] = accy; accy += rh + gy(i + 1); });
        Object.keys(cells).forEach(function (k) {
          var p = k.split("|"), r = +p[0], c = +p[1], yy = rowY[r];
          var list = cells[k];
          if (list.length === 1) { list[0].w = colW[c]; list[0].h = Math.max(list[0].h, rowH[r]); }
          else { list.forEach(function (b) { b.w = colW[c]; }); var extra = rowH[r] - (list.reduce(function (a2, b2) { return a2 + b2.h; }, 0) + (list.length - 1) * o.gutterMin); list[list.length - 1].h += Math.max(0, extra); }
          list.forEach(function (b) { b.place(snap(colX[c]), snap(yy)); yy += b.h + o.gutterMin; });
        });
        // gateways: each above the barycentre of the subnets it serves, overlap removed, order kept
        var gy0 = snap(y + o.vpcHead + o.icon / 2 + 8);
        var want = gws.map(function (gwn) {
          var xs = []; (edgesBy[gwn.id] || []).forEach(function (e) { var other = e.source === gwn.id ? e.target : e.source; var r2 = rect[other]; if (r2 && I.parentOf(other) === v.id) xs.push((r2.x1 + r2.x2) / 2); });
          var mx = xs.length ? xs.reduce(function (a, b) { return a + b; }, 0) / xs.length : x + w / 2;
          var sd = xs.length ? Math.sqrt(xs.reduce(function (a, b) { return a + (b - mx) * (b - mx); }, 0) / xs.length) : w;
          // a gateway that serves one column should sit right above it; one that serves everything can move
          return { n: gwn, x: mx, wt: 1 / (1 + sd / o.cellW), k: (GW_ORDER[gwn.type] != null ? GW_ORDER[gwn.type] : 7) };
        }).sort(function (a, b) { return a.x - b.x || a.k - b.k; });
        var minX = x + o.vpcPad + o.cellW / 2, maxX = x + w - o.vpcPad - o.cellW / 2;
        // least-squares placement with a minimum spacing (blocks merge while they overlap), then shifted into the row
        var blocks = [], gapAfter = function (it) { return Math.max(o.cellW * (o.gwGap || 1), o.icon + o.labelGap + (labelW[it.n.id] || o.icon) + 32); };
        want.forEach(function (it) {
          blocks.push({ items: [it], start: it.x });
          while (blocks.length > 1) {
            var B2 = blocks[blocks.length - 1], A2 = blocks[blocks.length - 2];
            var wA = A2.items.reduce(function (s2, x2) { return s2 + gapAfter(x2); }, 0);
            if (A2.start + wA <= B2.start) break;
            B2.items.forEach(function (x2) { A2.items.push(x2); }); blocks.pop();
            var off = 0, wsum = 0, acc = 0; A2.items.forEach(function (x2) { acc += x2.wt * (x2.x - off); wsum += x2.wt; off += gapAfter(x2); }); A2.start = acc / wsum;
          }
        });
        blocks.forEach(function (bk) { var off = 0; bk.items.forEach(function (it) { it.x = bk.start + off; off += gapAfter(it); }); });
        if (want.length) {
          var lo2 = want[0].x, hi2 = want[want.length - 1].x, shift = 0;
          if (hi2 - lo2 > maxX - minX) shift = minX - lo2; else if (lo2 < minX) shift = minX - lo2; else if (hi2 > maxX) shift = maxX - hi2;
          want.forEach(function (it) { it.x += shift; });
        }
        // if the row is head-label crowded, keep gateways clear of the VPC title
        want.forEach(function (it) { pos[it.n.id] = { x: snap(it.x), y: gy0 + (it.x - o.cellW / 2 < x + headW - o.vpcPad ? 0 : 0) }; });
        if (!subnets.length && !gws.length) pos[v.id] = { x: x + w / 2, y: y + h / 2 };
      } };
    }
    var isExt = function (n) { return !!(n.attrs && (n.attrs.external === true || n.attrs.external === "true")); };
    var vpcs = model.nodes.filter(function (n) { return I.by[n.id] && !I.parentOf(n.id) && n.type === "vpc"; });
    var link = {}; model.edges.forEach(function (e) { if (e.type === "peering" || e.type === "tgw" || e.type === "route") { (link[e.target] = link[e.target] || []).push(e.source); (link[e.source] = link[e.source] || []).push(e.target); } });
    var vpcOfNode = function (id) { var c = I.chain(id); return c.length ? c[c.length - 1] : (I.by[id] && I.by[id].type === "vpc" ? id : null); };
    var connectors = model.nodes.filter(function (n) { return I.by[n.id] && !I.parentOf(n.id) && (n.type === "pcx" || n.type === "tgw"); });
    var connVpcs = function (c) { var s = {}; (link[c.id] || []).forEach(function (id) { var v = vpcOfNode(id); if (v) s[v] = 1; }); return Object.keys(s); };
    var neighbors = {}; connectors.forEach(function (c) { var vs = connVpcs(c); vs.forEach(function (a) { vs.forEach(function (b) { if (a !== b && (neighbors[a] = neighbors[a] || []).indexOf(b) < 0) neighbors[a].push(b); }); }); });
    var weight = function (b) { return b.w * b.h; };
    var mainB = vpcs.filter(function (v) { return !isExt(v); }).map(vpcBox).sort(function (a, b) { return weight(b) - weight(a); });
    var extB = vpcs.filter(isExt).map(vpcBox);
    var hasIgw = function (b) { return I.kids(b.node.id).some(function (k) { return k.type === "igw" || k.type === "eigw"; }); };
    // order: internet-facing VPCs first (top row), then a chain through peering/TGW neighbours
    var ordered = [], used = {}, byIdB = {}; mainB.forEach(function (b) { byIdB[b.node.id] = b; });
    mainB.slice().sort(function (a, b) { return (hasIgw(b) ? 1 : 0) - (hasIgw(a) ? 1 : 0) || weight(b) - weight(a); }).forEach(function (b) {
      if (used[b.node.id]) return; var cur = b;
      while (cur) { ordered.push(cur); used[cur.node.id] = 1; cur = (neighbors[cur.node.id] || []).map(function (id) { return byIdB[id]; }).filter(function (x) { return x && !used[x.node.id]; }).sort(function (a, c) { return weight(c) - weight(a); })[0]; }
    });
    // rows: internet-facing VPCs on the top row so internet trunks never cross a VPC; the rest in a second row
    // rows: internet-facing VPCs first, wrapped toward the viewport's aspect ratio
    var GAP = o.gapVpc, rows = [];
    var area = ordered.reduce(function (sum, b) { return sum + (b.w + GAP) * (b.h + GAP); }, 0);
    var maxW = Math.max.apply(null, [Math.sqrt(area * (o.aspect || 1.6))].concat(ordered.map(function (b) { return b.w; })));
    ordered.forEach(function (b) {
      var row = rows[rows.length - 1], rw = row ? row.reduce(function (sum, x) { return sum + x.w + GAP; }, 0) : 0;
      if (!row || rw + b.w > maxW * 1.35 || (row.some(hasIgw) && !hasIgw(b) && ordered.some(hasIgw) && rows.length === 1 && rw > maxW * 0.5)) { rows.push([b]); } else row.push(b);
    });
    var connY = [], placed = {}, y = 0, fullW = 0;
    var rowW = function (r) { return r.reduce(function (s, b) { return s + b.w; }, 0) + (r.length - 1) * GAP; };
    var maxRowW = Math.max.apply(null, rows.map(rowW));
    rows.forEach(function (r, ri) {
      var x = (maxRowW - rowW(r)) / 2, rh = Math.max.apply(null, r.map(function (b) { return b.h; }));
      r.forEach(function (b) { b.place(snap(x), snap(y)); placed[b.node.id] = rect[b.node.id]; x += b.w + GAP; });
      y += rh + GAP; fullW = Math.max(fullW, maxRowW);
    });
    var bottom = y - GAP;
    // external (peer) VPCs: a column on the side of the VPC they connect to
    var extY = { L: 0, R: 0 };
    extB.forEach(function (eb) {
      var peer = (neighbors[eb.node.id] || [])[0], pr = placed[peer];
      var left = !pr || (pr.x1 + pr.x2) / 2 < fullW / 2;
      var px = left ? -GAP - eb.w : fullW + GAP, py = pr ? Math.max(extY[left ? "L" : "R"], (pr.y1 + pr.y2) / 2 - eb.h / 2) : extY.L;
      eb.place(snap(px), snap(py)); placed[eb.node.id] = rect[eb.node.id]; extY[left ? "L" : "R"] = py + eb.h + 40;
    });
    // connectors (peering/TGW): in the gap between the VPCs they join, else in a band below
    var band = [];
    connectors.forEach(function (c) {
      var vs = connVpcs(c).map(function (id) { return placed[id]; }).filter(Boolean), P = null;
      if (vs.length === 2) {
        var A = vs[0], B = vs[1];
        if (A.x2 <= B.x1 || B.x2 <= A.x1) { var L = A.x2 <= B.x1 ? A : B, R = L === A ? B : A; var oy1 = Math.max(L.y1, R.y1), oy2 = Math.min(L.y2, R.y2);
          P = { x: (L.x2 + R.x1) / 2, y: oy2 > oy1 ? (oy1 + oy2) / 2 : (Math.max(L.y1, R.y1) + Math.min(L.y2, R.y2)) / 2 }; }
        else { var T = A.y1 < B.y1 ? A : B, Bo = T === A ? B : A; P = { x: (Math.max(T.x1, Bo.x1) + Math.min(T.x2, Bo.x2)) / 2, y: (T.y2 + Bo.y1) / 2 }; }
      }
      if (P) pos[c.id] = { x: snap(P.x), y: snap(P.y) };
      else band.push({ c: c, x: vs.length ? vs.reduce(function (s, v) { return s + (v.x1 + v.x2) / 2; }, 0) / vs.length : fullW / 2 });
    });
    band.sort(function (a, b) { return a.x - b.x; });
    var lastX = -1e9; band.forEach(function (bd) { var bx = Math.max(bd.x, lastX + o.cellW); pos[bd.c.id] = { x: snap(bx), y: snap(bottom + 96) }; lastX = bx; });
    if (band.length) bottom += 96 + o.cellH;
    // connectors must sit in free space (never on a VPC): nearest free spot on an 16px spiral
    var taken = [];
    var free = function (x, y, lwid) { var m = 40, x1 = x - o.icon / 2, x2 = x + o.icon / 2 + o.labelGap + (lwid || 0), y1 = y - o.icon / 2, y2 = y + o.icon / 2;
      return !Object.keys(placed).some(function (id) { var r = placed[id]; return x2 > r.x1 - m && x1 < r.x2 + m && y2 > r.y1 - m && y1 < r.y2 + m; }) && !taken.some(function (t) { return Math.abs(t.x - x) < o.cellW && Math.abs(t.y - y) < o.cellH; }); };
    connectors.forEach(function (c) {
      var p = pos[c.id]; if (!p) return;
      var lwid = labelW[c.id] || 100;
      if (!free(p.x, p.y, lwid)) {
        var best = null;
        for (var rr = 16; rr < 1600 && !best; rr += 16) for (var a = 0; a < 16 && !best; a++) { var ang = a / 16 * 2 * Math.PI, x = snap(p.x + rr * Math.cos(ang)), y = snap(p.y + rr * Math.sin(ang)); if (free(x, y, lwid)) best = { x: x, y: y }; }
        if (best) pos[c.id] = best;
      }
      taken.push(pos[c.id]);
    });
    // de-duplicate connector spots (two connectors in the same gap)
    var spots = {}; connectors.forEach(function (c) { var p = pos[c.id]; if (!p) return; var k = p.x + ":" + p.y; if (spots[k]) p.y += o.cellH * spots[k]; spots[k] = (spots[k] || 0) + 1; });
    // orphans
    var orphans = model.nodes.filter(function (n) { return I.by[n.id] && !I.parentOf(n.id) && n.type !== "vpc" && n.type !== "internet" && n.type !== "pcx" && n.type !== "tgw" && !I.kids(n.id).length; });
    orphans.forEach(function (n, i) { pos[n.id] = { x: snap(i * o.cellW), y: snap(bottom + 120) }; });
    // internet above the gateways it reaches
    model.nodes.filter(function (n) { return I.by[n.id] && n.type === "internet"; }).forEach(function (n, i) {
      var tx = []; model.edges.forEach(function (e) { if (e.source === n.id && pos[e.target]) tx.push(pos[e.target].x); });
      var mx = tx.length ? (Math.min.apply(null, tx) + Math.max.apply(null, tx)) / 2 : fullW / 2;
      pos[n.id] = { x: snap(mx + i * 160), y: -160 };
    });
    return { pos: pos, rect: rect, labelW: labelW };
  }

  /* ------------------------------------------------------------------ hierarchical routing */
  function sideToward(r, p) {
    var cx = (r.x1 + r.x2) / 2, cy = (r.y1 + r.y2) / 2;
    if (p.x >= r.x1 && p.x <= r.x2) return p.y <= cy ? "top" : "bottom";
    if (p.y >= r.y1 + 8 && p.y <= r.y2 - 8) return p.x <= cx ? "left" : "right";
    if (p.y < r.y1) return "top"; if (p.y > r.y2) return "bottom";
    var dx = p.x < r.x1 ? r.x1 - p.x : p.x - r.x2, dy = p.y < r.y1 ? r.y1 - p.y : p.y - r.y2;
    return dy >= dx ? (p.y < r.y1 ? "top" : "bottom") : (p.x < r.x1 ? "left" : "right");
  }
  // planned title extent: the viewer draws VPC titles at 16px and subnet titles at 13px (bold), "VPC  name  cidr"
  function titleW(n) { if (n.titleW) return n.titleW; var big = n.type === "vpc", cw = big ? 9.6 : 7.8; return Math.min(640, (big ? 72 : 32) + (String(n.label || "").length + (big ? 5 : 0)) * cw + (n.cidr ? 16 + String(n.cidr).length * cw : 0)); }
  function route(model, opt, I, L, router, only, prefs) {
    prefs = prefs || {};
    var o = opt, pos = L.pos, rect = L.rect;
    var center = function (id) { return pos[id] ? pos[id] : rect[id] ? { x: (rect[id].x1 + rect[id].x2) / 2, y: (rect[id].y1 + rect[id].y2) / 2 } : null; };
    var edges = model.edges.filter(function (e) { return I.by[e.source] && I.by[e.target] && center(e.source) && center(e.target) && (!only || only[e.id]); });
    // 1. split each edge into legs, one per container it is routed in
    var legs = []; // {edge, cont, a: end, b: end}
    var doors = {}; // boxId|side -> [{leg end refs, far point}]
    function doorReq(box, side, far, ref, near, key, group) {
      var k = box + "|" + side, list = (doors[k] = doors[k] || []);
      if (o.bus && group) { var ex = null; list.forEach(function (d) { if (d.group === group) ex = d; }); if (ex) { ref.key = ex.key; ex.refs.push(ref); return; } key = box + "|" + group; }
      ref.key = key; list.push({ far: far, near: near, ref: ref, refs: [ref], box: box, side: side, key: key, group: group });
    }
    edges.forEach(function (e) {
      var s = e.source, t = e.target;
      var cs = I.chain(s), ct = I.chain(t);
      if (I.isBox(s) && rect[s]) cs = [s].concat(cs); // a box endpoint leaves through its own border
      if (I.isBox(t) && rect[t]) ct = [t].concat(ct);
      // lowest common container
      var lca = null; for (var i = 0; i < cs.length; i++) if (ct.indexOf(cs[i]) >= 0) { lca = cs[i]; break; }
      var upS = lca ? cs.slice(0, cs.indexOf(lca)) : cs, upT = lca ? ct.slice(0, ct.indexOf(lca)) : ct;
      var farS = center(t), farT = center(s);
      // path of points: s (leaf) -> door(upS[0]) -> door(upS[1]) ... -> [across lca] ... -> door(upT[0]) -> t
      var seq = [];
      var innerDoor = function (box, far, key) { var ref = {}; doorReq(box, sideToward(rect[box], far), far, ref, null, key, null); return { door: ref, box: box, cont: I.parentOf(box) }; };
      var leafPort = function (id, far, key) {
        var p = pos[id], h = o.icon / 2, r = { x1: p.x - h, y1: p.y - h, x2: p.x + h, y2: p.y + h }; rect["leaf:" + id] = r;
        var side = sideToward(r, far); if (side === "right") side = far.y < p.y - h ? "top" : far.y > p.y + h ? "bottom" : (far.x > p.x ? "top" : "left");
        var ref = {}; doorReq("leaf:" + id, side, far, ref, null, key, "port"); return { door: ref, box: "leaf:" + id, cont: I.parentOf(id), leaf: id };
      };
      if (!I.isBox(s)) seq.push(leafPort(s, farS, e.id + "|s"));
      else if (lca === s) seq.push(innerDoor(s, farS, e.id + "|in"));
      var prevS = !I.isBox(s) ? pos[s] : null;
      upS.forEach(function (b) { var ref = {}; doorReq(b, sideToward(rect[b], farS), farS, ref, prevS, e.id + "|" + b, "to:" + t + "|" + e.type); prevS = null; seq.push({ door: ref, box: b, cont: I.parentOf(b) }); });
      var downT = [];
      var prevT = !I.isBox(t) ? pos[t] : null;
      upT.forEach(function (b) { var ref = {}; doorReq(b, sideToward(rect[b], farT), farT, ref, prevT, e.id + "|" + b, "from:" + s + "|" + e.type); prevT = null; downT.push({ door: ref, box: b, cont: I.parentOf(b) }); });
      seq = seq.concat(downT.reverse());
      if (lca === t && I.isBox(t)) seq.push(innerDoor(t, farT, e.id + "|in"));
      if (!I.isBox(t)) seq.push(leafPort(t, farT, e.id + "|t"));
      for (var k = 0; k < seq.length - 1; k++) {
        var a = seq[k], b = seq[k + 1];
        // the container this leg runs in: up into a box, across the common container, or down into a box
        var cont = (b.door && !b.leaf && a.cont === b.box) ? b.box : (a.door && !a.leaf && b.cont === a.box) ? a.box : a.cont;
        legs.push({ edge: e, idx: k, cont: cont || null, a: a, b: b });
      }
    });
    // 2. place doors: each wants to sit where its trace runs (a previous pass's preference, else in line with the
    //    resource inside, else facing the far end); order kept, spaced at least two grid steps apart
    // a resource icon takes at most 4 traces per side, at least 7px apart; overflow moves to the left side (labels are on the right)
    if (!o.bus) Object.keys(doors).forEach(function (k) {
      var cap = Math.max(2, Math.floor((o.icon - 6) / Math.max(6, o.pitch)) + 1);
      var list = doors[k], b = list[0].box, side = list[0].side; if (b.indexOf("leaf:") !== 0 || side === "left" || list.length <= cap) return;
      var r = rect[b]; list.sort(function (p, q) { return p.far.x - q.far.x; });
      var extra = list.splice(0, list.length - cap), lk = b + "|left";
      extra.forEach(function (d) { d.side = "left"; d.refs.forEach(function (ref) { ref.side = "left"; }); });
      doors[lk] = (doors[lk] || []).concat(extra);
    });
    Object.keys(doors).forEach(function (k) {
      var list = doors[k]; if (!list.length) return;
      var r = rect[list[0].box], side = list[0].side, horiz = side === "top" || side === "bottom";
      var isLeaf = list[0].box.indexOf("leaf:") === 0;
      var lo = isLeaf ? (horiz ? r.x1 + 3 : r.y1 + 3) : horiz ? r.x1 + 24 : r.y1 + 32, hi = isLeaf ? (horiz ? r.x2 - 3 : r.y2 - 3) : horiz ? r.x2 - 24 : r.y2 - 24;
      if (!isLeaf && side === "top" && I.by[list[0].box]) { var tl = r.x1 + 12 + titleW(I.by[list[0].box]) + o.buffer + 8; if (hi - tl >= (list.length - 1) * 2 * G) lo = Math.max(lo, tl); }
      if (!isLeaf && (side === "left" || side === "right")) lo = Math.max(lo, r.y1 + 32);
      var pitch = isLeaf ? o.pitch : Math.max(o.pitch, 2 * G);
      if (isLeaf && list.length === 1) { list[0].want = horiz ? (r.x1 + r.x2) / 2 : (r.y1 + r.y2) / 2; }
      list.forEach(function (d) { if (isLeaf && list.length === 1) return; var w = prefs[d.key] != null ? prefs[d.key] : d.near ? (horiz ? d.near.x : d.near.y) : (horiz ? d.far.x : d.far.y); d.want = Math.max(lo, Math.min(hi, w)); });
      list.sort(function (p, q) { return p.want - q.want || (horiz ? p.far.x - q.far.x : p.far.y - q.far.y); });
      if (hi - lo < (list.length - 1) * pitch) pitch = (hi - lo) / Math.max(1, list.length - 1);
      var v = list.map(function (d) { return d.want; });
      for (var i = 1; i < v.length; i++) v[i] = Math.max(v[i], v[i - 1] + pitch);
      if (v.length && v[v.length - 1] > hi) { v[v.length - 1] = hi; for (var j = v.length - 2; j >= 0; j--) v[j] = Math.min(v[j], v[j + 1] - pitch); }
      list.forEach(function (d, i) {
        var c = isLeaf ? v[i] : pitch >= 2 * G ? snap(v[i]) : v[i];
        var p = side === "top" ? { x: c, y: r.y1 } : side === "bottom" ? { x: c, y: r.y2 } : side === "left" ? { x: r.x1, y: c } : { x: r.x2, y: c };
        d.refs.forEach(function (ref) { ref.x = p.x; ref.y = p.y; ref.side = side; ref.box = d.box; });
      });
    });
    // 3. route each container independently; obstacles = its direct children (+ labels, + its own title)
    var byCont = {}; legs.forEach(function (lg) { var c = lg.cont || "__root"; (byCont[c] = byCont[c] || []).push(lg); });
    var legRoute = {};
    Object.keys(byCont).forEach(function (c) {
      var cid = c === "__root" ? null : c;
      var kids = cid ? I.kids(cid) : model.nodes.filter(function (n) { return I.by[n.id] && !I.parentOf(n.id); });
      var obstacles = [];
      kids.forEach(function (k) {
        if (rect[k.id]) obstacles.push({ id: k.id, x1: rect[k.id].x1, y1: rect[k.id].y1, x2: rect[k.id].x2, y2: rect[k.id].y2, box: true });
        else if (pos[k.id]) {
          var p = pos[k.id], h = o.icon / 2, w2 = (L.labelW[k.id] || o.icon) / 2;
          obstacles.push({ id: k.id, x1: p.x - h, y1: p.y - h, x2: p.x + h, y2: p.y + h, leaf: true });
          obstacles.push({ id: k.id + "#label", x1: p.x + h, y1: p.y - 12, x2: p.x + h + o.labelGap + 2 * w2, y2: p.y + 12, label: true });
        }
      });
      var bounds = cid ? rect[cid] : null;
      if (bounds) obstacles.push({ id: cid + "#title", x1: bounds.x1 + 4, y1: bounds.y1 + 4, x2: Math.min(bounds.x2 - 16, bounds.x1 + 12 + titleW(I.by[cid])), y2: bounds.y1 + (I.by[cid].type === "vpc" ? 30 : 24), label: true });
      var conns = byCont[c].map(function (lg) {
        var end = function (x) {
          var d = x.door; // a port on a child (box or resource) facing out, or on this container's own border facing in
          var inward = x.box === cid;
          var dir = inward ? { top: "bottom", bottom: "top", left: "right", right: "left" }[d.side] : d.side;
          return { x: d.x, y: d.y, dir: dir, shape: inward ? "wall:" + d.side : (x.leaf || x.box), sw: !!x.leaf && !inward };
        };
        return { id: lg.edge.id + "#" + lg.idx, a: end(lg.a), b: end(lg.b), type: lg.edge.type };
      });
      var res = router({ bounds: bounds, obstacles: obstacles, conns: conns, opt: o }), res2 = null, o2 = null;
      // segments that start at a fixed port can't be nudged apart; if two still share a lane, let the router move them
      if (!o.bus && conns.length <= (o.refineMax || 40) && overlaps(res)) { o2 = {}; for (var kk in o) o2[kk] = o[kk]; o2.nudgeShapes = true; res2 = router({ bounds: bounds, obstacles: obstacles, conns: conns, opt: o2 }); if (overlaps(res2) <= overlaps(res)) res = res2; }
      // port swapping: two traces leaving the same side of the same resource that then cross each other are
      // usually in the wrong order on that side. Swap their ports, re-route, keep it if there are fewer crossings.
      if (!o.bus && o.swap !== 0 && conns.length > 1 && conns.length <= (o.swapMax || 30) && (!o.__deadline || Date.now() < o.__deadline)) {
        var cur = crossings(res, conns), ov = overlaps(res), tries = 0, maxTries = o.swapTries || 12;
        for (var it = 0; it < (o.swap || 4) && cur.n && tries < maxTries; it++) {
          var improved = false;
          for (var pi = 0; pi < cur.pairs.length && !improved && tries < maxTries && (!o.__deadline || Date.now() < o.__deadline); pi++) {
            var ci = cur.pairs[pi][0], cj = cur.pairs[pi][1], cand = null;
            ["a", "b"].forEach(function (ea) { ["a", "b"].forEach(function (eb) {
              var A = conns[ci][ea], B = conns[cj][eb];
              if (!cand && A.sw && B.sw && A.shape === B.shape && A.dir === B.dir && (Math.abs(A.x - B.x) > 0.5 || Math.abs(A.y - B.y) > 0.5)) cand = [ea, eb];
            }); });
            if (!cand) continue;
            tries++;
            var c2 = conns.map(function (cn) { return { id: cn.id, a: cn.a, b: cn.b, type: cn.type }; });
            var A0 = conns[ci][cand[0]], B0 = conns[cj][cand[1]];
            c2[ci] = ext({}, c2[ci]); c2[cj] = ext({}, c2[cj]);
            c2[ci][cand[0]] = ext({}, A0, { x: B0.x, y: B0.y }); c2[cj][cand[1]] = ext({}, B0, { x: A0.x, y: A0.y });
            var r2 = router({ bounds: bounds, obstacles: obstacles, conns: c2, opt: res === res2 ? o2 : o });
            if (!o.bus && overlaps(r2)) { var o3 = {}; for (var k3 in o) o3[k3] = o[k3]; o3.nudgeShapes = true; var r3 = router({ bounds: bounds, obstacles: obstacles, conns: c2, opt: o3 }); if (overlaps(r3) <= overlaps(r2)) r2 = r3; }
            var x2 = crossings(r2, c2), ov2 = overlaps(r2);
            if (x2.n < cur.n && ov2 <= ov) { conns = c2; res = r2; cur = x2; ov = ov2; improved = true; }
          }
          if (!improved) break;
        }
      }
      conns.forEach(function (cn) { legRoute[cn.id] = res[cn.id]; });
    });
    // door relaxation: if a trace jogs sideways right after a door, the door should move to where the trace goes
    var sugg = {};
    legs.forEach(function (lg) {
      var r = legRoute[lg.edge.id + "#" + lg.idx]; if (!r || r.length < 2) return;
      [[lg.a, r], [lg.b, r.slice().reverse()]].forEach(function (pair) {
        var x = pair[0], q = pair[1]; if (!x.door) return;
        var d = x.door, horiz = d.side === "top" || d.side === "bottom";
        var qs = simplify(q); if (qs.length < 3) return;
        // qs[0] door, qs[1] end of the stub (perpendicular), qs[2] end of the sideways jog
        var c = horiz ? qs[2].x : qs[2].y;
        (sugg[d.key] = sugg[d.key] || []).push(c);
      });
    });
    Object.keys(sugg).forEach(function (k) { var a2 = sugg[k]; prefs[k] = a2.reduce(function (s2, v2) { return s2 + v2; }, 0) / a2.length; });
    // 4. stitch legs back into one polyline per edge
    var routes = {};
    edges.forEach(function (e) {
      var pts = [];
      legs.filter(function (lg) { return lg.edge === e; }).sort(function (p, q) { return p.idx - q.idx; }).forEach(function (lg) {
        var r = legRoute[e.id + "#" + lg.idx] || [];
        r.forEach(function (p, i) { var last = pts[pts.length - 1]; if (last && Math.abs(last.x - p.x) < 0.5 && Math.abs(last.y - p.y) < 0.5) return; pts.push({ x: p.x, y: p.y }); });
      });
      routes[e.id] = simplify(orthogonal(pts));
    });
    routes.__prefs = prefs;
    return routes;
  }
  /* proper crossings between different routes (axis-aligned segments) -> {n, pairs: [[i, j]]} by conn index */
  function crossings(routes, conns) {
    var S = conns.map(function (cn) { var p = routes[cn.id] || [], o = []; for (var i = 0; i < p.length - 1; i++) o.push([p[i], p[i + 1]]); return o; });
    var n = 0, pairs = [];
    for (var i = 0; i < S.length; i++) for (var j = i + 1; j < S.length; j++) {
      var k = 0;
      S[i].forEach(function (A) { S[j].forEach(function (B) {
        var h = Math.abs(A[0].y - A[1].y) < 0.5, v2 = Math.abs(B[0].x - B[1].x) < 0.5, H, V;
        if (h && v2) { H = A; V = B; } else if (Math.abs(A[0].x - A[1].x) < 0.5 && Math.abs(B[0].y - B[1].y) < 0.5) { H = B; V = A; } else return;
        var x = V[0].x, y = H[0].y;
        if (x > Math.min(H[0].x, H[1].x) + 0.5 && x < Math.max(H[0].x, H[1].x) - 0.5 && y > Math.min(V[0].y, V[1].y) + 0.5 && y < Math.max(V[0].y, V[1].y) - 0.5) k++;
      }); });
      if (k) { n += k; pairs.push([i, j]); }
    }
    return { n: n, pairs: pairs };
  }
  /* Straightening. A short sideways step between two parallel runs (a "Z-jog") is removed by moving one of the
     runs onto the other's line, if the moved run stays clear of icons, labels, titles and other traces' lanes,
     still crosses the same box borders, and does not add crossings. A run that ends on a port slides the port
     along its side of the icon. */
  function straighten(routes, model, I, L, o, others) {
    others = others || {};
    var h = o.icon / 2, pitch = o.pitch, obs = [], ends = {}, rectOf = {};
    Object.keys(L.pos).forEach(function (id) {
      if (!I.by[id] || L.rect[id]) return; var p = L.pos[id], w = L.labelW[id] || o.icon;
      rectOf[id] = { x1: p.x - h, y1: p.y - h, x2: p.x + h, y2: p.y + h };
      obs.push({ id: id, r: rectOf[id] });
      obs.push({ id: id + "#label", r: { x1: p.x + h, y1: p.y - 12, x2: p.x + h + o.labelGap + w, y2: p.y + 12 } });
    });
    var borders = [];
    Object.keys(L.rect).forEach(function (id) {
      if (!I.by[id]) return; var r = L.rect[id]; rectOf[id] = r;
      obs.push({ id: id + "#title", r: { x1: r.x1 + 4, y1: r.y1 + 4, x2: Math.min(r.x2 - 16, r.x1 + 12 + titleW(I.by[id])), y2: r.y1 + (I.by[id].type === "vpc" ? 30 : 24) } });
      borders.push([{ x: r.x1, y: r.y1 }, { x: r.x2, y: r.y1 }], [{ x: r.x1, y: r.y2 }, { x: r.x2, y: r.y2 }], [{ x: r.x1, y: r.y1 }, { x: r.x1, y: r.y2 }], [{ x: r.x2, y: r.y1 }, { x: r.x2, y: r.y2 }]);
    });
    var edgeOf = {}; model.edges.forEach(function (e) { edgeOf[e.id] = e; });
    var H = function (a, b) { return Math.abs(a.y - b.y) < 0.5; };
    var segHits = function (a, b, r) { // passes through the interior of r
      var x1 = Math.min(a.x, b.x), x2 = Math.max(a.x, b.x), y1 = Math.min(a.y, b.y), y2 = Math.max(a.y, b.y);
      return x1 < r.x2 - 1 && x2 > r.x1 + 1 && y1 < r.y2 - 1 && y2 > r.y1 + 1;
    };
    var proper = function (a, b, c, d) { // axis-aligned proper crossing
      var hv = H(a, b) && !H(c, d), vh = !H(a, b) && H(c, d); if (!hv && !vh) return false;
      var P = hv ? [a, b] : [c, d], Q = hv ? [c, d] : [a, b], x = Q[0].x, y = P[0].y;
      return x > Math.min(P[0].x, P[1].x) + 0.5 && x < Math.max(P[0].x, P[1].x) - 0.5 && y > Math.min(Q[0].y, Q[1].y) + 0.5 && y < Math.max(Q[0].y, Q[1].y) - 0.5;
    };
    var count = function (pts, list) { var n = 0; for (var i = 0; i < pts.length - 1; i++) list.forEach(function (sg) { if (proper(pts[i], pts[i + 1], sg[0], sg[1])) n++; }); return n; };
    var segsOf = function (skip) { var out = []; [routes, others].forEach(function (R) { Object.keys(R).forEach(function (id) { if (id === skip || id.indexOf("__") === 0) return; var p = R[id] || []; for (var i = 0; i < p.length - 1; i++) out.push([p[i], p[i + 1], id]); }); }); return out; };
    var clear = function (a, b, S) { // lane clearance against parallel segments of other traces
      return S.every(function (sg) {
        var c = sg[0], d = sg[1];
        if (H(a, b) && H(c, d)) { var g = Math.abs(a.y - c.y); return g >= pitch - 1 || Math.min(Math.max(a.x, b.x), Math.max(c.x, d.x)) - Math.max(Math.min(a.x, b.x), Math.min(c.x, d.x)) <= 0.5; }
        if (!H(a, b) && !H(c, d)) { var g2 = Math.abs(a.x - c.x); return g2 >= pitch - 1 || Math.min(Math.max(a.y, b.y), Math.max(c.y, d.y)) - Math.max(Math.min(a.y, b.y), Math.min(c.y, d.y)) <= 0.5; }
        return true;
      });
    };
    var portFree = function (id, q, rid) { // endpoint stays on its side, away from corners and other ports
      var r = rectOf[id]; if (!r) return false;
      var onTB = Math.abs(q.y - r.y1) < 0.5 || Math.abs(q.y - r.y2) < 0.5, onLR = Math.abs(q.x - r.x1) < 0.5 || Math.abs(q.x - r.x2) < 0.5;
      var m = I.isBox(id) ? 16 : 4;
      if (onTB && (q.x < r.x1 + m || q.x > r.x2 - m)) return false;
      if (onLR && (q.y < r.y1 + m || q.y > r.y2 - m)) return false;
      return [routes, others].every(function (R) { return Object.keys(R).every(function (k) { if (k === rid || k.indexOf("__") === 0) return true; var p = R[k]; if (!p || !p.length) return true;
        return [p[0], p[p.length - 1]].every(function (z) { return Math.abs(z.x - q.x) + Math.abs(z.y - q.y) >= Math.min(pitch, 7); }); }); });
    };
    // move the run pts[j]..pts[j+1] sideways to coordinate t; its neighbouring runs stretch or shrink. A neighbour
    // may shrink to nothing only on the `collapse` side (that is how a jog disappears). Returns the new polyline or null.
    var moveSeg = function (rid, pts, j, t, collapse, maxExtra) {
      var e = edgeOf[rid], horiz = H(pts[j], pts[j + 1]), q = pts.map(function (z) { return { x: z.x, y: z.y }; });
      var why = function (w) { if (o.debugStraighten) console.log("move", rid, j, t, w); return null; };
      [j, j + 1].forEach(function (k) { if (horiz) q[k].y = t; else q[k].x = t; });
      var ends = [[j, j - 1, e.source, 0], [j + 1, j + 2, e.target, q.length - 1]];
      for (var m = 0; m < 2; m++) {
        var k = ends[m][0], nbI = ends[m][1];
        if (k === ends[m][3]) { if (!portFree(ends[m][2], q[k], rid)) return why("port"); continue; }
        var nb = q[nbI], oldL = horiz ? nb.y - pts[k].y : nb.x - pts[k].x, newL = horiz ? nb.y - q[k].y : nb.x - q[k].x;
        if (collapse === k && Math.abs(newL) < 0.5) continue;
        if (Math.abs(newL) < 8 || oldL * newL <= 0) return why("neighbour");
      }
      var S = segsOf(rid), lo = Math.max(0, j - 1), hi = Math.min(q.length - 1, j + 2);
      for (var k2 = lo; k2 < hi; k2++) {
        var u = q[k2], v = q[k2 + 1]; if (Math.abs(u.x - v.x) + Math.abs(u.y - v.y) < 0.5) continue;
        if (obs.some(function (ob) { var oid = ob.id.split("#")[0]; return !(oid === e.source || oid === e.target) || ob.id.indexOf("#") > 0 ? segHits(u, v, ob.r) : false; })) return why("obstacle");
        if (!clear(u, v, S)) return why("lane");
        if (borders.some(function (bd) { // never run along a box border
          if (H(u, v) !== H(bd[0], bd[1])) return false;
          if (H(u, v)) return Math.abs(u.y - bd[0].y) < 4 && Math.min(Math.max(u.x, v.x), Math.max(bd[0].x, bd[1].x)) - Math.max(Math.min(u.x, v.x), Math.min(bd[0].x, bd[1].x)) > 0.5;
          return Math.abs(u.x - bd[0].x) < 4 && Math.min(Math.max(u.y, v.y), Math.max(bd[0].y, bd[1].y)) - Math.max(Math.min(u.y, v.y), Math.min(bd[0].y, bd[1].y)) > 0.5;
        })) return why("border");
      }
      q = simplify(q);
      if (count(q, borders) !== count(pts, borders)) return why("borders crossed");
      if (count(q, S) > count(pts, S) + (maxExtra || 0)) return why("crossings");
      return q;
    };
    var fixed = 0;
    // 1. lanes: a run lying on top of another trace's run is moved over by one, two or three lane widths
    for (var pass0 = 0; pass0 < 3; pass0++) {
      var moved = false;
      Object.keys(routes).forEach(function (rid) {
        if (rid.indexOf("__") === 0 || !edgeOf[rid]) return;
        var pts = routes[rid]; if (!pts) return;
        for (var i = 0; i < pts.length - 1; i++) {
          var a = pts[i], b = pts[i + 1], horiz = H(a, b), S = segsOf(rid);
          var base = horiz ? a.y : a.x, mn = base, mx = base, hit = false;
          S.forEach(function (sg) {
            var c = sg[0], d = sg[1]; if (H(c, d) !== horiz) return;
            var g = horiz ? c.y : c.x;
            var ov = horiz ? Math.min(Math.max(a.x, b.x), Math.max(c.x, d.x)) - Math.max(Math.min(a.x, b.x), Math.min(c.x, d.x)) : Math.min(Math.max(a.y, b.y), Math.max(c.y, d.y)) - Math.max(Math.min(a.y, b.y), Math.min(c.y, d.y));
            if (ov > 1 && Math.abs(g - base) < (o.laneFix === 0 ? 2.01 : pitch - 1)) hit = true;
            if (ov > 1 && Math.abs(g - base) < pitch - 1) { mn = Math.min(mn, g); mx = Math.max(mx, g); }
          });
          if (!hit) continue;
          var q = null;
          [mx + pitch, mn - pitch, mx + 2 * pitch, mn - 2 * pitch, mx + 3 * pitch, mn - 3 * pitch].some(function (t) { q = moveSeg(rid, pts, i, t, -1, 4); return !!q; });
          if (q) { routes[rid] = pts = q; fixed++; moved = true; }
        }
      });
      if (!moved) break;
    }
    // 2. jogs: a short sideways step between two parallel runs; move one run onto the other's line
    for (var pass = 0; pass < 3; pass++) {
      var changed = false;
      Object.keys(routes).forEach(function (rid) {
        if (rid.indexOf("__") === 0 || !edgeOf[rid]) return;
        var pts = routes[rid]; if (!pts || pts.length < 4) return;
        for (var i = 0; i + 3 < pts.length; i++) {
          var a = pts[i], b = pts[i + 1], c = pts[i + 2], d = pts[i + 3];
          var horiz = H(a, b); if (horiz !== H(c, d) || horiz === H(b, c)) continue;
          var step = horiz ? Math.abs(b.y - c.y) : Math.abs(b.x - c.x); if (step > 3 * pitch || step < 0.5) continue;
          var q = moveSeg(rid, pts, i + 2, horiz ? a.y : a.x, i + 2, 0) || moveSeg(rid, pts, i, horiz ? d.y : d.x, i + 1, 0);
          if (q) { routes[rid] = pts = q; fixed++; changed = true; i = -1; }
        }
      });
      if (!changed) break;
    }
    return fixed;
  }
  /* total length (px) where two different routes run in the same lane (collinear within 2px) */
  function overlaps(routes) {
    var ids = Object.keys(routes), tot = 0;
    var segs = function (p) { var o = []; for (var i = 0; i < p.length - 1; i++) o.push([p[i], p[i + 1]]); return o; };
    var S = ids.map(function (id) { return segs(routes[id] || []); });
    for (var i = 0; i < S.length; i++) for (var j = i + 1; j < S.length; j++) S[i].forEach(function (A) { S[j].forEach(function (B) {
      var a = A[0], b = A[1], c = B[0], d = B[1];
      if (Math.abs(a.y - b.y) < 0.5 && Math.abs(c.y - d.y) < 0.5 && Math.abs(a.y - c.y) <= 2) tot += Math.max(0, Math.min(Math.max(a.x, b.x), Math.max(c.x, d.x)) - Math.max(Math.min(a.x, b.x), Math.min(c.x, d.x)) - 0.5);
      else if (Math.abs(a.x - b.x) < 0.5 && Math.abs(c.x - d.x) < 0.5 && Math.abs(a.x - c.x) <= 2) tot += Math.max(0, Math.min(Math.max(a.y, b.y), Math.max(c.y, d.y)) - Math.max(Math.min(a.y, b.y), Math.min(c.y, d.y)) - 0.5);
    }); });
    return tot;
  }
  function orthogonal(pts) {
    var out = [];
    pts.forEach(function (p, i) {
      var a = out[out.length - 1];
      if (a && Math.abs(a.x - p.x) > 0.5 && Math.abs(a.y - p.y) > 0.5) {
        var prev = out[out.length - 2], horizPrev = prev && Math.abs(prev.y - a.y) < 0.5;
        out.push(horizPrev ? { x: a.x, y: p.y } : { x: p.x, y: a.y });
      }
      out.push(p);
    });
    return out;
  }
  /* junction dots where traces that share an end split apart (computed on the unchamfered routes) */
  function junctions(routes) {
    var key = function (p) { return Math.round(p.x) + "," + Math.round(p.y); };
    var groups = {};
    Object.keys(routes).forEach(function (id) { var r = routes[id]; if (!r || r.length < 2) return; [key(r[0]), key(r[r.length - 1])].forEach(function (k) { (groups[k] = groups[k] || []).push(id); }); });
    var dots = {}, out = [];
    var sample = function (r) { var pts = []; for (var i = 0; i < r.length - 1; i++) { var a = r[i], b = r[i + 1], n = Math.max(1, Math.round(Math.max(Math.abs(b.x - a.x), Math.abs(b.y - a.y)) / 2)); for (var j = 0; j < n; j++) pts.push({ x: a.x + (b.x - a.x) * j / n, y: a.y + (b.y - a.y) * j / n }); } pts.push(r[r.length - 1]); return pts; };
    Object.keys(groups).forEach(function (gk) {
      var ids = groups[gk]; if (ids.length < 2) return;
      var cover = {}, S = {};
      ids.forEach(function (id) { var r = routes[id]; var pts = sample(key(r[0]) === gk ? r : r.slice().reverse()); S[id] = pts; var seen = {}; pts.forEach(function (p) { var k = key(p); if (!seen[k]) { seen[k] = 1; cover[k] = (cover[k] || 0) + 1; } }); });
      ids.forEach(function (id) {
        var pts = S[id], prev = null;
        for (var i = 0; i < pts.length; i++) { var c = cover[key(pts[i])] || 0; if (prev !== null && c < prev && prev > 1 && i > 1) { var jk = key(pts[i - 1]); if (!dots[jk]) { dots[jk] = 1; out.push({ x: Math.round(pts[i - 1].x), y: Math.round(pts[i - 1].y) }); } } prev = c; }
      });
    });
    // drop dots sitting on a group's shared end (that is the port itself)
    return out.filter(function (d) { return !groups[key(d)] || groups[key(d)].length < 2; });
  }
  function simplify(pts) {
    var out = [];
    pts.forEach(function (p) {
      out.push(p);
      while (out.length >= 3) {
        var a = out[out.length - 3], b = out[out.length - 2], c = out[out.length - 1];
        var col = (Math.abs(a.x - b.x) < 0.5 && Math.abs(b.x - c.x) < 0.5) || (Math.abs(a.y - b.y) < 0.5 && Math.abs(b.y - c.y) < 0.5);
        if (col) out.splice(out.length - 2, 1); else break;
      }
    });
    return out;
  }
  /* 45° chamfers at every bend — the "trace on a board" look */
  function chamfer(pts, c, avoid) {
    if (!c || pts.length < 3) return pts;
    var out = [pts[0]];
    for (var i = 1; i < pts.length - 1; i++) {
      var a = pts[i - 1], b = pts[i], n = pts[i + 1];
      // a crossing right next to this corner: keep the corner square so the crossing stays a clean right angle
      if (avoid && avoid.some(function (x) { return Math.abs(x.x - b.x) + Math.abs(x.y - b.y) < c + 9; })) { out.push(b); continue; }
      var l1 = Math.hypot(b.x - a.x, b.y - a.y), l2 = Math.hypot(n.x - b.x, n.y - b.y), k = Math.min(c, l1 / 2, l2 / 2);
      if (k < 1) { out.push(b); continue; }
      out.push({ x: b.x - (b.x - a.x) / l1 * k, y: b.y - (b.y - a.y) / l1 * k });
      out.push({ x: b.x + (n.x - b.x) / l2 * k, y: b.y + (n.y - b.y) / l2 * k });
    }
    out.push(pts[pts.length - 1]);
    return out;
  }

  /* chamfer every route, except at corners that sit next to a crossing (a bridge needs straight track) */
  function chamferAll(routes, c, under) {
    var segs = [];
    [routes, under || {}].forEach(function (R, w) { Object.keys(R).forEach(function (id) { var p = R[id] || []; for (var i = 0; i < p.length - 1; i++) segs.push([p[i], p[i + 1], (w ? "u:" : "") + id]); }); });
    var near = {};
    for (var i = 0; i < segs.length; i++) for (var j = i + 1; j < segs.length; j++) {
      var A = segs[i], B = segs[j]; if (A[2] === B[2]) continue;
      var ha = Math.abs(A[0].y - A[1].y) < 0.5, hb = Math.abs(B[0].y - B[1].y) < 0.5; if (ha === hb) continue;
      var Hs = ha ? A : B, Vs = ha ? B : A, x = Vs[0].x, y = Hs[0].y;
      if (x > Math.min(Hs[0].x, Hs[1].x) + 0.5 && x < Math.max(Hs[0].x, Hs[1].x) - 0.5 && y > Math.min(Vs[0].y, Vs[1].y) + 0.5 && y < Math.max(Vs[0].y, Vs[1].y) - 0.5) {
        [A[2], B[2]].forEach(function (id) { (near[id] = near[id] || []).push({ x: x, y: y }); });
      }
    }
    var out = {}; Object.keys(routes).forEach(function (id) { if (id.indexOf("__") === 0) return; out[id] = chamfer(routes[id], c, near[id]); });
    return out;
  }
  /* ------------------------------------------------------------------ gutter demand: widen gutters that carry many traces */
  function maxStack(iv) { // most distinct traces covering one point
    var best = 0; iv.forEach(function (p) { [p[0] + 1, p[1] - 1].forEach(function (t) { var ids = {}; iv.forEach(function (q) { if (q[0] <= t && q[1] >= t) ids[q[2]] = 1; }); best = Math.max(best, Object.keys(ids).length); }); });
    return best;
  }
  function demand(model, opt, I, L, routes) {
    var gut = {};
    I && model.nodes.forEach(function (v) {
      if (!I.by[v.id] || v.type !== "vpc" || !L.rect[v.id]) return;
      var subs = I.kids(v.id).filter(function (k) { return L.rect[k.id]; });
      if (!subs.length) return;
      // vertical gutters: x intervals between subnet columns; count distinct traces with a vertical segment inside each
      var xs = []; subs.forEach(function (s) { xs.push([L.rect[s.id].x1, L.rect[s.id].x2]); });
      xs.sort(function (a, b) { return a[0] - b[0]; });
      var cols = []; xs.forEach(function (iv) { var last = cols[cols.length - 1]; if (last && iv[0] <= last[1]) last[1] = Math.max(last[1], iv[1]); else cols.push(iv.slice()); });
      var vr = L.rect[v.id], gaps = [[vr.x1, cols[0][0]]]; for (var i = 0; i < cols.length - 1; i++) gaps.push([cols[i][1], cols[i + 1][0]]); gaps.push([cols[cols.length - 1][1], vr.x2]);
      var colNeed = gaps.map(function (gp) {
        // the most traces side by side at any height (traces the router stacked on one line still each need a lane)
        var iv = []; Object.keys(routes).forEach(function (id) { var r = routes[id]; for (var j = 0; j < r.length - 1; j++) { var a = r[j], b = r[j + 1]; if (Math.abs(a.x - b.x) < 0.5 && a.x > gp[0] && a.x < gp[1] && Math.abs(a.y - b.y) > 4 && Math.min(a.y, b.y) >= vr.y1 && Math.max(a.y, b.y) <= vr.y2) iv.push([Math.min(a.y, b.y), Math.max(a.y, b.y), id]); } });
        return maxStack(iv);
      });
      var ys = []; subs.forEach(function (s) { ys.push([L.rect[s.id].y1, L.rect[s.id].y2]); }); ys.sort(function (a, b) { return a[0] - b[0]; });
      var rws = []; ys.forEach(function (iv) { var last = rws[rws.length - 1]; if (last && iv[0] <= last[1]) last[1] = Math.max(last[1], iv[1]); else rws.push(iv.slice()); });
      var top = vr.y1 + opt.vpcHead + opt.gwRowH * 0.6, rg = [[top, rws[0][0]]]; for (var r2 = 0; r2 < rws.length - 1; r2++) rg.push([rws[r2][1], rws[r2 + 1][0]]); rg.push([rws[rws.length - 1][1], vr.y2]);
      var rowNeed = rg.map(function (gp) {
        var iv = []; Object.keys(routes).forEach(function (id) { var r = routes[id]; for (var j = 0; j < r.length - 1; j++) { var a = r[j], b = r[j + 1]; if (Math.abs(a.y - b.y) < 0.5 && a.y > gp[0] && a.y < gp[1] && Math.abs(a.x - b.x) > 4 && Math.min(a.x, b.x) >= vr.x1 && Math.max(a.x, b.x) <= vr.x2) iv.push([Math.min(a.x, b.x), Math.max(a.x, b.x), id]); } });
        return maxStack(iv);
      });
      gut[v.id] = { col: colNeed.map(function (n) { return n ? (n + 1) * opt.pitch + 2 * opt.buffer : 0; }), row: rowNeed.map(function (n) { return n ? (n + 1) * opt.pitch + 2 * opt.buffer : 0; }) };
    });
    return gut;
  }

  function layout(model, router, options) {
    var o = defaults(options), I = index(model, o.vis), gut = {}, L, routes;
    var prefs = {}, nRelax = o.relax == null ? 2 : o.relax;
    // port swapping only matters on the last pass; it gets a time budget so big maps stay quick
    var oFast = ext({}, o, { swap: 0 });
    var pass = function (last) { return last ? ext({}, o, { __deadline: Date.now() + (o.swapBudget == null ? 400 : o.swapBudget) }) : oFast; };
    for (var it = 0; it < o.routeIters; it++) {
      L = place(model, o, I, gut);
      prefs = {};
      var lastIt = it === o.routeIters - 1;
      routes = route(model, pass(lastIt && nRelax === 0), I, L, router, null, prefs);
      for (var rx = 0; rx < nRelax; rx++) routes = route(model, pass(lastIt && rx === nRelax - 1), I, L, router, null, prefs);
      delete routes.__prefs;
      if (it < o.routeIters - 1) gut = demand(model, o, I, L, routes);
    }
    if (o.straighten !== false) straighten(routes, model, I, L, o);
    var out = chamferAll(routes, o.chamfer);
    return { pos: L.pos, rect: L.rect, routes: out, raw: routes, junctions: o.bus ? junctions(routes) : [], index: I, layout: L, opt: o,
      // route edges that are not part of the drawn graph (attack-path hops, optional SG references) on this layout
      routeExtra: function (extra, over) { var m2 = { nodes: model.nodes, edges: extra }; var o2 = {}; for (var k in o) o2[k] = o[k]; o2.bus = false; for (var k2 in (over || {})) o2[k2] = over[k2];
        o2.__deadline = Date.now() + (o.swapBudget == null ? 400 : o.swapBudget);
        var r = route(m2, o2, I, L, router, null, {}); delete r.__prefs; if (o.straighten !== false) straighten(r, m2, I, L, o2); return chamferAll(r, o.chamfer, routes); } };
  }
  // Line jumps. Every proper crossing between two different traces gets exactly one hop: the more horizontal
  // segment goes over (ties: the later id), unless it has no room, then the other one does. Hops on one segment
  // that are closer than a hop width merge into one flat-topped bridge over the whole bundle. Works on chamfered
  // (45°) segments too. `under` routes are drawn by someone else: they never hop, everything hops over them.
  function bridges(routes, r, under) {
    r = r || 5; under = under || {};
    var segs = [], hops = {};
    var add = function (id, p, own) {
      for (var i = 0; i < (p || []).length - 1; i++) {
        var a = p[i], b = p[i + 1], dx = b.x - a.x, dy = b.y - a.y, L = Math.sqrt(dx * dx + dy * dy);
        if (L < 1) continue;
        segs.push({ id: id, own: own, i: i, a: a, b: b, L: L, ux: dx / L, uy: dy / L, h: Math.abs(dx) / L });
      }
    };
    Object.keys(routes).forEach(function (id) { add(id, routes[id], true); });
    Object.keys(under).forEach(function (id) { if (!routes[id]) add(id, under[id], false); });
    var room = function (s, t) { return Math.min(t, s.L - t); };
    var put = function (s, t, rr) { var k = s.id + "|" + s.i; (hops[k] = hops[k] || { s: s, ts: [] }).ts.push({ t: t, r: rr }); };
    for (var m = 0; m < segs.length; m++) for (var n = m + 1; n < segs.length; n++) {
      var A = segs[m], B = segs[n];
      if (A.id === B.id || (!A.own && !B.own)) continue;
      var den = A.ux * B.uy - A.uy * B.ux; if (Math.abs(den) < 0.2) continue; // parallel / collinear
      var wx = B.a.x - A.a.x, wy = B.a.y - A.a.y;
      var ta = (wx * B.uy - wy * B.ux) / den, tb = (wx * A.uy - wy * A.ux) / den;
      if (ta <= 0.5 || ta >= A.L - 0.5 || tb <= 0.5 || tb >= B.L - 0.5) continue; // touching, not crossing
      var first = A, fa = ta, second = B, fb = tb;
      var aFirst = !B.own || (A.own && (A.h > B.h + 0.1 || (Math.abs(A.h - B.h) <= 0.1 && A.id > B.id)));
      if (!aFirst) { first = B; fa = tb; second = A; fb = ta; }
      if (room(first, fa) < r + 7 && second.own && room(second, fb) > room(first, fa)) { var tmp = first; first = second; second = tmp; tmp = fa; fa = fb; fb = tmp; }
      put(first, fa, Math.max(2, Math.min(r, room(first, fa) - 1)));
    }
    var count = 0, small = 0, out = {};
    Object.keys(routes).forEach(function (id) {
      var p = routes[id]; if (!p || p.length < 2) { out[id] = p; return; }
      var q = [p[0]];
      for (var i = 0; i < p.length - 1; i++) {
        var H = hops[id + "|" + i];
        if (H) {
          var s = H.s, nx = s.uy, ny = -s.ux; if (ny > 0.01 || (Math.abs(ny) <= 0.01 && nx > 0)) { nx = -nx; ny = -ny; }
          var P = function (t, k) { return { x: s.a.x + s.ux * t + nx * k, y: s.a.y + s.uy * t + ny * k }; };
          H.ts.sort(function (u, v) { return u.t - v.t; });
          var groups = [];
          H.ts.forEach(function (h) { var g = groups[groups.length - 1]; if (g && h.t - g.t2 < g.r + h.r + 4) { g.t2 = h.t; g.r = Math.min(g.r, h.r); g.n++; } else groups.push({ t1: h.t, t2: h.t, r: h.r, n: 1 }); });
          groups.forEach(function (g) {
            // keep the merged bridge inside the segment
            var rr = Math.max(2, Math.min(g.r, g.t1 - 1, s.L - g.t2 - 1)); count += g.n; if (rr < r - 0.5 || Math.min(g.t1, s.L - g.t2) < r + 7) small += g.n;
            for (var k = 0; k <= 3; k++) { var th = Math.PI * k / 6; q.push(P(g.t1 - rr * Math.cos(th), rr * Math.sin(th))); }
            for (k = 3; k <= 6; k++) { th = Math.PI * k / 6; q.push(P(g.t2 - rr * Math.cos(th), rr * Math.sin(th))); }
          });
        }
        q.push(p[i + 1]);
      }
      out[id] = q;
    });
    out.__count = count; out.__small = small;
    return out;
  }
  var api = { layout: layout, chamfer: chamfer, chamferAll: chamferAll, simplify: simplify, defaults: defaults, bridges: bridges };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.VPCLensPCB = api;
})(this);
