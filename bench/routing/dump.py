import os
_HERE = os.path.dirname(os.path.abspath(__file__))
import json, sys
from playwright.sync_api import sync_playwright
JS = """() => { const cy = window.VPCLENS.cy, M = window.VPCLENS.model;
 const out = {nodes:[], boxes:[], edges:[]};
 cy.nodes().forEach(n => { const bb = n.boundingBox({includeLabels:false, includeOverlays:false, includeUnderlays:false, includeOutlines:false});
   const d = {id:n.id(), type:n.data('type'), parent:n.data('parent')||null, x1:bb.x1, y1:bb.y1, x2:bb.x2, y2:bb.y2, label:n.data('label'), pub: n.hasClass('public'), ext:n.hasClass('external')};
   (n.isParent() || n.hasClass('box') ? out.boxes : out.nodes).push(d); });
 cy.edges().forEach(e => { out.edges.push({id:e.id(), source:e.data('source'), target:e.data('target'), type:e.data('type'), visible:e.visible(),
    pts: (e.visible()? [e.sourceEndpoint()].concat(e.segmentPoints()||[]).concat([e.targetEndpoint()]) : null)}); });
 return out; }"""
with sync_playwright() as p:
    b = p.chromium.launch()
    for name in sys.argv[1:]:
        pg = b.new_page(viewport={'width':1600,'height':1000}); pg.goto('file://'+_HERE+'/'+name+'.html'); pg.wait_for_timeout(1500)
        g = pg.evaluate(JS); json.dump(g, open(name+'.geo.json','w'), indent=0)
        print(name, len(g['nodes']), len(g['boxes']), len(g['edges']), sum(1 for e in g['edges'] if e['visible']))
