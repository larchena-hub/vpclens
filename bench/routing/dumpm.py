import os
_HERE = os.path.dirname(os.path.abspath(__file__))
import json, sys
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.chromium.launch()
    for name in sys.argv[1:]:
        pg = b.new_page(viewport={'width':1600,'height':1000}); pg.goto('file://'+_HERE+'/'+name+'.html'); pg.wait_for_timeout(1200)
        m = pg.evaluate("() => { const M = window.VPCLENS.model; return {nodes: M.nodes.map(n => ({id:n.id,type:n.type,parent:n.parent||null,label:n.label,az:n.az||null,public:!!n.public,cidr:n.cidr||null,attrs:n.attrs||{},tags:n.tags||{},severity:n.severity||null,exposed:!!n.exposed})), edges: M.edges.map(e => ({id:e.id,source:e.source,target:e.target,type:e.type})), exposures: M.exposures.map(x=>({resource:x.resource,path:x.path})) }; }")
        json.dump(m, open(name+'.model.json','w')); print(name, len(m['nodes']), len(m['edges']))
