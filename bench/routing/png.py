import os
_HERE = os.path.dirname(os.path.abspath(__file__))
import sys
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b=p.chromium.launch(); pg=b.new_page(viewport={'width':1400,'height':900})
    for f in sys.argv[1:]:
        pg.goto('file://'+_HERE+'/'+f); pg.wait_for_timeout(100)
        el=pg.query_selector('svg'); el.screenshot(path=f.replace('.svg','.png'))
