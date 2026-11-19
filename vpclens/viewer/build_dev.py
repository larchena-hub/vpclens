#!/usr/bin/env python3
"""Dev helper: render the viewer template with vendored JS + a report JSON.

Usage: python build_dev.py REPORT.json [OUT.html]
       python build_dev.py --null OUT.html      (render with no report)
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
VENDOR = ["cytoscape.min.js", "libavoid.js"]  # fcose/cose-base/layout-base no longer used by the viewer (v0.2)


def render(report) -> str:
    html = (HERE / "template.html").read_text(encoding="utf-8")
    vendor = "\n".join(
        "<script>\n" + (HERE / "vendor" / f).read_text(encoding="utf-8") + "\n</script>" for f in VENDOR
    )
    data = json.dumps(report, separators=(",", ":"))
    # keep the JSON from closing the <script> element or breaking JS string parsing
    data = data.replace("</", "<\\/").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    html = html.replace("<!--__VPCLENS_VENDOR__-->", vendor, 1)
    sys.path.insert(0, str(HERE.parent.parent))
    from vpclens.render import ASSETS_TOKEN, _assets
    html = html.replace(ASSETS_TOKEN, _assets(), 1)
    return html.replace("/*__VPCLENS_REPORT__*/null", data, 1)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    if sys.argv[1] == "--null":
        report, out = None, Path(sys.argv[2] if len(sys.argv) > 2 else "null.html")
    else:
        src = Path(sys.argv[1])
        report = json.loads(src.read_text(encoding="utf-8"))
        out = Path(sys.argv[2]) if len(sys.argv) > 2 else src.with_suffix(".html")
    out.write_text(render(report), encoding="utf-8")
    print(f"wrote {out}")
