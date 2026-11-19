"""Render a report into the self-contained HTML viewer."""
from __future__ import annotations

import base64
import json
from importlib import resources

VENDOR = ["cytoscape.min.js", "libavoid.js"]
DATA_TOKEN = "/*__VPCLENS_REPORT__*/null"
VENDOR_TOKEN = "<!--__VPCLENS_VENDOR__-->"
ASSETS_TOKEN = "<!--__VPCLENS_ASSETS__-->"

# Drafting Line design system assets, embedded so the report stays one offline file.
FONTS = [("Atkinson Hyperlegible Next", "AtkinsonHyperlegibleNext-Variable.woff2"),
         ("Atkinson Hyperlegible Mono", "AtkinsonHyperlegibleMono-Variable.woff2")]
# Official AWS Architecture Icons (CC BY-ND 2.0), used unmodified. Keyed by viewer node type.
AWS_ICONS = {
    "internet": "Internetalt1.png", "igw": "VPCInternetGateway.png", "nat": "VPCNATGateway.png",
    "lb-application": "ElasticLoadBalancingApplicationLoadBalancer.png",
    "lb-network": "ElasticLoadBalancingNetworkLoadBalancer.png", "instance": "EC2.png", "rds": "RDS.png",
    "lambda": "Lambda.png", "vpce": "VPCEndpoints.png", "tgw": "TransitGateway.png",
    "pcx": "VPCPeeringConnection.png", "ecs": "ElasticContainerService.png", "eni": "VPCElasticNetworkInterface.png",
}


def _read(name: str) -> str:
    return resources.files("vpclens.viewer").joinpath(name).read_text(encoding="utf-8")


def _safe_json(report: dict) -> str:
    # Prevent "</script>" (or "<!--") in any AWS string (tags, descriptions) from breaking out of the
    # script block — tag values are attacker-influenced input in a shared account.
    return (json.dumps(report, separators=(",", ":"))
            .replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def _b64(path: str) -> str:
    data = resources.files("vpclens.viewer").joinpath(path).read_bytes()
    return base64.b64encode(data).decode("ascii")


def _assets() -> str:
    faces = "".join(
        f'@font-face{{font-family:"{fam}";src:url(data:font/woff2;base64,{_b64("assets/fonts/" + f)}) format("woff2");'
        f"font-weight:200 800;font-style:normal;font-display:block}}"
        for fam, f in FONTS)
    icons = json.dumps({k: "data:image/png;base64," + _b64("assets/aws-icons/" + f) for k, f in AWS_ICONS.items()},
                       separators=(",", ":"))
    # orthogonal router (libavoid, LGPL-2.1+) as WebAssembly, plus the Drafting Line layout/routing engine
    wasm = _b64("vendor/libavoid.wasm")
    drafting = _read("drafting.js")
    return (f"<style>{faces}</style>\n<script>window.VPCLENS_ICONS = {icons};\n"
            f"window.VPCLENS_AVOID_WASM = \"{wasm}\";</script>\n<script>/* drafting.js */\n{drafting}\n</script>")


def render_html(report: dict) -> str:
    html = _read("template.html")
    if DATA_TOKEN not in html or VENDOR_TOKEN not in html:
        raise RuntimeError("viewer template is missing injection tokens")
    vendor = "\n".join(f"<script>/* {n} */\n{_read('vendor/' + n)}\n</script>" for n in VENDOR)
    html = html.replace(VENDOR_TOKEN, vendor, 1)
    if ASSETS_TOKEN in html:
        html = html.replace(ASSETS_TOKEN, _assets(), 1)
    return html.replace(DATA_TOKEN, _safe_json(report), 1)

