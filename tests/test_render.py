import os
import pytest
from vpclens.report import analyze
from vpclens.render import _safe_json

TEMPLATE = os.path.join(os.path.dirname(__file__), "..", "vpclens", "viewer", "template.html")


def test_script_breakout_is_escaped():
    s = _safe_json({"label": "</script><script>alert(1)</script>"})
    assert "</script>" not in s and "<" not in s


@pytest.mark.skipif(not os.path.exists(TEMPLATE), reason="viewer template not built yet")
def test_render_injects_everything(demo):
    from vpclens.render import render_html
    html = render_html(analyze(demo))
    assert "__VPCLENS_REPORT__" not in html and "__VPCLENS_VENDOR__" not in html
    assert "cytoscape" in html and "prod-bastion" in html


@pytest.mark.skipif(not os.path.exists(TEMPLATE), reason="viewer template not built yet")
def test_render_embeds_design_system_assets(demo):
    """Drafting Line: fonts and the official AWS icons are embedded so the report stays one offline file."""
    from vpclens.render import render_html, AWS_ICONS
    html = render_html(analyze(demo))
    assert "__VPCLENS_ASSETS__" not in html
    assert html.count("@font-face") >= 2 and "Atkinson Hyperlegible Next" in html
    assert "window.VPCLENS_ICONS" in html and all('"%s":"data:image/png;base64,' % k in html for k in AWS_ICONS)
    # CC BY-ND attribution must ship with the icons
    assert "AWS Architecture Icons" in html and "CC BY-ND 2.0" in html
    # both themes are defined from tokens; light is the default
    assert '[data-theme="dark"]' in html and '--sev-critical:#8a0029' in html


@pytest.mark.skipif(not os.path.exists(TEMPLATE), reason="viewer template not built yet")
def test_render_embeds_router(demo):
    """Chip-trace routing: libavoid (WebAssembly) and the drafting layout ship inside the single HTML file."""
    from vpclens.render import render_html
    html = render_html(analyze(demo))
    assert "window.VPCLENS_AvoidFactory" in html          # libavoid glue, exposed as a global
    assert 'window.VPCLENS_AVOID_WASM = "AGFzbQ' in html   # base64 of a WebAssembly module ("\0asm")
    assert "VPCLensPCB" in html and "/* drafting.js */" in html
    assert "LGPL" in html                                  # libavoid licence notice travels with it
    # inline scripts must not be terminated early by vendored code
    body = html.split("/* drafting.js */", 1)[1]
    assert body.index("</script>") > body.index("VPCLensPCB")
