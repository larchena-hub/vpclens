"""Attacker-controlled AWS strings (tags, SG/rule descriptions) must never execute in the report.

Anyone who can tag a resource in a scanned account controls text that ends up in the HTML, so this test
plants script payloads, renders the report, clicks through it in headless Chrome, and checks nothing ran.
Skipped when Playwright or Chrome is unavailable.
"""
import shutil

import pytest

from vpclens.render import render_html
from vpclens.report import analyze

pw = pytest.importorskip("playwright.sync_api")
CHROME = shutil.which("google-chrome") or shutil.which("chromium")  # else Playwright's bundled Chromium


def _launch(p):
    try:
        return p.chromium.launch(**({"executable_path": CHROME} if CHROME else {}), args=["--no-sandbox"])
    except Exception as e:  # noqa: BLE001
        pytest.skip(f"no usable Chromium: {e}")

PAYLOADS = ['<img src=x onerror="window.__xss=1">', '</script><script>window.__xss=2</script>',
            '"><svg onload="window.__xss=3">', "'-alert(window.__xss=4)-'"]


def _poison(snap):
    for i in snap["ec2"]["instances"]:
        if i["InstanceId"] == "i-0b4571on1a2b3c4d5":
            i["Tags"] = [{"Key": "Name", "Value": "bastion" + PAYLOADS[0]},
                         {"Key": PAYLOADS[3], "Value": PAYLOADS[1]}]
    for g in snap["ec2"]["security_groups"]:
        if g["GroupId"] == "sg-0bastion000000000":
            g["Description"] = PAYLOADS[1]
            g["IpPermissions"][0]["IpRanges"][0]["Description"] = PAYLOADS[2]
            g["Tags"] = [{"Key": "Name", "Value": PAYLOADS[2]}]
            g["GroupName"] = "sg" + PAYLOADS[0]
    return snap


def test_payloads_do_not_execute(tmp_path, demo):
    html = render_html(analyze(_poison(demo)))
    path = tmp_path / "x.html"
    path.write_text(html, encoding="utf-8")
    with pw.sync_playwright() as p:
        b = _launch(p)
        page = b.new_page(viewport={"width": 1440, "height": 900})
        dialogs = []
        page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
        page.goto(path.as_uri())
        page.wait_for_timeout(1500)
        # open every critical finding, the poisoned node's inspector, and search for it
        for el in page.locator("[data-finding-id]").all()[:6]:
            el.click()
            page.wait_for_timeout(150)
        page.keyboard.press("Escape")
        page.evaluate("""() => { const s = document.querySelector('input[type=search], #gsearch');
                                 if (s) { s.value = 'bastion'; s.dispatchEvent(new Event('input')); } }""")
        page.wait_for_timeout(300)
        for el in page.locator("[data-node-id]").all()[:10]:
            try:
                el.click(timeout=500)
            except Exception:  # noqa: BLE001 - some chips are hidden; we only care that nothing executes
                pass
            page.wait_for_timeout(80)
        executed = page.evaluate("() => window.__xss")
        b.close()
    assert executed is None and not dialogs
    assert "<script>window.__xss" not in html  # raw payload never appears unescaped in the document
