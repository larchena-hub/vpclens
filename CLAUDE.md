# VPC Lens — notes for Claude

VPC Lens is Luca's portfolio project: an open-source Python CLI that collects an AWS account's network
configuration, computes **effective internet reachability** (route tables → NACLs → security groups →
load balancers → listeners), turns it into findings, and renders one self-contained, offline HTML report with
an interactive topology map. It is aimed at cloud-security roles, so correctness of the AWS semantics and an
honest, well-tested story matter more than features.

Version 0.3.0. Built with an agentic workflow (builder, reviewer and independent evaluator agents) in
claude.ai; this file carries that context into local sessions.

## Working rules

- **Commit or push only when Luca asks.** Branch before committing if on the default branch.
- Luca prefers long autonomous runs: take the most reasonable reading of a request, iterate until it is
  good, then report results with before/after evidence (screenshots, scores), not a narration of steps.
- Keep function first: the map is for security review, so visual polish never hides or misplaces data.
- Never put real AWS account IDs, ARNs or keys in fixtures, docs or screenshots. Reports are sensitive
  (they are a map of exposures).
- Luca's git identity and email are his own; don't invent or commit placeholders for them.

## Layout

```
vpclens/            Python package
  collect.py        read-only AWS collection (boto3) → snapshot; every call isolated, errors recorded
  model.py          snapshot → Inventory
  reachability.py   the core: LPM routing, exact per-block NACL evaluation, SGs, ALB/NLB chains, IPv4+IPv6
  rules.py          21 reachability-aware rules (live vs latent exposure)
  report.py         findings, grade, scan_status (failed/partial/ok)
  output.py         text / JSON / Markdown / CSV / SARIF (with injection escaping)
  render.py         builds the single-file HTML: inlines template, Cytoscape, libavoid (JS + base64 WASM),
                    drafting.js, fonts and icons
  cli.py            demo | scan | report | findings | diff
  suppress.py       suppressions with reason, owner, required expiry
  viewer/
    template.html   the viewer (Cytoscape 3.35); routing integration is the block before "structured layout"
    drafting.js     map placement + routing engine (plain ES5, also runs in node for the bench)
    build_dev.py    dev build of the viewer
    vendor/         cytoscape, libavoid.js/.wasm (LGPL, glue patched: see docs/ROUTING.md § Licence)
tests/              115 pytest tests (moto end-to-end, adversarial configs, browser XSS test)
bench/routing/      dev-only routing/layout bench + scorecard (not shipped)
docs/               DESIGN.md (semantics), ROUTING.md (map engine), DESIGN-SYSTEM.md ("Drafting Line"),
                    CONTRACT.md, EVALUATION-LOG.md, screenshots
examples/           demo snapshot + report, Terraform lab for validation against AWS Network Access Analyzer
scripts/            validate_against_naa.py
```

## Commands

```bash
python -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"
python -m playwright install chromium               # for the browser XSS test and screenshots
pytest -q                                          # expect 115 passed
python -m vpclens demo -o /tmp/demo.html           # render the built-in demo
python -m vpclens report snapshot.json -o out.html # report from a saved snapshot
python -m vpclens --help                           # exit codes: 0 ok, 1 bad input, 2 gate tripped, 3 scan failed

# map layout scorecard (node 18+)
cd bench/routing && npm i libavoid-js@0.4.5 && cp ../../vpclens/viewer/drafting.js pcb.js
python3 dumpm.py demo sample                       # model JSON from built reports (see bench README)
node score.mjs '{}' demo sample --detail --svg
```

After changing `drafting.js`, copy it to `bench/routing/pcb.js` again before scoring, regenerate
`examples/demo-report.html` (`python -m vpclens demo -o examples/demo-report.html`) and the README
screenshots, and re-run the tests (`test_render_embeds_router` checks the router is inlined).

## Map engine (see docs/ROUTING.md for the full write-up)

- AWS-structured placement: VPC → gateway row → routing channel → AZ columns × tiers; gateways placed by
  weighted least squares over the subnets they serve; labels right of icons.
- Hierarchical orthogonal routing: each edge is split at box borders into legs with "doors"; each container is
  routed separately by libavoid (WASM) with only its direct children as obstacles.
- Lanes, never overlaps (10px pitch, 14px for attack paths); port swapping when traces from one icon side
  cross; a clean-up pass separates stacked lanes and removes Z-jogs; every crossing gets a bridge (line jump),
  bundles share one wide bridge, corners next to crossings stay square; 45° chamfers elsewhere.
- Falls back to the old layout with elbow edges if WebAssembly is unavailable.
- Scorecard (0–100): demo 86.9, sample 86.4, 79-node synthetic map 64.3 (its crossings are mostly forced by
  the topology).
- **Gotcha:** libavoid's solver throws thousands of C++ exceptions per large route. With a debugger attached
  (DevTools open, Playwright/CDP) each throw is slow, so a layout that takes ~0.7 s normally takes ~5 s under
  Playwright. Measure real timing in a browser without a debugger attached.

## Open threads

- Owner actions (need Luca's accounts): ~~create the public GitHub repo and replace `YOUR-GITHUB-USER`~~ (done: github.com/larchena-hub/vpclens)
  (README, pyproject, `vpclens/__init__.py`); enable GitHub Pages (Source: GitHub Actions); run the Terraform
  lab in a throwaway account → `scan` → `scripts/validate_against_naa.py --out examples/terraform-lab/RESULTS.md`
  → `terraform destroy` → commit RESULTS.md; PyPI trusted publishing, then tag v0.3.0; rewrite the README's
  draft "Why I built this" in his own words; decide how to describe AI assistance.
- Map: the large synthetic map still has a few lanes squeezed to 4–6px in the root channel and gateways
  off-centre when one serves every subnet. Big-map layout is ~0.7 s; keep it under ~1 s.
- Not modelled yet: firewalls / inspection VPCs, NLB client-IP-preservation attribute (currently assumed on).
