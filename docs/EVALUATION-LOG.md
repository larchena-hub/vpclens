# VPC Lens: evaluation log and what changed

How VPC Lens went from v0.1 to v0.3 through rounds of independent evaluation. Each evaluator had one role,
had not built the code, and could not edit it.

## Evaluators

| Evaluator | Method | Tools |
|---|---|---|
| Product manager | Feature audit, competitor research (Nov 2026), RICE roadmap | Web search, CLI, Playwright |
| Usability tester | Moderated-style sessions with three personas: Maya (security engineer), Dev (backend developer emailed the report), Sam (engineering manager) | Playwright with screenshots, CLI |
| Designer + accessibility/performance auditor | Visual critique, WCAG audit, keyboard walkthrough, CPU and frame-rate profiling | **axe-core**, **Lighthouse**, Playwright, Chrome DevTools profiling |
| Cloud-security hiring manager | 90-second skim plus a 20-minute deep dive, edge-case probes, interview questions | pytest, custom probes |
| Adversarial tester (round 2) | About 60 hostile or unusual AWS configurations, looking for wrong answers and crashes | moto, crafted snapshots, AWS documentation |
| Security reviewer (v0.1 build) | Line-by-line AWS-semantics audit before the first evaluation | pytest, moto |

On open-source agent frameworks: browser agents such as browser-use and Stagehand need their own LLM API keys,
which the build environment didn't have. The evaluators instead drove a real browser through Playwright and used
the standard open-source auditors (axe-core, Lighthouse).

## Round 1 (v0.1 → v0.2): headline findings

- **P0: a failed scan reported "100 / Grade A, clean posture"** and passed the CI gate. Fixed: `scan_status`,
  no grade, exit code 3, and red banners.
- **False critical (hiring manager's probe):** a NACL allowing only the VPC range was treated as open to the
  internet. Fixed.
- **Accessibility grade D:**
  - six mouse-only controls
  - no text alternative for the graph
  - contrast failures
  - a pulse animation using 35–63% of a CPU core while idle

  Fixed: axe reports 0 violations, Lighthouse accessibility is 100, and idle CPU is about 1%.
- **Findings didn't say why.** Fixed: "Allowed by" (route → NACL → SG → listener) and "Not effective — why"
  per rule.
- Plus resource names in finding titles, filter-aware exports, the diff command, SARIF, prefix-list
  expansion, fix commands, a grade based on the worst open issue, and the help/glossary overlay.

## Round 2 (v0.2 → v0.3): headline findings

- **`diff` missed escalations:** SSH widened from a /32 to 0.0.0.0/0 reported "0 new". Fixed: new, *escalated*
  and resolved findings, and `--fail-on-new` fails on escalations.
- **Over-severity (P8):** SG allowed 0/0, the NACL admitted only a /24, and the finding was still critical.
  Fixed: exact per-block NACL evaluation narrows the source, so it is now medium.
- **Exact NACL evaluation** replaced all the documented approximations (P2, P3, P9).
- **CSV formula injection and Markdown injection** via tag values. Fixed.
- **A fix command that could cut off Jenkins** (emptying a default SG that was in use). Fixed: such commands
  are withheld, and risky ones carry ⚠ warnings.
- **Adversarial tester:**
  - **2 crashes on real API shapes:** Gateway Load Balancer listeners, IPv6-only subnets.
  - **5 missed exposures:** NLB→ALB chains, prefix-list routes, IPv6 prefix delegation, ESP/GRE, attacker
    source port.
  - **4 wrong exposures:** primary ENI, weight-0 forwards, unused targets, stopped instances.

  All are fixed with regression tests. Performance is 8–16× faster (worst case 162 s → 10 s).
- **Suppressions** with reason, owner and required expiry, plus Pages and PyPI release workflows.

## Round 3 (v0.3, map): design system and routing

- **"Drafting Line" design system** (docs/DESIGN-SYSTEM.md) applied to the viewer.
- **Map layout and routing** rebuilt like a circuit board: hierarchical orthogonal routing with libavoid,
  separate lanes instead of overlapping lines, bridges at crossings, port swapping, lane repair and
  straightening (docs/ROUTING.md).
- **Layout scorecard** (bench/routing/score.mjs, 0–100): demo 76.5 → 86.9, sample 70.7 → 86.4. Zero
  overlaps, zero Z-jogs and zero traces through icons or labels on both maps.

## Scores over time

| Signal | Round 1 | Round 2 |
|---|---|---|
| Hiring manager: AWS networking / security reasoning / engineering / testing / docs / product | 4 / 4 / 4 / 3.5 / 4.5 / 4 | 4.5 / 4.5 / 4 / 4 / 4.5 / 4.5 |
| Usability ratings (Maya / Dev / Sam / CLI) | 4 / 3 / 2 / ~3 | 4.5 / 4 / 3.5 / 4.5 |
| Design scorecard (visual / accessibility / performance / responsiveness) | B+ / D / B / C+ | A− / B+ / B / B+ |
| Lighthouse accessibility | 91 | 100 |

## Still open (owner actions)

1. **Create the public GitHub repo and push it.** Replace every `YOUR-GITHUB-USER` (README, pyproject,
   `vpclens/__init__.py`).
2. **Turn on GitHub Pages** (Source: GitHub Actions). That makes the README's live-demo link work.
3. **Run the Terraform lab in a throwaway AWS account**, then:
   - `vpclens scan`
   - `scripts/validate_against_naa.py --out examples/terraform-lab/RESULTS.md`
   - `terraform destroy`
   - commit `RESULTS.md`
4. **Set up PyPI trusted publishing**, then tag `v0.3.0`.
5. **Rewrite the README's "Why I built this"** in your own words. It's marked as a draft.
6. **Decide how to describe AI assistance.** The hiring manager expects this question in interviews.
