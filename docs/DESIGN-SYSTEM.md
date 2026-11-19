# VPC Lens design system — "Drafting Line"

The report reads like an engineering drawing of a network, with attacks drawn on it like transit-map lines.
The map is the hero. Ink on paper carries the topology. Colour is spent on exactly two things: **how severe a
finding is** and **which attack you are looking at**. Everything else is ink, line weight and line type.

The full system (brand book, map grammar, component specs) was designed separately. Its tokens live in
[`design-tokens.json`](design-tokens.json); the viewer implements them as CSS custom properties at the top of
`vpclens/viewer/template.html`.

## Principles

1. **Topology at rest, attacks on demand.** With nothing focused, the map shows only the network. Hovering a
   finding previews its attack; clicking pins it.
2. **Shape is topology, colour is risk.** Line weight and dash say what kind of connection a line is. Boundary
   style says what kind of container it is. Colour never does either.
3. **Readable by anyone who knows AWS.** Official AWS Architecture Icons, AWS's own structure (account → Region
   → VPC → subnet), AWS Security Hub severity words.
4. **No decoration.** No shadows, gradients, glows, rounded cards or uppercase-tracked labels.
5. **Never imply safety you didn't measure.** A failed scan is hatched and stamped "Incomplete — not a
   result", never red and never empty.

## Colour

| Job | Tokens | Rule |
|---|---|---|
| Ground and ink | `paper`, `paper-2`, `paper-3`, `ink`, `ink-2`, `ink-3`, `hairline`, `map-faint`, `hatch` | Everything that isn't severity or an attack path. |
| Severity | `sev-critical` … `sev-info`, with `on-sev-*` and `sev-*-text` | Badges and map tags only. Critical is the only red in the product. Light fills carry an ink outline in the light theme. |
| Attack paths | `path-1` … `path-5`, `path-casing` | Okabe–Ito, colour-blind safe, each drawn 4.5px on a 1.5px ink casing. A sixth or later path is dotted. |

Severity labels are the AWS Security Hub (ASFF) labels: Critical, High, Medium, Low, Informational. Text
contrast is at least 4.5:1 in both themes (checked with axe-core).

## Map grammar

| Mark | Drawing |
|---|---|
| VPC | 2px ink, square corners, name + CIDR top-left |
| Public subnet | 1.5px ink with a 45° hatch (public = default route to an internet gateway) |
| Private subnet | 1.5px ink, plain |
| Peer VPC | 2px ink, dashed `4 3` |
| Internet trunk | 3px solid |
| Route | 1.5px solid; to a NAT gateway ends in an arrow-and-bar valve; to an endpoint dashed `4 3` |
| Peering | 1.5px, chain `8 3 2 3` |
| Transit gateway | 2px solid |
| SG reference | 1px, phantom `12 3 2 3 2 3` |
| Attack path | 4.5px in the path colour on an ink casing, numbered hop balloons |
| Resource | Official AWS icon, unmodified, on an `icon-plate` square; severity tag outside the top-right corner; ink tick under an internet-exposed resource |

When a finding is previewed or pinned, everything not on its path goes to `map-faint`. AWS icons are never faded.

The layout is chip-like ([ROUTING.md](ROUTING.md)):

- Everything snaps to an 8px grid.
- Traces run only in gutters and cross a boundary once, at a door, at a right angle.
- Traces that share a route run in parallel lanes, 10px apart (14px for attack paths); they never overlap.
- At a crossing, one trace bridges over the other with a 5px-radius hop (6px on attack lanes): the horizontal one, unless
  it is about to turn. Several crossings in a row share one flat-topped bridge. Corners next to a crossing stay square.
- Every bend has a 6px 45° chamfer.
- Resource labels sit to the right of the icon, so traces can meet an icon from above, below or the left.

## Layout

- **Top bar:** product name, search, theme toggle, help.
- **Report rail (left):** verdict (grade letter + score + severity counts), then findings in numbered sections:
  1 Exposed now, 2 One change away, 3 Fixes, 4 Hardening. Suppressed and resolved findings follow.
- **Map (centre):** controls in one ink-ruled strip along the bottom-left edge; legend above it; title block
  bottom-right (collapsed strip, expands on click).
- **Detail panel (right):** opens when something is pinned.

## Type

Atkinson Hyperlegible Next for text and Atkinson Hyperlegible Mono for identifiers, both SIL OFL 1.1, embedded in
the report. Body text is 14/20.

## Icons and attribution

AWS Architecture Icons are used unmodified under CC BY-ND 2.0 (from `awslabs/aws-icons-for-plantuml`): never
recoloured, faded, cropped or badged. The attribution appears in the help panel, exported PNGs and the print view:

> AWS Architecture Icons © Amazon.com, Inc. or its affiliates, CC BY-ND 2.0. VPC Lens is not affiliated with or
> endorsed by AWS.
