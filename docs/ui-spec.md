# UI spec (as built)

Inspiration only: the reference screenshots supplied soft floating cards, pill controls and calm density; the product
identity is LayerWatch's own. Brand name lives in one constant (`BRAND` in `frontend/index.html`).

**Layout.** 236 px labelled sidebar (Monitor / Investigate / Manage / System, scrolls independently, sensor-health card
pinned to the bottom) + sticky top bar (global search → Hunt, notifications, user, sign out) + page header + content grid
(16 px gaps, 28 px page padding). Under 1100 px the sidebar becomes a wrapped top row and grids collapse to one column.

**Pages.** Overview, Live capture (list / protocol tree / hex + follow stream), Live flows, Sensors, Alerts (+ drawer),
Hunt, Analytics (heatmap, protocol mix, attack-origin map, Sankey, MITRE matrix, ML card), Hosts (+ relationship graph),
PCAPs, Rules, Reports, Settings (Account, Detection, Network, Notifications, Users), Login.

**Tokens** (CSS variables, light + dark; follows the OS unless the user picks Light/Dark in Settings → Appearance):
- Light: bg `#EDF0F6`, surface `#FFFFFF`, surface-2 `#F3F5FA`, line `#E0E5EF`, ink `#0E1530`, muted `#5F6C86`
- Dark: bg `#0A0F1C`, surface `#111A2D`, surface-2 `#172238`, line `#223050`, ink `#E8EEF9`, muted `#8393AE`
- Accent (user-selectable swatches in Settings): default `#4C5DF0`; data cyan `#0A9FB5` (dark `#2BD0E0`)
- Severity: Critical `#D93150`, High `#EA6A1F`, Medium `#D99A0B`, Low `#3B7BE0`, Info `#8494AD`. Severity is always
  shown as colour **plus** a text label (never colour alone).
- Type: IBM Plex Sans 400/500/600/700 (UI, tabular numerals) + IBM Plex Mono (IPs, hex, filters). Sizes 11.5–27 px; page title 26 px/700.
- Radius 16 px cards, 10 px controls, 999 px chips; border 1 px line colour; shadow only in light theme.

**Components.** Card, KPI card with sparkline, segmented control, chip filters, badge, table (sticky header in the packet list),
drawer (alert detail, follow stream, new schedule), toast (stacked), switch (role=switch), range slider, donut, area chart with
baseline band, heatmap, Sankey, map with animated arcs (honours reduced motion), relationship graph, MITRE matrix.

**States.** Hover/focus-visible outlines on every control; empty ("No data yet", "No flows yet"); read-only for Viewer with an
explanatory toast; sources that cannot start show the fallback reason as a toast; API errors surface as toasts.
