# DESIGN.md (Draft Without Direction)

Status: **Draft without direction** (no brand specification was provided; built with honest default dials).
Dial: `ENERGY 1 / RHYTHM 1 / MOTION 1`

## One-line reasons for visual decisions

- **Theme & palette**: Slate neutrals (`#0b121b` / `#111b27` in dark mode, `#f4f6f9` / `#ffffff` in light mode) with a single teal accent (`#2dd4bf` dark, `#0f6e66` light) keep long security sessions readable in both dark rooms and bright offices while reserving color for status and primary action.
- **Layout**: A grouped, collapsible left rail (and labeled drawer on phones) pairs with a single-decision workspace per view so triage actions sit next to the evidence that triggers them.
- **Typography**: System UI sans (`Segoe UI`, `system-ui`) renders native Windows labels crisply with zero network font blocking, while `Cascadia Mono` / `Consolas` aligns IP, MAC, BSSID, and timestamps for rapid visual comparison.
- **Spacing & scale**: Fluid `clamp()` headings and tighter mobile padding keep dense tables and device records scannable from 360px phones through 1440px monitors without horizontal scroll leaks.
- **Containers & borders**: Flat bordered ledger panels (`6px` radius for controls, `8px` for panels, `4px` for status tags) separate records cleanly without floating shadows or decorative gradients.
- **Icons**: No decorative icon library is used; status tags carry explicit words (`[ONLINE]`, `[TRUSTED]`, `[HIGH]`) so state never relies on color or ambiguous glyphs.
- **Motion**: State changes use instant or <=120ms hover/focus transitions (disabled under `prefers-reduced-motion: reduce`), with zero looping pulses.
