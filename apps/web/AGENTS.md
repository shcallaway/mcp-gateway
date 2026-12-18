# Agent instructions

<!-- gui:agents:start gui-check 2.4.0; managed block, update with: bunx gui-check agents --install -->
## UI rules: @shcallaway/gui

For projects using `@shcallaway/gui` (design system, Storybook at https://gui.sherwoodcallaway.com), prefer the documented components and tokens over local equivalents.

**Before building or changing a page**
1. Open the nearest page template in Storybook (`Layouts/` and `Golden/`) and copy its structure:
   - public landing, portfolio, home: `MarketingPage` (`Golden/Home`)
   - list of things with search, filters, pagination: `EntityListPage` (`Golden/Distro catalog`, `Golden/Drive files`)
   - metrics, tables, charts over time: `ReportPage` (`Golden/Usage report`)
   - one record: `DetailPage`; settings: `AppPage` + `SettingsSection`
   - docs, setup guides, long text: `DocsPage` + `Prose` (`Golden/MCP setup`)
   - sign-in: `AuthScreen`
2. Every route renders exactly one of those inside `AppFrame` (or the page's own frame). Give `AppFrame` one `nav` model; do not write `Shell` or nav-item wrappers.
3. Server-rendered pages (MCP setup, status, consent, docs, portal) use `@shcallaway/gui/html` (`renderSetupPage`, `renderPortalPage`, `renderDocsPage`, `renderConsentPage`, `renderStatusPage`). The renderer embeds Inter by default; use `font: false` only when supplying the font separately or explicitly opting out. Do not hand-write HTML or CSS for them and do not copy gui files into this repo.

**Imports**
- Components: `import { ... } from "@shcallaway/gui"` only. Never import from `@shcallaway/gui/dist/*` or `/src/*`, and never copy a gui file.
- Styles: `@import "tailwindcss"; @import "@shcallaway/gui/theme.css";` once in the app CSS. Icons: `@shcallaway/gui/icons`. Token values as data (React Native, charts): `@shcallaway/gui/tokens`.
- Do not use names marked `@deprecated` (editor strikethrough); each one names its replacement and is deleted in the next major. Coming from 1.x? `bunx gui-codemod` rewrites the removed names (`PageHeading`, `SectionTitle`, `Modal`, `StatusToast`, `CenteredPage`, `AuthPage`, `AppContainer`, `AppShell`) to `PageHeader`, `SectionHeader`, `Dialog`, `Toast variant="pill"`, `Page archetype=...`, `AppFrame`.
- Let spacing and hover tint separate `DataList` rows; opt in to `divided` only for dense, table-like lists. Keep one outer outline per group. `CodeBlock`, `Stat`, and badges use fill rather than an additional visible outline.
- Before writing a component, search the exports (`Layouts`, `Compositions`, `Components`, `Primitives` in Storybook). If gui has it, use it; if you build a second one (a `StatusBadge`, `Stat`, `Avatar`, `PageHeader`), you made a duplicate.

**Colour, size, motion: tokens only**
- Tokens live in `@shcallaway/gui/theme.css` (source: gui `src/styles/theme.css`). Use the named utilities: `bg-surface-default|raised|overlay`, `text-text-default|muted|faint`, `border-border-default|subtle`, `text-status-danger`, `bg-action-primary`; type `text-2xs|xs|ui|sm|ui-lg|base`; motion `duration-fast|normal|slow`.
- Forbidden: hex/rgb/oklch values, Tailwind palette classes (`bg-zinc-900`, `text-stone-500`), `bg-white`/`text-black`, `text-[13px]`, `duration-[120ms]`, arbitrary radius or shadow, text under 11px, `dark:` utilities, redeclaring a gui token or `color-scheme` in app CSS. If a token is missing, add it to gui first, then bump.
- Light and dark must both work with no class on the root (it follows the OS); `.light` or `.dark` on the root forces one.

**Evidence for any UI change**
- Screenshot the changed screens at **390 and 1440 px wide, dark and light** (4 per screen) and attach them to the PR; say which golden screen or template each follows. A UI PR without screenshots is not done.
- CI runs `bunx gui-check --ratchet` and fails when a count grows above the baseline file `.gui-check-baseline.json`. Run it before you push. Lower the baseline when you remove violations: `bunx gui-check --write-baseline`, commit it. Never raise it to make CI pass; fix the violation or document a one-line exception in `.gui-check.json`.

**Tests and checks**
- No unit tests in this repo (no `*.test.*`, no vitest/jest). Verify with lint, typecheck, build and a live smoke check or screenshots.

**Bumping gui**
- `bun add @shcallaway/gui@latest` (set `GH_PACKAGES_TOKEN` for the registry), then run lint, typecheck, build, `bunx gui-check`, and re-screenshot every route in both themes. Do not stay behind: `bunx gui-check` reports the pin against the latest published version (E6).
- Refresh these rules after a bump: `bunx gui-check agents --install` (rewrites only the block between the `gui:agents` markers in `AGENTS.md`).

### Stable page frames

- Import `@shcallaway/gui/theme.css` once in each React frontend’s global stylesheet. `/html` renderers inline it. Never set `scrollbar-gutter` or document (`html`/`body`) overflow; scroll specific subregions instead.
- A top-level nav destination has no breadcrumbs; child/detail routes can have a linked trail. `AppFrame nav` matches exact in-app pathnames, not active parent tabs. Pass `currentPath` for SSR or an in-memory/hash router; regular browser routing uses the document pathname.
- Keep one `AppPage` (or a template built on it) and a stable title while data loads. Pass `status` on every render, including `ready`; GUI swaps only the body and reserves its minimum height. Reserve larger data-specific placeholders where their size is known.
- Use GUI page width presets to align to the header brand. Do not center a capped route root with `mx-auto` and `max-w-*`. Use `AuthScreen` for centered sign-in.
- On a page with things waiting for the user, those come first; logs/history are capped and link out to a full view.
<!-- gui:agents:end -->

**Installing gui in this repo**
- This repo pins `@shcallaway/gui` to its public GitHub Release tarball in `apps/web/package.json`, so installs need no registry token. To bump, change that URL to the new release tarball instead of `bun add @shcallaway/gui@latest`, then follow the checks above.
