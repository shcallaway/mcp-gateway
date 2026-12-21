# Agent instructions

<!-- gui:agents:start gui-check 4.0.0-next.2; managed block, update with: bunx gui-check agents --install -->
## UI rules: @shcallaway/gui

The full usage guide, with Do / Don't per component, is `@shcallaway/gui/guidelines.md` (Storybook: Introduction → Guidelines). Read it before building UI; this block is only the short pointer for agents.

For projects using `@shcallaway/gui` (design system, Storybook at https://gui.sherwoodcallaway.com), prefer the documented components and tokens over local equivalents.

**Before building or changing a page**
1. Open the nearest page template in Storybook (`Layouts/` and `Examples/`) and copy its structure:
   - public landing, portfolio, home: `MarketingPage` (`Examples/Home`)
   - list of things with search, filters, pagination: `EntityListPage` (`Examples/Distro catalog`, `Examples/Drive files`)
   - metrics, tables, charts over time: `ReportPage` (`Examples/Usage report`)
   - one record: `DetailPage`; settings: `AppPage` + `SettingsSection`
   - things waiting for a yes/no (approvals, reviews): `AppPage` + `DecisionQueue` (`Examples/Approval queue`)
   - docs, setup guides, long text: `DocsPage` + `Prose` (`Examples/MCP setup`)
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
- Tokens live in `@shcallaway/gui/theme.css` in the stock shadcn/ui theme (new-york, neutral, default radius and Tailwind font stacks, light and dark following the OS) as functional (shadcn names: `bg-background`, `bg-card`, `bg-primary`, `text-muted-foreground`, `border-border`, `ring-ring`) tokens, plus `success`, `warning`, `info`. Apps use the functional names. Type `text-2xs|xs|ui|sm|ui-lg|base`; motion `duration-fast|normal|slow`.
- Forbidden: hex/rgb/oklch values, Tailwind palette classes (`bg-zinc-900`), `bg-white`/`text-black`, `text-[13px]`, `duration-[120ms]`, arbitrary radius or shadow, text under 11px, `dark:` utilities, redeclaring a gui token or `color-scheme` in app CSS. If a token is missing, add it to gui first, then bump.
- Light and dark must both work with no class on the root (it follows the OS); `.light` or `.dark` on the root forces one.

**Evidence for any UI change**
- Screenshot the changed screens at **390 and 1440 px wide, dark and light** (4 per screen) and attach them to the PR; say which template each follows. A UI PR without screenshots is not done.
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

### Layout contract: the frame owns width

- Choose the frame once per app: `<AppFrame frame="tool">` (960px, the default: forms, queues, settings, docs, reading) or `frame="data"` (1200px: apps whose main pages are tables or image grids). An app without `AppFrame` sets `data-frame` on `<html>`. The header, every page and the footer read the same width, so the brand, the page title and the content share one left edge and the account control shares the content's right edge. With `navPlacement="sidebar"` the frame is sidebar + content: content keeps the app's width and the brand sits over the sidebar.
- Pages have no width. Never pass `layout`, `size` or `width` to a page template, and never cap a route root with `mx-auto` + `max-w-*` (E11, E12). Components cap themselves: `Prose`, descriptions and `Field` stay at reading/form measure; lists, tables, code, `Facts` and grids fill the frame.
- The header never wraps. Put the signed-in email in `AppAccountMenu` (it shows inside the menu); when the tabs do not fit beside the brand and the account, GUI moves them into the menu sheet. Use the real `TabsContent` panels for in-page tabs; use links for navigation to other pages.
- Short pages stay top-aligned and short; never stretch or center a page vertically to fill a screen.

### Meaning contracts: one meaning per slot and tone

- **Status is not an action.** A page's `actions` slot holds only things you press (Button, DropdownMenu). The page's state (a mode, a health, Pending) goes in `meta` as a `StatusLine` or `Badge` (E13). The same holds for `SectionHeader actions`.
- **Persistent state is a `StatusLine`, not an `Alert`.** A mode that is on, a connection that is up, a window that is running: one `StatusLine` with the one action that changes it on the same line ("Turn off"). `Alert` is for something that needs attention now: `warning` names the fix (an `AlertActions` button or a link; E16), `danger` blocks the page, `info` is a one-off fact. Never show the same state twice on one page.
- **Errors vs notices.** `Field error` (FieldError) is validation of that field only (E14). The result of an action goes right under the control that ran it as `ActionMessage tone="error"` (it failed) or `tone="notice"` (a neutral outcome). A person dismissing a passkey, permission or confirm prompt is not an error: run actions through `useAction` (or check `isUserCancel`) and show nothing.
- **Actions attach to what they act on.** Page actions in the page header, section actions in its `SectionHeader`, an item's actions on its row or in the record's `ActionBar`. One primary (filled) action per state, last; the rest outline or text links. Destructive actions are never the primary style on a list. An action you cannot take shows its reason beside it (`blockedReason`), never a disabled button with no reason or an Alert elsewhere.
- **Rows have two lines at most.** `ListRowTitle` (name + up to two short Badges), then ONE of `ListRowDescription` or `ListRowMeta` (E15). A status, time or count goes in `ListRowTrailing`; buttons in `ListRowActions`. Raw ids, keys, hashes, enum values and internal names never appear in a row (or anywhere a person reads them as text): map them to names, and show a real identifier only on the detail page in `Facts` or `CopyField`.
- **Decisions use `DecisionQueue`.** Anything waiting for a yes/no (approvals, reviews, invitations) is a `DecisionQueue`: per-item decisions on every row, selection and bulk only from two items, the bulk bar in the thumb zone on a phone, the queue's mode as its `status`. Do not hand-build select-all + checkbox rows + a sticky bar (E17). A single record's decision is an `ActionBar` (`pinned` on a decision screen).
- **One settings anatomy.** Settings pages are `AppPage` + stacked `SettingsSection`s (heading, then its fields, lists and actions). No two-column settings, no per-page variants.
- **Code shows in full.** `CodeBlock` has no height cap: a page never holds a scroll box per block. Opt in with `scroll` only for logs read from the bottom.

### Composition: what reviewers check on every screen

- Pick the page type first (marketing, entity list, report, detail, docs, settings, queue, sign-in) and use its template; a mismatch is a bug even when every component is right. Only a marketing hero gets an eyebrow, and only one.
- Structure with space, type and tone, not lines: no rules between sections, rows or header and body; one outline per object or group (`Card`, `DataList`), never an outline inside an outline. 1px lines are for inputs, focus rings, charts, that one object outline, and an opt-in dense table rule.
- One focal point per screen: the thing waiting for the person comes first; history and logs are capped and link to a full view. Do not repeat a heading as a kicker, a label on every row, or a value the page already shows.
- Never hide content behind "Show more", accordions or `<details>`; render it (or one scroll region with a visible scrollbar for long uniform rows). FAQ, a mobile table of contents and menus are the exceptions.
- Every control works and every value is real data: no styled div that looks clickable, no hardcoded "All systems operational", no zero-value KPI scaffolds, no hover state on things you cannot click. Do not narrate background work ("Checking access…"); use the shared loading state.
- Copy adds information: delete text that restates the heading, the value or the button. Sentence case, no em dashes. Logos are the vendor's official mark in its own colours, checked in both themes.
- One page, one state: do not fork a page into "new user" and "returning user" versions when one serves both.
- Tiles in a grid share one height; long names truncate.
<!-- gui:agents:end -->

**Installing gui in this repo**
- This repo pins `@shcallaway/gui` to its public GitHub Release tarball in `apps/web/package.json`, so installs need no registry token. To bump, change that URL to the new release tarball instead of `bun add @shcallaway/gui@latest`, then follow the checks above.
