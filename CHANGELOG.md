# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-23

First tagged release.

### Added

- **Select-all bulk decisions.** Frontend API v1 `POST /decisions/options` +
  `POST /decisions` decide up to 100 pending requests and whole batches in one
  call with ONE passkey step-up when any item needs it. The challenge is
  filed under a digest of the decision and the sorted items, so an assertion
  can't be replayed onto another set. Each item is checked on its own with
  first-decision-wins; the reply lists per-item outcomes (decided,
  already_decided, expired, failed). Deny needs no step-up. Audited per item
  (`approval_bulk_decided`), session/bearer only: webhook frontends are
  refused and the CI guard fails if MCP-facing code touches the module.
- **Auto-approve windows.** The approvals app can switch on a time-limited
  window (at most 2 hours, picked servers, passkey step-up to start, one-tap
  turn-off). While it is on, covered gated calls run without a hold or push;
  strong requests, pinned tools, new-recipient rules, forced holds and
  `gateway:*` still ask, and a batch runs only if every gated item is
  covered. Enforced in the gateway, fails closed, audited as
  `auto:<windowId>`, not reachable over MCP (CI guard), one "Auto-approve
  ended" push when it ends. Frontend API v1: `GET/POST /auto-approve`,
  `POST /auto-approve/:id/revoke`.

### Fixed

- **Upstreams that only speak MCP 2026-07-28 work again (taskrabbit).** Such a
  server rejects the 2025-era `initialize` handshake with `-32022 Unsupported
  protocol version ... supported ["2026-07-28"]`. The gateway now moves an
  upstream that answers that way to `@modelcontextprotocol/client` v2 in `auto`
  negotiation (`server/discover` probe, per-request `_meta` envelope, legacy
  fallback for old servers). Every other upstream stays on the v1 client; v2
  errors are mapped back to the v1 classes health classification uses.
- **Search/execute-catalog upstreams now import their whole catalog, not just the
  first `search({})` page.** One native-mode upstream’s `search` returns 10 hits by
  default, so the gateway cached only 10 operations. The catalog
  crawl now pages `search` through the `offset` / `cursor` arguments the upstream
  declares in its own tool schema (largest declared `limit`, stops at the reported
  `total`), and fails loudly instead of serving a truncated catalog.
- **Personal tailnet node clamps path MTU (`TS_DEBUG_MTU=1200`) in code.** A path-MTU
  black hole on a residential link made TLS to personal upstreams hang
  until timeout. The clamp was only a live Railway variable; it is now the
  default for the personal tailscaled child (`SERVE_DEBUG_MTU`), and an explicit
  `TS_DEBUG_MTU` still overrides.

### Added

- **`tools/egress-relay`: residential egress for upstreams that 403 datacenter
  IPs.** A dependency-free Bun relay for a node on the personal tailnet: `https://<node>.ts.net/egress/<host>/<path>` is fetched from
  the node's own address, for allowlisted hosts only. Registered as a
  `network: personal` upstream, so the gateway needs no code change and no new
  tailnet grant.
- **Approval modes, phase 3: `auto`.** A judge model (Anthropic, its own key)
  approves or escalates calls the policy would hold, never denies, never sees
  strong, pinned, new-recipient or `gateway:*` calls, and escalates on any
  timeout or error. Rate and escalation-burst breakers turn the mode off.
  `gateway:judge_backtest` replays the approval history through the judge.
  `APPROVAL_JUDGE_ACTION` is `shadow` until the backtest is clean.
- **Approval modes, phase 2: `yolo`.** A token can be put in `yolo` (1h default,
  8h max, passkey to enable, instant revert): every gated call runs and is
  audited (`decision_via = mode:yolo`). `gateway:*` operations and held
  management changes are never touched, so a session still can't change its own
  mode or the policies.
- **Approval modes, phase 1: `read-only`.** `gateway:set_approval_mode` /
  `get_approval_mode` and the `approval_modes` table put a token in a loosened
  mode for a limited time. Turning one on always needs a passkey (for every
  token), turning it off is instant, and expiry reverts by itself. In
  `read-only` mode an upstream-marked read skips approval; writes, unclassified
  tools, reads under a strong or `pinned` rule and every `gateway:*` call stay
  gated. Each waved-through call is audited (`decision_via = mode:read-only`).
  Approvals API: `GET /approvals/api/v1/modes`, `POST .../modes/:id/revert`.
  New policy field `pinned` (tool names/globs no mode waves through).
- **Upstream `network: public | org | personal`** replaces the `useTailnet`
  boolean. The organization value is the DB-configured tailnet (unchanged behavior; old
  `useTailnet=true` rows migrate to it). `personal` dials through the
  env-configured personal-tailnet node (`TS_SERVE_*`), which now also carries an
  outbound proxy and resolving CONNECT shim on its own socket, WireGuard port,
  proxy port and shim port. A tailnet network that is down errors; there is no
  fallback to a public dial. Per-network host allowlist: personal accepts only
  `TAILNET_PERSONAL_HOST_SUFFIXES`, the others
  refuse those names, `public` refuses `*.ts.net`; enforced on save and on every
  request. `gateway:get_tailnet` and the Settings page report both networks, and
  upstream health names the network when its tailnet is unavailable. The API
  still accepts `useTailnet` as an alias (true = `org`); the dashboard
  selector is now Public / Organization tailnet / Personal tailnet. The personal path
  stays inert until `TS_SERVE_AUTHKEY` is set.

- **`any` (OR) approval condition.** `{"any": [...]}` holds when at least one
  member holds; usable as a rule condition or inside `all` (all → any → leaves).
  Members are argument conditions or `outside_owner` (no `new_recipient`).
  Dotted `arg` paths already index arrays (`posts.0.text`). Existing policies
  validate unchanged.

### Fixed

- **Upstream catalog refreshes no longer burst into Railway's edge limiter.** A
  cold or expired catalog cache used to refetch every upstream at once, once
  per concurrent search; Railway's edge answered the burst with a plain-text
  `429 rate limited` (never reaching the apps), which also refused agent
  calls to the gateway. Catalog fetches are now single-flight per upstream,
  capped at 4 concurrent dials, served stale-while-revalidate (up to 1 h), and
  paused with jitter after any 429. A 429 while opening a session is retried
  twice with jitter; a refused dial no longer marks an upstream unhealthy.
- **A credential rejection on a real call now sticks to the connection.** An
  upstream that answers its catalog and some operations anonymously (AWS MCP)
  used to read "connected" while every account call 401'd, because catalog
  fetches, monitor probes and successes of unrelated operations overwrote
  `needs_auth`. A reauthorize-class call failure is now recorded in persisted
  tool health (`authFailure`: operations, reason) and keeps the connection at
  `needs_auth` (dashboard, `gateway:status`, search `attention`, alert emails)
  until a reconnect or a later successful call of each failed operation.
  Missing-scope errors stay per-operation.
- **Approval requests and batches no longer fail on emoji at a preview cut.**
  The args preview cut strings at 300 UTF-16 units, which could split a
  surrogate pair; the orphan became a `\ud83d` JSON escape and Postgres rejected
  the insert (`invalid input syntax for type json`), surfacing as "Batch
  creation failed" / "Approval check failed". Truncation now works on code
  point boundaries (`json-safe.ts`), and every jsonb column serializes through
  a serializer that replaces any orphan surrogate with U+FFFD. Hashes and the
  sealed args are untouched.

### Removed

- **The server-rendered approvals pages** (and their passkey browser script).
  The approvals app  is the only UI.
  `GET /approvals`, `/approvals/batch/<id>` and `/approvals/apr_<id>` now 302
  to the app; unversioned `/approvals/api/*` aliases are gone (the JSON
  `/approvals/api/v1/*` Frontend API and server-side WebAuthn are unchanged).

### Changed

- **Approval links always point at the approvals app** (`APPROVALS_APP_URL`,
  now explicitly configured) in MCP replies and
  Discord cards.

- **Approval-gated tokens add servers without approval.** A `manage_gated`
  token's `gateway:add_server` for a new public (non-tailnet) server and its
  `gateway:connect_oauth` now run directly, including inside
  `execute_batch`. Tailnet adds and every change to an existing server
  (update, remove, notes, approval policy, tailnet settings) are still held.
  These two also bypass the gateway's own approval policy (`gateway_approval`)
  for manage_gated tokens, and `explain_approval` reports them as not gated.

### Added

- **Approval conditions `not_in` and `all`.** `{"arg", "not_in": [...]}` (up
  to 1000 values) gates when an argument is missing or off an allowlist, and
  `{"all": [...]}` gates only when every listed condition holds (no nesting,
  at most one `new_recipient`). Together they express "ask for a new
  recipient unless it's on the internal list". Rule labels summarize long
  lists as a count.

### Fixed

- **OAuth upstreams no longer drop to needs_auth after a refresh race.**
  Authorization servers that rotate refresh tokens and revoke the grant on
  reuse (Exa, X) disconnected whenever two gateway callers (parallel searches,
  calls, health probes) refreshed an expired access token at once, or a caller
  built from an older row snapshot presented an already-rotated refresh token.
  Refresh-token grants now run under a per-upstream lock (in-process plus a
  Postgres advisory lock), re-read the stored grant first, reuse it when
  another caller already rotated it, and persist the new grant before the lock
  is released. Stale providers no longer overwrite or clear a newer grant.
  Refresh outcomes are logged as `[oauth-refresh] <slug>: ...` (no secrets).

### Added

- **Real `new_recipient` approvals.** `new_recipient` rules no longer gate
  every send: a send runs unapproved when every recipient value is already
  known for the server (`known_recipients`, migration 0020, HMAC-hashed
  values). Rules can name their keys
  (`{"when": {"new_recipient": {"keys": [...], "lookup"?: {...}}}}`); the bare
  form uses built-in keys for Superhuman, LinkedIn, X, X Chat, WhatsApp and
  Slack send tools. Unknown, missing or unresolvable recipients gate (fail
  closed); approved sends that succeed are recorded; approved history is
  backfilled at boot. Approval cards show "new recipient: <key>=<value>".
  New read-only `gateway:explain_approval` dry-runs the decision for a call.

- **OAuth Client ID Metadata Documents (CIMD) for upstreams.** Authorization
  servers with no registration endpoint that advertise
  `client_id_metadata_document_supported` (e.g. Promptwatch) now connect: the
  gateway's client_id is `<API_URL>/oauth/client-metadata.json`, a public
  document it serves itself (public client, PKCE, no secret, gateway callback
  only). Registration order: pre-configured client → DCR → CIMD. A failed
  Connect now names the step that failed (metadata discovery, client
  registration, token request) instead of "OAuth discovery failed".

### Changed

- **better-auth 1.6 → 1.7.14** (fixes GHSA-965c-763c-88jm, GHSA-r4xp-prcw-77qf,
  GHSA-q84f-53jg-9ppm; CI's `bun audit` ignores are gone). 1.7 removed the
  `mcp` plugin, so the inbound MCP OAuth provider (claude.ai custom
  connectors) now runs on `@better-auth/oauth-provider` + `jwt`: endpoints
  under `/auth/oauth2/*` (the old `/auth/mcp/{authorize,token,register}` paths
  are aliases), access tokens are JWTs bound to `<API_URL>/mcp`, and secrets
  and tokens are stored as SHA-256 digests. Migration 0017 renames the 1.6
  tables to `legacy_oauth_*` and copies their clients, consents and unexpired
  refresh tokens into the new tables, so existing connectors refresh without
  reconnecting; unexpired 1.6 access tokens keep working at `/mcp` until they
  expire. The consent page now takes oauth-provider's signed authorization
  request (`/api/oauth-clients/consent?oauth_query=…`), and `/login` resumes
  a pending MCP authorization after dashboard sign-in. OIDC keeps its registered `/auth/oauth2/callback/:provider` callback.

### Added

- **Passkey-approved policy changes from agents:** `manage_gated` tokens may
  submit `update_server` with `approval` (also as an `execute_batch` item). It
  is validated, always held as a strong (passkey) request, and the approval
  card shows a before/after policy diff. It runs only after a passkey approval
  (`decision_method = web+passkey`), which replaces the approvals page's
  policy step-up for that one change. `manage` tokens are unchanged.
- **Approval-gated management** (`manage_gated` token scope, dashboard
  checkbox "Manage servers with approval" on create and on existing tokens).
  gateway:* reads run directly; every change (add/update/remove_server,
  set_notes, set_tailnet, connect_oauth) is always held for the owner's
  approval regardless of policy, strong (passkey) for removals, tailnet and
  URL/credential changes, and refused unless approvals are enforced. Approval
  cards show a secret-free preview with a was/becomes diff for updates. Works
  in gateway:execute_batch (connect_oauth can follow add_server for the same
  slug). Approved changes are audited as `manage` with the approval id.
- **Loopback OAuth (paste-back)** (PRDs/MCP gateway loopback OAuth). OAuth
  upstreams whose dynamic client registration rejects the gateway callback
  (`invalid_redirect_uri`, e.g. DocSend, Vercel hosted) switch automatically
  to a `http://127.0.0.1:<OAUTH_LOOPBACK_PORT>/callback` redirect (default
  47819; `localhost` fallback). After consent the owner pastes the failed
  page's address into the server card's **Finish sign-in** box;
  `POST /api/upstreams/:id/oauth/complete` validates host/port/path and state
  freshness, claims the flow once, and exchanges the code with the stored PKCE
  verifier. New `upstreams.oauth_redirect_mode` column (migration 0016), manual
  toggle on the Edit form and in `update_server`, loopback-aware `needs_auth`
  fix text, and an `oauth_loopback_connected` audit event.
- **Bulk approvals** (PRDs/MCP gateway bulk approvals, phases 1–2).
  `gateway:execute_batch` submits up to 25 calls as one batch with one
  approval page (`/approvals/batch/<id>`, mobile-first checkboxes), one
  notification and one passkey assertion bound to the selected items' stored
  args hashes. Approved items run in order with stop-on-error; unticking an
  item skips it and everything after it. `gateway:batch_result` reports
  per-item status and results. Running batches resume after a restart without
  running any item twice. The approvals index gains Approve/Deny selected for
  single requests, with batch items grouped under their batch.

### Removed

- **Unit tests.** The repo owner forbids unit tests in personal projects: all
  `*.test.ts` files, the `test` script and the CI test step (with its Postgres
  service and test-only migration) are gone. Verify with typecheck, lint, build
  and live smoke checks.

### Fixed

- **Health: envelope failures count as tool errors.** Custom upstreams report
  failures as a normal result with `{ok:false, error:{code}}` instead of
  `isError`, so a server whose provider credential was revoked (e.g. `op`
  returning `forbidden` on every call) stayed "healthy". Results whose
  envelope code is `forbidden`, `unauthorized`, `not_configured` or
  `upstream_error` now feed tool health as errors; caller mistakes
  (`invalid_input`, `not_found`, `ambiguous`, `conflict`) and `rate_limited`
  don't.

### Added

- **Inbound tailnet serving** (`TS_SERVE_AUTHKEY`, `TS_SERVE_HOSTNAME`,
  `TS_SERVE_TAG`): an optional second, isolated tailscaled that publishes the
  API with `tailscale serve --https=443` on a personal tailnet. Own socket and
  in-memory state, no proxy listeners, auth key via a 0600 temp file,
  supervised with capped backoff. The DB-configured outbound tailnet is
  unchanged. `EXTRA_API_ORIGINS` (plus the live serve origin) picks the
  `/mcp` 401 `resource_metadata` origin by Host.

### Security

- **Tool approvals, phase 1 (shadow mode).** Per-server approval policies
  (`approval` on `add_server`/`update_server`, seeded starting policies),
  hash-pinned `approval_requests`, hold-then-`pending_approval`,
  `gateway:approval_result`, and a web approvals page at `/approvals` with
  passkey step-up for `strong` requests. `APPROVALS_MODE` defaults to `shadow`:
  gated calls are recorded and run normally.

- **Every token expires.** New tokens last at most 90 days; tokens with the
  `manage` scope at most 7. Tokens without an expiry are rejected. Migration
  `0013_token_hardening` gives live tokens a 90-day expiry and strips `manage`
  from any token that lives longer than 7 days (they keep their other scopes);
  token resolution enforces the same rule.
- **Audit log** (`audit_events`, 90-day retention): every `execute` (upstream
  and `gateway:*`), local-agent connection, IP-lock denial and dashboard token
  create/revoke/update, with credential, operation, IP and user agent.
- **Security alerts** to a Discord webhook (`SECURITY_ALERT_WEBHOOK_URL`): a
  credential used from a network (/24 or /48) it never used before, IP-lock
  denials, `gateway:*` writes, and token lifecycle changes.
- **Optional per-token IP lock** (`allowed_cidrs`): set on create or later from
  the dashboard (`PATCH /api/tokens/:id`); requests from other IPs get 401,
  for both `/mcp` and `/agent/ws`.

## [1.1.0] - 2026-10-04

### Added

- **Connection health**: every upstream's last-known health (`ok`,
  `needs_auth`, `unreachable`, `offline`, `no_operations`, `error`, `unknown`)
  is persisted with a log-safe reason, since/last-checked/last-ok times, and a
  consecutive-failure count (migration `0011_upstream_health`). Recorded from
  catalog fetches, calls, Test, OAuth flows (including refresh failures), and
  agent presence, plus a background monitor re-checking enabled upstreams every
  10 minutes.
- **Dashboard**: attention count on the Servers nav item, app-wide banner,
  per-server status badge with reason and highlighted fix action, problem
  servers sorted first, a "Needs attention" filter (`/?attention=1`), 1-minute
  refresh, and readable OAuth failure reasons.
- **MCP**: initialize `instructions` listing connections needing attention;
  status markers in the `search` description; an `attention` list in every
  `search` result; and `gateway:status` (read-only, every credential) with
  optional `recheck`.
- **Email alerts**: one digest per owner when connections break, deduped per
  problem with a 6-hour cooldown (`HEALTH_ALERT_EMAILS=off` disables).

### Changed

- Failed `execute` calls report the classified cause and fix instead of a bare
  reference; calls the upstream rejected (bad arguments) say so.
- `search` reports unreachable and empty servers under `attention` instead of
  `warnings`; `warnings` keeps per-query notices (query-first hints, rejected
  searches).
- Test results explain failures (status, reason, fix) instead of "unreachable
  or incompatible".

## [1.0.0] - 2026-10-03

First tracked release, summarizing the gateway as it stands after the
2026-10-03 fleet-wide audit.

### Added

- **Gateway MCP server** (`/mcp`, stateless Streamable HTTP): `search` and
  `execute` tools aggregating every connected upstream, with operation IDs
  namespaced `<server>:<operation>` and per-call `context` routing for
  query-first meta-servers.
- **Upstream dialect auto-detection** from `tools/list`: gateway mode
  (search/execute fronting an operation catalog — `operationId/inputSchema`,
  `operation_id/input_schema`, and `{name, arguments}` styles) and tools mode
  (any plain MCP server; every tool becomes a catalog operation).
- **Upstream auth modes**: none, bearer (sealed AES-256-GCM at rest), and
  MCP-spec OAuth (dynamic client registration or manual credentials, PKCE,
  automatic refresh); plus the **agent transport** relaying local stdio
  servers over an outbound WebSocket, and **tailnet dialing** for upstreams on
  a private Tailscale network.
- **Server notes layering**: operator-curated notes plus the server's own
  initialize instructions, surfaced in `search` results and appended to failed
  `execute` calls.
- **Dashboard** (Vite/React on Vercel): magic-link/Google sign-in, upstream
  management, access tokens (execute/manage/agent scopes), tailnet settings.
- **Client auth**: `mcpgw_` personal access tokens (sha256-hashed at rest) and
  MCP-spec OAuth for claude.ai custom connectors (execute-only).
- **`gateway:*` management operations** over MCP for manage-scoped tokens
  (list/add/update/remove/test servers, get/set notes, connect OAuth).
- **In-memory catalog cache** (5-min TTL, 60-s failure cache) with per-upstream
  search timeouts so one hung server can't stall the aggregate search.
- **Test suite** (bun test, fixture-based, no network) covering catalog dialect
  parsing, execute arg-style detection, the tools-mode fallback, execute
  envelope construction, operation namespacing, and the `/mcp` bearer-token
  gating — wired into CI next to lint and typecheck.
- **Upstream setup docs** for beatport, linkedin, mal (slug `myanimelist`),
  spotify, and instagram, joining the existing plaid/vercel/slack/workiq docs.
- This changelog.

### Changed

- The gateway's MCP server version is read from `apps/api/package.json`
  instead of being hardcoded.
- Pure extraction refactor (no behavior change): dialect/catalog helpers moved
  from `apps/api/src/mcp/upstream.ts` into `apps/api/src/mcp/catalog.ts`, and
  bearer-header parsing from `token-auth.ts` into `pat.ts`, so the fragile
  core is unit-testable.
