/**
 * Upstream configuration logic shared by the dashboard REST routes and the
 * gateway:* MCP management operations. All functions are per-user scoped.
 */

import {
  createHash,
  randomBytes,
  randomUUID,
  timingSafeEqual,
} from "node:crypto";

import { auth as oauthFlow } from "@modelcontextprotocol/sdk/client/auth.js";
import type { FetchLike } from "@modelcontextprotocol/sdk/shared/transport.js";
import { and, eq } from "drizzle-orm";
import type {
  AgentServerAnnouncement,
  OauthStartResult,
  UpstreamCreate,
  UpstreamTestResult,
  UpstreamNetwork,
  UpstreamUpdate,
  UpstreamView,
} from "shared";
import { networkOfInput } from "shared";

import {
  policyChangeNeedsStepUp,
  renamePolicySlug,
  setPolicy,
} from "./approvals/policy-store.js";
import { config } from "./config.js";
import { seal } from "./crypto.js";
import { db } from "./db/client.js";
import { upstreams } from "./db/schema.js";
import { describeError } from "./log.js";
import { isAgentOnline } from "./mcp/agents.js";
import { connFromRow, healthOfRow } from "./mcp/conn.js";
import {
  catalogOutcome,
  classifyError,
  describeHealth,
  fixFor,
  rowNeedsAttention,
} from "./mcp/health-core.js";
import { probeUpstreamSoon } from "./mcp/health-monitor.js";
import {
  DASHBOARD_ATTENTION_URL,
  recordHealth,
  resetHealth,
} from "./mcp/health.js";
import { connectScope } from "./mcp/oauth-scope.js";
import {
  DbOAuthProvider,
  type LoopbackHost,
  loopbackPortOf,
  redirectModeOf,
  sealManualClientInfo,
} from "./mcp/oauth.js";
import {
  getCatalog,
  invalidateCatalog,
  peekCatalogQueryFirst,
  peekCatalogSize,
} from "./mcp/upstream.js";
import { networkAwareFetch } from "./network-dial.js";
import {
  assertHostAllowedOnNetwork,
  legacyUseTailnet,
  NetworkHostError,
  networkOfRow,
} from "./network-hosts.js";
import { OutboundPolicyError, validateOutboundUrl } from "./network-policy.js";
import { currentPersonalSuffixes } from "./tailnet-serve.js";
import { assertMayUsePersonalTailnet, TailnetAccessError } from "./tailnet.js";

type UpstreamRow = typeof upstreams.$inferSelect;

export const OAUTH_STATE_TTL_MS = 10 * 60_000;

export function hashOauthBrowserNonce(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

export function oauthBrowserNonceMatches(
  candidate: string,
  expectedHash: string,
): boolean {
  const actual = Buffer.from(hashOauthBrowserNonce(candidate), "hex");
  const expected = Buffer.from(expectedHash, "hex");
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

export function oauthStateIsFresh(createdAt: Date | null, now = Date.now()) {
  return (
    createdAt !== null &&
    now - createdAt.getTime() >= 0 &&
    now - createdAt.getTime() <= OAUTH_STATE_TTL_MS
  );
}

export function clearedCredentialsForDestinationChange() {
  return {
    authTokenCiphertext: null,
    oauthClientInfoCiphertext: null,
    oauthTokensCiphertext: null,
    oauthCodeVerifierCiphertext: null,
    oauthState: null,
    oauthStateCreatedAt: null,
    oauthBrowserNonceHash: null,
    oauthAuthorizationUrlCiphertext: null,
  } as const;
}

/** Thrown for expected failures; carries an HTTP-ish status for the REST layer. */
export class UpstreamServiceError extends Error {
  constructor(
    message: string,
    public status: 400 | 403 | 404 | 409 | 502 = 400,
  ) {
    super(message);
  }
}

/** Narrow a `.returning()` result: inserts/updates by id always return the row. */
function firstRow<T>(rows: T[]): T {
  const row = rows[0];
  if (!row) throw new Error("expected a returned row");
  return row;
}

async function validateDestination(
  userId: string,
  url: string,
  network: UpstreamNetwork,
) {
  try {
    if (network === "personal") await assertMayUsePersonalTailnet(userId);
    const parsed = await validateOutboundUrl(url, {
      allowPrivate: network !== "public",
    });
    assertHostAllowedOnNetwork(network, parsed, currentPersonalSuffixes());
  } catch (error) {
    if (
      error instanceof OutboundPolicyError ||
      error instanceof NetworkHostError
    ) {
      throw new UpstreamServiceError(error.message, 400);
    }
    if (error instanceof TailnetAccessError) {
      throw new UpstreamServiceError(error.message, 403);
    }
    throw error;
  }
}

function authTypeOf(value: string): UpstreamView["authType"] {
  if (value === "oauth" || value === "none") return value;
  return "bearer";
}

export function toView(row: UpstreamRow): UpstreamView {
  const transport = row.transport === "agent" ? "agent" : "http";
  const health = healthOfRow(row);
  return {
    id: row.id,
    slug: row.slug,
    name: row.name,
    description: row.description,
    notes: row.notes,
    transport,
    url: row.url,
    authType: authTypeOf(row.authType),
    network: networkOfRow(row),
    oauthConnected: row.oauthTokensCiphertext !== null,
    oauthRedirectMode: redirectModeOf(row),
    oauthLoopbackPort: loopbackPortOf(row),
    oauthAwaitingPaste:
      row.authType === "oauth" &&
      redirectModeOf(row) === "loopback" &&
      row.oauthState !== null &&
      row.oauthAuthorizationUrlCiphertext !== null &&
      oauthStateIsFresh(row.oauthStateCreatedAt),
    operationCount: peekCatalogSize(row.id),
    queryFirst: peekCatalogQueryFirst(row.id),
    online: transport === "agent" ? isAgentOnline(row.userId, row.slug) : null,
    enabled: row.enabled,
    health,
    attention: rowNeedsAttention(row, health),
    createdAt: row.createdAt.toISOString(),
  };
}

export async function listUpstreams(userId: string): Promise<UpstreamRow[]> {
  const rows = await db
    .select()
    .from(upstreams)
    .where(eq(upstreams.userId, userId));
  rows.sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime());
  return rows;
}

export async function getOwnedUpstream(
  userId: string,
  id: string,
): Promise<UpstreamRow | undefined> {
  const rows = await db
    .select()
    .from(upstreams)
    .where(and(eq(upstreams.id, id), eq(upstreams.userId, userId)))
    .limit(1);
  return rows[0];
}

export async function getOwnedUpstreamBySlug(
  userId: string,
  slug: string,
): Promise<UpstreamRow | undefined> {
  const rows = await db
    .select()
    .from(upstreams)
    .where(and(eq(upstreams.slug, slug), eq(upstreams.userId, userId)))
    .limit(1);
  return rows[0];
}

export async function createUpstream(
  userId: string,
  input: UpstreamCreate,
): Promise<UpstreamRow> {
  const {
    slug,
    name,
    description,
    notes,
    url,
    authType,
    network: requestedNetwork,
    useTailnet: legacyRequested,
    authToken,
    oauthClientId,
    oauthClientSecret,
    oauthRedirectMode,
    oauthLoopbackPort,
    approval,
  } = input;
  const network: UpstreamNetwork =
    networkOfInput({
      network: requestedNetwork,
      useTailnet: legacyRequested,
    }) ?? "public";
  await validateDestination(userId, url, network);
  if (approval !== undefined && approval !== null)
    await assertPolicyChangeAllowed(userId, slug);
  const row: typeof upstreams.$inferInsert = {
    id: randomUUID(),
    userId,
    slug,
    name,
    description: description ?? null,
    notes: notes ?? null,
    url,
    authType,
    network,
    useTailnet: legacyUseTailnet(network),
    authTokenCiphertext:
      authType === "bearer" && authToken ? seal(authToken) : null,
    oauthClientInfoCiphertext:
      authType === "oauth" && oauthClientId
        ? sealManualClientInfo(oauthClientId, oauthClientSecret)
        : null,
    oauthRedirectMode: oauthRedirectMode ?? "gateway",
    oauthLoopbackPort: oauthLoopbackPort ?? null,
    enabled: true,
  };
  try {
    const inserted = await db.insert(upstreams).values(row).returning();
    const created = firstRow(inserted);
    if (approval !== undefined && approval !== null)
      await setPolicy(userId, created.slug, approval);
    probeUpstreamSoon(created.id);
    return created;
  } catch (err) {
    if (err instanceof Error && err.message.includes("upstreams_user_slug")) {
      throw new UpstreamServiceError(`slug "${slug}" is already in use`, 409);
    }
    throw err;
  }
}

/**
 * Mirror a connected agent's announced server into an upstreams row.
 * Creates transport-'agent' rows; refuses to take over an http slug.
 */
export async function upsertAgentUpstream(
  userId: string,
  ann: AgentServerAnnouncement,
): Promise<{ ok: true } | { ok: false; reason: string }> {
  const existing = await getOwnedUpstreamBySlug(userId, ann.slug);
  if (existing && existing.transport !== "agent") {
    return {
      ok: false,
      reason: `slug "${ann.slug}" already belongs to a remote (http) server on this account`,
    };
  }
  if (existing) {
    if (
      existing.name !== ann.name ||
      existing.description !== (ann.description ?? null)
    ) {
      await db
        .update(upstreams)
        .set({ name: ann.name, description: ann.description ?? null })
        .where(eq(upstreams.id, existing.id));
    }
    // The agent (and its local server) may have changed while offline.
    invalidateCatalog(existing.id);
    return { ok: true };
  }
  await db.insert(upstreams).values({
    id: randomUUID(),
    userId,
    slug: ann.slug,
    name: ann.name,
    description: ann.description ?? null,
    transport: "agent",
    url: null,
    authType: "none",
    enabled: true,
  });
  return { ok: true };
}

const STEP_UP_MESSAGE =
  "this server already has an approval policy; with a passkey registered, " +
  "changing or removing it needs passkey confirmation in the approvals app (/policies)";

/** Refuse policy replacement/removal that would skip the passkey step-up. */
async function assertPolicyChangeAllowed(
  userId: string,
  slug: string,
): Promise<void> {
  if (await policyChangeNeedsStepUp(userId, slug))
    throw new UpstreamServiceError(STEP_UP_MESSAGE, 403);
}

export async function updateUpstream(
  existing: UpstreamRow,
  input: UpstreamUpdate,
  options: {
    /**
     * The owner approved this exact change with a passkey (a strong
     * approval request, approvals/manage.ts), which stands in for the
     * approvals app's policy step-up. Only approvals/execute.ts sets it.
     */
    passkeyApproved?: boolean;
  } = {},
): Promise<UpstreamRow> {
  const {
    authToken,
    oauthClientId,
    oauthClientSecret,
    approval,
    network: requestedNetwork,
    useTailnet: legacyRequested,
    keepCredentials,
    ...rest
  } = input;
  // `network`, or the deprecated useTailnet boolean standing in for it.
  const newNetwork = networkOfInput({
    network: requestedNetwork,
    useTailnet: legacyRequested,
  });
  const currentNetwork = networkOfRow(existing);
  if (keepCredentials === true && !options.passkeyApproved)
    throw new UpstreamServiceError(
      "keepCredentials needs the owner's passkey approval",
      403,
    );
  // Agent upstreams mirror the agent's config (slug/name/description/URL-lessness);
  // only `enabled` is genuinely the gateway's to toggle.
  if (
    existing.transport === "agent" &&
    (rest.url !== undefined ||
      rest.slug !== undefined ||
      newNetwork !== undefined ||
      authToken !== undefined ||
      oauthClientId !== undefined)
  ) {
    throw new UpstreamServiceError(
      "agent upstreams are defined by the agent's config — edit it there instead",
      400,
    );
  }
  if (approval !== undefined && !options.passkeyApproved) {
    await assertPolicyChangeAllowed(existing.userId, existing.slug);
    if (rest.slug !== undefined && rest.slug !== existing.slug)
      await assertPolicyChangeAllowed(existing.userId, rest.slug);
  }
  const patch: {
    [K in keyof typeof upstreams.$inferInsert]?:
      | (typeof upstreams.$inferInsert)[K]
      | undefined;
  } = { ...rest };
  if (newNetwork !== undefined) {
    patch.network = newNetwork;
    patch.useTailnet = legacyUseTailnet(newNetwork);
  }
  const destinationChanged =
    (rest.url !== undefined && rest.url !== existing.url) ||
    (newNetwork !== undefined && newNetwork !== currentNetwork);
  if (rest.url !== undefined || newNetwork !== undefined) {
    await validateDestination(
      existing.userId,
      rest.url ?? existing.url ?? "",
      newNetwork ?? currentNetwork,
    );
  }
  if (destinationChanged && keepCredentials !== true) {
    Object.assign(patch, clearedCredentialsForDestinationChange());
  }
  if (
    (rest.oauthRedirectMode !== undefined &&
      rest.oauthRedirectMode !== redirectModeOf(existing)) ||
    (rest.oauthLoopbackPort !== undefined &&
      rest.oauthLoopbackPort !== existing.oauthLoopbackPort)
  ) {
    // A pending Connect was started for the other redirect; it can't finish.
    // Stored client/tokens stay: refreshes don't use the redirect, and the
    // next Connect re-registers if the client doesn't match the new one.
    Object.assign(patch, {
      oauthState: null,
      oauthStateCreatedAt: null,
      oauthBrowserNonceHash: null,
      oauthAuthorizationUrlCiphertext: null,
    });
  }
  if (authToken !== undefined) patch.authTokenCiphertext = seal(authToken);
  if (oauthClientId !== undefined) {
    patch.oauthClientInfoCiphertext = sealManualClientInfo(
      oauthClientId,
      oauthClientSecret,
    );
    // New client → old tokens are invalid.
    patch.oauthTokensCiphertext = null;
  }
  try {
    const updated =
      Object.keys(patch).length === 0
        ? [existing]
        : await db
            .update(upstreams)
            .set(patch)
            .where(eq(upstreams.id, existing.id))
            .returning();
    if (rest.slug !== undefined && rest.slug !== existing.slug)
      await renamePolicySlug(existing.userId, existing.slug, rest.slug);
    if (approval !== undefined)
      await setPolicy(
        existing.userId,
        rest.slug ?? existing.slug,
        approval ?? null,
      );
    if (Object.keys(patch).length === 0) return existing;
    invalidateCatalog(existing.id);
    // Old health no longer describes a server with a new destination or
    // credentials; a re-enabled one may have changed while ignored.
    const reconfigured =
      destinationChanged ||
      authToken !== undefined ||
      oauthClientId !== undefined ||
      (rest.enabled === true && !existing.enabled);
    if (reconfigured) {
      await resetHealth(existing.id);
      probeUpstreamSoon(existing.id);
      const fresh = await getOwnedUpstream(existing.userId, existing.id);
      if (fresh) return fresh;
    }
    return firstRow(updated);
  } catch (err) {
    if (err instanceof Error && err.message.includes("upstreams_user_slug")) {
      throw new UpstreamServiceError(
        `slug "${input.slug}" is already in use`,
        409,
      );
    }
    throw err;
  }
}

/** After a successful OAuth (re)connect: forget stale health and re-check. */
export async function markReconnected(upstreamId: string): Promise<void> {
  invalidateCatalog(upstreamId);
  await resetHealth(upstreamId);
  probeUpstreamSoon(upstreamId);
}

export async function deleteUpstream(existing: UpstreamRow): Promise<void> {
  await db.delete(upstreams).where(eq(upstreams.id, existing.id));
  invalidateCatalog(existing.id);
}

export async function testUpstream(
  existing: UpstreamRow,
): Promise<UpstreamTestResult> {
  const healthNow = async () => {
    const fresh = await getOwnedUpstream(existing.userId, existing.id);
    return healthOfRow(fresh ?? existing);
  };
  if (
    existing.authType === "oauth" &&
    existing.oauthTokensCiphertext === null
  ) {
    const { status, reason } = healthOfRow(existing);
    await recordHealth(existing.id, { status, reason });
    return {
      ok: false,
      error: "not connected yet — run the OAuth connect flow first",
      health: await healthNow(),
    };
  }
  try {
    const catalog = await getCatalog(connFromRow(existing), true);
    await recordHealth(existing.id, catalogOutcome(catalog));
    return {
      ok: true,
      operations: catalog.operations.length,
      mode: catalog.mode,
      queryFirst: catalog.queryFirst,
      health: await healthNow(),
    };
  } catch (err) {
    const reference = randomUUID();
    console.error(`[upstream:${reference}] test failed`, describeError(err));
    const outcome = classifyError(err);
    await recordHealth(existing.id, outcome);
    return {
      ok: false,
      error: `${describeHealth(existing.slug, existing.name, {
        ...outcome,
        fix: fixFor(outcome.status, existing, DASHBOARD_ATTENTION_URL),
      })} (reference ${reference})`,
      health: await healthNow(),
    };
  }
}

/**
 * Wrap a fetch to notice a dynamic client registration rejected for its
 * redirect URI (invalid_redirect_uri, or invalid_client_metadata about
 * redirect_uris). The SDK maps unknown OAuth error codes to a generic
 * ServerError and drops the code, so read it off the response here.
 */
function watchRedirectRejection(base: FetchLike): {
  fetchFn: FetchLike;
  rejected: () => boolean;
} {
  let rejected = false;
  const fetchFn: FetchLike = async (url, init) => {
    const response = await base(url, init);
    const isRegistration =
      init?.method === "POST" &&
      typeof init.body === "string" &&
      init.body.includes('"redirect_uris"');
    if (isRegistration && !response.ok) {
      try {
        const body = (await response.clone().json()) as {
          error?: unknown;
          error_description?: unknown;
        };
        const description =
          typeof body.error_description === "string"
            ? body.error_description
            : "";
        if (
          body.error === "invalid_redirect_uri" ||
          (body.error === "invalid_client_metadata" &&
            /redirect/i.test(description))
        ) {
          rejected = true;
        }
      } catch {
        // Not a JSON OAuth error; leave it to the SDK.
      }
    }
    return response;
  };
  return { fetchFn, rejected: () => rejected };
}

/**
 * Wrap a fetch to remember which OAuth step it reached (and the last failing
 * HTTP status), so a failed Connect can say where it stopped instead of a
 * generic "discovery failed".
 */
function watchOauthSteps(base: FetchLike): {
  fetchFn: FetchLike;
  step: () => string;
  failedStatus: () => number | undefined;
} {
  let step = "server probe";
  let failedStatus: number | undefined;
  const fetchFn: FetchLike = async (url, init) => {
    const href = typeof url === "string" ? url : url.toString();
    const body = typeof init?.body === "string" ? init.body : "";
    const isPost = init?.method === "POST";
    if (href.includes("/.well-known/oauth-protected-resource"))
      step = "protected-resource metadata discovery";
    else if (
      href.includes("/.well-known/oauth-authorization-server") ||
      href.includes("/.well-known/openid-configuration")
    )
      step = "authorization-server metadata discovery";
    else if (isPost && body.includes('"redirect_uris"'))
      step = "dynamic client registration";
    else if (isPost && body.includes("grant_type=")) step = "token request";
    const response = await base(url, init);
    failedStatus = response.ok ? undefined : response.status;
    return response;
  };
  return { fetchFn, step: () => step, failedStatus: () => failedStatus };
}

/** The step an OAuth start failed at, refined by known SDK error messages. */
function failedOauthStep(err: unknown, watched: string): string {
  const message = err instanceof Error ? err.message : String(err);
  if (/does not support dynamic client registration/i.test(message))
    return "client registration (the provider has no registration endpoint, no client ID metadata document support, and no pre-configured client)";
  if (/clientMetadataUrl/i.test(message))
    return "client registration (client ID metadata document)";
  if (/Incompatible auth server/i.test(message))
    return "authorization-server compatibility check";
  return watched;
}

type StartAttempt =
  | { kind: "done"; result: OauthStartResult }
  | { kind: "redirect_rejected"; redirectUrl: string };

async function attemptOauthStart(
  row: UpstreamRow,
  state: string,
  loopbackHost?: LoopbackHost,
): Promise<StartAttempt> {
  const url = row.url ?? "";
  const provider = new DbOAuthProvider(row, true, loopbackHost);
  const steps = watchOauthSteps(
    networkAwareFetch(networkOfRow(row), row.userId),
  );
  const watch = watchRedirectRejection(steps.fetchFn);
  try {
    const scope = await connectScope(url, watch.fetchFn);
    if (scope) {
      console.info(
        `[upstream-oauth] ${row.slug}: requesting scope ${JSON.stringify(scope)} (adds offline_access so the provider issues a refresh token)`,
      );
    }
    const result = await oauthFlow(provider, {
      serverUrl: url,
      fetchFn: watch.fetchFn,
      ...(scope ? { scope } : {}),
    });
    if (result === "AUTHORIZED") {
      await db
        .update(upstreams)
        .set({ oauthState: null, oauthStateCreatedAt: null })
        .where(eq(upstreams.id, row.id));
      await markReconnected(row.id);
      return { kind: "done", result: { connected: true } };
    }
  } catch (err) {
    if (watch.rejected())
      return { kind: "redirect_rejected", redirectUrl: provider.redirectUrl };
    throw new OauthStepError(
      failedOauthStep(err, steps.step()),
      steps.failedStatus(),
      err,
    );
  }
  if (!provider.authorizationUrl) {
    throw new UpstreamServiceError(
      "provider did not produce an authorization URL",
      502,
    );
  }
  const authorizationUrl = provider.authorizationUrl;
  // Google only issues refresh tokens when the authorize request opts into
  // offline access; without one the connection dies when the access token
  // expires (~1h) and can never refresh.
  if (authorizationUrl.hostname === "accounts.google.com") {
    authorizationUrl.searchParams.set("access_type", "offline");
    authorizationUrl.searchParams.set("prompt", "consent");
  }
  await db
    .update(upstreams)
    .set({ oauthAuthorizationUrlCiphertext: seal(authorizationUrl.toString()) })
    .where(eq(upstreams.id, row.id));
  return {
    kind: "done",
    result: {
      url: `${config.API_URL}/oauth/start?state=${encodeURIComponent(state)}`,
      redirectMode: redirectModeOf(row),
    },
  };
}

class OauthStepError extends Error {
  constructor(
    readonly step: string,
    readonly status: number | undefined,
    readonly inner: unknown,
  ) {
    super(`OAuth start failed at ${step}`);
  }
}

export async function startOauth(
  existing: UpstreamRow,
): Promise<OauthStartResult> {
  if (existing.authType !== "oauth" || !existing.url) {
    throw new UpstreamServiceError("not an oauth upstream", 400);
  }
  // Fresh state per attempt.
  const state = randomBytes(24).toString("hex");
  const createdAt = new Date();
  let row = firstRow(
    await db
      .update(upstreams)
      .set({
        oauthState: state,
        oauthStateCreatedAt: createdAt,
        oauthBrowserNonceHash: null,
        oauthAuthorizationUrlCiphertext: null,
      })
      .where(eq(upstreams.id, existing.id))
      .returning(),
  );

  let loopbackHost: LoopbackHost | undefined;
  try {
    // At most: gateway callback → 127.0.0.1 → localhost.
    for (let attempt = 0; attempt < 3; attempt++) {
      const outcome = await attemptOauthStart(row, state, loopbackHost);
      if (outcome.kind === "done") return outcome.result;
      let next: LoopbackHost | null = null;
      if (redirectModeOf(row) === "gateway") next = "127.0.0.1";
      else if (!outcome.redirectUrl.includes("://localhost:"))
        next = "localhost";
      if (!next) break;
      console.info(
        `[upstream-oauth] ${row.slug}: registration rejected its redirect; retrying with a loopback redirect (${next})`,
      );
      // The failed registration left nothing usable; register afresh.
      row = firstRow(
        await db
          .update(upstreams)
          .set({
            oauthRedirectMode: "loopback",
            oauthClientInfoCiphertext: null,
          })
          .where(eq(upstreams.id, row.id))
          .returning(),
      );
      loopbackHost = next;
    }
    throw new UpstreamServiceError(
      "the provider's client registration rejected both the gateway callback and loopback redirects",
      502,
    );
  } catch (err) {
    if (err instanceof UpstreamServiceError) throw err;
    const reference = randomUUID();
    const step = err instanceof OauthStepError ? err.step : "setup";
    const status =
      err instanceof OauthStepError && err.status
        ? ` (HTTP ${err.status})`
        : "";
    console.error(
      `[upstream-oauth:${reference}] start failed at ${step}${status}`,
      describeError(err instanceof OauthStepError ? err.inner : err),
    );
    throw new UpstreamServiceError(
      `OAuth connect failed at ${step}${status} (reference ${reference})`,
      502,
    );
  }
}

function sameSecret(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

/** Printable, bounded copy of provider-supplied error text (shown, never logged). */
function cleanProviderText(value: string, max: number): string {
  return Array.from(value, (ch) => {
    const code = ch.charCodeAt(0);
    return code < 0x20 || code === 0x7f ? " " : ch;
  })
    .join("")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, max);
}

const notACallback = (port: number) =>
  "That isn't the sign-in address. After approving, copy the full address of the page that couldn't load " +
  `(it starts with http://127.0.0.1:${port}/callback) and paste it here.`;

/**
 * Finish a loopback-mode Connect: the owner pasted the address the provider
 * redirected to (http://127.0.0.1:<port>/callback?code=…&state=…). Same
 * guarantees as the web callback: state must match the pending flow and be
 * fresh, it's single use, and the code only works with the PKCE verifier
 * that never left the gateway. Never logs the URL, code or tokens.
 */
export async function completeLoopbackOauth(
  existing: UpstreamRow,
  callbackUrl: string,
): Promise<void> {
  if (existing.authType !== "oauth" || !existing.url) {
    throw new UpstreamServiceError("not an oauth upstream", 400);
  }
  if (redirectModeOf(existing) !== "loopback") {
    throw new UpstreamServiceError(
      "this server signs in through the gateway's own callback — click Connect instead",
      409,
    );
  }
  let raw = callbackUrl.trim();
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) raw = `http://${raw}`;
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new UpstreamServiceError(notACallback(loopbackPortOf(existing)), 400);
  }
  if (
    parsed.protocol !== "http:" ||
    !["127.0.0.1", "localhost"].includes(parsed.hostname) ||
    parsed.port !== String(loopbackPortOf(existing)) ||
    parsed.pathname !== "/callback"
  ) {
    throw new UpstreamServiceError(notACallback(loopbackPortOf(existing)), 400);
  }
  const state = parsed.searchParams.get("state") ?? "";
  if (
    !existing.oauthState ||
    !existing.oauthAuthorizationUrlCiphertext ||
    !oauthStateIsFresh(existing.oauthStateCreatedAt)
  ) {
    throw new UpstreamServiceError(
      "this sign-in expired (10 minutes) or was already finished — click Start over",
      409,
    );
  }
  if (!state || !sameSecret(state, existing.oauthState)) {
    throw new UpstreamServiceError(
      "this address is from a different or older sign-in attempt — paste the one from your latest approval, or click Start over",
      400,
    );
  }
  // Single use: claim the flow before exchanging. `existing` keeps the PKCE
  // verifier in memory for the exchange below.
  const claimed = await db
    .update(upstreams)
    .set({
      oauthState: null,
      oauthStateCreatedAt: null,
      oauthBrowserNonceHash: null,
      oauthAuthorizationUrlCiphertext: null,
      oauthCodeVerifierCiphertext: null,
    })
    .where(and(eq(upstreams.id, existing.id), eq(upstreams.oauthState, state)))
    .returning({ id: upstreams.id });
  if (claimed.length === 0) {
    throw new UpstreamServiceError(
      "this sign-in was already finished — click Start over to connect again",
      409,
    );
  }
  const providerError = parsed.searchParams.get("error");
  if (providerError) {
    const code = /^[A-Za-z0-9_.-]{1,60}$/.test(providerError)
      ? providerError
      : "error";
    const description = cleanProviderText(
      parsed.searchParams.get("error_description") ?? "",
      200,
    );
    throw new UpstreamServiceError(
      `the provider didn't grant access (${code}${description ? `: ${description}` : ""}) — click Start over to try again`,
      400,
    );
  }
  const code = parsed.searchParams.get("code");
  if (!code) {
    throw new UpstreamServiceError(
      "the address has no sign-in code — copy the whole address, then click Start over and try again",
      400,
    );
  }
  try {
    const provider = new DbOAuthProvider(
      { ...existing, oauthState: state },
      true,
    );
    const result = await oauthFlow(provider, {
      serverUrl: existing.url,
      authorizationCode: code,
      fetchFn: networkAwareFetch(networkOfRow(existing), existing.userId),
    });
    if (result !== "AUTHORIZED") throw new Error("token exchange incomplete");
  } catch (err) {
    const reference = randomUUID();
    console.error(
      `[oauth:${reference}] loopback exchange failed for upstream ${existing.slug}:`,
      describeError(err),
    );
    throw new UpstreamServiceError(
      `the provider rejected the sign-in code (reference ${reference}) — click Start over and try again`,
      502,
    );
  }
  console.info(`[oauth] ${existing.slug}: connected (loopback)`);
  await markReconnected(existing.id);
}
