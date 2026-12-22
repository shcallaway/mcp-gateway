/**
 * Upstream configuration logic shared by the dashboard REST routes and the
 * gateway:* MCP management operations. All functions are per-user scoped.
 */

import { createHash, randomUUID, timingSafeEqual } from "node:crypto";

import { and, eq } from "drizzle-orm";
import type {
  AgentServerAnnouncement,
  UpstreamCreate,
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
import { seal } from "./crypto.js";
import { db } from "./db/client.js";
import { upstreams } from "./db/schema.js";
import { isAgentOnline } from "./mcp/agents.js";
import { healthOfRow } from "./mcp/conn.js";
import { rowNeedsAttention } from "./mcp/health-core.js";
import { probeUpstreamSoon } from "./mcp/health-monitor.js";
import { resetHealth } from "./mcp/health.js";
import {
  loopbackPortOf,
  redirectModeOf,
  sealManualClientInfo,
} from "./mcp/oauth.js";
import {
  invalidateCatalog,
  peekCatalogQueryFirst,
  peekCatalogSize,
} from "./mcp/upstream.js";
import {
  assertHostAllowedOnNetwork,
  legacyUseTailnet,
  NetworkHostError,
  networkOfRow,
} from "./network-hosts.js";
import { OutboundPolicyError, validateOutboundUrl } from "./network-policy.js";
import { currentPersonalSuffixes } from "./tailnet-serve.js";
import { assertMayUsePersonalTailnet, TailnetAccessError } from "./tailnet.js";

export type UpstreamRow = typeof upstreams.$inferSelect;

const OAUTH_STATE_TTL_MS = 10 * 60_000;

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

function clearedCredentialsForDestinationChange() {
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
export function firstRow<T>(rows: T[]): T {
  const row = rows[0];
  if (row === undefined) throw new Error("expected a returned row");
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
      authType === "bearer" && typeof authToken === "string" && authToken !== ""
        ? seal(authToken)
        : null,
    oauthClientInfoCiphertext:
      authType === "oauth" &&
      typeof oauthClientId === "string" &&
      oauthClientId !== ""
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

/** Refuse an update the caller may not make (before anything is written). */
async function assertUpdateAllowed(
  existing: UpstreamRow,
  input: UpstreamUpdate,
  newNetwork: UpstreamNetwork | undefined,
  options: { passkeyApproved?: boolean },
): Promise<void> {
  if (input.keepCredentials === true && options.passkeyApproved !== true)
    throw new UpstreamServiceError(
      "keepCredentials needs the owner's passkey approval",
      403,
    );
  // Agent upstreams mirror the agent's config (slug/name/description/URL-lessness);
  // only `enabled` is genuinely the gateway's to toggle.
  if (
    existing.transport === "agent" &&
    (input.url !== undefined ||
      input.slug !== undefined ||
      newNetwork !== undefined ||
      input.authToken !== undefined ||
      input.oauthClientId !== undefined)
  ) {
    throw new UpstreamServiceError(
      "agent upstreams are defined by the agent's config — edit it there instead",
      400,
    );
  }
  if (input.approval !== undefined && options.passkeyApproved !== true) {
    await assertPolicyChangeAllowed(existing.userId, existing.slug);
    if (input.slug !== undefined && input.slug !== existing.slug)
      await assertPolicyChangeAllowed(existing.userId, input.slug);
  }
}

/** Did the update change the OAuth redirect (mode or loopback port)? */
function redirectChanged(
  existing: UpstreamRow,
  rest: Pick<UpstreamUpdate, "oauthRedirectMode" | "oauthLoopbackPort">,
): boolean {
  return (
    (rest.oauthRedirectMode !== undefined &&
      rest.oauthRedirectMode !== redirectModeOf(existing)) ||
    (rest.oauthLoopbackPort !== undefined &&
      rest.oauthLoopbackPort !== existing.oauthLoopbackPort)
  );
}

/** The encrypted columns for the credentials in an update. */
function sealedCredentials(
  authToken: string | undefined,
  oauthClientId: string | undefined,
  oauthClientSecret: string | undefined,
) {
  return {
    ...(authToken !== undefined
      ? { authTokenCiphertext: seal(authToken) }
      : {}),
    ...(oauthClientId !== undefined
      ? {
          oauthClientInfoCiphertext: sealManualClientInfo(
            oauthClientId,
            oauthClientSecret,
          ),
          // New client → old tokens are invalid.
          oauthTokensCiphertext: null,
        }
      : {}),
  };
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
  await assertUpdateAllowed(existing, input, newNetwork, options);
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
  if (redirectChanged(existing, rest)) {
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
  Object.assign(
    patch,
    sealedCredentials(authToken, oauthClientId, oauthClientSecret),
  );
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
