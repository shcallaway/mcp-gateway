import { StreamableHTTPTransport } from "@hono/mcp";
/**
 * The /mcp endpoint: personal-access-token auth, then a fresh gateway server
 * per request (stateless Streamable HTTP) scoped to the token owner's upstreams.
 */
import { and, eq } from "drizzle-orm";
import type { Context } from "hono";

import { gate } from "../approvals/store.js";
import { config } from "../config.js";
import { db } from "../db/client.js";
import { oauthClientPolicies, upstreams } from "../db/schema.js";
import { apiOriginForHost } from "../http-policy.js";
import {
  FixedWindowRateLimiter,
  rateLimitedResponse,
  requestIp,
} from "../rate-limit.js";
import {
  auditCredentialUse,
  type Credential,
  passesIpLock,
} from "../security.js";
import { isNonEmpty } from "../strings.js";
import { tailnetServeOrigin } from "../tailnet-serve.js";
import { withCaller } from "../telemetry.js";
import { connFromRow } from "./conn.js";
import { createGatewayServer } from "./gateway.js";
import { resolveOAuthAccess } from "./oauth-token.js";
import { StaleCache } from "./stale-cache.js";
import { resolveToken } from "./token-auth.js";
import type { UpstreamConn } from "./upstream.js";

interface Authn {
  userId: string;
  clientName: string | null;
  credential: Credential;
  /** Optional IP lock (PATs only); null = any source IP. */
  allowedCidrs: string[] | null;
  canManage: boolean;
  /** "manage_gated": gateway:* reads run, every change waits for approval. */
  canManageGated: boolean;
  allowedUpstreamSlugs: string[] | null;
  readOnly: boolean;
  /** OAuth access-token expiry (epoch ms). */
  expiresAt?: number;
}

// Credentials are resolved against the DB on EVERY request: no positive or
// stale-if-error auth cache, so revoking or narrowing a token takes effect on
// the next call even while Postgres is degraded (a DB failure fails closed).
// The caller's upstream rows (not an authorization decision) still ride out a
// Postgres stall on their last good value (see StaleCache).
const DB_RACE_MS = 2_000;
const MAX_STALE_MS = 15 * 60_000;

const upstreamsCache = new StaleCache<UpstreamConn[]>({
  label: "upstreams",
  freshMs: 0,
  maxStaleMs: MAX_STALE_MS,
  raceMs: DB_RACE_MS,
});

async function lookupAuthn(headers: Headers): Promise<Authn | null> {
  const identity = await resolveToken(
    headers.get("authorization") ?? undefined,
  );
  // "manage" implies "execute": gateway:* ops ride this connection, and older
  // rows may carry manage without execute.
  if (
    identity?.scopes.includes("execute") === true ||
    identity?.scopes.includes("manage") === true ||
    identity?.scopes.includes("manage_gated") === true
  ) {
    const canManage = identity.scopes.includes("manage");
    return {
      userId: identity.userId,
      clientName: identity.clientName,
      credential: { kind: "pat", id: identity.tokenId, label: identity.label },
      allowedCidrs: identity.allowedCidrs,
      canManage,
      // Real "manage" wins: a token holding both is not gated.
      canManageGated: !canManage && identity.scopes.includes("manage_gated"),
      allowedUpstreamSlugs: identity.allowedUpstreamSlugs,
      readOnly: identity.readOnly,
      expiresAt: identity.expiresAt,
    };
  }

  // OAuth clients are execute-only. Their per-client policy restricts upstream
  // visibility and writes without changing the behavior of existing clients.
  const oauthToken = await resolveOAuthAccess(headers.get("authorization"));
  if (!oauthToken) return null;
  const policies = await db
    .select()
    .from(oauthClientPolicies)
    .where(
      and(
        eq(oauthClientPolicies.userId, oauthToken.userId),
        eq(oauthClientPolicies.clientId, oauthToken.clientId),
      ),
    )
    .limit(1);
  const policy = policies[0];
  return {
    userId: oauthToken.userId,
    clientName: oauthToken.clientName ?? null,
    credential: {
      kind: "oauth",
      id: oauthToken.clientId,
      label: `${oauthToken.clientName ?? "OAuth client"} (${oauthToken.clientId.slice(0, 6)})`,
    },
    allowedCidrs: null,
    canManage: false,
    canManageGated: false,
    allowedUpstreamSlugs:
      policy?.allowedUpstreamSlugs === null || !policy
        ? null
        : policy.allowedUpstreamSlugs.split(",").filter(Boolean),
    readOnly: policy?.readOnly ?? false,
    expiresAt: oauthToken.expiresAt,
  };
}

async function authenticate(c: Context): Promise<Authn | null> {
  const header = c.req.header("authorization");
  if (!isNonEmpty(header)) return null;
  return lookupAuthn(c.req.raw.headers);
}

async function queryUserUpstreams(userId: string): Promise<UpstreamConn[]> {
  const rows = await db
    .select()
    .from(upstreams)
    .where(eq(upstreams.userId, userId));
  return rows.map(connFromRow);
}

async function loadUserUpstreams(
  userId: string,
  allowedUpstreamSlugs: string[] | null = null,
): Promise<UpstreamConn[]> {
  if (allowedUpstreamSlugs?.length === 0) return [];
  const rows = await upstreamsCache.get(userId, () =>
    queryUserUpstreams(userId),
  );
  if (rows === null) throw new Error("upstream list unavailable");
  if (allowedUpstreamSlugs === null) return rows;
  const allowed = new Set(allowedUpstreamSlugs);
  return rows.filter((row) => allowed.has(row.slug));
}

const authenticatedLimiter = new FixedWindowRateLimiter();

/** Configured API origins plus the live tailscale serve origin, if any. */
function inboundApiOrigins(): string[] {
  const served = tailnetServeOrigin();
  return isNonEmpty(served)
    ? [...config.apiOrigins, served]
    : config.apiOrigins;
}

export async function handleMcpRequest(c: Context): Promise<Response> {
  const authn = await authenticate(c);
  if (!authn) {
    return c.json(
      {
        jsonrpc: "2.0",
        error: { code: -32001, message: "Unauthorized" },
        id: null,
      },
      401,
      {
        "WWW-Authenticate": `Bearer resource_metadata="${apiOriginForHost(
          c.req.header("host"),
          config.API_URL,
          inboundApiOrigins(),
        )}/.well-known/oauth-protected-resource"`,
        "Access-Control-Expose-Headers": "WWW-Authenticate",
      },
    );
  }
  const origin = {
    ip: requestIp(c.req.raw.headers),
    userAgent: c.req.header("user-agent") ?? null,
  };
  // Checked on every request, the identity must not
  // skip the IP lock.
  if (
    !passesIpLock(authn.userId, authn.credential, authn.allowedCidrs, origin)
  ) {
    return c.json(
      {
        jsonrpc: "2.0",
        error: { code: -32001, message: "Unauthorized" },
        id: null,
      },
      401,
    );
  }
  const limit = authenticatedLimiter.check(
    authn.userId,
    config.MCP_RATE_LIMIT_PER_MINUTE,
    60_000,
  );
  if (!limit.allowed) {
    const { body, headers } = rateLimitedResponse(limit);
    return c.json(body, 429, headers);
  }
  if (
    c.req.method === "POST" &&
    c.req.header("content-type")?.startsWith("application/json") !== true
  ) {
    return c.json({ error: "content-type must be application/json" }, 415);
  }
  const server = createGatewayServer(
    await loadUserUpstreams(authn.userId, authn.allowedUpstreamSlugs),
    {
      ...authn,
      softErrors: c.req.header("x-gateway-soft-errors") === "1",
      clientLabel: origin.userAgent,
      approvalGate:
        config.APPROVALS_MODE === "off"
          ? undefined
          : (call) =>
              gate({
                ...call,
                userId: authn.userId,
                credential: authn.credential,
                clientLabel: origin.userAgent,
              }),
      onExecute: (operation, kind) => {
        auditCredentialUse(
          {
            userId: authn.userId,
            credential: authn.credential,
            event: kind,
            operation,
          },
          origin,
        );
      },
    },
  );
  const transport = new StreamableHTTPTransport();
  await server.connect(transport);
  const response = await withCaller(authn.clientName, () =>
    transport.handleRequest(c),
  );
  return response ?? c.body(null, 204);
}
