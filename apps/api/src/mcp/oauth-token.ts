// Inbound MCP OAuth access tokens (claude.ai custom connectors, etc.), issued by
// @better-auth/oauth-provider (see auth.ts).
//
// - Current tokens are JWTs signed with this server's JWKS (jwt plugin), issued by
//   API_URL for the <API_URL>/mcp resource: verified locally, no DB token lookup.
// - Opaque tokens from the better-auth 1.6 `mcp` plugin (legacy_oauth_access_token,
//   1h lifetime) are honored until they expire, so connectors keep working across
//   the upgrade; their refresh tokens were migrated (migration 0017).
//
// Either way the client must still exist and not be disabled.
import { verifyJwsAccessToken } from "better-auth/oauth2";
import { and, eq, gt } from "drizzle-orm";

import { API_ORIGIN, auth, MCP_RESOURCE } from "../auth.js";
import { db } from "../db/client.js";
import { legacyOauthAccessToken, oauthClient } from "../db/schema.js";
import { isNonEmpty } from "../strings.js";

export type OAuthAccess = {
  userId: string;
  clientId: string;
  clientName: string | null;
  /** Epoch ms. */
  expiresAt: number;
};

const jwksCacheKey = {};

async function activeClient(
  clientId: string,
): Promise<{ name: string | null } | null> {
  const [client] = await db
    .select({ name: oauthClient.name, disabled: oauthClient.disabled })
    .from(oauthClient)
    .where(eq(oauthClient.clientId, clientId))
    .limit(1);
  return client && client.disabled !== true ? { name: client.name } : null;
}

async function fromJwt(token: string): Promise<OAuthAccess | null> {
  let claims: Awaited<ReturnType<typeof verifyJwsAccessToken>>;
  try {
    claims = await verifyJwsAccessToken(token, {
      jwksFetch: async () => auth.api.getJwks(),
      jwksCacheKey,
      verifyOptions: { issuer: API_ORIGIN, audience: MCP_RESOURCE },
    });
  } catch {
    return null;
  }
  const clientId = claims.azp ?? claims.client_id;
  // Sender-constrained (DPoP) tokens are not accepted as bearer tokens.
  if (
    typeof claims.sub !== "string" ||
    typeof clientId !== "string" ||
    typeof claims.exp !== "number" ||
    claims.cnf !== undefined
  )
    return null;
  const client = await activeClient(clientId);
  if (!client) return null;
  return {
    userId: claims.sub,
    clientId,
    clientName: client.name,
    expiresAt: claims.exp * 1000,
  };
}

async function fromLegacy(token: string): Promise<OAuthAccess | null> {
  const [row] = await db
    .select({
      userId: legacyOauthAccessToken.userId,
      clientId: legacyOauthAccessToken.clientId,
      expiresAt: legacyOauthAccessToken.accessTokenExpiresAt,
    })
    .from(legacyOauthAccessToken)
    .where(
      and(
        eq(legacyOauthAccessToken.accessToken, token),
        gt(legacyOauthAccessToken.accessTokenExpiresAt, new Date()),
      ),
    )
    .limit(1);
  if (typeof row?.userId !== "string" || row.userId === "") return null;
  const client = await activeClient(row.clientId);
  if (!client) return null;
  return {
    userId: row.userId,
    clientId: row.clientId,
    clientName: client.name,
    expiresAt: row.expiresAt.getTime(),
  };
}

/** The OAuth grant behind an `Authorization: Bearer` header, or null. */
export async function resolveOAuthAccess(
  authorization: string | null,
): Promise<OAuthAccess | null> {
  const match = authorization?.match(/^Bearer\s+(\S+)\s*$/i);
  const token = match?.[1];
  if (!isNonEmpty(token) || token.length > 8192) return null;
  return token.split(".").length === 3 ? fromJwt(token) : fromLegacy(token);
}
