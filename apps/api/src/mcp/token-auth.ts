import { and, eq, gt, isNotNull, isNull } from "drizzle-orm";
/** Personal-access-token resolution shared by /mcp and /agent/ws. */
import { MAX_MANAGE_TOKEN_DAYS } from "shared";

import { db } from "../db/client.js";
import { gatewayTokens } from "../db/schema.js";
import { describeError } from "../log.js";
import { hashToken, parseBearerToken } from "../pat.js";
import { isNonEmpty } from "../strings.js";

export interface TokenIdentity {
  tokenId: string;
  clientName: string;
  /** Display label, e.g. "Automation (mcpgw_…) ". */
  label: string;
  userId: string;
  scopes: string[];
  allowedUpstreamSlugs: string[] | null;
  readOnly: boolean;
  /** Null = any source IP. */
  allowedCidrs: string[] | null;
  expiresAt: number;
}

/** One hour of slack so a "7 day" token created at 23:59 still qualifies. */
const MANAGE_MAX_LIFETIME_MS = MAX_MANAGE_TOKEN_DAYS * 86_400_000 + 3_600_000;

/**
 * Scopes a token row actually grants. "manage" (gateway:* config ops) is only
 * honored on short-lived tokens, whatever the row says.
 */
function effectiveScopes(row: {
  scopes: string;
  createdAt: Date;
  expiresAt: Date;
}): string[] {
  const lifetime = row.expiresAt.getTime() - row.createdAt.getTime();
  return row.scopes
    .split(",")
    .filter(Boolean)
    .filter(
      (scope) => scope !== "manage" || lifetime <= MANAGE_MAX_LIFETIME_MS,
    );
}

/** Resolve a raw Authorization header to a token owner, or null. Touches last_used_at. */
export async function resolveToken(
  authorizationHeader: string | undefined,
): Promise<TokenIdentity | null> {
  const token = parseBearerToken(authorizationHeader);
  if (!isNonEmpty(token)) return null;
  const rows = await db
    .select({
      id: gatewayTokens.id,
      name: gatewayTokens.name,
      prefix: gatewayTokens.tokenPrefix,
      userId: gatewayTokens.userId,
      scopes: gatewayTokens.scopes,
      allowedUpstreamSlugs: gatewayTokens.allowedUpstreamSlugs,
      readOnly: gatewayTokens.readOnly,
      allowedCidrs: gatewayTokens.allowedCidrs,
      createdAt: gatewayTokens.createdAt,
      expiresAt: gatewayTokens.expiresAt,
    })
    .from(gatewayTokens)
    .where(
      and(
        eq(gatewayTokens.tokenHash, hashToken(token)),
        isNull(gatewayTokens.revokedAt),
        // Tokens without an expiry are not accepted (all live rows were
        // given one by migration 0013).
        isNotNull(gatewayTokens.expiresAt),
        gt(gatewayTokens.expiresAt, new Date()),
      ),
    )
    .limit(1);
  const row = rows[0];
  if (!row?.expiresAt) return null;
  // Fire-and-forget; last-used is advisory display data.
  void db
    .update(gatewayTokens)
    .set({ lastUsedAt: new Date() })
    .where(eq(gatewayTokens.id, row.id))
    .catch((err: unknown) => {
      console.error("[mcp] last_used_at update failed:", describeError(err));
    });
  return {
    tokenId: row.id,
    clientName: row.name,
    label: `${row.name} (${row.prefix})`,
    userId: row.userId,
    scopes: effectiveScopes({
      scopes: row.scopes,
      createdAt: row.createdAt,
      expiresAt: row.expiresAt,
    }),
    allowedUpstreamSlugs:
      row.allowedUpstreamSlugs === null
        ? null
        : row.allowedUpstreamSlugs.split(",").filter(Boolean),
    readOnly: row.readOnly,
    allowedCidrs:
      row.allowedCidrs === null
        ? null
        : row.allowedCidrs.split(",").filter(Boolean),
    expiresAt: row.expiresAt.getTime(),
  };
}
