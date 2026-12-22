import { and, eq } from "drizzle-orm";
/**
 * Bearer auth for the approvals Frontend API (/approvals/api/v1/* ONLY): JWT
 * access tokens issued by the configured OIDC issuer to the approvals app's
 * server side, bound to the resource <API_URL>/approvals. Verified against
 * the auth service's JWKS (issuer, audience, expiry, RS256), then `sub` maps
 * to the gateway user through the existing better-auth account row
 * (configured provider ID, account ID = sub). Unknown sub = 401. These tokens
 * can't reach the dashboard API, upstreams, tokens or /mcp.
 */
import { createRemoteJWKSet, errors, jwtVerify } from "jose";

import { config } from "../config.js";
import { db } from "../db/client.js";
import { account, user } from "../db/schema.js";
import { required } from "../guards.js";
import { OIDC_PROVIDER_ID } from "../oidc.js";
import { isNonEmpty } from "../strings.js";

const jwks =
  config.approvalsJwt &&
  createRemoteJWKSet(new URL(config.approvalsJwt.jwksUrl), {
    timeoutDuration: 5_000,
    cooldownDuration: 30_000,
    cacheMaxAge: 10 * 60_000,
  });

export interface ApprovalsPrincipal {
  userId: string;
  email: string;
  sub: string;
  /** OAuth client the token was issued to (azp / client_id), when present. */
  clientId: string | null;
}

/** The raw token from an `Authorization: Bearer <jwt>` header, else null. */
export function bearerToken(header: string | undefined): string | null {
  const match = /^Bearer\s+([A-Za-z0-9._~+/=-]+)\s*$/i.exec(header ?? "");
  return match?.[1] ?? null;
}

/**
 * Verify an approvals access token and resolve its user. Null for any
 * failure (bad signature/issuer/audience/expiry/alg, unknown sub).
 */
export async function verifyApprovalsBearer(
  token: string,
): Promise<ApprovalsPrincipal | null> {
  if (!jwks || !config.approvalsJwt) return null;
  let sub: string | undefined;
  let clientId: string | null = null;
  try {
    const { payload } = await jwtVerify(token, jwks, {
      issuer: config.approvalsJwt.issuer,
      audience: config.approvalsJwt.audience,
      algorithms: ["RS256"],
      requiredClaims: ["sub", "exp"],
      clockTolerance: 30,
    });
    sub = payload.sub;
    const azp = payload.azp ?? payload.client_id;
    clientId = typeof azp === "string" ? azp : null;
  } catch (err) {
    if (!(err instanceof errors.JOSEError))
      console.error("[approvals] bearer verification error", err);
    return null;
  }
  if (!isNonEmpty(sub)) return null;
  const rows = await db
    .select({ userId: user.id, email: user.email })
    .from(account)
    .innerJoin(user, eq(user.id, account.userId))
    .where(
      and(eq(account.providerId, OIDC_PROVIDER_ID), eq(account.accountId, sub)),
    )
    .limit(2);
  if (rows.length !== 1) return null;
  const row = required(rows[0], "account row");
  return { userId: row.userId, email: row.email, sub, clientId };
}
