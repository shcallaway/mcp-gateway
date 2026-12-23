// Dashboard OIDC sign-in. MCP bearer auth is independent.
import { genericOAuth } from "better-auth/plugins";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { z } from "zod";

import { config } from "./config";
import { readJson } from "./guards.js";
import { isNonEmpty } from "./strings.js";

// This is both the callback suffix and the stored account namespace.
export const OIDC_PROVIDER_ID = config.OIDC_PROVIDER_ID;

const discoverySchema = z.object({
  issuer: z.string().optional(),
  jwks_uri: z.string().optional(),
});

const allowedEmails = new Set(
  config.OIDC_ALLOWED_EMAILS.split(",")
    .map((email) => email.trim().toLowerCase())
    .filter(Boolean),
);

type UserRow = { id: string; email: string };

/** Gmail ignores dots and +tags; other domains compare case-insensitively. */
function canonicalEmail(email: string): string {
  const normalized = email.trim().toLowerCase();
  const at = normalized.lastIndexOf("@");
  if (at < 0) return normalized;
  const local = normalized.slice(0, at);
  const domain = normalized.slice(at + 1);
  if (domain !== "gmail.com" && domain !== "googlemail.com") return normalized;
  return `${local.split("+")[0]?.replace(/\./g, "")}@gmail.com`;
}

/**
 * The stored email of the ONE existing user matching `email` (exact first,
 * then Gmail-canonical), the lower-cased `email` when none matches (new user), or
 * null when several users match (split accounts: refuse).
 */
function pickExistingEmail(
  rows: readonly UserRow[],
  email: string,
): string | null {
  const lower = email.trim().toLowerCase();
  const exact = rows.filter((row) => lower === row.email.toLowerCase());
  const key = canonicalEmail(lower);
  const matches = exact.length
    ? exact
    : rows.filter((row) => key === canonicalEmail(row.email));
  const distinct = [...new Map(matches.map((row) => [row.id, row])).values()];
  if (distinct.length > 1) {
    console.error(
      `[oidc] ${distinct.length} existing users match one OIDC identity; merge them before signing in (refusing to pick one).`,
    );
    return null;
  }
  return distinct[0]?.email ?? lower;
}

/**
 * Verifies the id_token (RS256 signature against the issuer's JWKS, issuer,
 * audience = our client id, expiry) before trusting any claim. better-auth 1.7
 * also checks it against the discovery JWKS and nonce; this stays as the app's
 * own gate.
 */
async function verifiedClaims(
  idToken: string | undefined,
  issuer: string,
  clientId: string,
  jwks: ReturnType<typeof createRemoteJWKSet>,
): Promise<Record<string, unknown> | null> {
  if (!isNonEmpty(idToken)) return null;
  try {
    const { payload } = await jwtVerify(idToken, jwks, {
      issuer,
      audience: clientId,
      requiredClaims: ["exp", "sub"],
    });
    return payload;
  } catch (err) {
    console.error(
      "[oidc] id_token verification failed",
      err instanceof Error ? err.message : "unknown error",
    );
    return null;
  }
}

/** Maps verified id_token claims to better-auth user info (null = refuse). */
async function oidcUserInfo(
  claims: Record<string, unknown> | null,
  listUsers: () => Promise<UserRow[]>,
) {
  if (!claims || typeof claims.sub !== "string") return null;
  if (typeof claims.email !== "string" || claims.email_verified !== true)
    return null;
  const primary = claims.email.trim().toLowerCase();
  if (config.OIDC_ACCESS === "allowlist" && !allowedEmails.has(primary))
    return null;
  const email = pickExistingEmail(await listUsers(), primary);
  if (!isNonEmpty(email)) return null;
  return {
    // better-auth derives the account id from `sub` for OIDC providers; without
    // it the callback fails with unable_to_get_user_info.
    sub: claims.sub,
    id: claims.sub,
    email,
    emailVerified: true,
    // No name claim: store none (the UI falls back to the email at display time).
    name: isNonEmpty(claims.name) ? claims.name : undefined,
    image: typeof claims.picture === "string" ? claims.picture : undefined,
  };
}

export function oidcPlugin(opts: {
  clientId: string;
  clientSecret: string;
  issuer: string;
  authentication: "basic" | "post";
  /**
   * The callback registered with the auth service. better-auth 1.7 serves it at
   * /auth/callback/:provider; app.ts keeps /auth/oauth2/callback/:provider
   * path (the registered one) as an alias.
   */
  redirectURI: string;
  listUsers: () => Promise<UserRow[]>;
}) {
  const issuer = opts.issuer;
  const discoveryUrl = `${issuer.replace(/\/$/, "")}/.well-known/openid-configuration`;
  let jwks: ReturnType<typeof createRemoteJWKSet> | undefined;
  async function getJwks() {
    if (jwks) return jwks;
    const response = await fetch(discoveryUrl, {
      signal: AbortSignal.timeout(5_000),
    });
    if (!response.ok) throw new Error("OIDC discovery failed");
    const metadata = discoverySchema.parse(await readJson(response));
    if (metadata.issuer !== issuer || !isNonEmpty(metadata.jwks_uri))
      throw new Error("OIDC discovery issuer or JWKS URI mismatch");
    const url = new URL(metadata.jwks_uri);
    if (
      url.protocol !== "https:" &&
      !(
        url.protocol === "http:" &&
        new URL(issuer).protocol === "http:" &&
        url.origin === new URL(issuer).origin
      )
    )
      throw new Error("OIDC JWKS URI must use HTTPS");
    jwks = createRemoteJWKSet(url);
    return jwks;
  }
  return genericOAuth({
    config: [
      {
        providerId: OIDC_PROVIDER_ID,
        discoveryUrl,
        clientId: opts.clientId,
        clientSecret: opts.clientSecret,
        redirectURI: opts.redirectURI,
        authentication: opts.authentication,
        scopes: ["openid", "profile", "email"],
        pkce: true,
        overrideUserInfo: false,
        getUserInfo: async (tokens) =>
          oidcUserInfo(
            await verifiedClaims(
              tokens.idToken,
              issuer,
              opts.clientId,
              await getJwks(),
            ),
            opts.listUsers,
          ),
      },
    ],
  });
}
