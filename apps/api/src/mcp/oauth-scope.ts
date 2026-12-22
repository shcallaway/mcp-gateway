/**
 * Scope selection for an explicit Connect.
 *
 * The MCP SDK asks for the scopes the resource advertises (the
 * WWW-Authenticate challenge, else the protected-resource metadata's
 * scopes_supported). That never includes `offline_access`, the OIDC scope that
 * makes an authorization server issue a refresh token. Servers that gate
 * refresh tokens behind it (Have I Been Pwned's: scopes_supported is
 * openid / offline_access / hibp.mcp, and the resource only lists hibp.mcp)
 * hand out an access token with no refresh token, so the connection dies when
 * the access token expires and can only be revived by signing in again.
 */

import { discoverOAuthServerInfo } from "@modelcontextprotocol/sdk/client/auth.js";
import type { FetchLike } from "@modelcontextprotocol/sdk/shared/transport.js";

const IDENTITY_SCOPES = new Set([
  "openid",
  "profile",
  "email",
  "phone",
  "address",
  "offline_access",
]);

/** True when every scope the authorization server lists is an OIDC identity scope. */
function offersOnlyIdentityScopes(offered: readonly string[]): boolean {
  return offered.length > 0 && offered.every((s) => IDENTITY_SCOPES.has(s));
}

/**
 * The scope to request when the authorization server offers refresh tokens
 * behind `offline_access`, or undefined to leave scope selection to the SDK.
 * Extends the resource's scope list. With none advertised, it requests just
 * openid + offline_access, but only when the authorization server lists no
 * API scope beyond the OIDC identity ones (Descript's Stytch: openid, profile,
 * email, phone, offline_access): then there is no API scope for the server's
 * defaults to lose. A server that does list API scopes is left to the SDK.
 */
export function scopeWithOfflineAccess(
  resourceScopes: readonly string[] | undefined,
  server: {
    scopes_supported?: readonly string[] | undefined;
    grant_types_supported?: readonly string[] | undefined;
  },
): string | undefined {
  const base = resourceScopes?.filter(Boolean) ?? [];
  const offered = server.scopes_supported ?? [];
  if (base.length === 0 && !offersOnlyIdentityScopes(offered)) return undefined;
  if (!offered.includes("offline_access")) return undefined;
  const grants = server.grant_types_supported;
  if (grants && !grants.includes("refresh_token")) return undefined;
  const wanted = [...base];
  // offline_access is an OIDC scope, defined only alongside openid.
  if (offered.includes("openid") && !wanted.includes("openid"))
    wanted.unshift("openid");
  if (!wanted.includes("offline_access")) wanted.push("offline_access");
  return wanted.join(" ");
}

/**
 * Discover the resource's and authorization server's metadata and pick the
 * scope for Connect. Best effort: any discovery failure leaves the choice to
 * the SDK, whose own discovery will report the real error.
 */
export async function connectScope(
  serverUrl: string,
  fetchFn: FetchLike,
): Promise<string | undefined> {
  try {
    const info = await discoverOAuthServerInfo(serverUrl, { fetchFn });
    if (!info.authorizationServerMetadata) return undefined;
    return scopeWithOfflineAccess(
      info.resourceMetadata?.scopes_supported,
      info.authorizationServerMetadata,
    );
  } catch {
    return undefined;
  }
}
