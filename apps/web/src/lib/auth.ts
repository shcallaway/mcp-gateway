import { createAuthClient } from "better-auth/react";

import { API_URL } from "./api";

export const authClient = createAuthClient({
  baseURL: `${API_URL}/auth`,
});

export const { useSession, signOut } = authClient;

/**
 * An MCP client's authorization request that was sent to /login to sign in
 * (signed by the API's oauth-provider), as the API URL that resumes it once
 * there's a session: the API then shows the consent page. Null otherwise.
 */
export function pendingAuthorizationURL(search: string): string | null {
  const params = new URLSearchParams(search);
  if (!params.has("sig") || !params.has("client_id")) return null;
  for (const key of ["sig", "exp", "ba_iat", "ba_pl"]) params.delete(key);
  return `${API_URL}/auth/oauth2/authorize?${params}`;
}

/**
 * Sign in with the configured OIDC provider.
 * `callbackURL` resumes a pending MCP OAuth authorization, if any.
 */
export function signInWithOIDC(
  provider: string,
  callbackURL = window.location.origin,
) {
  return authClient.signIn.social({
    provider,
    callbackURL,
    errorCallbackURL: `${window.location.origin}/login`,
  });
}
