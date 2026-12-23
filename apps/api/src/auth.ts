import { oauthProvider } from "@better-auth/oauth-provider";
import { betterAuth } from "better-auth";
import { drizzleAdapter } from "better-auth/adapters/drizzle";
import { jwt } from "better-auth/plugins/jwt";

import { CLIENT_IP_HEADER } from "./client-ip";
import { config } from "./config";
import { db } from "./db/client";
import {
  account,
  jwks,
  oauthAccessToken,
  oauthClient,
  oauthClientAssertion,
  oauthClientResource,
  oauthConsent,
  oauthRefreshToken,
  oauthResource,
  rateLimit,
  session,
  user,
  verification,
} from "./db/schema";
import { OIDC_PROVIDER_ID, oidcPlugin } from "./oidc";
import { isNonEmpty } from "./strings.js";

const dashboardOIDC = config.oidc
  ? oidcPlugin({
      ...config.oidc,
      redirectURI: `${config.API_URL}/auth/oauth2/callback/${OIDC_PROVIDER_ID}`,
      listUsers: () => db.select({ id: user.id, email: user.email }).from(user),
    })
  : null;

/** Issuer (RFC 8414) and the protected resource tokens are bound to (RFC 8707). */
export const API_ORIGIN = new URL(config.API_URL).origin;
export const MCP_RESOURCE = `${API_ORIGIN}/mcp`;
export const MCP_OAUTH_SCOPES = [
  "openid",
  "profile",
  "email",
  "offline_access",
] as const;

export const auth = betterAuth({
  baseURL: config.API_URL,
  basePath: "/auth",
  secret: config.BETTER_AUTH_SECRET,
  trustedOrigins: config.appOrigins,
  database: drizzleAdapter(db, {
    provider: "pg",
    schema: {
      user,
      session,
      account,
      verification,
      jwks,
      oauthClient,
      oauthResource,
      oauthClientResource,
      oauthRefreshToken,
      oauthAccessToken,
      oauthConsent,
      oauthClientAssertion,
      rateLimit,
    },
  }),
  rateLimit: {
    enabled: true,
    storage: "database",
    window: 60,
    max: 100,
    customRules: {
      "/oauth2/register": { window: 60, max: 10 },
    },
  },
  databaseHooks: {
    user: {
      create: {
        // better-auth fills a missing name with ""; keep it NULL instead.
        before: (u) =>
          Promise.resolve(
            u.name ? undefined : { data: { ...u, name: undefined } },
          ),
      },
    },
  },
  account: {
    accountLinking: {
      enabled: true,
      trustedProviders: [OIDC_PROVIDER_ID],
      // The issuer must assert verified addresses and there is no
      // password sign-up, so link even if the local row is unverified.
      requireLocalEmailVerified: false,
    },
  },
  plugins: [
    ...(dashboardOIDC ? [dashboardOIDC] : []),
    // Signs MCP access tokens (JWT, aud = <API_URL>/mcp, iss = API_URL), verified
    // locally by mcp/handler.ts.
    jwt({
      jwt: { issuer: API_ORIGIN, audience: MCP_RESOURCE },
      disableSettingJwtHeader: true,
    }),
    /**
     * OAuth provider for inbound MCP clients (claude.ai custom connectors, etc.):
     * MCP-spec authorization with open dynamic client registration and PKCE.
     * Endpoints live under /auth/oauth2/* (app.ts keeps the 1.6 /auth/mcp/* paths
     * as aliases) — distinct from the /mcp MCP endpoint itself, which accepts the
     * issued access tokens alongside mcpgw_ PATs (see mcp/handler.ts). Discovery
     * metadata is served at the root /.well-known/* paths in app.ts.
     */
    oauthProvider({
      loginPage: `${config.APP_URL}/login`,
      // Every authorization stops at the dashboard's consent page. app.ts forces
      // prompt=consent onto /auth/oauth2/authorize so this can't be bypassed —
      // registration is open (DCR), so silent grants would let any registered
      // client mint codes off an existing dashboard session.
      consentPage: `${config.APP_URL}/oauth/consent`,
      scopes: [...MCP_OAUTH_SCOPES],
      grantTypes: ["authorization_code", "refresh_token"],
      allowDynamicClientRegistration: true,
      allowUnauthenticatedClientRegistration: true,
      clientRegistrationRequirePKCE: true,
      // Claude Code/Cursor register loopback or custom-scheme callbacks without
      // application_type; register those as native clients.
      clientRegistrationDefaultApplicationType: "infer",
      resources: [MCP_RESOURCE],
      // /mcp is the only resource: every client may target it, as with the 1.6
      // mcp plugin (clients carried over from 1.6 have no per-client links).
      enforcePerClientResources: false,
      clientRegistrationDefaultResources: [MCP_RESOURCE],
      accessTokenExpiresIn: 60 * 60,
      // The 1.6 mcp plugin's lifetime.
      refreshTokenExpiresIn: 7 * 86400,
      // Absorb a client's duplicate refresh (lost response, retries).
      refreshTokenReuseInterval: 30,
      codeExpiresIn: 600,
    }),
  ],
  advanced: {
    // Only the header app.ts sets from client-ip.ts (inbound copies are
    // stripped), so better-auth's rate limits key on the same trusted address.
    ipAddress: { ipAddressHeaders: [CLIENT_IP_HEADER] },
    useSecureCookies: config.deployed,
    ...(isNonEmpty(config.COOKIE_DOMAIN)
      ? {
          crossSubDomainCookies: {
            enabled: true,
            domain: config.COOKIE_DOMAIN,
          },
          defaultCookieAttributes: {
            sameSite: "lax" as const,
            secure: true,
          },
        }
      : {}),
  },
});
