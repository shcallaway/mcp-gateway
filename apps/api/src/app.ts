import {
  oauthProviderAuthServerMetadata,
  oauthProviderOpenIdConfigMetadata,
} from "@better-auth/oauth-provider";
import { eq } from "drizzle-orm";
import { type Context, Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { cors } from "hono/cors";
import { HTTPException } from "hono/http-exception";
import { secureHeaders } from "hono/secure-headers";

import { APPROVER_PREFIX, approverMayCall } from "./approvals/approver-keys.js";
import { bearerToken } from "./approvals/bearer.js";
import { API_ORIGIN, MCP_OAUTH_SCOPES, MCP_RESOURCE, auth } from "./auth.js";
import { copyClientIp, withTrustedClientIp } from "./client-ip.js";
import { config } from "./config.js";
import { db } from "./db/client.js";
import { oauthClient } from "./db/schema.js";
import { dashboardMutationRejection } from "./http-policy.js";
import { describeError } from "./log.js";
import { handleMcpRequest } from "./mcp/handler.js";
import { CLIENT_METADATA_PATH, clientMetadataDocument } from "./mcp/oauth.js";
import {
  FixedWindowRateLimiter,
  rateLimitedResponse,
  requestIp,
} from "./rate-limit.js";
import { agentWsRoute } from "./routes/agent-ws.js";
import { approvalsRoute } from "./routes/approvals.js";
import { approverClientsRoute } from "./routes/approver-clients.js";
import { oauthClientsRoute } from "./routes/oauth-clients.js";
import { tailnetRoute } from "./routes/tailnet.js";
import { tokensRoute } from "./routes/tokens.js";
import { oauthCallbackRoute, upstreamsRoute } from "./routes/upstreams.js";

type Variables = { userId: string; userEmail: string };

export const app = new Hono<{ Variables: Variables }>();

// Replaces Hono's default handler, which console.errors the raw error — for a
// failed DB query that includes the bound params (e.g. a bearer token).
app.onError((err, c) => {
  if (err instanceof HTTPException) return err.getResponse();
  const reference = crypto.randomUUID();
  console.error(`[http:${reference}] request failed`, describeError(err));
  return c.json({ error: "internal server error", reference }, 500);
});

const strictHeaders = secureHeaders({
  contentSecurityPolicy: {
    defaultSrc: ["'none'"],
    frameAncestors: ["'none'"],
  },
  referrerPolicy: "no-referrer",
  strictTransportSecurity: config.deployed,
  xFrameOptions: "DENY",
});
app.use("*", strictHeaders);

app.use(
  "*",
  cors({
    origin: config.appOrigins,
    credentials: true,
  }),
);

// Never admit an approver credential to another auth surface, even when a
// session cookie is present. The approvals router verifies the actual key.
app.use("*", async (c, next) => {
  const token = bearerToken(c.req.header("authorization"));
  if (token?.startsWith(APPROVER_PREFIX) === true) {
    const base = "/approvals/api/v1";
    if (
      !c.req.path.startsWith(`${base}/`) ||
      !approverMayCall(c.req.method, c.req.path.slice(base.length))
    )
      return c.json({ error: "forbidden" }, 403, {
        "cache-control": "no-store",
      });
  }
  return next();
});

const tooLarge = (c: Context) => c.json({ error: "payload too large" }, 413);
app.use("/auth/*", bodyLimit({ maxSize: 64 * 1024, onError: tooLarge }));
app.use("/api/*", bodyLimit({ maxSize: 64 * 1024, onError: tooLarge }));
app.use("/approvals/*", bodyLimit({ maxSize: 64 * 1024, onError: tooLarge }));
app.use("/mcp", bodyLimit({ maxSize: 1024 * 1024, onError: tooLarge }));

const unauthenticatedLimiter = new FixedWindowRateLimiter();
app.use("/auth/:prefix{mcp|oauth2}/register", async (c, next) => {
  const decision = unauthenticatedLimiter.check(
    `dcr:${requestIp(c.req.raw.headers)}`,
    10,
    60_000,
  );
  if (!decision.allowed) {
    const { body, headers } = rateLimitedResponse(decision);
    return c.json(body, 429, headers);
  }
  return next();
});
app.use("/mcp", async (c, next) => {
  const decision = unauthenticatedLimiter.check(
    `mcp:${requestIp(c.req.raw.headers)}`,
    180,
    60_000,
  );
  if (!decision.allowed) {
    const { body, headers } = rateLimitedResponse(decision);
    return c.json(body, 429, headers);
  }
  return next();
});

app.get("/api/public-config", (c) =>
  c.json({
    oidcLabel: config.oidc ? config.OIDC_LABEL : null,
    oidcProviderId: config.oidc ? config.OIDC_PROVIDER_ID : null,
  }),
);
app.get("/health", (c) => c.json({ ok: true }));

// --- OAuth discovery for inbound MCP clients (RFC 8414 / RFC 9728) --------------
// Clients (claude.ai, MCP SDKs) look at the origin root — including path-suffixed
// probes like /.well-known/oauth-protected-resource/mcp — so serve them here.
// DPoP isn't advertised: /mcp accepts bearer tokens only.

const authServerMetadata = oauthProviderAuthServerMetadata(auth);
const openIdMetadata = oauthProviderOpenIdConfigMetadata(auth);

async function discovery(
  source: (request: Request) => Promise<Response>,
  request: Request,
): Promise<Response> {
  const response = await source(request);
  if (!response.ok) return response;
  const body = (await response.json()) as Record<string, unknown>;
  delete body.dpop_signing_alg_values_supported;
  return Response.json(body, {
    headers: { "Cache-Control": "public, max-age=300" },
  });
}

app.on(
  "GET",
  [
    "/.well-known/oauth-authorization-server",
    "/.well-known/oauth-authorization-server/*",
  ],
  (c) => discovery(authServerMetadata, c.req.raw),
);
app.get("/.well-known/openid-configuration", (c) =>
  discovery(openIdMetadata, c.req.raw),
);
app.on(
  "GET",
  [
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-protected-resource/*",
  ],
  (c) =>
    c.json(
      {
        resource: MCP_RESOURCE,
        authorization_servers: [API_ORIGIN],
        jwks_uri: `${API_ORIGIN}/auth/jwks`,
        scopes_supported: [...MCP_OAUTH_SCOPES],
        bearer_methods_supported: ["header"],
      },
      200,
      { "Cache-Control": "public, max-age=300" },
    ),
);

/** The same request at another /auth path (and optionally another query). */
function atPath(
  req: Request,
  pathname: string,
  init?: { search?: URLSearchParams; headers?: Headers; body?: string },
): Request {
  const url = new URL(req.url);
  url.pathname = pathname;
  if (init?.search) url.search = init.search.toString();
  const hasBody = req.method !== "GET" && req.method !== "HEAD";
  return copyClientIp(
    req,
    new Request(url.href, {
      method: req.method,
      headers: init?.headers ?? req.headers,
      body: hasBody ? (init?.body ?? req.body) : null,
      redirect: req.redirect,
    }),
  );
}

const authHandler = (req: Request) => auth.handler(withTrustedClientIp(req));

// Authorization always goes through the consent page: client registration is open
// (dynamic client registration), so without prompt=consent any registered client
// could silently mint a code off an existing dashboard session cookie — force it.
// Every grant is bound to the /mcp resource, so access tokens are JWTs with
// aud=<API_URL>/mcp. /auth/mcp/* are the better-auth 1.6 mcp plugin's endpoint
// paths, kept as aliases for clients that cached them.
app.get("/auth/:prefix{mcp|oauth2}/authorize", (c) => {
  const search = new URL(c.req.raw.url).searchParams;
  search.set("prompt", "consent");
  if (!search.has("resource")) search.set("resource", MCP_RESOURCE);
  return authHandler(atPath(c.req.raw, "/auth/oauth2/authorize", { search }));
});

app.post("/auth/:prefix{mcp|oauth2}/token", async (c) => {
  const req = c.req.raw;
  const type = req.headers.get("content-type") ?? "";
  if (!type.startsWith("application/x-www-form-urlencoded"))
    return authHandler(atPath(req, "/auth/oauth2/token"));
  const form = new URLSearchParams(await req.text());
  const headers = new Headers(req.headers);
  // Refresh tokens carried over from 1.6 have no recorded resource: bind the
  // rotated token to /mcp like every other grant.
  if (form.get("grant_type") === "refresh_token" && !form.has("resource"))
    form.set("resource", MCP_RESOURCE);
  // 1.6 took a confidential client's secret via Basic or POST; carried-over
  // clients are registered as client_secret_basic, so move a POSTed secret.
  const clientId = form.get("client_id");
  const secret = form.get("client_secret");
  if (
    typeof clientId === "string" &&
    clientId !== "" &&
    typeof secret === "string" &&
    secret !== "" &&
    !headers.has("authorization")
  ) {
    const [client] = await db
      .select({
        method: oauthClient.tokenEndpointAuthMethod,
        metadata: oauthClient.metadata,
      })
      .from(oauthClient)
      .where(eq(oauthClient.clientId, clientId))
      .limit(1);
    const legacy =
      (client?.metadata as { legacy_mcp?: unknown } | null)?.legacy_mcp ===
      true;
    if (legacy && client?.method === "client_secret_basic") {
      form.delete("client_secret");
      headers.set(
        "authorization",
        `Basic ${btoa(`${encodeURIComponent(clientId)}:${encodeURIComponent(secret)}`)}`,
      );
    }
  }
  headers.delete("content-length");
  return authHandler(
    atPath(req, "/auth/oauth2/token", { headers, body: form.toString() }),
  );
});

app.post("/auth/mcp/register", (c) =>
  authHandler(atPath(c.req.raw, "/auth/oauth2/register")),
);

// the configured OIDC provider: the auth service has the 1.6 callback path registered;
// better-auth 1.7 serves the callback at /auth/callback/:id.
app.on(["GET", "POST"], "/auth/oauth2/callback/:provider", (c) =>
  authHandler(atPath(c.req.raw, `/auth/callback/${c.req.param("provider")}`)),
);

app.on(["GET", "POST"], "/auth/*", (c) =>
  auth.handler(withTrustedClientIp(c.req.raw)),
);

// --- MCP endpoint (personal-access-token auth, not sessions) -------------------

app.all("/mcp", handleMcpRequest);

// --- local agent WebSocket (agent-scoped token auth) ----------------------------

app.route("/agent", agentWsRoute);

// --- OAuth provider redirects (owner session + browser-bound, expiring state) --

// Public Client ID Metadata Document: the gateway's client_id for upstream
// authorization servers without dynamic registration (MCP spec 2025-11-25).
app.get(CLIENT_METADATA_PATH, (c) => {
  const doc = clientMetadataDocument();
  if (!doc) return c.json({ error: "not_found" }, 404);
  return c.json(doc, 200, { "Cache-Control": "public, max-age=300" });
});

app.route("/oauth", oauthCallbackRoute);

// --- web approvals (own session gate + same-origin checks) ---------------------

app.route("/approvals", approvalsRoute);

// --- session gate for the dashboard API ----------------------------------------

app.use("/api/*", async (c, next) => {
  const session = await auth.api.getSession({ headers: c.req.raw.headers });
  if (!session) return c.json({ error: "unauthorized" }, 401);
  const rejection = dashboardMutationRejection(
    c.req.method,
    c.req.header("origin"),
    c.req.header("content-type"),
    config.appOrigins,
  );
  if (rejection) {
    return c.json({ error: rejection.error }, rejection.status);
  }
  c.set("userId", session.user.id);
  c.set("userEmail", session.user.email);
  return next();
});

app.route("/api/upstreams", upstreamsRoute);
app.route("/api/tokens", tokensRoute);
app.route("/api/approver-clients", approverClientsRoute);
app.route("/api/oauth-clients", oauthClientsRoute);
app.route("/api/tailnet", tailnetRoute);
