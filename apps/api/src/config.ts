import { z } from "zod";

import { normalizeSuffixes } from "./network-hosts.js";
import { tailnetOriginsFor } from "./tailnet-origins.js";
import { nonEmpty } from "./text.js";

const DEV_DATABASE_URL =
  "postgres://mcpgateway:mcpgateway@localhost:5436/mcpgateway";
const DEV_AUTH_SECRET = "dev-secret-do-not-use-in-prod";

const envSchema = z.object({
  DATABASE_URL: z.string().default(DEV_DATABASE_URL),
  BETTER_AUTH_SECRET: z.string().default(DEV_AUTH_SECRET),
  ENCRYPTION_KEY: z
    .string()
    .refine(
      (key) =>
        /^[A-Za-z0-9+/_-]{43}=?$/.test(key) &&
        Buffer.from(key, "base64").length === 32,
    ),
  API_URL: z.url().default("http://localhost:3001"),
  APP_URL: z.url().default("http://localhost:5173"),
  /** Comma-separated extra dashboard origins (e.g. an old hostname during a move). */
  EXTRA_APP_ORIGINS: z.string().default(""),
  /**
   * MagicDNS suffix of the tailnet the gateway's own apps are served on
   * (`<tailnet>.ts.net`, no leading dot). When set, the nodes `gateway`
   * (dashboard), `gateway-api` (this API) and `approvals` are accepted
   * ALONGSIDE the configured hosts: dashboard origin (CORS, trustedOrigins,
   * mutation Origin check), API origin (/mcp resource_metadata hint), WebAuthn
   * origin + RP id for approvals, and the approvals-token audience. Unset =
   * today's behaviour. Canonical URLs (API_URL, APP_URL, COOKIE_DOMAIN,
   * APPROVALS_APP_URL) stay explicit: see the configuration reference.
   */
  TS_TAILNET_SUFFIX: z.string().optional(),
  /**
   * Comma-separated extra origins the API itself is served on (e.g. the
   * tailscale serve name https://mcp-gateway.<tailnet>.ts.net). Requests whose
   * Host matches one get that origin in the /mcp 401 resource_metadata hint;
   * API_URL stays canonical for OAuth/auth. The live serve origin is added
   * automatically at runtime.
   */
  EXTRA_API_ORIGINS: z.string().default(""),
  COOKIE_DOMAIN: z.string().optional(),
  PORT: z.coerce.number().default(3001),
  /**
   * Interface to bind. Unset = Bun's default (IPv4 any). Set `::` when a
   * `ts-gateway-api` sidecar must reach the API over IPv6-only Railway private
   * networking (api.railway.internal).
   */
  TRUST_FORWARDED_FOR: z.enum(["true", "false"]).optional(),
  LISTEN_HOST: z.string().optional(),
  EMAIL_TRANSPORT: z.enum(["console", "resend"]).optional(),
  RESEND_API_KEY: z.string().optional(),
  EMAIL_FROM: z.string().default("mcp-gateway <mcp-gateway@localhost.test>"),
  OIDC_ISSUER: z.url().optional(),
  OIDC_CLIENT_ID: z.string().optional(),
  OIDC_CLIENT_SECRET: z.string().optional(),
  OIDC_PROVIDER_ID: z
    .string()
    .regex(/^[a-z0-9][a-z0-9_-]{0,63}$/)
    .default("oidc"),
  OIDC_ALLOWED_EMAILS: z.string().default(""),
  OIDC_ACCESS: z.enum(["allowlist", "issuer"]).default("allowlist"),
  OIDC_LABEL: z.string().default("Continue with SSO"),
  OIDC_TOKEN_AUTH_METHOD: z.enum(["basic", "post"]).default("basic"),
  // Backward-compatible env aliases. No built-in issuer.
  SHERWOOD_AUTH_CLIENT_ID: z.string().optional(),
  SHERWOOD_AUTH_CLIENT_SECRET: z.string().optional(),
  SHERWOOD_AUTH_ISSUER: z.url().optional(),
  TAILNET_ADMIN_EMAILS: z.string().default(""),
  /**
   * Comma-separated MagicDNS suffixes upstreams on the PERSONAL tailnet may
   * use (network-hosts.ts). Empty disables personal-tailnet upstream hosts.
   */
  TAILNET_PERSONAL_HOST_SUFFIXES: z.string().default(""),
  /** Email owners when a connection breaks (mcp/health-monitor.ts). */
  HEALTH_ALERT_EMAILS: z.enum(["on", "off"]).default("on"),
  /**
   * Discord webhook for security alerts (new network for a credential,
   * IP-lock denials, gateway:* writes, token lifecycle). Unset = log only.
   */
  SECURITY_ALERT_WEBHOOK_URL: z.url().optional(),
  /**
   * Authenticated /mcp HTTP requests per user per minute. Each tool call costs
   * several requests (initialize, initialized, tools/call), and one agent runs
   * many sessions at once (scheduled jobs, subagents, chat), so keep this high.
   */
  MCP_RATE_LIMIT_PER_MINUTE: z.coerce.number().int().positive().default(1200),
  /**
   * Tool approvals (approvals/): "shadow" (default) evaluates policies and
   * records every call that WOULD be gated, then runs it normally; "enforce"
   * holds gated calls for approval (only for users with a registered passkey;
   * others stay in shadow); "off" skips evaluation.
   */
  APPROVALS_MODE: z.enum(["off", "shadow", "enforce"]).default("shadow"),
  /** How long a gated call is held open before returning pending_approval. */
  APPROVAL_HOLD_SECONDS: z.coerce.number().int().min(0).max(100).default(60),
  /**
   * Auto approval mode's judge (approvals/judge.ts): a small Anthropic model
   * the gateway calls itself, with its own key. Without a key every auto-mode
   * call escalates to the normal approval card.
   */
  APPROVAL_JUDGE_API_KEY: z.string().min(20).optional(),
  APPROVAL_JUDGE_MODEL: z.string().min(3).default("claude-haiku-5-5"),
  /** shadow = the judge runs and its verdict is logged, a human still decides; live = approve verdicts run the call. */
  APPROVAL_JUDGE_ACTION: z.enum(["shadow", "live"]).default("shadow"),
  APPROVAL_JUDGE_TIMEOUT_MS: z.coerce
    .number()
    .int()
    .min(1000)
    .max(30_000)
    .default(8_000),
  /** Auto-approvals per token per hour before auto mode drops back to policy. */
  APPROVAL_JUDGE_MAX_PER_HOUR: z.coerce
    .number()
    .int()
    .min(1)
    .max(1_000)
    .default(300),
  /** Auto-approvals per AI-review auto-approve window per hour before the window ends. */
  APPROVAL_JUDGE_WINDOW_MAX_PER_HOUR: z.coerce
    .number()
    .int()
    .min(1)
    .max(1_000)
    .default(400),
  /**
   * Whether AI-review windows and auto mode judge BATCHES (approvals/batch.ts).
   * "off" (default): batches behave as before (only `all` windows wave them
   * through). Turned on only after `gateway:judge_backtest {batches:true}`
   * approves none of the batches he denied.
   */
  APPROVAL_JUDGE_BATCHES: z.enum(["off", "on"]).default("off"),
  /** Items of one batch judged at the same time. */
  APPROVAL_JUDGE_BATCH_CONCURRENCY: z.coerce
    .number()
    .int()
    .min(1)
    .max(32)
    .default(16),
  /** Time the judge gets for a whole batch; items it didn't finish hold the batch. */
  APPROVAL_JUDGE_BATCH_TIMEOUT_MS: z.coerce
    .number()
    .int()
    .min(5_000)
    .max(90_000)
    .default(60_000),
  /** How long an approval link (single request or batch) stays open, in hours. */
  APPROVAL_TTL_HOURS: z.coerce.number().positive().max(168).default(6),
  /**
   * Port of the loopback redirect (http://127.0.0.1:<port>/callback) used for
   * OAuth providers whose dynamic client registration rejects the gateway's
   * https callback. Nothing listens there: the owner pastes the address of the
   * page that fails to load into the dashboard. Keep it fixed so registrations
   * stay valid across reconnects.
   */
  OAUTH_LOOPBACK_PORT: z.coerce
    .number()
    .int()
    .min(1024)
    .max(65535)
    .default(47819),
  /**
   * WebAuthn relying-party id used to REGISTER new passkeys; defaults to
   * API_URL's hostname. Set to a shared parent domain so one
   * passkey works on the gateway and the approvals app.
   */
  WEBAUTHN_RP_ID: z.string().optional(),
  /**
   * Comma-separated RP ids accepted when VERIFYING assertions (switchover:
   * the old API-host id plus the new parent domain). The registration RP id
   * is always included.
   */
  WEBAUTHN_RP_IDS: z.string().default(""),
  /**
   * Comma-separated extra origins a WebAuthn ceremony may come from (the API
   * origin is always included), e.g. https://approvals.example.com.
   */
  WEBAUTHN_ORIGINS: z.string().default(""),
  /**
   * Base URL of the approvals app (the only approvals UI). Approval links in
   * MCP replies and external clients are <url>/r/<id> and <url>/b/<id>, and the
   * old /approvals pages redirect there.
   */
  APPROVALS_APP_URL: z.url().optional(),
  /**
   * Bearer tokens for the approvals Frontend API (/approvals/api/v1/*): JWT
   * access tokens from a configured issuer and JWKS. The default audience is
   * <API_URL>/approvals (plus the tailnet API origin, if configured).
   */
  APPROVALS_JWT_ISSUER: z.url().optional(),
  APPROVALS_JWT_JWKS_URL: z.url().optional(),
  /** Comma-separated: every resource identifier a token may be bound to. */
  APPROVALS_JWT_AUDIENCE: z.string().optional(),
  /** Exact HTTPS destinations approved for protocol v0.2 notifications. */
  APPROVAL_NOTIFY_URLS: z.string().optional(),
  /**
   * Signed-webhook approval notifiers (approvals/webhook.ts): JSON array of
   * {"name","url","secret"}. Empty (default) = none registered.
   */
  APPROVALS_WEBHOOKS: z.string().default(""),
  /**
   * Web Push (approvals/webpush.ts): VAPID key pair (base64url, from
   * `web-push generate-vapid-keys`) and the contact subject (mailto: or
   * https: URL; defaults to API_URL). Both keys unset = push is off.
   */
  VAPID_PUBLIC_KEY: z.string().optional(),
  VAPID_PRIVATE_KEY: z.string().optional(),
  VAPID_SUBJECT: z.string().optional(),
});

function cleanEnv(source: Record<string, string | undefined>) {
  return Object.fromEntries(
    Object.entries(source).filter(
      ([, value]) => value !== "" && value !== undefined,
    ),
  );
}

function isDeployedEnvironment(
  source: Record<string, string | undefined>,
): boolean {
  return (
    source.NODE_ENV === "production" ||
    Boolean(source.RAILWAY_ENVIRONMENT) ||
    Boolean(source.RAILWAY_PROJECT_ID)
  );
}

type Env = z.infer<typeof envSchema>;
type Tailnet = ReturnType<typeof tailnetOriginsFor>;

const list = (raw: string) =>
  raw
    .split(",")
    .map((v) => v.trim())
    .filter(Boolean);

const trimSlash = (url: string) => url.replace(/\/+$/, "");

/** Deduplicated origins of the trimmed, non-empty URLs. */
const originsOf = (urls: string[]) => [
  ...new Set(
    urls
      .map((origin) => origin.trim())
      .filter(Boolean)
      .map((origin) => new URL(origin).origin),
  ),
];

/** A deployed server must not run on the development defaults. */
function assertSafeDeployed(value: Env) {
  const invalid: string[] = [];
  if (
    value.DATABASE_URL === DEV_DATABASE_URL ||
    !value.DATABASE_URL.startsWith("postgres")
  )
    invalid.push("DATABASE_URL");
  if (
    value.BETTER_AUTH_SECRET === DEV_AUTH_SECRET ||
    value.BETTER_AUTH_SECRET.length < 32
  )
    invalid.push("BETTER_AUTH_SECRET");
  if (!value.API_URL.startsWith("https://")) invalid.push("API_URL");
  if (!value.APP_URL.startsWith("https://")) invalid.push("APP_URL");
  if (
    value.EMAIL_TRANSPORT !== "resend" ||
    typeof value.RESEND_API_KEY !== "string" ||
    value.RESEND_API_KEY === ""
  )
    invalid.push("EMAIL_TRANSPORT/RESEND_API_KEY");
  if (invalid.length > 0) {
    throw new Error(`Unsafe production configuration: ${invalid.join(", ")}`);
  }
}

/** The OIDC sign-in settings (all three secrets together, or none). */
function oidcSettings(value: Env, deployed: boolean) {
  const issuer = value.OIDC_ISSUER ?? value.SHERWOOD_AUTH_ISSUER;
  const clientId = value.OIDC_CLIENT_ID ?? value.SHERWOOD_AUTH_CLIENT_ID;
  const clientSecret =
    value.OIDC_CLIENT_SECRET ?? value.SHERWOOD_AUTH_CLIENT_SECRET;
  if (
    ((typeof issuer === "string" && issuer !== "") ||
      (typeof clientId === "string" && clientId !== "") ||
      (typeof clientSecret === "string" && clientSecret !== "")) &&
    !(
      typeof issuer === "string" &&
      issuer !== "" &&
      typeof clientId === "string" &&
      clientId !== "" &&
      typeof clientSecret === "string" &&
      clientSecret !== ""
    )
  )
    throw new Error(
      "Set OIDC_ISSUER, OIDC_CLIENT_ID and OIDC_CLIENT_SECRET together",
    );
  if (
    deployed &&
    typeof issuer === "string" &&
    issuer !== "" &&
    !issuer.startsWith("https://")
  )
    throw new Error("Unsafe production configuration: OIDC_ISSUER");
  const oidc =
    typeof issuer === "string" &&
    issuer !== "" &&
    typeof clientId === "string" &&
    clientId !== "" &&
    typeof clientSecret === "string" &&
    clientSecret !== ""
      ? {
          issuer,
          clientId,
          clientSecret,
          authentication: value.OIDC_TOKEN_AUTH_METHOD,
        }
      : null;
  return { issuer, oidc };
}

/** Verification of approver JWTs, when an issuer and JWKS URL are configured. */
function approvalsJwtSettings(
  value: Env,
  issuer: string | undefined,
  tailnet: Tailnet,
) {
  const approvalsJwtIssuer = value.APPROVALS_JWT_ISSUER ?? issuer;
  if (
    typeof approvalsJwtIssuer !== "string" ||
    approvalsJwtIssuer === "" ||
    typeof value.APPROVALS_JWT_JWKS_URL !== "string" ||
    value.APPROVALS_JWT_JWKS_URL === ""
  )
    return null;
  return {
    issuer: approvalsJwtIssuer,
    jwksUrl: value.APPROVALS_JWT_JWKS_URL,
    // Every API origin's /approvals resource (the token is bound to the one
    // the approvals app requests), or an explicit comma-separated list.
    audience:
      typeof value.APPROVALS_JWT_AUDIENCE === "string" &&
      value.APPROVALS_JWT_AUDIENCE !== ""
        ? list(value.APPROVALS_JWT_AUDIENCE)
        : [
            ...new Set(
              [value.API_URL, ...(tailnet ? [tailnet.api] : [])].map(
                (url) => `${trimSlash(url)}/approvals`,
              ),
            ),
          ],
  };
}

/** Web Push (VAPID) keys: both or neither. */
function vapidSettings(value: Env) {
  if (Boolean(value.VAPID_PUBLIC_KEY) !== Boolean(value.VAPID_PRIVATE_KEY))
    throw new Error(
      "Invalid server configuration: VAPID_PUBLIC_KEY and VAPID_PRIVATE_KEY go together",
    );
  const vapid =
    typeof value.VAPID_PUBLIC_KEY === "string" &&
    value.VAPID_PUBLIC_KEY !== "" &&
    typeof value.VAPID_PRIVATE_KEY === "string" &&
    value.VAPID_PRIVATE_KEY !== ""
      ? {
          publicKey: value.VAPID_PUBLIC_KEY,
          privateKey: value.VAPID_PRIVATE_KEY,
          subject: value.VAPID_SUBJECT ?? trimSlash(value.API_URL),
        }
      : null;
  // Push services reject any other subject, so fail at boot, not at first send.
  if (vapid && !/^(https:|mailto:)/.test(vapid.subject))
    throw new Error("Invalid server configuration: VAPID_SUBJECT");
  return vapid;
}

function loadConfig(source: Record<string, string | undefined>) {
  const deployed = isDeployedEnvironment(source);
  const parsed = envSchema.safeParse(cleanEnv(source));
  if (!parsed.success) {
    const fields = [
      ...new Set(parsed.error.issues.map((issue) => issue.path[0])),
    ]
      .filter(Boolean)
      .join(", ");
    throw new Error(`Invalid server configuration: ${fields}`);
  }
  const value = parsed.data;
  if (deployed) assertSafeDeployed(value);
  const tailnetAdminEmails = new Set(
    value.TAILNET_ADMIN_EMAILS.split(",")
      .map((email) => email.trim().toLowerCase())
      .filter(Boolean),
  );
  const personalHostSuffixes = normalizeSuffixes(
    value.TAILNET_PERSONAL_HOST_SUFFIXES.split(","),
  );
  const tailnet = tailnetOriginsFor(value.TS_TAILNET_SUFFIX);
  const appOrigins = originsOf([
    value.APP_URL,
    ...value.EXTRA_APP_ORIGINS.split(","),
    ...(tailnet ? [tailnet.ui] : []),
  ]);
  const apiOrigins = originsOf([
    value.API_URL,
    ...value.EXTRA_API_ORIGINS.split(","),
    ...(tailnet ? [tailnet.api] : []),
  ]);
  const webauthnRpId = value.WEBAUTHN_RP_ID ?? new URL(value.API_URL).hostname;
  const webauthnRpIds = [
    ...new Set([
      webauthnRpId,
      ...list(value.WEBAUTHN_RP_IDS),
      // ts.net is a public suffix: the RP id is the full node host.
      ...(tailnet ? [new URL(tailnet.approvals).hostname] : []),
    ]),
  ];
  const webauthnOrigins = [
    ...new Set([
      new URL(value.API_URL).origin,
      ...list(value.WEBAUTHN_ORIGINS).map((o) => new URL(o).origin),
      ...(tailnet ? [tailnet.approvals] : []),
    ]),
  ];
  const { issuer, oidc } = oidcSettings(value, deployed);
  if (
    deployed &&
    typeof value.APPROVALS_APP_URL === "string" &&
    value.APPROVALS_APP_URL !== "" &&
    !value.APPROVALS_APP_URL.startsWith("https://")
  )
    throw new Error("Unsafe production configuration: APPROVALS_APP_URL");
  const approvalsJwt = approvalsJwtSettings(value, issuer, tailnet);
  const vapid = vapidSettings(value);
  warnIfCookieDomainMisses(value.COOKIE_DOMAIN, [value.API_URL, value.APP_URL]);
  return {
    ...value,
    deployed,
    trustForwardedFor:
      value.TRUST_FORWARDED_FOR === undefined
        ? nonEmpty(source.RAILWAY_ENVIRONMENT) !== undefined ||
          nonEmpty(source.RAILWAY_PROJECT_ID) !== undefined
        : value.TRUST_FORWARDED_FOR === "true",
    oidc,
    tailnet,
    tailnetAdminEmails,
    personalHostSuffixes,
    appOrigins,
    apiOrigins,
    webauthnRpId,
    webauthnRpIds,
    webauthnOrigins,
    approvalsJwt,
    vapid,
  };
}

/**
 * A session cookie whose Domain doesn't cover the host that sets it is dropped
 * by the browser (sign-in silently fails). Warn, don't throw: a half-applied
 * hostname change must not crash-loop the API.
 */
function warnIfCookieDomainMisses(
  cookieDomain: string | undefined,
  origins: readonly string[],
) {
  if (typeof cookieDomain !== "string" || cookieDomain === "") return;
  const domain = cookieDomain.replace(/^\./, "").toLowerCase();
  const outside = origins
    .map((origin) => new URL(origin).hostname.toLowerCase())
    .filter((host) => host !== domain && !host.endsWith(`.${domain}`));
  if (outside.length > 0)
    console.warn(
      `[config] COOKIE_DOMAIN=${domain} does not cover ${[...new Set(outside)].join(", ")}: sign-in on those hosts will not stick`,
    );
}

export const config = loadConfig(process.env);

/** Console transport unless Resend is explicitly configured — dev never sends real mail. */
export const emailTransport: "console" | "resend" =
  config.EMAIL_TRANSPORT ??
  (typeof config.RESEND_API_KEY === "string" && config.RESEND_API_KEY !== ""
    ? "resend"
    : "console");
