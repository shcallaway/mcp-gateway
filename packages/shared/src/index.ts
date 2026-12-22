import { z } from "zod";

import { approvalPolicySchema } from "./approvals.js";
import { upstreamSlugSchema } from "./slug.js";

export * from "./agent-protocol.js";
export { upstreamSlugSchema } from "./slug.js";
export * from "./approvals.js";
export * from "./approvals-api.js";

// ---- upstreams ---------------------------------------------------------------

export const upstreamAuthTypeSchema = z.enum(["none", "bearer", "oauth"]);
export type UpstreamAuthType = z.infer<typeof upstreamAuthTypeSchema>;

/**
 * Where an oauth upstream's provider redirects after consent: 'gateway' (the
 * gateway's https callback, automatic) or 'loopback' (http://127.0.0.1:<port>/callback;
 * the owner pastes the failed page's address into the dashboard). Connect
 * switches to loopback automatically when registration rejects the gateway callback.
 */
export const oauthRedirectModeSchema = z.enum(["gateway", "loopback"]);
export type OauthRedirectMode = z.infer<typeof oauthRedirectModeSchema>;
export const oauthLoopbackPortSchema = z.number().int().min(1024).max(65535);

/**
 * How the gateway reaches a server: 'http' (remote Streamable HTTP at `url`)
 * or 'agent' (local stdio server relayed by a connected local agent; no URL).
 * Agent upstreams are created by the agent's announcement, not the REST API.
 */
export type UpstreamTransport = "http" | "agent";

/**
 * Which network the gateway dials a server through:
 *  - public: the open internet (the default; never tailnet names).
 *  - org: the gateway's DB-configured outbound tailnet.
 *  - personal: the env-configured personal tailnet (*.ts.net names only).
 * A server on a tailnet whose connection is down errors; it never falls back
 * to a public dial.
 */
export const upstreamNetworkSchema = z.enum(["public", "org", "personal"]);
export type UpstreamNetwork = z.infer<typeof upstreamNetworkSchema>;
/**
 * The network an add/update input asks for. `useTailnet` is the deprecated
 * boolean this field replaced (true = org): still accepted so older callers
 * keep working. Undefined when neither field is present (an update that
 * leaves the network alone).
 */
export function networkOfInput(input: {
  network?: UpstreamNetwork | undefined;
  useTailnet?: boolean | undefined;
}): UpstreamNetwork | undefined {
  if (input.network !== undefined) return input.network;
  if (input.useTailnet === undefined) return undefined;
  return input.useTailnet ? "org" : "public";
}

const networkInputConsistent = (v: {
  network?: UpstreamNetwork | undefined;
  useTailnet?: boolean | undefined;
}) =>
  v.network === undefined ||
  v.useTailnet === undefined ||
  v.useTailnet === (v.network !== "public");

export const upstreamCreateSchema = z
  .strictObject({
    slug: upstreamSlugSchema,
    name: z.string().min(1).max(80),
    /** What the server does; shown on the dashboard and to agents in `search`. */
    description: z.string().max(200).optional(),
    /** Usage notes (quirks, gotchas); surfaced to agents in `search` and on failed calls. */
    notes: z.string().max(4000).optional(),
    url: z.url(),
    authType: upstreamAuthTypeSchema.default("bearer"),
    /** Which network to dial this server through (default public). */
    network: upstreamNetworkSchema.optional(),
    /** Legacy input: use `network`. true = "org", false = "public". */
    useTailnet: z.boolean().optional(),
    /** Required for bearer upstreams; ignored for oauth. */
    authToken: z.string().min(1).optional(),
    /** Optional pre-registered OAuth client; omit both to use dynamic registration. */
    oauthClientId: z.string().min(1).optional(),
    oauthClientSecret: z.string().min(1).optional(),
    /** OAuth redirect mode; omit for 'gateway' (Connect falls back to loopback on its own). */
    oauthRedirectMode: oauthRedirectModeSchema.optional(),
    /**
     * Loopback mode: port of http://127.0.0.1:<port>/callback, for providers
     * whose pre-registered client pins a specific loopback port. Omit for the
     * gateway default.
     */
    oauthLoopbackPort: oauthLoopbackPortSchema.optional(),
    /** Tool-approval policy (null/omitted = no approvals for this server). */
    approval: approvalPolicySchema.nullable().optional(),
  })
  .refine((v) => v.authType !== "bearer" || Boolean(v.authToken), {
    error: "authToken is required for bearer upstreams",
  })
  .refine(networkInputConsistent, {
    error: "network and useTailnet disagree — send only network",
  });

export const upstreamUpdateSchema = z
  .strictObject({
    slug: upstreamSlugSchema.optional(),
    name: z.string().min(1).max(80).optional(),
    /** Null clears the description. */
    description: z.string().max(200).nullable().optional(),
    /** Null clears the notes. */
    notes: z.string().max(4000).nullable().optional(),
    url: z.url().optional(),
    authToken: z.string().min(1).optional(),
    oauthClientId: z.string().min(1).optional(),
    oauthClientSecret: z.string().min(1).optional(),
    oauthRedirectMode: oauthRedirectModeSchema.optional(),
    /** Loopback callback port; null restores the gateway default. */
    oauthLoopbackPort: oauthLoopbackPortSchema.nullable().optional(),
    /** Which network to dial this server through. */
    network: upstreamNetworkSchema.optional(),
    /** Legacy input: use `network`. true = "org", false = "public". */
    useTailnet: z.boolean().optional(),
    enabled: z.boolean().optional(),
    /** Tool-approval policy; null removes it. */
    approval: approvalPolicySchema.nullable().optional(),
    /**
     * Keep the stored credentials when `url` or `network` changes. By default
     * a destination change wipes them so credentials never follow a URL to a
     * different host. Set this only when the new URL fronts the same app (a
     * tailnet rename, a public host moving onto its tailnet node): it needs the
     * owner's passkey approval and is refused without one.
     */
    keepCredentials: z.boolean().optional(),
  })
  .refine(networkInputConsistent, {
    error: "network and useTailnet disagree — send only network",
  });

export type UpstreamCreate = z.infer<typeof upstreamCreateSchema>;
export type UpstreamUpdate = z.infer<typeof upstreamUpdateSchema>;

/**
 * Last-known health of a connection, recorded whenever the gateway talks to it
 * (catalog fetches, calls, the background monitor, Test, OAuth flows):
 *  - ok: catalog connectivity verified (displayed as connected)
 *  - healthy: a real tool call succeeded recently with no later tool errors
 *  - degraded: consecutive tool errors across multiple operations
 *  - disabled: configured but intentionally unavailable
 *  - needs_auth: credentials missing, expired, or rejected — reconnect / replace the token
 *  - unreachable: network failure, timeout, or a 5xx from the server
 *  - offline: local server whose agent isn't connected
 *  - no_operations: reachable, but exposes nothing callable
 *  - error: reachable but failing in some other way (bad URL, incompatible server, blocked by policy)
 *  - unknown: not checked yet
 */
export const upstreamHealthStatuses = [
  "ok",
  "healthy",
  "degraded",
  "disabled",
  "needs_auth",
  "unreachable",
  "offline",
  "no_operations",
  "error",
  "unknown",
] as const;
export type UpstreamHealthStatus = (typeof upstreamHealthStatuses)[number];

/** Statuses that mean a connection needs the user's attention. */
export const attentionStatuses: readonly UpstreamHealthStatus[] = [
  "degraded",
  "needs_auth",
  "unreachable",
  "offline",
  "no_operations",
  "error",
];

export function needsAttention(status: UpstreamHealthStatus): boolean {
  return attentionStatuses.includes(status);
}

/** Short human label for a health status. */
export const HEALTH_LABEL: Record<UpstreamHealthStatus, string> = {
  ok: "connected",
  healthy: "healthy",
  degraded: "recent calls failing",
  disabled: "disabled",
  needs_auth: "needs auth",
  unreachable: "unreachable",
  offline: "offline",
  no_operations: "no operations",
  error: "failing",
  unknown: "not checked",
};

export const toolHealthSchema = z.object({
  degradedSince: z.string().nullish(),
  checkedAt: z.string().nullable(),
  lastOkAt: z.string().nullable(),
  consecutiveErrors: z.number(),
  failedOperations: z.array(z.string()),
  /**
   * A call was rejected for its credentials (not just a missing scope). Sticky:
   * it holds the connection at needs_auth until a reconnect, or a successful
   * call of each operation listed, so catalog fetches and unrelated successes
   * (servers with public operations) cannot hide it.
   */
  authFailure: z
    .object({
      at: z.string(),
      operations: z.array(z.string()),
      reason: z.string(),
    })
    .optional(),
});
export type ToolHealth = z.infer<typeof toolHealthSchema>;

export const upstreamHealthSchema = z.object({
  connectivityStatus: z.enum(upstreamHealthStatuses).optional(),
  tool: toolHealthSchema.optional(),
  status: z.enum(upstreamHealthStatuses),
  /** Human-readable, log-safe explanation of a non-ok status. */
  reason: z.string().nullable(),
  /** What to do about it, e.g. "Reconnect it in the dashboard". */
  fix: z.string().nullable(),
  /** When the gateway last talked to the server (ISO); null if never. */
  checkedAt: z.string().nullable(),
  /** Last successful connectivity check (ISO); tool.lastOkAt tracks real tool success. */
  lastOkAt: z.string().nullable(),
  /** When the current status began (ISO); null if unknown. */
  since: z.string().nullable(),
});
export type UpstreamHealth = z.infer<typeof upstreamHealthSchema>;

/** Upstream as returned by the API — credentials never leave the server. */
export const upstreamViewSchema = z.object({
  id: z.string(),
  slug: z.string(),
  name: z.string(),
  description: z.string().nullable(),
  /**
   * Operator/agent-curated usage notes. Unlike `description` (what the server
   * does, for routing), notes capture how to use it well: quirks, exact enum
   * values, gotchas learned from experience.
   */
  notes: z.string().nullable(),
  transport: z.enum(["http", "agent"]),
  /** Null for agent upstreams (they have no URL; the agent relays stdio). */
  url: z.string().nullable(),
  authType: upstreamAuthTypeSchema,
  /** Which network the gateway dials this server through. */
  network: upstreamNetworkSchema,
  /** For oauth upstreams: whether tokens are stored (i.e. Connect has completed). */
  oauthConnected: z.boolean(),
  /** For oauth upstreams: how the provider's consent redirect comes back. */
  oauthRedirectMode: oauthRedirectModeSchema,
  /** Loopback mode: the callback port in use (per-server override or default). */
  oauthLoopbackPort: z.number(),
  /**
   * Loopback mode only: a Connect is in progress and waiting for the owner to
   * paste the address of the page the provider redirected to.
   */
  oauthAwaitingPaste: z.boolean(),
  /**
   * Operations the gateway last saw from this server, read from its in-memory
   * catalog cache; null if it hasn't been probed since the gateway started.
   * A connected server reporting 0 exposes no callable operations: "connected"
   * (credentials stored) is not the same as "usable".
   */
  operationCount: z.number().nullable(),
  /**
   * Whether the server is query-first: it exposes a search/execute catalog but
   * returns nothing for an empty query, so it can't be crawled; operations are
   * discovered by searching with a term. Null when not probed this run.
   */
  queryFirst: z.boolean().nullable(),
  /** For agent upstreams: whether the providing agent is connected right now. Null for http. */
  online: z.boolean().nullable(),
  enabled: z.boolean(),
  /** Last-known connection health (live agent presence and OAuth state applied). */
  health: upstreamHealthSchema,
  /** Enabled and in a status that needs the user's attention. */
  attention: z.boolean(),
  createdAt: z.string(),
});
export type UpstreamView = z.infer<typeof upstreamViewSchema>;

export const upstreamTestResultSchema = z.object({
  ok: z.boolean(),
  operations: z.number().optional(),
  /** How the gateway talks to this server: search/execute dialect or plain MCP tools. */
  mode: z.enum(["gateway", "tools"]).optional(),
  /** True when the server is query-first (empty query yields no catalog; search by term). */
  queryFirst: z.boolean().optional(),
  error: z.string().optional(),
  /** Health recorded by this test. */
  health: upstreamHealthSchema.optional(),
});
export type UpstreamTestResult = z.infer<typeof upstreamTestResultSchema>;

export const catalogOperationSchema = z.object({
  operation_id: z.string(),
  description: z.string(),
  title: z.string().optional(),
  read_only: z.boolean().optional(),
  destructive: z.boolean().optional(),
  input_schema: z.unknown().optional(),
});
export type CatalogOperation = z.infer<typeof catalogOperationSchema>;

/** Response of GET /api/upstreams/:id/operations. */
export const upstreamOperationsResultSchema = z.object({
  mode: z.enum(["gateway", "tools"]),
  operations: z.array(catalogOperationSchema),
  /** The server's own MCP initialize instructions, when it publishes them. */
  instructions: z.string().optional(),
});
export type UpstreamOperationsResult = z.infer<
  typeof upstreamOperationsResultSchema
>;

/** Response of POST /api/upstreams/:id/oauth/start. */
export const oauthStartResultSchema = z.object({
  /** Provider consent URL to send the browser to; absent if already authorized. */
  url: z.string().optional(),
  connected: z.boolean().optional(),
  /**
   * 'loopback': the consent page redirects to a local address that won't load;
   * finish with POST /api/upstreams/:id/oauth/complete {callback_url}.
   */
  redirectMode: oauthRedirectModeSchema.optional(),
});
export type OauthStartResult = z.infer<typeof oauthStartResultSchema>;

/** Body of POST /api/upstreams/:id/oauth/complete. */
export const oauthCompleteSchema = z.strictObject({
  /** Full address of the page the provider redirected to after consent. */
  callback_url: z.string().min(1).max(8000),
});

// ---- tailnet (gateway-wide Tailscale connection) --------------------------------

export const tailnetSettingsUpdateSchema = z.strictObject({
  /** Join (true) or leave (false) the tailnet. */
  enabled: z.boolean().optional(),
  /** Tailscale auth key (write-only — never returned). Null clears it. */
  authKey: z.string().min(1).nullable().optional(),
  /** Device hostname shown in the tailnet admin console. */
  hostname: z
    .string()
    .min(1)
    .max(63)
    .regex(/^[a-z0-9][a-z0-9-]*$/, "lowercase letters, digits, dashes")
    .optional(),
});
export type TailnetSettingsUpdate = z.infer<typeof tailnetSettingsUpdateSchema>;

/** Live state of one outbound tailnet connection (never includes keys). */
export const tailnetNetworkStateSchema = z.object({
  /** Whether the connection is set up (org: enabled in Settings; personal: TS_SERVE_AUTHKEY present). */
  configured: z.boolean(),
  status: z.enum(["disabled", "starting", "connected", "error"]),
  /** Present when status is "error". */
  error: z.string().optional(),
  /** This node's tailnet DNS name, when connected. */
  dnsName: z.string().optional(),
  /** This node's tailnet IPs, when connected. */
  ips: z.array(z.string()).optional(),
  /** Host suffixes upstreams on this network may use; null = unrestricted (org keeps its prior behavior). */
  hostSuffixes: z.array(z.string()).nullable(),
});
export type TailnetNetworkState = z.infer<typeof tailnetNetworkStateSchema>;

/**
 * Gateway-wide Tailscale connection state; the auth key never leaves the
 * server. The top-level fields describe the DB-configured org connection
 * (unchanged); `networks` reports every outbound network side by side.
 */
export const tailnetViewSchema = z.object({
  /** Per-network state: the org and personal outbound connections. */
  networks: z.object({
    org: tailnetNetworkStateSchema,
    personal: tailnetNetworkStateSchema,
  }),
  enabled: z.boolean(),
  /** Whether an auth key is stored (the key itself is write-only). */
  authKeySet: z.boolean(),
  hostname: z.string(),
  status: z.enum(["disabled", "starting", "connected", "error"]),
  /** Present when status is "error". */
  error: z.string().optional(),
  /** This node's tailnet DNS name, when connected. */
  dnsName: z.string().optional(),
  /** This node's tailnet IPs, when connected. */
  ips: z.array(z.string()).optional(),
});
export type TailnetView = z.infer<typeof tailnetViewSchema>;

// ---- gateway access tokens -----------------------------------------------------

export const MAX_TOKEN_DAYS = 90;
export const MAX_MANAGE_TOKEN_DAYS = 7;

/** Parse "1.2.3.4", "1.2.3.0/24", "2001:db8::1" or "2001:db8::/48"; null if invalid. */
export function parseCidr(
  value: string,
): { address: string; prefix: number; family: "ipv4" | "ipv6" } | null {
  const trimmed = value.trim();
  const [address = "", prefixText, ...rest] = trimmed.split("/");
  if (rest.length > 0 || address.length === 0) return null;
  const family = ipFamily(address);
  if (!family) return null;
  const max = family === "ipv4" ? 32 : 128;
  if (prefixText === undefined) return { address, prefix: max, family };
  if (!/^\d{1,3}$/.test(prefixText)) return null;
  const prefix = Number(prefixText);
  if (prefix < 0 || prefix > max) return null;
  return { address, prefix, family };
}

function ipFamily(address: string): "ipv4" | "ipv6" | null {
  if (/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.test(address)) {
    return address.split(".").every((part) => Number(part) <= 255)
      ? "ipv4"
      : null;
  }
  if (address.includes(":") && /^[0-9a-fA-F:.]+$/.test(address)) {
    return URL.canParse(`http://[${address}]/`) ? "ipv6" : null;
  }
  return null;
}

export const cidrSchema = z
  .string()
  .max(64)
  .refine((value) => parseCidr(value) !== null, {
    error: "must be an IP address or CIDR (e.g. 203.0.113.7 or 203.0.113.0/24)",
  })
  .transform((value) => value.trim());

export const tokenCreateSchema = z
  .strictObject({
    name: z.string().min(1).max(80),
    /** Allows this token to call the hosted /mcp gateway. */
    execute: z.boolean().default(true),
    /** Grants the gateway:* management operations (add/remove/edit servers) over MCP. */
    manage: z.boolean().default(false),
    /**
     * Approval-gated management: gateway:* reads run freely, every change is
     * held for the owner's approval (passkey for risky ones). Unlike
     * "manage", allowed on long-lived tokens.
     */
    manageGated: z.boolean().default(false),
    /** Allows connecting a local agent (apps/agent) that provides local stdio servers. */
    agent: z.boolean().default(false),
    /** Omit for all upstreams; otherwise limit this token to the named slugs. */
    upstreamSlugs: z.array(upstreamSlugSchema).max(100).optional(),
    /** Refuse operations unless the upstream explicitly marks them read-only. */
    readOnly: z.boolean().default(false),
    /**
     * Every token expires: at most 90 days, and at most 7 days when it carries
     * the "manage" scope (gateway:* config ops are the highest-risk power).
     */
    expiresInDays: z.number().int().min(1).max(MAX_TOKEN_DAYS).optional(),
    /**
     * Optional network lock: when set, the token only works from these source
     * IPs/CIDRs (e.g. a client's static egress IP). Omit for no IP restriction.
     */
    allowedCidrs: z.array(cidrSchema).min(1).max(20).optional(),
  })
  .superRefine((value, ctx) => {
    if (
      value.manage &&
      value.expiresInDays !== undefined &&
      value.expiresInDays > MAX_MANAGE_TOKEN_DAYS
    ) {
      ctx.addIssue({
        code: "custom",
        path: ["expiresInDays"],
        message: `tokens with the manage scope expire within ${MAX_MANAGE_TOKEN_DAYS} days`,
      });
    }
  })
  // gateway:* ops ride the /mcp connection, which requires "execute": a
  // manage-only token could never use the power it was created for.
  .transform((value) =>
    value.manage || value.manageGated ? { ...value, execute: true } : value,
  );

/**
 * Change a token: its IP allowlist (null removes the restriction) and/or the
 * approval-gated management scope.
 */
export const tokenUpdateSchema = z
  .strictObject({
    allowedCidrs: z.array(cidrSchema).min(1).max(20).nullable().optional(),
    manageGated: z.boolean().optional(),
  })
  .refine(
    (value) =>
      value.allowedCidrs !== undefined || value.manageGated !== undefined,
    { error: "nothing to update" },
  );

/** Default expiry for a token with the given scopes (the maximum allowed). */
export function defaultTokenDays(manage: boolean): number {
  return manage ? MAX_MANAGE_TOKEN_DAYS : MAX_TOKEN_DAYS;
}

export const oauthClientPolicySchema = z.strictObject({
  /** Null preserves full upstream access; an array narrows the client. */
  upstreamSlugs: z.array(upstreamSlugSchema).max(100).nullable(),
  readOnly: z.boolean(),
});

export type TokenScope = "execute" | "manage" | "manage_gated" | "agent";

export const TOKEN_SCOPES: readonly TokenScope[] = [
  "execute",
  "manage",
  "manage_gated",
  "agent",
];

export const gatewayTokenViewSchema = z.object({
  id: z.string(),
  name: z.string(),
  prefix: z.string(),
  scopes: z.array(z.enum(["execute", "manage", "manage_gated", "agent"])),
  allowedUpstreamSlugs: z.array(z.string()).nullable(),
  readOnly: z.boolean(),
  /** Null = usable from any IP. */
  allowedCidrs: z.array(z.string()).nullable(),
  expiresAt: z.string().nullable(),
  createdAt: z.string(),
  lastUsedAt: z.string().nullable(),
});
export type GatewayTokenView = z.infer<typeof gatewayTokenViewSchema>;

/** Returned once, on creation only. */
export const gatewayTokenCreatedSchema = gatewayTokenViewSchema.extend({
  token: z.string(),
});
export type GatewayTokenCreated = z.infer<typeof gatewayTokenCreatedSchema>;

// ---- catalog (normalized across upstream search/execute dialects) -------------

/**
 * Upstreams speak slightly different dialects (spotify: operationId/inputSchema,
 * instagram: operation_id/input_schema + title/read_only/destructive). The
 * gateway normalizes to this shape; optional fields are absent when an
 * upstream doesn't report them.
 */

export interface SearchResult {
  total: number;
  operations: CatalogOperation[];
  warnings?: string[];
}
