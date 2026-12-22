import { sql } from "drizzle-orm";
import {
  bigint,
  boolean,
  check,
  index,
  integer,
  pgTable,
  primaryKey,
  text,
  timestamp,
  uniqueIndex,
} from "drizzle-orm/pg-core";
import type {
  ApprovalPolicyInput,
  AutoApproveKind,
  AutoApproveScopeEntry,
  ToolHealth,
} from "shared";

import type { ItemPreview, ItemState } from "../approvals/batch-core.js";
import { jsonb } from "../json-safe.js";
import { user, account } from "./schema-auth.js";

export * from "./schema-auth.js";

/** An MCP server this user has connected (search/execute-style or plain tools). */
export const upstreams = pgTable(
  "upstreams",
  {
    id: text("id").primaryKey(),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    slug: text("slug").notNull(),
    name: text("name").notNull(),
    /** What this server does — surfaced to agents in the search tool's server list. */
    description: text("description"),
    /**
     * Operator/agent-curated usage notes (quirks, exact enum values, gotchas).
     * Surfaced to every client in `search` results and on failed execute calls.
     */
    notes: text("notes"),
    /**
     * 'http': remote Streamable HTTP server at `url`.
     * 'agent': local stdio server provided by a connected local agent (docs/local-agent.md);
     *          `url` is null and reachability follows the agent's WebSocket presence.
     */
    transport: text("transport", { enum: ["http", "agent"] })
      .notNull()
      .default("http"),
    /** MCP endpoint URL for http upstreams; null for agent upstreams. */
    url: text("url"),
    /** 'bearer' (static token) or 'oauth' (MCP-spec authorization flow). */
    authType: text("auth_type").notNull().default("bearer"),
    /**
     * Which network the gateway dials this server through: 'public' (default),
     * 'org' (the DB-configured Organization tailnet) or 'personal' (the
     * env-configured personal tailnet). A tailnet network that is down errors;
     * it never falls back to a public dial.
     */
    network: text("network").notNull().default("public"),
    /**
     * Legacy column, superseded by `network`; kept for one release so a rollback
     * to the previous build still sees tailnet servers as tailnet servers
     * (written as network !== 'public'). Never read by current code. Drop in
     * a follow-up migration.
     */
    useTailnet: boolean("use_tailnet").notNull().default(false),
    /** Bearer token for the upstream, sealed with ENCRYPTION_KEY (crypto.ts). Null for oauth upstreams. */
    authTokenCiphertext: text("auth_token_ciphertext"),
    /** Sealed JSON OAuthClientInformation (pre-registered creds or dynamic registration result). */
    oauthClientInfoCiphertext: text("oauth_client_info_ciphertext"),
    /** Sealed JSON OAuthTokens (access + refresh). Presence = connected. */
    oauthTokensCiphertext: text("oauth_tokens_ciphertext"),
    /** Sealed PKCE code verifier, transient during an authorization flow. */
    oauthCodeVerifierCiphertext: text("oauth_code_verifier_ciphertext"),
    /** Pending flow's state param; callback looks the upstream up by this. */
    oauthState: text("oauth_state"),
    oauthStateCreatedAt: timestamp("oauth_state_created_at", {
      withTimezone: true,
    }),
    oauthBrowserNonceHash: text("oauth_browser_nonce_hash"),
    oauthAuthorizationUrlCiphertext: text("oauth_authorization_url_ciphertext"),
    /**
     * Where the provider sends the browser after consent:
     * 'gateway' (default): the gateway's own https callback (API_URL/oauth/callback).
     * 'loopback': http://127.0.0.1:<OAUTH_LOOPBACK_PORT>/callback (or localhost),
     *   for DCR providers that only accept loopback redirects. The page can't
     *   load; the owner pastes its address into the dashboard (oauth/complete).
     */
    oauthRedirectMode: text("oauth_redirect_mode").notNull().default("gateway"),
    /**
     * Loopback mode: per-server callback port override (null = the gateway's
     * OAUTH_LOOPBACK_PORT). For pre-registered clients pinned to one port.
     */
    oauthLoopbackPort: integer("oauth_loopback_port"),
    enabled: boolean("enabled").notNull().default(true),
    /**
     * Last-known connection health (shared UpstreamHealthStatus), recorded by
     * mcp/health.ts whenever the gateway talks to the server. Reason is a
     * log-safe, gateway-authored message — never raw upstream error text.
     */
    toolHealth: jsonb("tool_health").$type<ToolHealth>(),
    healthStatus: text("health_status").notNull().default("unknown"),
    healthReason: text("health_reason"),
    healthCheckedAt: timestamp("health_checked_at", { withTimezone: true }),
    healthOkAt: timestamp("health_ok_at", { withTimezone: true }),
    /** When healthStatus last changed. */
    healthSince: timestamp("health_since", { withTimezone: true }),
    /** Consecutive failed checks; reset on success. */
    healthFailures: integer("health_failures").notNull().default(0),
    /** Status the owner was last emailed about (null once healthy again) — dedupes alerts. */
    healthAlertedStatus: text("health_alerted_status"),
    healthAlertedAt: timestamp("health_alerted_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [
    uniqueIndex("upstreams_user_slug").on(t.userId, t.slug),
    check(
      "upstreams_network_valid",
      sql`${t.network} in ('public', 'org', 'personal')`,
    ),
    index("upstreams_oauth_state").on(t.oauthState),
  ],
);

/**
 * Gateway-wide Tailscale connection settings — a single row (id 'default').
 * The tailnet connection is process-global, unlike every other gateway
 * resource: upstreams with network 'org' dial through it regardless of owner.
 */
export const tailnetSettings = pgTable("tailnet_settings", {
  id: text("id").primaryKey(),
  /**
   * Owner: the user who configured the tailnet. Claimed on first write; only
   * this user may read/update the settings or dial upstreams through the
   * tailnet. Null = unclaimed (nobody can dial until someone configures it).
   */
  userId: text("user_id").references(() => user.id, { onDelete: "set null" }),
  enabled: boolean("enabled").notNull().default(false),
  /** Tailscale auth key, sealed with ENCRYPTION_KEY (crypto.ts). Write-only via the API. */
  authKeyCiphertext: text("auth_key_ciphertext"),
  /** Device hostname shown in the tailnet admin console. */
  hostname: text("hostname").notNull().default("mcp-gateway"),
  updatedAt: timestamp("updated_at", { withTimezone: true })
    .notNull()
    .defaultNow(),
});

/** Personal access token for the /mcp endpoint. Only the sha256 hash is stored. */
export const gatewayTokens = pgTable(
  "gateway_tokens",
  {
    id: text("id").primaryKey(),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    tokenHash: text("token_hash").notNull().unique(),
    /** First characters of the plaintext, for display ("mcpgw_ab12…"). */
    tokenPrefix: text("token_prefix").notNull(),
    /** Comma-separated scopes: "execute" (use upstreams), optionally "manage" (gateway:* config ops), "manage_gated" (same, every change held for approval) and "agent". */
    scopes: text("scopes").notNull().default("execute"),
    /** Null means all upstreams (backward-compatible); otherwise comma-separated slugs. */
    allowedUpstreamSlugs: text("allowed_upstream_slugs"),
    readOnly: boolean("read_only").notNull().default(false),
    /** Null = any source IP; otherwise comma-separated IPs/CIDRs the token works from. */
    allowedCidrs: text("allowed_cidrs"),
    /** Required in practice: resolveToken rejects rows without an expiry. */
    expiresAt: timestamp("expires_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
    lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
    revokedAt: timestamp("revoked_at", { withTimezone: true }),
  },
  (t) => [index("gateway_tokens_user").on(t.userId)],
);

/**
 * Append-only record of credential use: every execute (upstream and gateway:*),
 * IP-lock denials and token lifecycle events. Pruned after 90 days.
 */
export const auditEvents = pgTable(
  "audit_events",
  {
    id: text("id").primaryKey(),
    createdAt: timestamp("created_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
    userId: text("user_id"),
    /** "pat" | "oauth" | "session" */
    credentialKind: text("credential_kind", {
      enum: ["pat", "oauth", "session"],
    }).notNull(),
    /** gateway_tokens.id, oauth client_id, or the dashboard user id. */
    credentialId: text("credential_id").notNull(),
    credentialLabel: text("credential_label").notNull(),
    /** "execute" | "manage" | "denied_ip" | "token_created" | "token_revoked" | "token_updated" */
    event: text("event").notNull(),
    operation: text("operation"),
    ip: text("ip"),
    userAgent: text("user_agent"),
    /** approval_requests.id for approval_* events. */
    approvalRequestId: text("approval_request_id"),
    /** approval decisions: the frontend used (web | discord | webhook:<name>). */
    via: text("via"),
  },
  (t) => [
    index("audit_events_created").on(t.createdAt),
    index("audit_events_credential").on(t.credentialId, t.createdAt),
  ],
);

/** Network prefixes (/24 IPv4, /48 IPv6) each credential has been used from. */
export const credentialNetworks = pgTable(
  "credential_networks",
  {
    credentialId: text("credential_id").notNull(),
    network: text("network").notNull(),
    firstSeenAt: timestamp("first_seen_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
    lastSeenAt: timestamp("last_seen_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [primaryKey({ columns: [t.credentialId, t.network] })],
);

// ---- tool approvals (PRDs/MCP gateway tool approvals) -------------------------

/**
 * One approval policy per server (keyed by slug; "gateway" covers the built-in
 * gateway:* ops). Per-token overlays arrive in a later phase.
 */
export const approvalPolicies = pgTable(
  "approval_policies",
  {
    id: text("id").primaryKey(),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    upstreamSlug: text("upstream_slug").notNull(),
    policy: jsonb("policy").$type<ApprovalPolicyInput>().notNull(),
    /** "seed" for the PRD's starting policies, "user" once edited. */
    source: text("source").notNull().default("user"),
    createdAt: timestamp("created_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [
    uniqueIndex("approval_policies_user_slug").on(t.userId, t.upstreamSlug),
  ],
);

/**
 * A gated call. Args are pinned by hash; enforced requests keep the sealed
 * args (to run them after approval) and the sealed result. Shadow rows (mode
 * "shadow") record what WOULD have been gated and never store args.
 */
export const approvalRequests = pgTable(
  "approval_requests",
  {
    id: text("id").primaryKey(),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    upstreamSlug: text("upstream_slug").notNull(),
    /** Namespaced "<slug>:<operation>". */
    operationId: text("operation_id").notNull(),
    rule: text("rule").notNull(),
    strength: text("strength", { enum: ["any", "strong"] }).notNull(),
    /** "shadow" | "enforce" */
    mode: text("mode", { enum: ["shadow", "enforce"] }).notNull(),
    /** shadow | pending | approved | executing | done | failed | denied | expired */
    status: text("status", {
      enum: [
        "shadow",
        "pending",
        "approved",
        "executing",
        "skipped",
        "done",
        "failed",
        "denied",
        "expired",
      ],
    }).notNull(),
    argsHash: text("args_hash").notNull(),
    argsPreview: jsonb("args_preview"),
    /** Sealed {input, context}; null for shadow rows and after execution. */
    argsCiphertext: text("args_ciphertext"),
    credentialKind: text("credential_kind", {
      enum: ["pat", "oauth", "session"],
    }).notNull(),
    credentialId: text("credential_id").notNull(),
    credentialLabel: text("credential_label").notNull(),
    clientLabel: text("client_label"),
    readOnlyHint: boolean("read_only_hint"),
    createdAt: timestamp("created_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
    expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
    decidedAt: timestamp("decided_at", { withTimezone: true }),
    decidedBy: text("decided_by"),
    decisionMethod: text("decision_method"),
    /** Frontend the decision came through: web | discord | webhook:<name>. */
    decisionVia: text("decision_via"),
    executedAt: timestamp("executed_at", { withTimezone: true }),
    /** Sealed JSON {isError, content}. */
    resultCiphertext: text("result_ciphertext"),
    resultIsError: boolean("result_is_error"),
    /** approval_batches.id when this call was submitted in a batch. */
    batchId: text("batch_id").references(() => approvalBatches.id, {
      onDelete: "cascade",
    }),
    /** Position (0-based) in its batch's run order. */
    batchIndex: integer("batch_index"),
    /**
     * new_recipient rules: keyed hashes of the call's recipient values
     * (approvals/recipients.ts), recorded as known once the call succeeds.
     */
    recipientKeys: jsonb("recipient_keys").$type<string[]>(),
    /** Auto mode: the judge's one-line reason and the model that gave the verdict. */
    judgeReason: text("judge_reason"),
    judgeModel: text("judge_model"),
    /**
     * Auto-run calls that were items of a batch (approvals/batch.ts): the
     * batch they ran in. No foreign key: the row is written before the batch
     * row exists, and it is an audit record, not one of the batch's items.
     */
    autoBatchId: text("auto_batch_id"),
  },
  (t) => [
    index("approval_requests_user_created").on(t.userId, t.createdAt),
    index("approval_requests_status").on(t.status),
    index("approval_requests_batch").on(t.batchId, t.batchIndex),
  ],
);

/**
 * A loosened approval mode on one token (PRDs/MCP gateway approval modes).
 * Active while ended_at is null and expires_at is in the future; expiry,
 * a revert or a replacement ends it, and the token is back on its policies.
 * Rows stay as history (counts of waved-through calls come from
 * approval_requests.decision_via within [created_at, ended_at]).
 */
export const approvalModes = pgTable(
  "approval_modes",
  {
    id: text("id").primaryKey(),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    /** gateway_tokens.id the mode applies to. */
    credentialId: text("credential_id").notNull(),
    credentialLabel: text("credential_label").notNull(),
    /** Server slug the mode is limited to; "" = every server. */
    serverSlug: text("server_slug").notNull().default(""),
    /** read-only | auto | yolo */
    mode: text("mode", { enum: ["read-only", "auto", "yolo"] }).notNull(),
    createdAt: timestamp("created_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
    expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
    /** Who turned it on: the approver's user id, or the user id for a revert. */
    setBy: text("set_by").notNull(),
    /** Frontend that approved the enable: web | discord | webhook:<name>. */
    via: text("via").notNull(),
    approvalRequestId: text("approval_request_id"),
    endedAt: timestamp("ended_at", { withTimezone: true }),
    /** reverted | replaced | expired | circuit_breaker */
    endedReason: text("ended_reason"),
  },
  (t) => [
    index("approval_modes_user_credential").on(t.userId, t.credentialId),
    uniqueIndex("approval_modes_active")
      .on(t.userId, t.credentialId, t.serverSlug)
      .where(sql`${t.endedAt} is null`),
  ],
);

/**
 * Auto-approve windows (approvals/auto-approve.ts): a revocable grant that
 * lets gated calls on chosen servers run without a hold. Created only from
 * the approvals app's session or bearer with a passkey step-up, never over
 * MCP. The lifetime cap is enforced in code and again by the check below.
 */
export const autoApproveWindows = pgTable(
  "auto_approve_windows",
  {
    id: text("id").primaryKey(),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    /**
     * [{slug, tools?}]: servers the window covers, each optionally narrowed to
     * operation ids (no slug prefix). Empty = every server.
     */
    scope: jsonb("scope").$type<AutoApproveScopeEntry[]>().notNull(),
    createdAt: timestamp("created_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
    /** Null means there is no scheduled expiry. */
    expiresAt: timestamp("expires_at", { withTimezone: true }),
    /** One-tap turn-off (or a newer window replacing this one). */
    revokedAt: timestamp("revoked_at", { withTimezone: true }),
    /** Frontend that created it: web | approvals-app. */
    createdVia: text("created_via").notNull(),
    reason: text("reason"),
    /** "all" = run every covered call; "ai" = the judge reviews each. */
    kind: text("kind").$type<AutoApproveKind>().notNull().default("all"),
    /**
     * Claimed once by the expiry sweeper; only expiry sends a push.
     */
    endNotifiedAt: timestamp("end_notified_at", { withTimezone: true }),
  },
  (t) => [
    index("auto_approve_windows_user").on(t.userId, t.expiresAt),
    check(
      "auto_approve_windows_max",
      sql`${t.kind} in ('all', 'ai') and (${t.expiresAt} is null or ${t.expiresAt} between ${t.createdAt} + interval '1 minute' and ${t.createdAt} + interval '24 hours')`,
    ),
  ],
);

/**
 * Web Push subscriptions of the approvals frontend (approvals/webpush.ts):
 * one row per browser install (endpoint is unique), so the Vercel origin and
 * the tailnet node subscribe separately. The p256dh/auth keys are sealed.
 * Rows are deleted when the push service answers 404/410.
 */
export const pushSubscriptions = pgTable(
  "push_subscriptions",
  {
    id: text("id").primaryKey(),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    endpoint: text("endpoint").notNull().unique(),
    /** seal(JSON {p256dh, auth}). */
    keysSealed: text("keys_sealed").notNull(),
    /** Page origin the subscription was made on (X-Approvals-Origin), when known. */
    origin: text("origin"),
    label: text("label"),
    createdAt: timestamp("created_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
    /** Last time the push service accepted a send. */
    lastOkAt: timestamp("last_ok_at", { withTimezone: true }),
  },
  (t) => [index("push_subscriptions_user").on(t.userId)],
);

/**
 * An ordered set of calls submitted together (gateway:execute_batch,
 * PRDs/MCP gateway bulk approvals). Immutable after creation: gated items are
 * approval_requests rows (batch_id + batch_index); items without an enforced
 * request row (ungated items, or every item in shadow mode) keep their sealed
 * args in items_ciphertext and their run state in item_state.
 */
export const approvalBatches = pgTable(
  "approval_batches",
  {
    id: text("id").primaryKey(),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    title: text("title").notNull(),
    credentialKind: text("credential_kind", {
      enum: ["pat", "oauth", "session"],
    }).notNull(),
    credentialId: text("credential_id").notNull(),
    credentialLabel: text("credential_label").notNull(),
    clientLabel: text("client_label"),
    /** "off" | "shadow" | "enforce" */
    mode: text("mode", { enum: ["off", "shadow", "enforce"] }).notNull(),
    /** pending | running | done | partial | failed | denied | expired */
    status: text("status", {
      enum: [
        "pending",
        "running",
        "done",
        "partial",
        "failed",
        "denied",
        "expired",
      ],
    }).notNull(),
    /** sha256 over (batch id, [index, operation, args hash]...). */
    itemsDigest: text("items_digest").notNull(),
    /** Redacted per-item preview, in run order (see approvals/batch.ts). */
    itemsPreview: jsonb("items_preview").$type<ItemPreview[]>().notNull(),
    /** Sealed [{index, input, context}] for items without a request row. */
    itemsCiphertext: text("items_ciphertext"),
    /** {"<index>": {status, ranAt?, result?, isError?}} for those items. */
    itemState: jsonb("item_state")
      .$type<Record<string, ItemState>>()
      .notNull()
      .default({}),
    itemCount: integer("item_count").notNull(),
    gatedCount: integer("gated_count").notNull(),
    /** Strongest gated item's strength ("any" | "strong"), null if none. */
    strength: text("strength", { enum: ["any", "strong"] }),
    onError: text("on_error").notNull().default("stop"),
    createdAt: timestamp("created_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
    expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
    decidedAt: timestamp("decided_at", { withTimezone: true }),
    decidedBy: text("decided_by"),
    decisionMethod: text("decision_method"),
    /** Frontend the decision came through: web | discord | webhook:<name>. */
    decisionVia: text("decision_via"),
    startedAt: timestamp("started_at", { withTimezone: true }),
    finishedAt: timestamp("finished_at", { withTimezone: true }),
  },
  (t) => [
    index("approval_batches_user_created").on(t.userId, t.createdAt),
    index("approval_batches_status").on(t.status),
  ],
);

/**
 * Recipients a server's sends have already reached (new_recipient approval
 * rules). Only keyed hashes are stored (HMAC over the normalized value), never
 * the address or conversation id itself. A send whose recipient values are
 * all known runs without approval.
 */
export const knownRecipients = pgTable(
  "known_recipients",
  {
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    /** Server slug (renames follow the policy, see renamePolicySlug). */
    upstreamSlug: text("upstream_slug").notNull(),
    keyHash: text("key_hash").notNull(),
    /** "approved" (an approved send), "history" (backfill), "shadow". */
    source: text("source").notNull(),
    firstSeenAt: timestamp("first_seen_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
    lastSeenAt: timestamp("last_seen_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [primaryKey({ columns: [t.userId, t.upstreamSlug, t.keyHash] })],
);

/** WebAuthn passkeys for strong approvals. */
export const webauthnCredentials = pgTable(
  "webauthn_credentials",
  {
    /** base64url credential id. */
    id: text("id").primaryKey(),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    /** base64url COSE public key. */
    publicKey: text("public_key").notNull(),
    counter: bigint("counter", { mode: "number" }).notNull().default(0),
    transports: text("transports"),
    /**
     * Relying-party id the passkey was registered under; null = registered
     * before this column existed, under API_URL's hostname.
     */
    rpId: text("rp_id"),
    name: text("name").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
    lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
  },
  (t) => [index("webauthn_credentials_user").on(t.userId)],
);

export const approverKeys = pgTable("approver_keys", {
  id: text("id").primaryKey(),
  userId: text("user_id")
    .notNull()
    .references(() => user.id, { onDelete: "cascade" }),
  accountId: text("account_id")
    .notNull()
    .references(() => account.id, { onDelete: "cascade" }),
  verifier: text("verifier").notNull().unique(),
  label: text("label").notNull(),
  createdAt: timestamp("created_at", { withTimezone: true }).defaultNow(),
  lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
});

export const approvalNotifySubscriptions = pgTable(
  "approval_notify_subscriptions",
  {
    id: text("id").primaryKey(),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    accountId: text("account_id")
      .notNull()
      .references(() => account.id, { onDelete: "cascade" }),
    url: text("url").notNull(),
    label: text("label"),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow(),
    lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
    secretCiphertext: text("secret_ciphertext").notNull(),
  },
  (t) => [index("approval_notify_user").on(t.userId)],
);

export const approvalNotifyDeliveries = pgTable(
  "approval_notify_deliveries",
  {
    id: text("id").primaryKey(),
    subscriptionId: text("subscription_id")
      .notNull()
      .references(() => approvalNotifySubscriptions.id, {
        onDelete: "cascade",
      }),
    body: text("body").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
    nextAt: timestamp("next_at", { withTimezone: true }).notNull().defaultNow(),
    attempts: integer("attempts").notNull().default(0),
  },
  (t) => [
    index("approval_notify_due").on(t.nextAt),
    index("approval_notify_created").on(t.createdAt),
    index("approval_notify_delivery_subscription").on(t.subscriptionId),
  ],
);
