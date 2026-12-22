import { z } from "zod";

import {
  approvalPolicySchema,
  approvalStrengthSchema,
  MAX_BATCH_ITEMS,
} from "./approvals.js";
import { upstreamSlugSchema } from "./slug.js";

/**
 * Approvals Frontend API v1 (/approvals/api/v1/*): the contract every
 * approvals frontend (the approvals app, later Dispatch) uses to read
 * approvals and submit decisions. The gateway stays the only approval engine;
 * these are the wire shapes, published as JSON Schema at
 * GET /approvals/api/v1/schema so frontends generate their types from it.
 */

export const APPROVALS_API_VERSION = "v1";

const iso = z.string().describe("ISO 8601 timestamp");

/** Frontends that may decide a request (policy + strength decide). */
export const approvalMethodSchema = z
  .string()
  .describe('"web" (always), "discord" (any-strength only), "webhook:<name>"');

export const requestStatusSchema = z.enum([
  "shadow",
  "pending",
  "approved",
  "executing",
  "done",
  "failed",
  "denied",
  "expired",
  "skipped",
]);

export const batchStatusSchema = z.enum([
  "pending",
  "running",
  "done",
  "partial",
  "failed",
  "denied",
  "expired",
]);

export const batchItemStatusSchema = z.enum([
  "pending",
  "approved",
  "running",
  "done",
  "failed",
  "skipped",
  "denied",
  "expired",
]);

/** One gated call. Args are only ever shown redacted; args_hash pins them. */
export const approvalRequestV1Schema = z.object({
  kind: z.literal("request"),
  id: z.string(),
  operation: z.string().describe('"<server slug>:<operation>"'),
  slug: z.string(),
  status: requestStatusSchema,
  mode: z.enum(["shadow", "enforce"]),
  strength: approvalStrengthSchema,
  rule: z.string(),
  rule_label: z.string(),
  requested_by: z.string(),
  client: z.string().nullable(),
  read_only: z.boolean().nullable(),
  args_hash: z.string(),
  args_preview: z.unknown(),
  created_at: iso,
  expires_at: iso,
  decided_at: iso.nullable(),
  decision_method: z.string().nullable(),
  decision_via: z.string().nullable(),
  executed_at: iso.nullable(),
  batch_id: z.string().nullable(),
  batch_index: z.number().int().nullable(),
  /** Methods that may decide it now (empty once it isn't pending). */
  methods: z.array(approvalMethodSchema),
  /** Approving needs a passkey assertion (strength strong). */
  passkey_required: z.boolean(),
  /** Link to the request on the approvals frontend. */
  url: z.string(),
  /** Why the AI reviewer held this call for you (kind "ai" windows and auto mode); null otherwise. */
  judge_reason: z.string().nullable(),
});

export const approvalBatchItemV1Schema = z.object({
  index: z.number().int().describe("1-based run position"),
  operation: z.string(),
  note: z.string().nullable(),
  gated: z.boolean(),
  /** Request id for enforced gated items (the ids to select). */
  request_id: z.string().nullable(),
  status: batchItemStatusSchema,
  rule: z.string(),
  rule_label: z.string(),
  strength: approvalStrengthSchema,
  read_only: z.boolean().nullable(),
  args_hash: z.string(),
  args_preview: z.unknown(),
  ran_at: iso.nullable(),
  /** Whether a finished item returned an error (results stay agent-side). */
  is_error: z.boolean().nullable(),
  /**
   * What the AI reviewer said about this item when it reviewed the batch
   * (null = not reviewed). `escalate` = it flagged the item and the whole
   * batch was held for him; `approve` = it found the item fine.
   */
  judge: z
    .object({ verdict: z.enum(["approve", "escalate"]), reason: z.string() })
    .nullable(),
});

/** An ordered set of calls submitted together (gateway:execute_batch). */
export const approvalBatchV1Schema = z.object({
  kind: z.literal("batch"),
  id: z.string(),
  title: z.string(),
  status: batchStatusSchema,
  strength: approvalStrengthSchema.nullable(),
  item_count: z.number().int(),
  gated_count: z.number().int(),
  requested_by: z.string(),
  client: z.string().nullable(),
  created_at: iso,
  expires_at: iso,
  decided_at: iso.nullable(),
  decision_method: z.string().nullable(),
  decision_via: z.string().nullable(),
  methods: z.array(approvalMethodSchema),
  passkey_required: z.boolean(),
  url: z.string(),
  /** Items the AI reviewer flagged (0 = none flagged or not reviewed). */
  judge_flagged: z.number().int(),
  items: z.array(approvalBatchItemV1Schema),
});

export const approvalListV1Schema = z.object({
  status: z.enum(["pending", "recent"]),
  requests: z.array(approvalRequestV1Schema),
  batches: z.array(approvalBatchV1Schema),
});

export const passkeyV1Schema = z.object({
  id: z.string(),
  name: z.string(),
  rp_id: z.string(),
  created_at: iso,
  last_used_at: iso.nullable(),
});

export const passkeyListV1Schema = z.object({
  /** Effective approvals mode for this user (enforce needs a passkey). */
  mode: z.enum(["off", "shadow", "enforce"]),
  configured_mode: z.enum(["off", "shadow", "enforce"]),
  /** RP id new passkeys are registered under. */
  rp_id: z.string(),
  passkeys: z.array(passkeyV1Schema),
});

export const policyListV1Schema = z.object({
  policies: z.array(
    z.object({ slug: z.string(), policy: approvalPolicySchema }),
  ),
});

// ---- request bodies ------------------------------------------------------------

/** WebAuthn assertion (AuthenticationResponseJSON) from navigator.credentials.get. */
const assertionSchema = z
  .unknown()
  .describe("WebAuthn AuthenticationResponseJSON");

export const requestDecisionV1Schema = z.object({
  decision: z.enum(["approved", "denied"]),
  assertion: assertionSchema.optional(),
});

/** Request ids a selection may carry: up to a whole batch (MAX_BATCH_ITEMS). */
const selectionIdsSchema = z
  .array(z.string().min(1).max(100))
  .max(MAX_BATCH_ITEMS);

/** Batch/multi selection: request ids of gated items (itemIds; `selected` is the legacy name). */
export const selectionV1Schema = z.object({
  itemIds: selectionIdsSchema.min(1).optional(),
  selected: selectionIdsSchema.min(1).optional(),
});

export const batchDecisionV1Schema = z.object({
  decision: z.enum(["approved", "denied"]),
  itemIds: selectionIdsSchema.optional(),
  selected: selectionIdsSchema.optional(),
  assertion: assertionSchema.optional(),
});

/** Most items one bulk decision may carry (his rule: one tap, never unbounded). */
export const MAX_BULK_DECISION_ITEMS = 100;

/** One pending row as the app rendered it: a single request or a whole batch. */
export const bulkItemV1Schema = z.object({
  kind: z.enum(["request", "batch"]),
  id: z.string().min(1).max(100),
});

/**
 * Challenge for ONE passkey step-up covering a whole selection. The challenge
 * is filed under a digest of the sorted items plus the decision, so an
 * assertion made for one set can't be replayed onto another.
 */
export const bulkOptionsV1Schema = z.object({
  decision: z.literal("approved"),
  items: z.array(bulkItemV1Schema).min(1).max(MAX_BULK_DECISION_ITEMS),
});

export const bulkDecisionV1Schema = z.object({
  decision: z.enum(["approved", "denied"]),
  items: z.array(bulkItemV1Schema).min(1).max(MAX_BULK_DECISION_ITEMS),
  /** Needed to approve when any pending item needs a passkey; deny never needs one. */
  assertion: assertionSchema.optional(),
});

export const stepUpOptionsV1Schema = z.object({
  purpose: z.enum([
    "passkey-add",
    "passkey-delete",
    "approver-keys",
    "policy",
    "auto-approve",
    "pins",
  ]),
});

export const passkeyRegisterV1Schema = z.object({
  response: z.unknown().describe("WebAuthn RegistrationResponseJSON"),
  name: z.string().max(80).optional(),
});

export const policySetV1Schema = z.object({
  policy: approvalPolicySchema.nullable(),
  assertion: assertionSchema.optional(),
});

/** A browser PushSubscription (`subscription.toJSON()`): the push service URL and its keys. */
export const pushSubscribeV1Schema = z.object({
  endpoint: z.url().max(2048),
  label: z.string().trim().min(1).max(80).optional(),
  keys: z.object({
    p256dh: z.string().min(1).max(256),
    auth: z.string().min(1).max(256),
  }),
});

export const pushUnsubscribeV1Schema = z.object({
  endpoint: z.url().max(2048),
});

/** `endpoint` limits the test to one install; omitted = every subscription of the user. */
export const pushTestV1Schema = z.object({
  endpoint: z.url().max(2048).optional(),
});

// ---- auto-approve windows ---------------------------------------------------------

/**
 * Two kinds of window. `all` runs every covered gated call with no check;
 * `ai` sends each covered call to the judge, which runs the routine ones and
 * escalates the rest to a normal approval. The gateway enforces the caps.
 */
export const AUTO_APPROVE_KINDS = ["ai", "all"] as const;
export type AutoApproveKind = (typeof AUTO_APPROVE_KINDS)[number];
/** Maximum for a timed window of either kind. */
export const AUTO_APPROVE_MAX_SECONDS = 24 * 60 * 60;
export const AUTO_APPROVE_MIN_SECONDS = 60;

/** One server a window covers, optionally narrowed to operation ids (no slug prefix). */
export const autoApproveScopeEntrySchema = z.object({
  slug: upstreamSlugSchema,
  tools: z.array(z.string().min(1).max(200)).max(100).optional(),
});
export type AutoApproveScopeEntry = z.infer<typeof autoApproveScopeEntrySchema>;

export const autoApproveCreateV1Schema = z.object({
  /** `all` (default) or `ai` (judge reviews each call). */
  kind: z.enum(AUTO_APPROVE_KINDS).default("all"),
  /** Servers to cover. Empty = every server. */
  servers: z.array(autoApproveScopeEntrySchema).max(100),
  /** Null keeps the window on without a scheduled expiry. */
  duration_seconds: z
    .number()
    .int()
    .min(AUTO_APPROVE_MIN_SECONDS)
    .max(AUTO_APPROVE_MAX_SECONDS)
    .nullable(),
  reason: z.string().max(200).optional(),
  /** Fresh passkey step-up (purpose "auto-approve"). */
  assertion: assertionSchema.optional(),
});

export const autoApproveWindowV1Schema = z.object({
  id: z.string(),
  kind: z.enum(AUTO_APPROVE_KINDS),
  servers: z.array(autoApproveScopeEntrySchema),
  created_at: iso,
  /** Null for a window with no scheduled expiry. */
  expires_at: iso.nullable(),
  seconds_left: z.number().int().nullable(),
  created_via: z.string(),
  reason: z.string().nullable(),
  /** Calls this window has waved through so far. */
  calls: z.number().int(),
  /** Calls the judge held for a normal approval (kind "ai"; 0 otherwise). */
  held: z.number().int(),
});

export const autoApprovedCallV1Schema = z.object({
  /** approval_requests id of the call that ran. */
  id: z.string(),
  window_id: z.string(),
  operation: z.string(),
  slug: z.string(),
  requested_by: z.string(),
  created_at: iso,
  /** The judge's one-line reason (kind "ai" windows); null for `all`. */
  judge_reason: z.string().nullable(),
});

/** A whole batch the AI reviewer approved and that ran without a tap. */
export const autoApprovedBatchV1Schema = z.object({
  id: z.string(),
  title: z.string(),
  /** The window that covered it, or null when a token's auto mode did. */
  window_id: z.string().nullable(),
  requested_by: z.string(),
  created_at: iso,
  status: batchStatusSchema,
  /** One verdict per reviewed item. */
  items: z.array(
    z.object({
      index: z.number().int(),
      operation: z.string(),
      note: z.string().nullable(),
      /** The AI reviewer's reason; null when a window ran the batch without review. */
      reason: z.string().nullable(),
    }),
  ),
});

export const autoApproveStateV1Schema = z.object({
  /** The window in force right now, or null. */
  window: autoApproveWindowV1Schema.nullable(),
  /** Newest first: calls auto-approved by any recent window (filter by window_id). */
  recent: z.array(autoApprovedCallV1Schema),
  /** Newest first: batches the AI reviewer approved whole. Their items are not in `recent`. */
  recent_batches: z.array(autoApprovedBatchV1Schema),
  /** Server slugs a window can be scoped to (registered servers whose policy can hold a call). */
  servers: z.array(z.string()),
  /** Longest timed window. */
  max_seconds: z.number().int(),
  /** Longest timed AI-review window (same as max_seconds). */
  ai_max_seconds: z.number().int(),
  /** Last window’s original duration. Null means open-ended; absent if never used. */
  last_duration_seconds: z.number().int().nullable().optional(),
  /** The judge is configured and live: `ai` windows can run calls. False = they only review (shadow) or have no key. */
  ai_live: z.boolean(),
});

export const autoApproveRevokeResultV1Schema = z.object({
  ok: z.literal(true),
  calls: z.number().int(),
});

// ---- responses -----------------------------------------------------------------

export const decisionResultV1Schema = z.object({
  ok: z.literal(true),
  status: z.string(),
  approved: z.number().int().optional(),
  skipped: z.number().int().optional(),
  denied: z.number().int().optional(),
});

export const bulkResultV1Schema = z.object({
  kind: z.enum(["request", "batch"]),
  id: z.string(),
  /**
   * decided = this call decided it; already_decided = someone got there first
   * (status says how); expired = ran out of time; failed = couldn't be decided
   * (message says why).
   */
  outcome: z.enum(["decided", "already_decided", "expired", "failed"]),
  /** Final status of the item after this call. */
  status: z.string(),
  message: z.string().optional(),
});

export const bulkDecisionResultV1Schema = z.object({
  ok: z.literal(true),
  decision: z.enum(["approved", "denied"]),
  decided: z.number().int(),
  already_decided: z.number().int(),
  expired: z.number().int(),
  failed: z.number().int(),
  results: z.array(bulkResultV1Schema),
});

export const pushVapidKeyV1Schema = z.object({
  /** False when the gateway has no VAPID keys: push is off, subscribing is pointless. */
  enabled: z.boolean(),
  /** Application server key (base64url) for pushManager.subscribe. */
  public_key: z.string().nullable(),
});

export const pushDevicesV1Schema = z.object({
  devices: z.array(
    z.object({
      /** SHA-256 of the subscription endpoint, for matching this browser without exposing URLs. */
      fingerprint: z.string(),
      label: z.string(),
      created_at: z.iso.datetime(),
    }),
  ),
});

export const pushResultV1Schema = z.object({
  ok: z.literal(true),
  /** Subscriptions the user has after this call (subscribe/delete). */
  subscriptions: z.number().int().optional(),
  /** Push test: accepted by the push service / failed / dropped as expired (404, 410). */
  sent: z.number().int().optional(),
  failed: z.number().int().optional(),
  removed: z.number().int().optional(),
});

// ---- "Always ask me" pins ---------------------------------------------------------

/** One entry of a server's `pinned` list. */
export const pinRuleV1Schema = z.object({
  /** The stored entry: an exact tool name or a glob such as `*dns*`. */
  pattern: z.string(),
  kind: z.enum(["exact", "glob"]),
  /** Tools of the server's cached catalog this entry covers; null = catalog not loaded yet. */
  matches: z.number().int().nullable(),
});

export const pinsServerV1Schema = z.object({
  slug: z.string(),
  /** A `strong` policy is pinned as a whole; its tools can't be toggled here. */
  strong: z.boolean(),
  rules: z.array(pinRuleV1Schema),
  /** Tools in the cached catalog; null = not loaded yet. */
  tool_count: z.number().int().nullable(),
  /** Tools pinned, counting globs; null = catalog not loaded yet. Equals tool_count when strong. */
  pinned_count: z.number().int().nullable(),
});

export const pinsListV1Schema = z.object({
  servers: z.array(pinsServerV1Schema),
});

export const pinToolV1Schema = z.object({
  name: z.string(),
  title: z.string().nullable(),
  /** First sentence of the upstream's own description, at most 200 characters. */
  description: z.string(),
  /** The upstream's readOnlyHint; null = unlabeled. */
  read_only: z.boolean().nullable(),
  /** Does the server's policy hold this tool today? `sometimes` = a condition on its arguments. */
  held: z.enum(["always", "sometimes", "never"]),
  pinned: z.boolean(),
  /** Why it is pinned: exact names and the globs that cover it (empty when unpinned or strong). */
  pinned_by: z.array(
    z.object({ pattern: z.string(), kind: z.enum(["exact", "glob"]) }),
  ),
});

export const pinsServerDetailV1Schema = pinsServerV1Schema.extend({
  /** `ok`, `unavailable` (server unreachable) or `query_first` (search-only, no tool list). */
  tools_status: z.enum(["ok", "unavailable", "query_first"]),
  tools: z.array(pinToolV1Schema),
});

export const pinSetV1Schema = z.object({
  server: z.string(),
  /** Exact tool name (no globs). */
  tool: z
    .string()
    .min(1)
    .max(200)
    .regex(/^[A-Za-z0-9_.:\-/]+$/, "an exact tool name"),
  pinned: z.boolean(),
  /**
   * Unpinning a tool a glob covers: the globs to remove, each affecting every
   * tool it matches. Without them the call returns 409 `covered_by_glob`.
   */
  remove_patterns: z.array(z.string().min(1).max(200)).max(20).optional(),
  /** Passkey step-up (purpose `pins`); required to unpin, never to pin. */
  assertion: z.unknown().optional(),
});

export const pinSetResultV1Schema = z.object({
  ok: z.literal(true),
  server: z.string(),
  tool: z.string(),
  /** Whether the tool is pinned after the change. */
  pinned: z.boolean(),
  added: z.array(z.string()),
  removed: z.array(z.string()),
  rules: z.array(pinRuleV1Schema),
});

export const pinCoveredByGlobV1Schema = z.object({
  error: z.literal("covered_by_glob"),
  message: z.string().optional(),
  patterns: z.array(
    z.object({ pattern: z.string(), matches: z.number().int().nullable() }),
  ),
});

export type PinsListV1 = z.infer<typeof pinsListV1Schema>;
export type PinsServerDetailV1 = z.infer<typeof pinsServerDetailV1Schema>;
export type PinSetV1 = z.infer<typeof pinSetV1Schema>;

/**
 * Errors: {error, message?}. `already_decided` (409) carries the outcome; the
 * first decision on a request or batch wins.
 */
export const errorV1Schema = z.object({
  error: z.string(),
  message: z.string().optional(),
  outcome: z.string().optional(),
});

export type PushDevicesV1 = z.infer<typeof pushDevicesV1Schema>;
export type PushVapidKeyV1 = z.infer<typeof pushVapidKeyV1Schema>;
export type PushResultV1 = z.infer<typeof pushResultV1Schema>;
export type ApprovalRequestV1 = z.infer<typeof approvalRequestV1Schema>;
export type ApprovalBatchV1 = z.infer<typeof approvalBatchV1Schema>;
export type ApprovalBatchItemV1 = z.infer<typeof approvalBatchItemV1Schema>;
export type ApprovalListV1 = z.infer<typeof approvalListV1Schema>;
export type PasskeyListV1 = z.infer<typeof passkeyListV1Schema>;
export type PolicyListV1 = z.infer<typeof policyListV1Schema>;
export type AutoApproveStateV1 = z.infer<typeof autoApproveStateV1Schema>;
export type AutoApproveWindowV1 = z.infer<typeof autoApproveWindowV1Schema>;
export type AutoApprovedCallV1 = z.infer<typeof autoApprovedCallV1Schema>;

/** Every v1 shape by name, for the JSON Schema document. */
export const approvalsApiV1Schemas = {
  ApprovalRequest: approvalRequestV1Schema,
  ApprovalBatch: approvalBatchV1Schema,
  ApprovalBatchItem: approvalBatchItemV1Schema,
  ApprovalList: approvalListV1Schema,
  Passkey: passkeyV1Schema,
  PasskeyList: passkeyListV1Schema,
  PolicyList: policyListV1Schema,
  ApprovalPolicy: approvalPolicySchema,
  RequestDecision: requestDecisionV1Schema,
  Selection: selectionV1Schema,
  BatchDecision: batchDecisionV1Schema,
  StepUpOptions: stepUpOptionsV1Schema,
  BulkOptions: bulkOptionsV1Schema,
  BulkDecision: bulkDecisionV1Schema,
  BulkDecisionResult: bulkDecisionResultV1Schema,
  PasskeyRegister: passkeyRegisterV1Schema,
  PolicySet: policySetV1Schema,
  DecisionResult: decisionResultV1Schema,
  PushVapidKey: pushVapidKeyV1Schema,
  PushDevices: pushDevicesV1Schema,
  PushSubscribe: pushSubscribeV1Schema,
  PushUnsubscribe: pushUnsubscribeV1Schema,
  PushTest: pushTestV1Schema,
  PushResult: pushResultV1Schema,
  AutoApproveCreate: autoApproveCreateV1Schema,
  AutoApproveWindow: autoApproveWindowV1Schema,
  AutoApprovedCall: autoApprovedCallV1Schema,
  AutoApproveState: autoApproveStateV1Schema,
  AutoApproveRevokeResult: autoApproveRevokeResultV1Schema,
  PinRule: pinRuleV1Schema,
  PinsServer: pinsServerV1Schema,
  PinsList: pinsListV1Schema,
  PinTool: pinToolV1Schema,
  PinsServerDetail: pinsServerDetailV1Schema,
  PinSet: pinSetV1Schema,
  PinSetResult: pinSetResultV1Schema,
  PinCoveredByGlob: pinCoveredByGlobV1Schema,
  Error: errorV1Schema,
} as const;

/** JSON Schema (draft 2020-12) document with every v1 shape under $defs. */
export function approvalsApiV1JsonSchema(): Record<string, unknown> {
  const registry = z.registry<{ id: string }>();
  for (const [name, schema] of Object.entries(approvalsApiV1Schemas))
    registry.add(schema, { id: name });
  const { schemas } = z.toJSONSchema(registry, {
    uri: (id) => `#/$defs/${id}`,
    unrepresentable: "any",
  });
  const defs: Record<string, unknown> = {};
  for (const [name, schema] of Object.entries(schemas)) {
    const {
      $schema: _drop,
      $id: _id,
      ...rest
    } = schema as Record<string, unknown>;
    defs[name] = rest;
  }
  return {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    $id: "mcp-gateway/approvals/api/v1",
    title: "mcp-gateway approvals Frontend API v1",
    version: APPROVALS_API_VERSION,
    $defs: defs,
  };
}
