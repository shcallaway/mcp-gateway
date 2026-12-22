/**
 * Approval state: policies, requests and passkey presence, plus the mode
 * switch. Shadow mode (the default) records what WOULD be gated and never
 * blocks; enforcement applies only when APPROVALS_MODE=enforce AND the user
 * has registered a passkey.
 */

import { randomBytes } from "node:crypto";

import { and, desc, eq, gte, inArray, lt, sql } from "drizzle-orm";
import { type ApprovalPolicy, approvalPolicySchema } from "shared";

import { config } from "../config.js";
import { open, seal } from "../crypto.js";
import { db } from "../db/client.js";
import {
  approvalBatches,
  approvalPolicies,
  approvalRequests,
  webauthnCredentials,
} from "../db/schema.js";
import { truncate } from "../json-safe.js";
import { describeError } from "../log.js";
import { type Credential, recordAudit } from "../security.js";
import { recordApproval } from "../telemetry.js";
import {
  coveringWindow,
  recordWindowPass,
  revokeWindow,
  windowVia,
  type WindowRow,
} from "./auto-approve.js";
import { type JudgeScope, autoJudge } from "./auto.js";
import { activeMode, applyMode, recordModePass } from "./modes.js";
import { evaluatePolicy, type GateDecision } from "./policy.js";
import {
  type RecipientLookup,
  renameRecipientSlug,
  resolveRecipients,
} from "./recipients.js";
import { argsHash, redactArgs } from "./redact.js";

/** Lifetime of an approval link (single requests and batches); APPROVAL_TTL_HOURS, default 6. */
export const REQUEST_TTL_MS = Math.round(
  config.APPROVAL_TTL_HOURS * 60 * 60_000,
);
export const REQUEST_TTL_LABEL = `${config.APPROVAL_TTL_HOURS}h`;

export type ApprovalMode = "off" | "shadow" | "enforce";

/**
 * The frontend a decision came through, from its method: "web+passkey" ->
 * "web", "discord" -> "discord", "webhook:<name>" -> "webhook:<name>".
 */
export function viaOf(method: string): string {
  return method.split("+")[0] || method;
}

// ---- expiry listeners (the notifier bus subscribes; approvals/notifier.ts) ----

type ExpiredListener = (expired: {
  requests: string[];
  batches: string[];
}) => void;
const expiredListeners: ExpiredListener[] = [];

/** Called after requests/batches flip to expired (ids of single requests and batches). */
export function onExpired(listener: ExpiredListener): void {
  expiredListeners.push(listener);
}
export type RequestRow = typeof approvalRequests.$inferSelect;

// ---- policies -------------------------------------------------------------------

const POLICY_CACHE_MS = 30_000;
const policyCache = new Map<
  string,
  { at: number; policies: Map<string, ApprovalPolicy> }
>();

export async function loadPolicies(
  userId: string,
): Promise<Map<string, ApprovalPolicy>> {
  const cached = policyCache.get(userId);
  if (cached && Date.now() - cached.at < POLICY_CACHE_MS)
    return cached.policies;
  const rows = await db
    .select()
    .from(approvalPolicies)
    .where(eq(approvalPolicies.userId, userId));
  const policies = new Map<string, ApprovalPolicy>();
  for (const row of rows) {
    const parsed = approvalPolicySchema.safeParse(row.policy);
    // An unparseable stored policy fails closed: gate everything.
    policies.set(
      row.upstreamSlug,
      parsed.success
        ? parsed.data
        : {
            default: "all",
            tools: {},
            methods: ["web"],
            strength: "strong",
            pinned: [],
          },
    );
  }
  policyCache.set(userId, { at: Date.now(), policies });
  return policies;
}

/** Drop the cached policies after a write that bypassed setPolicy (approvals/pins.ts). */
export function forgetPolicies(userId: string): void {
  policyCache.delete(userId);
}

export async function getPolicy(
  userId: string,
  slug: string,
): Promise<ApprovalPolicy | null> {
  return (await loadPolicies(userId)).get(slug) ?? null;
}

export async function setPolicy(
  userId: string,
  slug: string,
  policy: ApprovalPolicy | null,
): Promise<void> {
  if (policy === null) {
    await db
      .delete(approvalPolicies)
      .where(
        and(
          eq(approvalPolicies.userId, userId),
          eq(approvalPolicies.upstreamSlug, slug),
        ),
      );
  } else {
    await db
      .insert(approvalPolicies)
      .values({
        id: crypto.randomUUID(),
        userId,
        upstreamSlug: slug,
        policy,
        source: "user",
      })
      .onConflictDoUpdate({
        target: [approvalPolicies.userId, approvalPolicies.upstreamSlug],
        set: { policy, source: "user", updatedAt: new Date() },
      });
  }
  policyCache.delete(userId);
}

/**
 * Whether changing `slug`'s policy outside the approvals app is refused:
 * once the user has a passkey, replacing or removing an existing policy needs
 * a passkey step-up, which only the approvals app performs. Adding a policy
 * where none exists only adds gating, so it stays allowed everywhere.
 */
export async function policyChangeNeedsStepUp(
  userId: string,
  slug: string,
): Promise<boolean> {
  if ((await passkeyCount(userId)) === 0) return false;
  return (await getPolicy(userId, slug)) !== null;
}

/** Keep a server's policy attached when its slug is renamed. */
export async function renamePolicySlug(
  userId: string,
  from: string,
  to: string,
): Promise<void> {
  if (from === to) return;
  await db
    .update(approvalPolicies)
    .set({ upstreamSlug: to, updatedAt: new Date() })
    .where(
      and(
        eq(approvalPolicies.userId, userId),
        eq(approvalPolicies.upstreamSlug, from),
      ),
    );
  policyCache.delete(userId);
  await renameRecipientSlug(userId, from, to);
}

// ---- mode -------------------------------------------------------------------------

const passkeyCache = new Map<string, { at: number; count: number }>();

export async function passkeyCount(userId: string): Promise<number> {
  const cached = passkeyCache.get(userId);
  if (cached && Date.now() - cached.at < 30_000) return cached.count;
  const rows = await db
    .select({ n: sql<number>`count(*)::int` })
    .from(webauthnCredentials)
    .where(eq(webauthnCredentials.userId, userId));
  const count = rows[0]?.n ?? 0;
  passkeyCache.set(userId, { at: Date.now(), count });
  return count;
}

export function forgetPasskeyCount(userId: string): void {
  passkeyCache.delete(userId);
}

/** Effective mode for one user: enforce needs a registered passkey. */
export async function effectiveMode(
  userId: string,
  configured: ApprovalMode = config.APPROVALS_MODE,
): Promise<ApprovalMode> {
  if (configured !== "enforce") return configured;
  return (await passkeyCount(userId)) > 0 ? "enforce" : "shadow";
}

// ---- requests -----------------------------------------------------------------

export interface GateInput {
  userId: string;
  slug: string;
  /** Operation id without the slug. */
  operationId: string;
  readOnly: boolean | undefined;
  input: unknown;
  context: unknown;
  credential: Credential;
  clientLabel: string | null;
  /**
   * Built-in hold that bypasses policy evaluation (approval-gated
   * management, approvals/manage.ts). Only honored in enforce mode: callers
   * refuse the call otherwise, never run it unapproved.
   */
  forced?: GateDecision;
  /** Secret-free approval-card preview replacing the generic redacted args. */
  preview?: unknown;
  /** Read-only lookup on this server for new_recipient rules with `lookup`. */
  lookup?: RecipientLookup | undefined;
}

export type GateOutcome =
  /** recipientKeys: a new_recipient check passed; record them on success. */
  | { kind: "allow"; recipientKeys?: string[] }
  | { kind: "shadow"; id: string; decision: GateDecision }
  | { kind: "enforce"; id: string; decision: GateDecision; expiresAt: Date };

export function newRequestId(): string {
  return `apr_${randomBytes(12).toString("base64url")}`;
}

/**
 * The approval_requests row for one gated call: shadow rows keep no args;
 * enforced rows keep the sealed args, pinned by hash. Shared by gate() and
 * batch creation (approvals/batch.ts), which adds the batch position.
 */
export function requestValues(
  call: GateInput,
  decision: GateDecision,
  enforce: boolean,
  id: string,
  expiresAt: Date,
  batch?: { id: string; index: number },
): typeof approvalRequests.$inferInsert {
  const namespaced = `${call.slug}:${call.operationId}`;
  return {
    id,
    userId: call.userId,
    upstreamSlug: call.slug,
    operationId: namespaced,
    rule: truncate(decision.rule, 500),
    strength: decision.strength,
    mode: enforce ? "enforce" : "shadow",
    status: enforce ? "pending" : "shadow",
    argsHash: argsHash(namespaced, call.input, call.context),
    argsPreview: call.preview ?? redactArgs(call.input ?? {}),
    argsCiphertext: enforce
      ? seal(
          JSON.stringify({
            input: call.input ?? {},
            context: call.context ?? null,
          }),
        )
      : null,
    credentialKind: call.credential.kind,
    credentialId: call.credential.id,
    credentialLabel: truncate(call.credential.label, 200),
    clientLabel: call.clientLabel ? truncate(call.clientLabel, 300) : null,
    readOnlyHint: call.readOnly ?? null,
    expiresAt,
    batchId: batch?.id ?? null,
    batchIndex: batch?.index ?? null,
    recipientKeys: decision.recipientKeys ?? null,
  };
}

/**
 * Policy decision for one call, including the known-recipients check for
 * new_recipient rules (approvals/recipients.ts). Shared by gate(), batches
 * and gateway:explain_approval.
 */
export async function decideCall(
  call: Pick<
    GateInput,
    "userId" | "slug" | "operationId" | "readOnly" | "input" | "lookup"
  >,
  policy?: ApprovalPolicy | null,
) {
  const provisional = evaluatePolicy(
    policy === undefined ? await getPolicy(call.userId, call.slug) : policy,
    { tool: call.operationId, readOnly: call.readOnly, input: call.input },
  );
  return resolveRecipients(
    call.userId,
    call.slug,
    { tool: call.operationId, input: call.input },
    provisional,
    call.lookup,
  );
}

/**
 * What an AI-review window's judge counts and turns off: calls the judge ran
 * under this window, escalations since it opened, and the window itself.
 */
export function windowScope(window: WindowRow): JudgeScope {
  return {
    via: windowVia(window.id),
    rows: and(
      eq(approvalRequests.userId, window.userId),
      gte(approvalRequests.createdAt, window.createdAt),
    ),
    maxPerHour: config.APPROVAL_JUDGE_WINDOW_MAX_PER_HOUR,
    trip: () => revokeWindow(window.userId, window.id),
    label: "AI review",
  };
}

/**
 * An approval mode on this token may wave a gated call through (modes.ts).
 * gateway:* operations are never eligible: a session can't change its own
 * mode or the policies. Any failure resolving or applying a mode leaves the
 * call held, never waved through.
 */
async function passedByMode(
  call: GateInput,
  decision: GateDecision,
): Promise<{
  pass?: GateOutcome;
  escalated?: { reason: string; model: string | null };
} | null> {
  if (call.slug === "gateway") return null;
  const allow = (): GateOutcome =>
    decision.recipientKeys
      ? { kind: "allow", recipientKeys: decision.recipientKeys }
      : { kind: "allow" };
  try {
    const active = await activeMode(call.userId, call.credential.id, call.slug);
    if (!active) return null;
    const verdict = applyMode(active.mode, call, decision);
    if (verdict.action === "judge") {
      // The judge may only approve or escalate; any failure is an escalation.
      const outcome = await autoJudge(call, decision);
      if (!outcome.approve) return { escalated: outcome };
      await recordModePass(
        call,
        decision,
        "auto:model",
        `auto: ${outcome.reason}`,
        {
          model: outcome.model,
          reason: outcome.reason,
        },
      );
      return { pass: allow() };
    }
    if (verdict.action !== "pass") return null;
    await recordModePass(call, decision, verdict.via, verdict.reason);
    return { pass: allow() };
  } catch (err) {
    console.error("[approvals] mode check failed", describeError(err));
    return null;
  }
}

/**
 * Evaluate a call against the user's policies. Gated calls get an
 * approval_requests row: shadow rows (no args stored) or pending enforced
 * rows (sealed args, APPROVAL_TTL_HOURS expiry).
 */
export async function gate(
  call: GateInput,
  mode?: ApprovalMode,
): Promise<GateOutcome> {
  const effective = mode ?? (await effectiveMode(call.userId));
  if (call.forced && effective !== "enforce")
    throw new Error(
      "approval-gated management needs enforced approvals and a passkey",
    );
  if (effective === "off") return { kind: "allow" };
  const decision = call.forced ?? (await decideCall(call)).decision;
  if (!decision.gated)
    return decision.recipientKeys
      ? { kind: "allow", recipientKeys: decision.recipientKeys }
      : { kind: "allow" };
  const enforce = effective === "enforce";
  let judge: { reason: string; model: string | null } | undefined;
  if (enforce && !call.forced) {
    // An auto-approve window the user switched on (auto-approve.ts) runs the
    // call now: no push, no held request. Any failure holds it instead.
    const window = await coveringWindow(call.userId, call, decision);
    if (window?.kind === "ai") {
      // AI review: the judge runs the routine call or escalates it to a
      // normal card carrying its note. Any failure holds the call.
      try {
        const outcome = await autoJudge(call, decision, windowScope(window));
        if (outcome.approve) {
          await recordWindowPass(
            call,
            decision,
            window.id,
            `AI review: ${outcome.reason}`,
            { model: outcome.model, reason: outcome.reason },
          );
          return { kind: "allow" };
        }
        judge = outcome;
      } catch (err) {
        console.error(
          "[approvals] AI-review window check failed, holding the call",
          describeError(err),
        );
      }
    } else {
      if (window) {
        try {
          await recordWindowPass(call, decision, window.id);
          return { kind: "allow" };
        } catch (err) {
          console.error(
            "[approvals] auto-approve pass failed, holding the call",
            describeError(err),
          );
        }
      }
      const modeResult = await passedByMode(call, decision);
      if (modeResult?.pass) return modeResult.pass;
      judge = modeResult?.escalated;
    }
  }
  const namespaced = `${call.slug}:${call.operationId}`;
  const id = newRequestId();
  const expiresAt = new Date(Date.now() + REQUEST_TTL_MS);
  await db.insert(approvalRequests).values({
    ...requestValues(call, decision, enforce, id, expiresAt),
    ...(judge
      ? {
          judgeReason: judge.reason.slice(0, 500),
          judgeModel: judge.model ?? "none",
        }
      : {}),
  });
  void recordAudit(
    {
      userId: call.userId,
      credential: call.credential,
      event: enforce ? "approval_requested" : "approval_shadow",
      operation: namespaced,
      approvalRequestId: id,
    },
    null,
  ).catch((err) =>
    console.error("[approvals] audit failed", describeError(err)),
  );
  recordApproval(enforce ? "requested" : "shadow");
  return enforce
    ? { kind: "enforce", id, decision, expiresAt }
    : { kind: "shadow", id, decision };
}

/**
 * Mark pending requests and batches past their expiry as expired. A batch
 * and its items share one expiry and flip together in one transaction.
 */
export async function expireStale(now = new Date()): Promise<void> {
  const expired = await db.transaction(async (tx) => {
    const batches = await tx
      .update(approvalBatches)
      .set({ status: "expired", itemsCiphertext: null })
      .where(
        and(
          eq(approvalBatches.status, "pending"),
          lt(approvalBatches.expiresAt, now),
        ),
      )
      .returning({ id: approvalBatches.id });
    const requests = await tx
      .update(approvalRequests)
      .set({ status: "expired", argsCiphertext: null })
      .where(
        and(
          inArray(approvalRequests.status, ["pending"]),
          lt(approvalRequests.expiresAt, now),
        ),
      )
      .returning({
        id: approvalRequests.id,
        batchId: approvalRequests.batchId,
      });
    return {
      batches: batches.map((b) => b.id),
      requests: requests.filter((r) => !r.batchId).map((r) => r.id),
    };
  });
  recordApproval("expired", expired.batches.length + expired.requests.length);
  if (expired.batches.length || expired.requests.length)
    for (const listener of expiredListeners) {
      try {
        listener(expired);
      } catch (err) {
        console.error("[approvals] expiry listener failed", describeError(err));
      }
    }
}

export async function getRequest(
  userId: string,
  id: string,
): Promise<RequestRow | null> {
  const rows = await db
    .select()
    .from(approvalRequests)
    .where(
      and(eq(approvalRequests.id, id), eq(approvalRequests.userId, userId)),
    )
    .limit(1);
  const row = rows[0];
  if (row && row.status === "pending" && row.expiresAt.getTime() < Date.now()) {
    await expireStale();
    return { ...row, status: "expired", argsCiphertext: null };
  }
  return row ?? null;
}

export async function listRequests(
  userId: string,
  limit = 100,
): Promise<RequestRow[]> {
  await expireStale();
  return db
    .select()
    .from(approvalRequests)
    .where(eq(approvalRequests.userId, userId))
    .orderBy(desc(approvalRequests.createdAt))
    .limit(limit);
}

/**
 * Record a decision on a pending request (first decision wins). Returns the
 * updated row, or null when it was no longer pending.
 */
export async function decide(
  userId: string,
  id: string,
  decision: "approved" | "denied",
  by: { userId: string; method: string },
): Promise<RequestRow | null> {
  await expireStale();
  const rows = await db
    .update(approvalRequests)
    .set({
      status: decision,
      decidedAt: new Date(),
      decidedBy: by.userId,
      decisionMethod: by.method,
      decisionVia: viaOf(by.method),
      ...(decision === "denied" ? { argsCiphertext: null } : {}),
    })
    .where(
      and(
        eq(approvalRequests.id, id),
        eq(approvalRequests.userId, userId),
        eq(approvalRequests.status, "pending"),
      ),
    )
    .returning();
  const row = rows[0] ?? null;
  if (row) {
    recordApproval(decision);
    void recordAudit(
      {
        userId,
        credential: {
          kind: "session",
          id: by.userId,
          label: `approver (${by.method})`,
        },
        event:
          decision === "approved" ? "approval_approved" : "approval_denied",
        operation: row.operationId,
        approvalRequestId: id,
        via: viaOf(by.method),
      },
      null,
    ).catch((err) =>
      console.error("[approvals] audit failed", describeError(err)),
    );
  }
  return row;
}

export interface StoredResult {
  isError: boolean;
  content: Array<{ type: "text"; text: string }>;
  executedAt: string;
}

/** Atomically claim an approved request for execution. */
export async function claimForExecution(
  id: string,
): Promise<RequestRow | null> {
  const rows = await db
    .update(approvalRequests)
    .set({ status: "executing" })
    .where(
      and(eq(approvalRequests.id, id), eq(approvalRequests.status, "approved")),
    )
    .returning();
  return rows[0] ?? null;
}

export async function storeResult(
  row: RequestRow,
  result: Omit<StoredResult, "executedAt">,
): Promise<void> {
  const executedAt = new Date();
  await db
    .update(approvalRequests)
    .set({
      status: result.isError ? "failed" : "done",
      executedAt,
      argsCiphertext: null,
      resultIsError: result.isError,
      resultCiphertext: seal(
        JSON.stringify({ ...result, executedAt: executedAt.toISOString() }),
      ),
    })
    .where(eq(approvalRequests.id, row.id));
  void recordAudit(
    {
      userId: row.userId,
      credential: {
        kind: row.credentialKind as Credential["kind"],
        id: row.credentialId,
        label: row.credentialLabel,
      },
      event: "approval_executed",
      operation: row.operationId,
      approvalRequestId: row.id,
    },
    null,
  ).catch((err) =>
    console.error("[approvals] audit failed", describeError(err)),
  );
}

export function readResult(row: RequestRow): StoredResult | null {
  if (!row.resultCiphertext) return null;
  try {
    return JSON.parse(open(row.resultCiphertext)) as StoredResult;
  } catch {
    return null;
  }
}

export function readArgs(
  row: RequestRow,
): { input: unknown; context: unknown } | null {
  if (!row.argsCiphertext) return null;
  try {
    const parsed = JSON.parse(open(row.argsCiphertext)) as {
      input: unknown;
      context: unknown;
    };
    // Pinning: the stored args must still hash to what was requested.
    if (
      argsHash(row.operationId, parsed.input, parsed.context) !== row.argsHash
    )
      return null;
    return parsed;
  } catch {
    return null;
  }
}

/** Public view for gateway:approval_result and the API. */
export function requestView(row: RequestRow) {
  return {
    id: row.id,
    operation: row.operationId,
    mode: row.mode,
    status: row.status,
    rule: row.rule,
    strength: row.strength,
    requested_by: row.credentialLabel,
    created_at: row.createdAt.toISOString(),
    expires_at: row.expiresAt.toISOString(),
    ...(row.decidedAt
      ? {
          decided_at: row.decidedAt.toISOString(),
          decision_method: row.decisionMethod,
          decision_via:
            row.decisionVia ??
            (row.decisionMethod ? viaOf(row.decisionMethod) : null),
        }
      : {}),
    ...(row.executedAt ? { executed_at: row.executedAt.toISOString() } : {}),
    ...(row.batchId
      ? { batch_id: row.batchId, batch_index: row.batchIndex }
      : {}),
    approval_url: row.batchId ? batchUrl(row.batchId) : approvalUrl(row.id),
  };
}

/** Links to a batch / request in the approvals app (routes /b/:id and /r/:id). */
const appBase = () =>
  (config.APPROVALS_APP_URL ?? config.API_URL).replace(/\/+$/, "");

export function batchUrl(id: string): string {
  return `${appBase()}/b/${encodeURIComponent(id)}`;
}

export function approvalUrl(id: string): string {
  return `${appBase()}/r/${encodeURIComponent(id)}`;
}
