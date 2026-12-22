/** Approval policies, passkey-gated mode and the gate input types (split from store.ts so the auto-approve modules need not import the gate). */
import { randomBytes } from "node:crypto";

import { and, eq, sql } from "drizzle-orm";
import { type ApprovalPolicy, approvalPolicySchema } from "shared";

import { config } from "../config.js";
import { seal } from "../crypto.js";
import { db } from "../db/client.js";
import type { approvalRequests } from "../db/schema.js";
import { approvalPolicies, webauthnCredentials } from "../db/schema.js";
import { truncate } from "../json-safe.js";
import { type Credential } from "../security.js";
import { evaluatePolicy, type GateDecision } from "./policy.js";
import {
  type RecipientLookup,
  renameRecipientSlug,
  resolveRecipients,
} from "./recipients.js";
import { argsHash, redactArgs } from "./redact.js";

export type ApprovalMode = "off" | "shadow" | "enforce";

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

async function passkeyCount(userId: string): Promise<number> {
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
    clientLabel:
      typeof call.clientLabel === "string" && call.clientLabel !== ""
        ? truncate(call.clientLabel, 300)
        : null,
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
