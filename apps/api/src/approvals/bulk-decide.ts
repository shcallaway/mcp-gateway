/**
 * Select-all bulk decisions from the approvals app: several pending single
 * requests and whole batches decided in one call, with ONE passkey assertion
 * when any of them needs one.
 *
 * Binding: the assertion's challenge is filed under `bulk:<digest>`, where the
 * digest covers the decision and the sorted (kind, id, stored hash) of every
 * item. A challenge issued for one set is never found under another set's
 * key, so an assertion can't be replayed onto different items or a different
 * decision.
 *
 * Every item is then decided on its own against the STORED row with
 * first-decision-wins (an item someone else decided, or that expired, is
 * reported and the others still go through). Batches are approved whole: all
 * their gated items, in order, exactly as the batch page's "approve all".
 *
 * Frontend API v1 only (routes/approvals.ts). Never reachable from MCP: the
 * guard (scripts/check-auto-approve-guard.ts) fails the build if MCP-facing
 * code or a webhook allowlist touches this module.
 */

import { createHash } from "node:crypto";

import { and, eq, inArray } from "drizzle-orm";
import { MAX_BULK_DECISION_ITEMS } from "shared";

import { db } from "../db/client.js";
import { approvalBatches, approvalRequests } from "../db/schema.js";
import { describeError } from "../log.js";
import { recordAudit } from "../security.js";
import { type BatchRow, BatchError, previewsOf } from "./batch-core.js";
import { runSequentially } from "./batch-multi.js";
import { runBatch } from "./batch-run.js";
import { approveBatch, checkSelection, denyBatch } from "./batch.js";
import { notifyDecided } from "./notifier.js";
import { loadPolicies } from "./policy-store.js";
import { canonicalJson } from "./redact.js";
import { decide, expireStale, type RequestRow, viaOf } from "./store.js";
import { isPresent } from "./webauthn.js";
import { webhookAllowedBy } from "./webhook-config.js";

type BulkKind = "request" | "batch";
export interface BulkItem {
  kind: BulkKind;
  id: string;
}
export type BulkDecision = "approved" | "denied";

export interface BulkResult {
  kind: BulkKind;
  id: string;
  outcome: "decided" | "already_decided" | "expired" | "failed";
  status: string;
  message?: string;
}

export class BulkError extends Error {
  constructor(
    readonly status: 400 | 403 | 404,
    message: string,
  ) {
    super(message);
  }
}

/** What one assertion is bound to: the decision plus the sorted stored items. */
function bulkDigest(
  decision: BulkDecision,
  rows: Array<{ kind: BulkKind; id: string; hash: string }>,
): string {
  const items = rows
    .map((r) => [r.kind, r.id, r.hash] as const)
    .toSorted((a, b) => (a[0] + a[1] < b[0] + b[1] ? -1 : 1));
  return createHash("sha256")
    .update(canonicalJson({ bulk: true, decision, items }))
    .digest("hex");
}

/** The challenge key under which a bulk selection's assertion is issued and checked. */
const bulkKey = (digest: string) => `bulk:${digest}`;

interface Loaded {
  items: BulkItem[];
  requests: Map<string, RequestRow>;
  batches: Map<string, BatchRow>;
  digest: string;
}

/**
 * Load the caller's own rows for the items. Unknown ids (or someone else's)
 * reject the whole call: ids must come from what the app rendered. The digest
 * uses immutable per-item hashes, not live status, so an item that expires
 * between the challenge and the decision doesn't invalidate the assertion.
 */
async function load(
  userId: string,
  decision: BulkDecision,
  items: BulkItem[],
): Promise<Loaded> {
  if (items.length === 0 || items.length > MAX_BULK_DECISION_ITEMS)
    throw new BulkError(
      400,
      `select 1..${MAX_BULK_DECISION_ITEMS} items (each once)`,
    );
  if (new Set(items.map((i) => `${i.kind}:${i.id}`)).size !== items.length)
    throw new BulkError(400, "each item may appear once");
  await expireStale();
  const reqIds = items.filter((i) => i.kind === "request").map((i) => i.id);
  const batchIds = items.filter((i) => i.kind === "batch").map((i) => i.id);
  const reqRows = reqIds.length
    ? await db
        .select()
        .from(approvalRequests)
        .where(
          and(
            eq(approvalRequests.userId, userId),
            inArray(approvalRequests.id, reqIds),
          ),
        )
    : [];
  const batchRows = batchIds.length
    ? await db
        .select()
        .from(approvalBatches)
        .where(
          and(
            eq(approvalBatches.userId, userId),
            inArray(approvalBatches.id, batchIds),
          ),
        )
    : [];
  if (reqRows.length !== reqIds.length || batchRows.length !== batchIds.length)
    throw new BulkError(404, "an item was not found; reload the list");
  const requests = new Map(reqRows.map((r) => [r.id, r] as const));
  const batches = new Map(batchRows.map((b) => [b.id, b] as const));
  const digest = bulkDigest(decision, [
    ...reqRows.map((r) => ({
      kind: "request" as const,
      id: r.id,
      hash: r.argsHash,
    })),
    ...batchRows.map((b) => ({
      kind: "batch" as const,
      id: b.id,
      hash: b.itemsDigest,
    })),
  ]);
  return { items, requests, batches, digest };
}

/** Challenge key for a selection; throws unless every item is the caller's own. */
export async function bulkChallengeKey(
  userId: string,
  decision: BulkDecision,
  items: BulkItem[],
): Promise<string> {
  return bulkKey((await load(userId, decision, items)).digest);
}

type Plan =
  | { done: BulkResult }
  | { kind: "request"; row: RequestRow; passkey: boolean }
  | {
      kind: "batch";
      batch: BatchRow;
      ids: string[];
      digest: string;
      passkey: boolean;
    };

/** A result for an item that is no longer pending, or null while it still is. */
function settled(
  kind: BulkKind,
  id: string,
  status: string,
  expiresAt: Date,
): BulkResult | null {
  if (
    status === "expired" ||
    (status === "pending" && expiresAt.getTime() < Date.now())
  )
    return { kind, id, outcome: "expired", status: "expired" };
  if (status !== "pending")
    return { kind, id, outcome: "already_decided", status };
  return null;
}

const failed = (
  kind: BulkKind,
  id: string,
  status: string,
  message: string,
): BulkResult => ({ kind, id, outcome: "failed", status, message });

interface PlanContext {
  userId: string;
  decision: BulkDecision;
  approverLabel: string | undefined;
  allows: (slug: string) => boolean;
}

function planRequest(row: RequestRow, c: PlanContext): Plan {
  const fail = (message: string): Plan => ({
    done: failed("request", row.id, row.status, message),
  });
  const done = settled("request", row.id, row.status, row.expiresAt);
  if (
    typeof c.approverLabel === "string" &&
    c.approverLabel !== "" &&
    row.strength === "strong"
  )
    return fail("passkey_required");
  if (done) return { done };
  if (!c.allows(row.upstreamSlug)) return fail("method_not_allowed");
  if (typeof row.batchId === "string" && row.batchId !== "")
    return fail("part of a batch; decide the batch");
  if (row.mode !== "enforce") return fail("not an enforced request");
  return { kind: "request", row, passkey: row.strength === "strong" };
}

async function planBatch(batch: BatchRow, c: PlanContext): Promise<Plan> {
  const fail = (message: string): Plan => ({
    done: failed("batch", batch.id, batch.status, message),
  });
  if (
    typeof c.approverLabel === "string" &&
    c.approverLabel !== "" &&
    batch.strength === "strong"
  )
    return fail("passkey_required");
  const done = settled("batch", batch.id, batch.status, batch.expiresAt);
  if (done) return { done };
  if (
    typeof c.approverLabel === "string" &&
    c.approverLabel !== "" &&
    !previewsOf(batch)
      .filter((p) => p.gated)
      .every((p) => c.allows(p.slug))
  )
    return fail("method_not_allowed");
  if (c.decision === "denied")
    return { kind: "batch", batch, ids: [], digest: "", passkey: false };
  try {
    const ids = previewsOf(batch)
      .filter((p) => p.request_id)
      .map((p) => p.request_id as string);
    const sel = await checkSelection(c.userId, batch.id, ids);
    if (
      typeof c.approverLabel === "string" &&
      c.approverLabel !== "" &&
      sel.strong
    )
      return fail("passkey_required");
    return {
      kind: "batch",
      batch,
      ids,
      digest: sel.digest,
      passkey: sel.strong || batch.strength === "strong",
    };
  } catch (err) {
    if (!(err instanceof BatchError)) throw err;
    return fail(err.message);
  }
}

/** Decide a single request; a request that lost a race reports its current status. */
async function decideRequest(
  userId: string,
  row: RequestRow,
  decision: BulkDecision,
  method: string,
  approvedRows: RequestRow[],
): Promise<BulkResult> {
  const decided = await decide(userId, row.id, decision, { userId, method });
  if (!decided) {
    const now = await db
      .select({ status: approvalRequests.status })
      .from(approvalRequests)
      .where(eq(approvalRequests.id, row.id))
      .limit(1);
    const status = now[0]?.status ?? "decided";
    return {
      kind: "request",
      id: row.id,
      outcome: status === "expired" ? "expired" : "already_decided",
      status,
    };
  }
  notifyDecided({ id: decided.id, status: decision, via: viaOf(method) });
  if (decision === "approved") approvedRows.push(decided);
  return {
    kind: "request",
    id: decided.id,
    outcome: "decided",
    status: decision,
  };
}

async function decideBatchPlan(
  userId: string,
  plan: Extract<Plan, { kind: "batch" }>,
  decision: BulkDecision,
  method: string,
): Promise<BulkResult> {
  const id = plan.batch.id;
  if (decision === "denied") {
    const ok = await denyBatch(userId, id, method);
    if (!ok)
      return {
        kind: "batch",
        id,
        outcome: "already_decided",
        status: "decided",
      };
    notifyDecided({ id, status: "denied", via: viaOf(method) });
    return { kind: "batch", id, outcome: "decided", status: "denied" };
  }
  await approveBatch(userId, id, plan.ids, plan.digest, method);
  void runBatch(id);
  notifyDecided({ id, status: "approved", via: viaOf(method) });
  return { kind: "batch", id, outcome: "decided", status: "running" };
}

/** Apply one planned decision, turning a failure into that item's result. */
async function applyPlan(
  userId: string,
  item: BulkItem,
  plan: Plan,
  decision: BulkDecision,
  method: string,
  approvedRows: RequestRow[],
): Promise<BulkResult> {
  if ("done" in plan) return plan.done;
  try {
    if (plan.kind === "request")
      return await decideRequest(
        userId,
        plan.row,
        decision,
        method,
        approvedRows,
      );
    return await decideBatchPlan(userId, plan, decision, method);
  } catch (err) {
    if (!(err instanceof BatchError)) {
      console.error("[approvals] bulk item failed", describeError(err));
      return failed(
        item.kind,
        item.id,
        "pending",
        "unexpected error; try again",
      );
    }
    return {
      kind: item.kind,
      id: item.id,
      outcome: err.status === 409 ? "already_decided" : "failed",
      status: "pending",
      message: err.message,
    };
  }
}

/**
 * Decide every item independently. `verify(key, assertion)` is called once,
 * only when approving and any pending item needs a passkey (or an assertion
 * was sent anyway).
 */
export async function decideBulk(
  userId: string,
  decision: BulkDecision,
  rawItems: BulkItem[],
  assertion: unknown,
  verify: (key: string, assertion: unknown) => Promise<boolean>,
  approverLabel?: string,
): Promise<{ results: BulkResult[]; method: string }> {
  const loaded = await load(userId, decision, rawItems);
  const policies =
    typeof approverLabel === "string" && approverLabel !== ""
      ? await loadPolicies(userId)
      : null;
  const context: PlanContext = {
    userId,
    decision,
    approverLabel,
    allows: (slug) => !policies || webhookAllowedBy(policies.get(slug) ?? null),
  };

  const plans = new Map<string, Plan>();
  for (const item of loaded.items) {
    plans.set(
      `${item.kind}:${item.id}`,
      item.kind === "request"
        ? planRequest(loaded.requests.get(item.id) as RequestRow, context)
        : await planBatch(loaded.batches.get(item.id) as BatchRow, context),
    );
  }
  const needsPasskey = [...plans.values()].some(
    (plan) => !("done" in plan) && plan.passkey,
  );

  // One step-up for the whole selection. Deny never needs one.
  let method = approverLabel ?? "web";
  if (
    (typeof approverLabel !== "string" || approverLabel === "") &&
    decision === "approved" &&
    (needsPasskey || isPresent(assertion))
  ) {
    if (!(await verify(bulkKey(loaded.digest), assertion)))
      throw new BulkError(403, "passkey verification failed");
    method = "web+passkey";
  }

  const results: BulkResult[] = [];
  const approvedRows: RequestRow[] = [];
  for (const item of loaded.items) {
    const plan = plans.get(`${item.kind}:${item.id}`) as Plan;
    results.push(
      await applyPlan(userId, item, plan, decision, method, approvedRows),
    );
  }
  approvedRows.sort(
    (a, b) =>
      a.createdAt.getTime() - b.createdAt.getTime() || (a.id < b.id ? -1 : 1),
  );
  if (approvedRows.length > 0) void runSequentially(approvedRows);

  // One audit row per item, so "decided via web bulk" is searchable per item.
  const label = `approver (${method}, bulk of ${loaded.items.length})`;
  for (const r of results)
    void recordAudit(
      {
        userId,
        credential: { kind: "session", id: userId, label },
        event: "approval_bulk_decided",
        operation: `${r.kind} ${r.id}: ${decision} -> ${r.outcome}`,
        approvalRequestId: r.id,
        via: viaOf(method),
      },
      null,
    ).catch((err: unknown) => {
      console.error("[approvals] audit failed", describeError(err));
    });
  return { results, method };
}
