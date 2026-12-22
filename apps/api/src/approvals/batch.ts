import { and, asc, eq, gt, inArray } from "drizzle-orm";
/**
 * Bulk approvals (PRDs/MCP gateway bulk approvals): an ordered set of calls
 * submitted together as one batch, approved (or partly approved) with one
 * passkey assertion bound to the exact selected items, then run in order
 * with stop-on-error.
 *
 * Storage: gated items in an enforced batch are ordinary approval_requests
 * rows (batch_id + 1-based batch_index), so the per-call audit trail, sealed
 * args and args-hash pinning are unchanged. Every other item (ungated items,
 * or all items in shadow/off mode) keeps its sealed args on the batch row
 * (items_ciphertext) and its run state in item_state.
 *
 * Untick semantics (v1, deliberately blunt): unticking a gated item skips it
 * and every later item, so the approved prefix always runs in order.
 */
import { MAX_BATCH_ITEMS } from "shared";

import { db } from "../db/client.js";
import { approvalBatches, approvalRequests } from "../db/schema.js";
import { required } from "../guards.js";
import { isNonEmpty } from "../strings.js";
import type { BatchRow, ItemState } from "./batch-core.js";
import {
  BatchError,
  itemsDigest,
  selectionDigest,
  audit,
  approver,
  getBatch,
  batchRequests,
  previewsOf,
  stateOf,
  skipResult,
} from "./batch-core.js";
import { type RequestRow, viaOf } from "./store.js";

// The cap lives in shared so the frontend contract's selection schemas use
// the same number: a batch the gateway accepts can always be approved.
export { MAX_BATCH_ITEMS };

export interface Selection {
  batch: BatchRow;
  /** Selected rows, in run order. */
  selected: RequestRow[];
  /** First unticked gated index (everything from here on is skipped). */
  cutoff: number;
  digest: string;
  strong: boolean;
}

/**
 * Check a selection against the STORED batch: pending and unexpired, a
 * non-empty subset of its enforced gated items, nothing ticked after an
 * unticked item, and every row's args hash still matching the immutable item
 * list. The digest is computed from stored rows only, never client input.
 */
export async function checkSelection(
  userId: string,
  batchId: string,
  selectedIds: string[],
  lockedBatch?: BatchRow,
  rowsOverride?: RequestRow[],
): Promise<Selection> {
  const batch = lockedBatch ?? (await getBatch(userId, batchId));
  if (!batch || batch.userId !== userId)
    throw new BatchError(404, "batch not found");
  if (batch.status !== "pending" || batch.expiresAt.getTime() < Date.now())
    throw new BatchError(
      409,
      `batch is ${batch.status === "pending" ? "expired" : batch.status}`,
    );
  const previews = previewsOf(batch);
  if (itemsDigest(batch.id, previews) !== batch.itemsDigest)
    throw new BatchError(409, "batch failed its integrity check");
  const rows = rowsOverride ?? (await batchRequests(batch.id));
  const byId = new Map(rows.map((r) => [r.id, r] as const));
  const gated = previews.flatMap((p) =>
    isNonEmpty(p.request_id) ? [{ p, requestId: p.request_id }] : [],
  );
  for (const { p, requestId } of gated) {
    const row = byId.get(requestId);
    if (!row || row.argsHash !== p.args_hash || row.batchIndex !== p.index)
      throw new BatchError(409, "batch failed its integrity check");
  }
  const unique = new Set(selectedIds);
  if (unique.size !== selectedIds.length || unique.size === 0)
    throw new BatchError(400, "select at least one item (each once)");
  for (const id of unique)
    if (!gated.some((g) => g.requestId === id))
      throw new BatchError(400, "selection includes an item not in this batch");
  const cutoff =
    gated.find((g) => !unique.has(g.requestId))?.p.index ??
    Number.POSITIVE_INFINITY;
  const selected = gated
    .filter((g) => unique.has(g.requestId))
    .map((g) => required(byId.get(g.requestId), "request row"));
  if (selected.some((r) => (r.batchIndex ?? 0) > cutoff))
    throw new BatchError(
      400,
      "items after an unticked item are skipped; untick them too",
    );
  return {
    batch,
    selected,
    cutoff,
    digest: selectionDigest(batch.id, selected),
    strong: selected.some((r) => r.strength === "strong"),
  };
}

/**
 * Approve the selected items (in one transaction) and skip the rest from the
 * first unticked item on. Any row no longer pending aborts everything (409).
 * Returns the approved count; the caller starts the runner.
 */
export async function approveBatch(
  userId: string,
  batchId: string,
  selectedIds: string[],
  expectedDigest: string,
  method: string,
): Promise<{ approved: number; skipped: number }> {
  const result = await db.transaction(async (tx) => {
    const locked = await tx
      .select()
      .from(approvalBatches)
      .where(
        and(
          eq(approvalBatches.id, batchId),
          eq(approvalBatches.userId, userId),
        ),
      )
      .for("update");
    const lockedBatch = locked[0];
    if (!lockedBatch) throw new BatchError(404, "batch not found");
    const rows = await tx
      .select()
      .from(approvalRequests)
      .where(
        and(
          eq(approvalRequests.batchId, batchId),
          eq(approvalRequests.mode, "enforce"),
        ),
      )
      .orderBy(asc(approvalRequests.batchIndex));
    const sel = await checkSelection(
      userId,
      batchId,
      selectedIds,
      lockedBatch,
      rows,
    );
    // The verified assertion was bound to this digest; the locked state
    // must still produce it.
    if (sel.digest !== expectedDigest)
      throw new BatchError(409, "batch changed; reload and try again");
    const now = new Date();
    const approved = await tx
      .update(approvalRequests)
      .set({
        status: "approved",
        decidedAt: now,
        decidedBy: userId,
        decisionMethod: method,
        decisionVia: viaOf(method),
      })
      .where(
        and(
          inArray(
            approvalRequests.id,
            sel.selected.map((r) => r.id),
          ),
          eq(approvalRequests.batchId, batchId),
          eq(approvalRequests.status, "pending"),
        ),
      )
      .returning({ id: approvalRequests.id });
    if (approved.length !== sel.selected.length)
      throw new BatchError(
        409,
        "an item is no longer pending; nothing was approved",
      );
    const cutoffLabel = Number.isFinite(sel.cutoff)
      ? `not run: item ${sel.cutoff} was unticked`
      : "";
    const skipped = Number.isFinite(sel.cutoff)
      ? await tx
          .update(approvalRequests)
          .set({
            status: "skipped",
            decidedAt: now,
            decidedBy: userId,
            decisionMethod: method,
            decisionVia: viaOf(method),
            argsCiphertext: null,
            resultIsError: true,
            resultCiphertext: skipResult(cutoffLabel),
          })
          .where(
            and(
              eq(approvalRequests.batchId, batchId),
              eq(approvalRequests.status, "pending"),
            ),
          )
          .returning({ id: approvalRequests.id })
      : [];
    const state = stateOf(lockedBatch);
    const nextState: Record<string, ItemState> = {};
    let stateSkipped = 0;
    for (const [key, s] of Object.entries(state)) {
      if (s.status !== "pending") {
        nextState[key] = s;
      } else if (Number(key) < sel.cutoff) {
        nextState[key] = { status: "approved" };
      } else {
        nextState[key] = { status: "skipped", reason: cutoffLabel };
        stateSkipped++;
      }
    }
    await tx
      .update(approvalBatches)
      .set({
        status: "running",
        decidedAt: now,
        decidedBy: userId,
        decisionMethod: method,
        decisionVia: viaOf(method),
        startedAt: now,
        itemState: nextState,
      })
      .where(eq(approvalBatches.id, batchId));
    return {
      approved: approved.map((r) => r.id),
      skipped: skipped.length + stateSkipped,
      selected: sel.selected,
    };
  });
  const credential = approver(userId, method);
  for (const row of result.selected)
    audit(
      userId,
      credential,
      "approval_approved",
      `${row.operationId} [batch ${batchId} #${row.batchIndex}]`,
      row.id,
    );
  audit(
    userId,
    credential,
    "approval_batch_decided",
    `approved ${result.approved.length}, skipped ${result.skipped}`,
    batchId,
  );
  return { approved: result.approved.length, skipped: result.skipped };
}

/** Deny every pending item; ungated items are skipped. */
export async function denyBatch(
  userId: string,
  batchId: string,
  method: string,
): Promise<boolean> {
  const now = new Date();
  const denied = await db.transaction(async (tx) => {
    const updated = await tx
      .update(approvalBatches)
      .set({
        status: "denied",
        decidedAt: now,
        decidedBy: userId,
        decisionMethod: method,
        decisionVia: viaOf(method),
        finishedAt: now,
        itemsCiphertext: null,
      })
      .where(
        and(
          eq(approvalBatches.id, batchId),
          eq(approvalBatches.userId, userId),
          eq(approvalBatches.status, "pending"),
          gt(approvalBatches.expiresAt, now),
        ),
      )
      .returning({ id: approvalBatches.id });
    if (updated.length === 0) return null;
    return tx
      .update(approvalRequests)
      .set({
        status: "denied",
        decidedAt: now,
        decidedBy: userId,
        decisionMethod: method,
        decisionVia: viaOf(method),
        argsCiphertext: null,
      })
      .where(
        and(
          eq(approvalRequests.batchId, batchId),
          eq(approvalRequests.status, "pending"),
        ),
      )
      .returning();
  });
  if (!denied) return false;
  const credential = approver(userId, method);
  for (const row of denied)
    audit(
      userId,
      credential,
      "approval_denied",
      `${row.operationId} [batch ${batchId} #${row.batchIndex}]`,
      row.id,
    );
  audit(userId, credential, "approval_batch_decided", "denied all", batchId);
  return true;
}

// ---- running ----------------------------------------------------------------------
