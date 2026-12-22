/** Approving several single requests with one decision (split from batch.ts). */
import { and, asc, eq, gt, inArray, isNull } from "drizzle-orm";
import { MAX_BATCH_ITEMS } from "shared";

import { db } from "../db/client.js";
import { approvalRequests } from "../db/schema.js";
import { describeError } from "../log.js";
import { BatchError, multiDigest, audit, approver } from "./batch-core.js";
import { runApproved } from "./execute.js";
import { expireStale, type RequestRow, viaOf } from "./store.js";

export interface MultiSelection {
  rows: RequestRow[];
  digest: string;
  strong: boolean;
}

/**
 * Check a multi-select from the index page: every id must be one of the
 * user's own pending, unexpired, enforced requests that are NOT part of a
 * batch (batch items are decided on their batch page, to keep its order).
 */
export async function checkMulti(
  userId: string,
  ids: string[],
): Promise<MultiSelection> {
  const unique = [...new Set(ids)];
  if (
    unique.length === 0 ||
    unique.length !== ids.length ||
    unique.length > MAX_BATCH_ITEMS
  )
    throw new BatchError(
      400,
      `select 1..${MAX_BATCH_ITEMS} requests (each once)`,
    );
  await expireStale();
  const rows = await db
    .select()
    .from(approvalRequests)
    .where(
      and(
        eq(approvalRequests.userId, userId),
        inArray(approvalRequests.id, unique),
        eq(approvalRequests.status, "pending"),
        eq(approvalRequests.mode, "enforce"),
        isNull(approvalRequests.batchId),
      ),
    )
    .orderBy(asc(approvalRequests.createdAt), asc(approvalRequests.id));
  if (rows.length !== unique.length)
    throw new BatchError(
      409,
      "a selected request is no longer pending (or belongs to a batch); reload",
    );
  return {
    rows,
    digest: multiDigest(rows),
    strong: rows.some((r) => r.strength === "strong"),
  };
}

/** Approve all selected in one transaction (all or nothing), then run each. */
export async function approveMulti(
  userId: string,
  ids: string[],
  expectedDigest: string,
  method: string,
): Promise<RequestRow[]> {
  const rows = await db.transaction(async (tx) => {
    const now = new Date();
    const updated = await tx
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
          eq(approvalRequests.userId, userId),
          inArray(approvalRequests.id, ids),
          eq(approvalRequests.status, "pending"),
          eq(approvalRequests.mode, "enforce"),
          isNull(approvalRequests.batchId),
          gt(approvalRequests.expiresAt, now),
        ),
      )
      .returning();
    const sorted = updated.toSorted(
      (a, b) =>
        a.createdAt.getTime() - b.createdAt.getTime() || (a.id < b.id ? -1 : 1),
    );
    if (sorted.length !== ids.length || multiDigest(sorted) !== expectedDigest)
      throw new BatchError(
        409,
        "a selected request changed; nothing was approved",
      );
    return sorted;
  });
  const credential = approver(userId, method);
  for (const row of rows)
    audit(
      userId,
      credential,
      "approval_approved",
      `${row.operationId} [multi]`,
      row.id,
    );
  return rows;
}

/** Run multi-approved requests in created_at order, each independently. */
export async function runSequentially(rows: RequestRow[]): Promise<void> {
  for (const row of rows) {
    try {
      await runApproved(row.id);
    } catch (err) {
      console.error(`[approvals] run ${row.id} failed`, describeError(err));
    }
  }
}
