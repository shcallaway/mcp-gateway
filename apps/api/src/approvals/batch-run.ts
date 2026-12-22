/** The batch runner: executes items in order and settles the batch (split from batch.ts). */
import { and, eq, gt, inArray, sql } from "drizzle-orm";

import { sleep } from "../async-utils.js";
import { seal } from "../crypto.js";
import { db } from "../db/client.js";
import { approvalBatches, approvalRequests } from "../db/schema.js";
import { safeJsonStringify } from "../json-safe.js";
import { describeError } from "../log.js";
import { type Credential } from "../security.js";
import type {
  BatchRow,
  ItemPreview,
  ItemStatus,
  ItemState,
  SealedItem,
} from "./batch-core.js";
import {
  audit,
  finalBatchStatus,
  batchById,
  previewsOf,
  stateOf,
  batchItems,
  skipResult,
  sealedItems,
} from "./batch-core.js";
import { type CallResult, runApproved, runCall } from "./execute.js";
import { recordRecipients } from "./recipients.js";
import { argsHash } from "./redact.js";

const active = new Set<string>();

/** How long to wait on an item another process is running before giving up. */
const EXECUTING_WAIT_MS = 3 * 60_000;

const INTERRUPTED =
  "interrupted by a gateway restart while running; it may or may not have taken effect. Check before retrying.";

async function itemStatus(
  batchId: string,
  p: ItemPreview,
): Promise<ItemStatus> {
  if (typeof p.request_id === "string" && p.request_id !== "") {
    const rows = await db
      .select({ status: approvalRequests.status })
      .from(approvalRequests)
      .where(eq(approvalRequests.id, p.request_id))
      .limit(1);
    return (rows[0]?.status ?? "failed") as ItemStatus;
  }
  const batch = await batchById(batchId);
  return (
    (batch ? stateOf(batch)[String(p.index)]?.status : "failed") ?? "failed"
  );
}

/** Conditionally replace item_state[index]; true when the swap happened. */
async function swapState(
  batchId: string,
  index: number,
  from: ItemStatus,
  to: ItemState,
): Promise<boolean> {
  const key = String(index);
  const rows = await db
    .update(approvalBatches)
    .set({
      itemState: sql`jsonb_set(${approvalBatches.itemState}, ARRAY[${key}]::text[], ${safeJsonStringify(to)}::jsonb)`,
    })
    .where(
      and(
        eq(approvalBatches.id, batchId),
        sql`${approvalBatches.itemState} -> ${key} ->> 'status' = ${from}`,
      ),
    )
    .returning({ id: approvalBatches.id });
  return rows.length > 0;
}

async function runStateItem(
  batch: BatchRow,
  p: ItemPreview,
  sealed: Map<number, SealedItem>,
): Promise<void> {
  // Atomic claim: whoever flips approved -> executing runs it, once.
  if (
    !(await swapState(batch.id, p.index, "approved", { status: "executing" }))
  )
    return;
  const args = sealed.get(p.index);
  let result: CallResult;
  if (
    !args ||
    argsHash(p.operation_id, args.input, args.context) !== p.args_hash
  ) {
    result = {
      isError: true,
      content: [
        {
          type: "text",
          text: "The stored arguments failed the integrity check; nothing was run.",
        },
      ],
    };
  } else {
    result = await runCall({
      userId: batch.userId,
      slug: p.slug,
      operationId: p.operation_id,
      input: args.input,
      context: args.context,
    });
  }
  await swapState(batch.id, p.index, "executing", {
    status: result.isError ? "failed" : "done",
    ranAt: new Date().toISOString(),
    result: seal(JSON.stringify(result)),
  });
  if (
    !result.isError &&
    typeof p.recipient_keys?.length === "number" &&
    p.recipient_keys?.length !== 0
  )
    await recordRecipients(
      batch.userId,
      p.slug,
      p.recipient_keys,
      batch.mode === "enforce" ? "sent" : "shadow",
    );
  audit(
    batch.userId,
    {
      kind: batch.credentialKind as Credential["kind"],
      id: batch.credentialId,
      label: batch.credentialLabel,
    },
    "approval_executed",
    `${p.operation_id} [batch ${batch.id} #${p.index}]`,
    p.shadow_id ?? batch.id,
  );
}

/**
 * An item still "executing" here was claimed by another process (an old
 * instance during a deploy, or one that died). Wait for it; if it never
 * finishes, fail it as interrupted rather than risk running it twice.
 */
async function settleExecuting(
  batchId: string,
  p: ItemPreview,
): Promise<ItemStatus> {
  const deadline = Date.now() + EXECUTING_WAIT_MS;
  while (Date.now() < deadline) {
    await sleep(5_000);
    const status = await itemStatus(batchId, p);
    if (status !== "executing") return status;
  }
  if (typeof p.request_id === "string" && p.request_id !== "") {
    await db
      .update(approvalRequests)
      .set({
        status: "failed",
        argsCiphertext: null,
        resultIsError: true,
        resultCiphertext: skipResult(INTERRUPTED),
      })
      .where(
        and(
          eq(approvalRequests.id, p.request_id),
          eq(approvalRequests.status, "executing"),
        ),
      );
  } else {
    await swapState(batchId, p.index, "executing", {
      status: "failed",
      reason: INTERRUPTED,
    });
  }
  return itemStatus(batchId, p);
}

/** on_error "stop": skip every not-yet-run item after `index`. */
async function skipAfter(batch: BatchRow, index: number, reason: string) {
  await db
    .update(approvalRequests)
    .set({
      status: "skipped",
      argsCiphertext: null,
      resultIsError: true,
      resultCiphertext: skipResult(reason),
    })
    .where(
      and(
        eq(approvalRequests.batchId, batch.id),
        gt(approvalRequests.batchIndex, index),
        inArray(approvalRequests.status, ["approved", "pending"]),
      ),
    );
  for (const p of previewsOf(batch)) {
    if (
      p.index <= index ||
      (typeof p.request_id === "string" && p.request_id !== "")
    )
      continue;
    for (const from of ["approved", "pending"] as const)
      await swapState(batch.id, p.index, from, { status: "skipped", reason });
  }
}

async function finishBatch(batchId: string): Promise<void> {
  const batch = await batchById(batchId);
  if (batch?.status !== "running") return;
  const items = await batchItems(batch);
  if (items.some((i) => i.status === "approved" || i.status === "running"))
    return;
  const done = items.filter((i) => i.status === "done").length;
  const status = finalBatchStatus(done, items.length);
  const updated = await db
    .update(approvalBatches)
    .set({ status, finishedAt: new Date(), itemsCiphertext: null })
    .where(
      and(
        eq(approvalBatches.id, batchId),
        eq(approvalBatches.status, "running"),
      ),
    )
    .returning({ id: approvalBatches.id });
  if (updated.length > 0)
    audit(
      batch.userId,
      {
        kind: batch.credentialKind as Credential["kind"],
        id: batch.credentialId,
        label: batch.credentialLabel,
      },
      "approval_batch_finished",
      `${status}: ${done}/${items.length} done`,
      batchId,
    );
}

async function runLoop(batchId: string): Promise<void> {
  const batch = await batchById(batchId);
  if (batch?.status !== "running") return;
  const sealed = sealedItems(batch);
  for (const p of previewsOf(batch)) {
    let status = await itemStatus(batchId, p);
    if (status === "executing") status = await settleExecuting(batchId, p);
    if (status === "approved") {
      if (typeof p.request_id === "string" && p.request_id !== "")
        await runApproved(p.request_id);
      else await runStateItem(batch, p, sealed);
      status = await itemStatus(batchId, p);
      if (status === "executing") status = await settleExecuting(batchId, p);
    }
    if (status === "failed" || status === "pending") {
      await skipAfter(
        batch,
        p.index,
        `not run: item ${p.index} (${p.operation_id}) failed`,
      );
      break;
    }
  }
  await finishBatch(batchId);
}

/** Run a "running" batch's remaining items in order (idempotent). */
export async function runBatch(batchId: string): Promise<void> {
  if (active.has(batchId)) return;
  active.add(batchId);
  try {
    await runLoop(batchId);
  } catch (err) {
    console.error(
      `[approvals] batch ${batchId} runner failed`,
      describeError(err),
    );
  } finally {
    active.delete(batchId);
  }
}

/** On boot: resume every batch left "running" by a previous process. */
export async function resumeBatches(): Promise<void> {
  const rows = await db
    .select({ id: approvalBatches.id })
    .from(approvalBatches)
    .where(eq(approvalBatches.status, "running"));
  for (const { id } of rows) {
    console.log(`[approvals] resuming batch ${id}`);
    void runBatch(id);
  }
}

// ---- index-page multi-select ---------------------------------------------------
