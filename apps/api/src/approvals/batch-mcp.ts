/**
 * MCP-facing side of bulk approvals: gateway:execute_batch (validate, create,
 * one notification, one hold) and gateway:batch_result.
 */

import type { CatalogOperation } from "shared";
import { z } from "zod";

import { sleep } from "../async-utils.js";
import { config } from "../config.js";
import {
  type BatchItemView,
  type BatchRow,
  batchItems,
  FINAL_BATCH,
  getBatch,
} from "./batch-core.js";
import { runBatch } from "./batch-run.js";
import { MAX_BATCH_ITEMS } from "./batch.js";
import type { McpToolResult } from "./hold.js";
import { notifyPending } from "./notifier.js";
import { batchUrl, REQUEST_TTL_LABEL } from "./store.js";

type Wrap = (source: string, text: string) => string;

const contextField = z
  .preprocess(
    (v) => {
      if (typeof v !== "string") return v;
      try {
        return JSON.parse(v);
      } catch {
        return v;
      }
    },
    z.record(z.string(), z.unknown()),
  )
  .optional();

export const executeBatchInputSchema = z.strictObject({
  title: z
    .string()
    .trim()
    .min(1)
    .max(120)
    .describe("Plain-English summary shown as the heading of the approval"),
  items: z
    .array(
      z.strictObject({
        operation_id: z
          .string()
          .min(1)
          .describe(
            'Namespaced operation ID, e.g. "porkbun:delete_dns_record"',
          ),
        input: z.record(z.string(), z.unknown()).optional(),
        context: contextField.describe(
          "This server's call context (same as execute's context[slug]), if any",
        ),
        note: z
          .string()
          .max(300)
          .optional()
          .describe(
            'Plain-English line the operator reads, e.g. "remove old name x.example.com"',
          ),
      }),
    )
    .min(1)
    .max(MAX_BATCH_ITEMS)
    .describe(`1..${MAX_BATCH_ITEMS} calls, run in this order`),
  on_error: z
    .enum(["stop"])
    .optional()
    .describe(
      'Only "stop" (default): the first failure skips every later item',
    ),
});

const batchResultInputSchema = z.strictObject({
  batch_id: z.string().min(1).max(100).describe("Batch id (apb_…)"),
});

export const executeBatchOperation: CatalogOperation = {
  operation_id: "execute_batch",
  title: "Execute a batch of calls (one approval)",
  description:
    `Submit an ordered list of calls (1..${MAX_BATCH_ITEMS}) as ONE batch: every item is validated up front (one bad item rejects the ` +
    "whole batch, nothing created), gated items share one approval link and one passkey tap, and approved items run " +
    "in the given order, stopping at the first failure (later items are skipped). Ungated items run at their " +
    "position too. Use it for any multi-step change that needs approval, with steps in dependency order and a " +
    "plain-English `note` per item. Returns results inline when decided within the hold; otherwise " +
    "{status: 'pending_approval', batch_id, approval_url}: send the operator the link, then poll gateway:batch_result " +
    `sparingly. The link stays open ${REQUEST_TTL_LABEL} (see expires_at), then expires and nothing runs. ` +
    "Never resubmit denied or skipped items without asking.",
  read_only: false,
  destructive: false,
  input_schema: z.toJSONSchema(executeBatchInputSchema),
};

export const batchResultOperation: CatalogOperation = {
  operation_id: "batch_result",
  title: "Batch result",
  description:
    "Status of a gateway:execute_batch batch (pending | running | done | partial | failed | denied | expired) and, " +
    "per item, its status (pending | approved | running | done | failed | skipped | denied | expired) with results " +
    "and when each ran. Skipped means not run (an earlier item failed, or the operator unticked it or an earlier item). " +
    "Poll sparingly (every few minutes at most).",
  read_only: true,
  destructive: false,
  input_schema: z.toJSONSchema(batchResultInputSchema),
};

/**
 * One notification for the whole batch (not one per item) through the
 * notifier bus: the web alert and any configured notification adapters.
 */
export async function notifyBatch(batch: BatchRow): Promise<void> {
  await notifyPending({ kind: "batch", batch });
}

/** The result or error field of one item's view; wrapped is the untrusted-wrapped text. */
function itemOutcome(
  item: BatchItemView,
  plain: string,
  wrapped: string,
): { error: string } | { result: string } {
  if (item.status === "skipped") return { error: plain };
  if (item.result?.isError === true) return { error: wrapped };
  return { result: wrapped };
}

/** The agent-facing note for a batch that reached a final status. */
function batchNote(status: BatchRow["status"]): string | undefined {
  if (status === "denied")
    return "DENIED: the operator denied this batch. Do not retry any item; ask the operator what to do instead.";
  if (status === "expired")
    return `EXPIRED: nobody decided within ${REQUEST_TTL_LABEL}; nothing ran. Do not resubmit automatically; ask the operator first.`;
  if (status === "done") return undefined;
  return "Some items did not run (see each item's status). Do not retry failed or skipped items without asking the operator.";
}

function itemResultText(item: BatchItemView): string | null {
  if (!item.result) return null;
  return item.result.content.map((c) => c.text).join("\n");
}

/** The agent-facing view of a batch: summary + per-item status/results. */
function batchView(batch: BatchRow, items: BatchItemView[], wrap: Wrap) {
  return {
    batch_id: batch.id,
    title: batch.title,
    status: batch.status,
    mode: batch.mode,
    created_at: batch.createdAt.toISOString(),
    expires_at: batch.expiresAt.toISOString(),
    ...(batch.decidedAt
      ? {
          decided_at: batch.decidedAt.toISOString(),
          decision_method: batch.decisionMethod,
        }
      : {}),
    ...(batch.startedAt ? { started_at: batch.startedAt.toISOString() } : {}),
    ...(batch.finishedAt
      ? { finished_at: batch.finishedAt.toISOString() }
      : {}),
    approval_url: batchUrl(batch.id),
    items: items.map((item) => {
      const resultText = itemResultText(item);
      const slug = item.operation_id.split(":")[0] ?? "unknown";
      return {
        index: item.index,
        operation_id: item.operation_id,
        gated: item.gated,
        ...(typeof item.id === "string" && item.id !== ""
          ? { id: item.id }
          : {}),
        status: item.status,
        ...(typeof item.ran_at === "string" && item.ran_at !== ""
          ? { ran_at: item.ran_at }
          : {}),
        ...(resultText === null
          ? {}
          : itemOutcome(
              item,
              resultText,
              wrap(`upstream:${slug}:result`, resultText),
            )),
      };
    }),
  };
}

function text(value: unknown, isError = false): McpToolResult {
  return {
    ...(isError ? { isError: true } : {}),
    content: [{ type: "text", text: JSON.stringify(value) }],
  };
}

async function finalBatchResult(
  batch: BatchRow,
  wrap: Wrap,
): Promise<McpToolResult> {
  const view = batchView(batch, await batchItems(batch), wrap);
  const note = batchNote(batch.status);
  return text(
    typeof note === "string" && note !== "" ? { ...view, note } : view,
    batch.status === "denied" ||
      batch.status === "expired" ||
      batch.status === "failed",
  );
}

/** Hold once for the whole batch; inline results when it finishes in time. */
export async function holdBatch(
  userId: string,
  batch: BatchRow,
  wrap: Wrap,
  notified: Promise<void> = Promise.resolve(),
  holdMs = config.APPROVAL_HOLD_SECONDS * 1000,
): Promise<McpToolResult> {
  let row = batch;
  const deadline = Date.now() + holdMs;
  while (!FINAL_BATCH.has(row.status) && Date.now() < deadline) {
    await sleep(1_000);
    row = (await getBatch(userId, batch.id)) ?? row;
  }
  if (FINAL_BATCH.has(row.status)) return finalBatchResult(row, wrap);
  const items = await batchItems(row);
  await notified;
  return text({
    status: row.status === "pending" ? "pending_approval" : row.status,
    batch_id: row.id,
    approval_url: batchUrl(row.id),
    discord_notified: false,
    expires_at: row.expiresAt.toISOString(),
    items: items.map((i) => ({
      index: i.index,
      operation_id: i.operation_id,
      gated: i.gated,
      ...(typeof i.id === "string" && i.id !== "" ? { id: i.id } : {}),
      status: i.status,
    })),
    message:
      row.status === "pending"
        ? `This batch (${row.gatedCount} of ${row.itemCount} items need approval) is waiting for the operator. ` +
          "Send him the approval_url now, " +
          `then call gateway:batch_result {"batch_id":"${row.id}"} later. Don't resubmit.`
        : `Running; call gateway:batch_result {"batch_id":"${row.id}"} later for per-item results.`,
  });
}

export async function batchResult(
  userId: string,
  input: unknown,
  wrap: Wrap,
): Promise<McpToolResult> {
  const { batch_id } = batchResultInputSchema.parse(input ?? {});
  const batch = await getBatch(userId, batch_id);
  if (!batch) return text(`No batch "${batch_id}".`, true);
  // Nudge a runner that may have died (idempotent; per-item claims).
  if (batch.status === "running") void runBatch(batch.id);
  if (FINAL_BATCH.has(batch.status)) return finalBatchResult(batch, wrap);
  const view = batchView(batch, await batchItems(batch), wrap);
  return text({
    ...view,
    status: batch.status === "pending" ? "pending_approval" : batch.status,
  });
}
