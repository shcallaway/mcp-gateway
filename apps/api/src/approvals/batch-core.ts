/** Shared types, digests and readers for approval batches (split from batch.ts). */
import { createHash } from "node:crypto";

import { and, asc, eq } from "drizzle-orm";
import { z } from "zod";

import { open, seal } from "../crypto.js";
import { db } from "../db/client.js";
import { approvalBatches, approvalRequests } from "../db/schema.js";
import { parseJsonWith } from "../guards.js";
import { describeError } from "../log.js";
import { type Credential, recordAudit } from "../security.js";
import { isNonEmpty } from "../strings.js";
import { type CallResult } from "./execute.js";
import type { GateDecision } from "./policy.js";
import { type RecipientLookup } from "./recipients.js";
import { canonicalJson } from "./redact.js";
import {
  expireStale,
  type RequestRow,
  readResult,
  type StoredResult,
  viaOf,
} from "./store.js";

export type BatchRow = typeof approvalBatches.$inferSelect;

/** Batch statuses that never change again. */
export const FINAL_BATCH = new Set([
  "done",
  "partial",
  "failed",
  "denied",
  "expired",
]);

/** One item as submitted, already validated against its schema. */
export interface BatchItemInput {
  slug: string;
  /** Operation id without the slug. */
  operationId: string;
  readOnly: boolean | undefined;
  input: unknown;
  context: unknown;
  note?: string;
  /** Built-in hold bypassing policy (approval-gated management); enforce mode only. */
  forced?: GateDecision;
  /** Secret-free approval-card preview replacing the generic redacted args. */
  preview?: unknown;
  /** Read-only lookup on this item's server (new_recipient rules with `lookup`). */
  lookup?: RecipientLookup;
}

/** Redacted, immutable per-item record stored on the batch (items_preview). */
export interface ItemPreview {
  /** 1-based run position. */
  index: number;
  /** Namespaced "<slug>:<operation>". */
  operation_id: string;
  slug: string;
  note: string | null;
  gated: boolean;
  /** approval_requests.id: enforced gated items only. */
  request_id: string | null;
  /** approval_requests.id of the shadow record (shadow mode, gated items). */
  shadow_id: string | null;
  rule: string;
  strength: "any" | "strong";
  read_only: boolean | null;
  args_hash: string;
  args_preview: unknown;
  /** new_recipient keyed hashes, recorded as known when the item succeeds. */
  recipient_keys?: string[];
  /** The AI reviewer's verdict on this item (approvals/auto.ts), when it reviewed the batch. */
  judge?: { verdict: "approve" | "escalate"; reason: string };
}

/** Batch item rows are never shadow records; treat one defensively as pending. */
export function itemStatusOf(status: RequestRow["status"]): ItemStatus {
  return status === "shadow" ? "pending" : status;
}

export type ItemStatus =
  | "pending"
  | "approved"
  | "executing"
  | "done"
  | "failed"
  | "skipped"
  | "denied"
  | "expired";

/** Run state of an item without a request row (item_state[index]). */
export interface ItemState {
  status: ItemStatus;
  ranAt?: string;
  /** Sealed CallResult JSON. */
  result?: string;
  reason?: string;
}

const sealedItemSchema = z.object({
  index: z.number(),
  input: z.unknown(),
  context: z.unknown(),
});
export type SealedItem = z.infer<typeof sealedItemSchema>;

const callResultSchema = z.object({
  isError: z.boolean(),
  content: z.array(z.object({ type: z.literal("text"), text: z.string() })),
});

export class BatchError extends Error {
  constructor(
    readonly status: 400 | 403 | 404 | 409,
    message: string,
  ) {
    super(message);
  }
}

const sha256 = (value: unknown) =>
  createHash("sha256").update(canonicalJson(value)).digest("hex");

export function itemsDigest(batchId: string, previews: ItemPreview[]): string {
  return sha256({
    batch_id: batchId,
    items: previews.map((p) => [p.index, p.operation_id, p.args_hash]),
  });
}

/**
 * What one passkey assertion on the batch page is bound to: the batch and
 * the selected request ids with their stored args hashes, in run order.
 */
export function selectionDigest(
  batchId: string,
  selected: Array<{ id: string; argsHash: string }>,
): string {
  return sha256({
    batch_id: batchId,
    selected: selected.map((r) => [r.id, r.argsHash]),
  });
}

/** Same binding for multi-select on the index page (no batch). */
export function multiDigest(
  selected: Array<{ id: string; argsHash: string }>,
): string {
  return sha256({
    multi: true,
    selected: selected.map((r) => [r.id, r.argsHash]),
  });
}

export function audit(
  userId: string,
  credential: Credential & { via?: string },
  event: Parameters<typeof recordAudit>[0]["event"],
  operation: string | null,
  ref: string | null,
): void {
  void recordAudit(
    {
      userId,
      credential,
      event,
      operation,
      approvalRequestId: ref,
      via: credential.via ?? null,
    },
    null,
  ).catch((err: unknown) => {
    console.error("[approvals] audit failed", describeError(err));
  });
}

export const approver = (
  userId: string,
  method: string,
): Credential & { via: string } => ({
  kind: "session",
  id: userId,
  label: `approver (${method})`,
  via: viaOf(method),
});

export function finalBatchStatus(
  done: number,
  total: number,
): "done" | "partial" | "failed" {
  if (done === total) return "done";
  return done > 0 ? "partial" : "failed";
}

export async function getBatch(
  userId: string,
  id: string,
): Promise<BatchRow | null> {
  const rows = await db
    .select()
    .from(approvalBatches)
    .where(and(eq(approvalBatches.id, id), eq(approvalBatches.userId, userId)))
    .limit(1);
  const row = rows[0];
  if (row?.status === "pending" && row.expiresAt.getTime() < Date.now()) {
    await expireStale();
    return getBatch(userId, id);
  }
  return row ?? null;
}

export async function batchById(id: string): Promise<BatchRow | null> {
  const rows = await db
    .select()
    .from(approvalBatches)
    .where(eq(approvalBatches.id, id))
    .limit(1);
  return rows[0] ?? null;
}

export async function batchRequests(batchId: string): Promise<RequestRow[]> {
  return db
    .select()
    .from(approvalRequests)
    .where(
      and(
        eq(approvalRequests.batchId, batchId),
        eq(approvalRequests.mode, "enforce"),
      ),
    )
    .orderBy(asc(approvalRequests.batchIndex));
}

export function previewsOf(batch: BatchRow): ItemPreview[] {
  return batch.itemsPreview;
}

export function stateOf(batch: BatchRow): Record<string, ItemState> {
  return batch.itemState;
}

export interface BatchItemView {
  index: number;
  operation_id: string;
  note: string | null;
  gated: boolean;
  id: string | null;
  status: Exclude<ItemStatus, "executing"> | "running";
  rule: string;
  strength: "any" | "strong";
  args_preview: unknown;
  ran_at: string | null;
  result: CallResult | null;
  judge: NonNullable<ItemPreview["judge"]> | null;
}

function readSealedResult(value: string | undefined): CallResult | null {
  if (!isNonEmpty(value)) return null;
  try {
    return parseJsonWith(callResultSchema, open(value));
  } catch {
    return null;
  }
}

/** Every item's live status (request rows + item_state), in run order. */
export async function batchItems(batch: BatchRow): Promise<BatchItemView[]> {
  const rows = new Map(
    (await batchRequests(batch.id)).map((r) => [r.id, r] as const),
  );
  const state = stateOf(batch);
  return previewsOf(batch).map((p) => {
    let status: ItemStatus;
    let ranAt: string | null = null;
    let result: CallResult | null = null;
    const row = isNonEmpty(p.request_id) ? rows.get(p.request_id) : undefined;
    if (row) {
      status = itemStatusOf(row.status);
      const stored: StoredResult | null = readResult(row);
      if (stored) {
        result = { isError: stored.isError, content: stored.content };
        ranAt = row.executedAt ? stored.executedAt : null;
      }
    } else {
      const s = state[String(p.index)] ?? { status: "pending" };
      status = s.status;
      ranAt = s.ranAt ?? null;
      result =
        readSealedResult(s.result) ??
        (isNonEmpty(s.reason)
          ? { isError: true, content: [{ type: "text", text: s.reason }] }
          : null);
      if (status === "pending" && batch.status === "expired")
        status = "expired";
      if (status === "pending" && batch.status === "denied") status = "skipped";
    }
    return {
      index: p.index,
      operation_id: p.operation_id,
      note: p.note,
      gated: p.gated,
      id: p.request_id,
      status: status === "executing" ? "running" : status,
      rule: p.rule,
      strength: p.strength,
      args_preview: p.args_preview,
      ran_at: ranAt,
      result,
      judge: p.judge ?? null,
    };
  });
}

/** Pending batches for the index page. */
export async function listPendingBatches(userId: string): Promise<BatchRow[]> {
  await expireStale();
  return db
    .select()
    .from(approvalBatches)
    .where(
      and(
        eq(approvalBatches.userId, userId),
        eq(approvalBatches.status, "pending"),
      ),
    )
    .orderBy(asc(approvalBatches.createdAt));
}

// ---- deciding ---------------------------------------------------------------------

export const skipResult = (reason: string) =>
  seal(
    JSON.stringify({
      isError: true,
      content: [{ type: "text", text: reason }],
      executedAt: new Date().toISOString(),
    }),
  );

export function sealedItems(batch: BatchRow): Map<number, SealedItem> {
  if (!isNonEmpty(batch.itemsCiphertext)) return new Map();
  try {
    const items = parseJsonWith(
      z.array(sealedItemSchema),
      open(batch.itemsCiphertext),
    );
    return new Map(items.map((i) => [i.index, i] as const));
  } catch {
    return new Map();
  }
}
