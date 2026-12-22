/**
 * JSON views for the approvals Frontend API v1 (routes/approvals.ts,
 * /approvals/api/v1/*) and the webhook notifier. Wire types come from the Approvals Protocol. Only redacted previews leave the
 * gateway: stored args and call results never do.
 */

import type {
  ApprovalBatch,
  ApprovalBatchItem,
  ApprovalRequest,
} from "@shcallaway/approvals-protocol";
import { and, desc, eq } from "drizzle-orm";
import type { ApprovalPolicy } from "shared";

import { db } from "../db/client.js";
import { approvalBatches } from "../db/schema.js";
import { type BatchRow, batchItems, previewsOf } from "./batch-core.js";
import { ruleLabel } from "./labels.js";
import {
  approvalUrl,
  batchUrl,
  expireStale,
  type RequestRow,
  viaOf,
} from "./store.js";
import {
  webhookAllowedBy,
  webhookMethod,
  webhookNames,
} from "./webhook-config.js";

const iso = (d: Date | null | undefined) => (d ? d.toISOString() : null);

/**
 * Methods that may decide a pending item: web always, plus configured
 * webhook frontends when policy allows them and no passkey is required.
 */
function methodsFor(
  pending: boolean,
  strong: boolean,
  policies: Array<ApprovalPolicy | null>,
): string[] {
  if (!pending) return [];
  const methods = ["web"];
  if (!strong && policies.every(webhookAllowedBy))
    for (const name of webhookNames()) methods.push(webhookMethod(name));
  return methods;
}

function decisionVia(row: {
  decisionVia: string | null;
  decisionMethod: string | null;
}): string | null {
  return (
    row.decisionVia ??
    (typeof row.decisionMethod === "string" && row.decisionMethod !== ""
      ? viaOf(row.decisionMethod)
      : null)
  );
}

export function requestV1(
  row: RequestRow,
  policies: Map<string, ApprovalPolicy>,
): ApprovalRequest {
  const pending =
    row.status === "pending" &&
    (typeof row.batchId !== "string" || row.batchId === "");
  return {
    kind: "request",
    id: row.id,
    operation: row.operationId,
    slug: row.upstreamSlug,
    status: row.status as ApprovalRequest["status"],
    mode: row.mode as ApprovalRequest["mode"],
    strength: row.strength as ApprovalRequest["strength"],
    rule: row.rule,
    rule_label: ruleLabel(row.rule),
    requested_by: row.credentialLabel,
    client: row.clientLabel,
    read_only: row.readOnlyHint,
    args_hash: row.argsHash,
    args_preview: row.argsPreview ?? null,
    created_at: row.createdAt.toISOString(),
    expires_at: row.expiresAt.toISOString(),
    decided_at: iso(row.decidedAt),
    decision_method: row.decisionMethod,
    decision_via: decisionVia(row),
    executed_at: iso(row.executedAt),
    batch_id: row.batchId,
    batch_index: row.batchIndex,
    methods: methodsFor(pending, row.strength === "strong", [
      policies.get(row.upstreamSlug) ?? null,
    ]),
    passkey_required: row.strength === "strong",
    url:
      typeof row.batchId === "string" && row.batchId !== ""
        ? batchUrl(row.batchId)
        : approvalUrl(row.id),
    judge_reason: row.judgeReason,
  };
}

/** A batch with every item's live status (no results). */
export async function batchV1(
  batch: BatchRow,
  policies: Map<string, ApprovalPolicy>,
): Promise<ApprovalBatch> {
  const previews = new Map(previewsOf(batch).map((p) => [p.index, p]));
  const items: ApprovalBatchItem[] = (await batchItems(batch)).map((i) => {
    const p = previews.get(i.index);
    return {
      index: i.index,
      operation: i.operation_id,
      note: i.note,
      gated: i.gated,
      request_id: i.id,
      status: i.status as ApprovalBatchItem["status"],
      rule: i.rule,
      rule_label: ruleLabel(i.rule),
      strength: i.strength,
      read_only: p?.read_only ?? null,
      args_hash: p?.args_hash ?? "",
      args_preview: i.args_preview ?? null,
      ran_at: i.ran_at,
      is_error: i.result ? i.result.isError : null,
      judge: i.judge,
    };
  });
  const strong = batch.strength === "strong";
  const gatedSlugs = [
    ...new Set(
      previewsOf(batch)
        .filter((p) => p.gated)
        .map((p) => p.slug),
    ),
  ];
  return {
    kind: "batch",
    id: batch.id,
    title: batch.title,
    status: batch.status as ApprovalBatch["status"],
    strength: (batch.strength as ApprovalBatch["strength"]) ?? null,
    item_count: batch.itemCount,
    gated_count: batch.gatedCount,
    requested_by: batch.credentialLabel,
    client: batch.clientLabel,
    created_at: batch.createdAt.toISOString(),
    expires_at: batch.expiresAt.toISOString(),
    decided_at: iso(batch.decidedAt),
    decision_method: batch.decisionMethod,
    decision_via: decisionVia(batch),
    methods: methodsFor(
      batch.status === "pending",
      strong,
      gatedSlugs.map((s) => policies.get(s) ?? null),
    ),
    passkey_required: strong,
    url: batchUrl(batch.id),
    judge_flagged: items.filter((i) => i.judge?.verdict === "escalate").length,
    items,
  };
}

/** Recent batches (any status), newest first. */
export async function listRecentBatches(
  userId: string,
  limit: number,
): Promise<BatchRow[]> {
  await expireStale();
  return db
    .select()
    .from(approvalBatches)
    .where(and(eq(approvalBatches.userId, userId)))
    .orderBy(desc(approvalBatches.createdAt))
    .limit(limit);
}
