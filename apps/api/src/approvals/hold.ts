/**
 * MCP-facing side of approvals: hold a gated call for a decision, then fall
 * back to {status: "pending_approval"}; and gateway:approval_result.
 */

import type { CatalogOperation } from "shared";
import { z } from "zod";

import { sleep } from "../async-utils.js";
import { config } from "../config.js";
import { runApproved } from "./execute.js";
import { notifyRequest } from "./methods.js";
import { type GateOutcome, getPolicy } from "./policy-store.js";
import {
  getRequest,
  readResult,
  type RequestRow,
  requestView,
  REQUEST_TTL_LABEL,
} from "./store.js";

export interface McpToolResult {
  [key: string]: unknown;
  isError?: boolean;
  content: Array<{ type: "text"; text: string }>;
}

type Wrap = (source: string, text: string) => string;

const FINAL = new Set([
  "done",
  "failed",
  "denied",
  "expired",
  "shadow",
  "skipped",
]);

const approvalResultInputSchema = z.strictObject({
  id: z.string().min(1).max(100).describe("Approval request id (apr_…)"),
});

export const approvalResultOperation: CatalogOperation = {
  operation_id: "approval_result",
  title: "Approval request result",
  description:
    "Status of a gated call that returned {status: 'pending_approval', id}. Once the operator approves, the gateway runs " +
    "the exact stored arguments and this returns the result (with when it ran). Denied or expired requests come back " +
    `as errors: never retry a denied call. Approval links stay open ${REQUEST_TTL_LABEL} (see expires_at). ` +
    "Poll sparingly (every few minutes at most).",
  read_only: true,
  destructive: false,
  input_schema: z.toJSONSchema(approvalResultInputSchema),
};

function text(value: string): McpToolResult {
  return { content: [{ type: "text", text: value }] };
}

function finalResult(row: RequestRow, wrap: Wrap): McpToolResult {
  const view = requestView(row);
  if (row.status === "denied")
    return {
      isError: true,
      content: [
        {
          type: "text",
          text: `DENIED: the operator denied approval request ${row.id} for ${row.operationId}. Do not retry this call; ask the operator what to do instead.`,
        },
      ],
    };
  if (row.status === "expired")
    return {
      isError: true,
      content: [
        {
          type: "text",
          text: `EXPIRED: approval request ${row.id} for ${row.operationId} expired without a decision; nothing was run. Do not retry automatically; ask the operator first.`,
        },
      ],
    };
  if (row.status === "skipped")
    return {
      isError: true,
      content: [
        {
          type: "text",
          text: `SKIPPED: ${row.operationId} (batch ${row.batchId} item ${row.batchIndex}) was not run: ${readResult(row)?.content[0]?.text ?? "skipped"}. Do not retry without asking the operator.`,
        },
      ],
    };
  const stored = readResult(row);
  const content = (stored?.content ?? []).map((c) => ({
    type: "text" as const,
    text: wrap(`upstream:${row.upstreamSlug}:result`, c.text),
  }));
  return {
    ...(stored?.isError === true ? { isError: true } : {}),
    content: [
      {
        type: "text",
        text: JSON.stringify({ ...view, ran_at: stored?.executedAt ?? null }),
      },
      ...content,
    ],
  };
}

function pendingResult(row: RequestRow): McpToolResult {
  return text(
    JSON.stringify({
      status: "pending_approval",
      id: row.id,
      expires_at: row.expiresAt.toISOString(),
      approval_url: requestView(row).approval_url,
      discord_notified: false,
      message:
        `${row.operationId} needs the operator's approval (${row.strength}). ` +
        "Tell him you're waiting on him, " +
        `then call gateway:approval_result {"id":"${row.id}"} later. Don't retry the original call.`,
    }),
  );
}

/** Notify, then hold the call until decided/executed or the hold elapses. */
export async function holdForDecision(
  userId: string,
  outcome: Extract<GateOutcome, { kind: "enforce" }>,
  wrap: Wrap,
  holdMs = config.APPROVAL_HOLD_SECONDS * 1000,
): Promise<McpToolResult> {
  let row = await getRequest(userId, outcome.id);
  if (!row)
    return {
      isError: true,
      content: [{ type: "text", text: "Approval request vanished." }],
    };
  const slug = row.upstreamSlug;
  const notified = getPolicy(userId, slug)
    .then((policy) => notifyRequest(row as RequestRow, policy))
    .catch((err: unknown) => {
      console.error("[approvals] notify failed", err);
    });
  const deadline = Date.now() + holdMs;
  while (Date.now() < deadline) {
    if (
      row.status === "approved" &&
      (typeof row.batchId !== "string" || row.batchId === "")
    )
      await runApproved(row.id);
    if (FINAL.has(row.status)) return finalResult(row, wrap);
    await sleep(1_000);
    row = (await getRequest(userId, outcome.id)) ?? row;
  }
  await notified;
  return pendingResult(row);
}

export async function approvalResult(
  userId: string,
  input: unknown,
  wrap: Wrap,
): Promise<McpToolResult> {
  const { id } = approvalResultInputSchema.parse(input ?? {});
  let row = await getRequest(userId, id);
  if (!row)
    return {
      isError: true,
      content: [{ type: "text", text: `No approval request "${id}".` }],
    };
  // Batch items run only through their batch's ordered runner.
  if (
    row.status === "approved" &&
    (typeof row.batchId !== "string" || row.batchId === "")
  ) {
    await runApproved(row.id);
    row = (await getRequest(userId, id)) ?? row;
  }
  if (row.status === "shadow")
    return text(
      JSON.stringify({
        ...requestView(row),
        note: "Shadow mode: this call would have needed approval and ran immediately without it.",
      }),
    );
  if (FINAL.has(row.status)) return finalResult(row, wrap);
  return text(
    JSON.stringify({
      ...requestView(row),
      status:
        row.status === "executing" || row.status === "approved"
          ? row.status
          : "pending_approval",
    }),
  );
}
