/**
 * Runs an approved request with its exact stored (hash-checked) args, once:
 * whoever wins the atomic approved -> executing claim runs it, so the held
 * MCP call, the approvals app and approval_result can all trigger it safely.
 */

import { describeError } from "../log.js";
import { connFromRow } from "../mcp/conn.js";
import { UpstreamAuthError } from "../mcp/errors.js";
import { executeGatewayOp } from "../mcp/gateway-ops.js";
import { executeOnUpstream } from "../mcp/upstream.js";
import { type Credential, recordAudit } from "../security.js";
import { getOwnedUpstreamBySlug } from "../upstreams-service.js";
import { isManageChange } from "./manage.js";
import { recordRecipients } from "./recipients.js";
import {
  claimForExecution,
  readArgs,
  type RequestRow,
  type StoredResult,
  storeResult,
} from "./store.js";

type Text = { type: "text"; text: string };

export type CallResult = Omit<StoredResult, "executedAt">;

/**
 * Run one call against its server (or a built-in gateway:* op), outside any
 * MCP request: used for approved requests and for batch items. Errors come
 * back as {isError} results, never thrown.
 */
export async function runCall(call: {
  userId: string;
  slug: string;
  /** Namespaced "<slug>:<operation>". */
  operationId: string;
  input: unknown;
  context: unknown;
  /** Approved with a passkey (approval_requests.decision_method). */
  passkeyApproved?: boolean;
  /** The approval that allowed this call, for gateway:* ops that record who approved. */
  approval?: { id: string; decidedBy: string | null; via: string | null };
}): Promise<CallResult> {
  const operationId = call.operationId.slice(call.slug.length + 1);
  const input = (call.input ?? {}) as Record<string, unknown>;
  try {
    if (call.slug === "gateway") {
      const value = await executeGatewayOp(call.userId, operationId, input, {
        passkeyApproved: call.passkeyApproved === true,
        ...(call.approval ? { approval: call.approval } : {}),
      });
      return {
        isError: false,
        content: [{ type: "text", text: JSON.stringify(value) }],
      };
    }
    const upstream = await getOwnedUpstreamBySlug(call.userId, call.slug);
    if (upstream?.enabled !== true)
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: `Server "${call.slug}" is no longer available; nothing was run.`,
          },
        ],
      };
    const context = call.context as Record<string, unknown> | null | undefined;
    const result = await executeOnUpstream(
      connFromRow(upstream),
      operationId,
      input,
      context ?? undefined,
    );
    const content = (result.content ?? []).filter(
      (c): c is Text =>
        c.type === "text" && typeof (c as Text).text === "string",
    );
    return {
      isError: result.isError === true,
      content:
        content.length > 0
          ? content
          : [{ type: "text", text: "(empty response)" }],
    };
  } catch (err) {
    const reference = crypto.randomUUID();
    console.error(
      `[approvals:${reference}] approved call ${call.operationId} failed`,
      describeError(err),
    );
    return {
      isError: true,
      content: [
        {
          type: "text",
          text:
            err instanceof UpstreamAuthError &&
            typeof err.reason === "string" &&
            err.reason !== ""
              ? `Approved call failed: ${err.reason} (reference ${reference}).`
              : `Approved call failed (reference ${reference}).`,
        },
      ],
    };
  }
}

async function run(row: RequestRow): Promise<CallResult> {
  const args = readArgs(row);
  if (!args)
    return {
      isError: true,
      content: [
        {
          type: "text",
          text: "Approved, but the stored arguments failed the integrity check; nothing was run.",
        },
      ],
    };
  return runCall({
    userId: row.userId,
    slug: row.upstreamSlug,
    operationId: row.operationId,
    input: args.input,
    context: args.context,
    // Strong requests can only be approved with a passkey assertion
    // (routes/approvals.ts), recorded as "web+passkey".
    passkeyApproved:
      row.strength === "strong" && row.decisionMethod === "web+passkey",
    approval: { id: row.id, decidedBy: row.decidedBy, via: row.decisionVia },
  });
}

/** Execute an approved request if nobody else has claimed it yet. */
export async function runApproved(id: string): Promise<void> {
  const row = await claimForExecution(id);
  if (!row) return;
  const result = await run(row);
  await storeResult(row, result);
  // An approved new_recipient send that succeeded: its recipients are known now.
  if (
    !result.isError &&
    typeof row.recipientKeys?.length === "number" &&
    row.recipientKeys?.length !== 0
  )
    await recordRecipients(
      row.userId,
      row.upstreamSlug,
      row.recipientKeys,
      row.mode === "enforce" ? "approved" : "shadow",
    );
  // Approved gateway configuration changes leave a "manage" audit row naming
  // the requesting credential, the change and the approval that allowed it.
  if (
    row.upstreamSlug === "gateway" &&
    isManageChange(row.operationId.slice("gateway:".length))
  )
    void recordAudit(
      {
        userId: row.userId,
        credential: {
          kind: row.credentialKind as Credential["kind"],
          id: row.credentialId,
          label: row.credentialLabel,
        },
        event: "manage",
        operation: `${row.operationId} (approved${result.isError ? ", failed" : ""})`,
        approvalRequestId: row.id,
      },
      null,
    ).catch((err: unknown) => {
      console.error("[approvals] manage audit failed", describeError(err));
    });
}
