/** The gateway's `execute` tool (split from gateway.ts). */
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

import {
  batchResult,
  batchResultOperation,
  executeBatchOperation,
} from "../approvals/batch-mcp.js";
import { approvalResult, approvalResultOperation } from "../approvals/hold.js";
import { listApprovals, listApprovalsOperation } from "../approvals/list.js";
import {
  isAutoApprovedManageChange,
  isManageChange,
} from "../approvals/manage.js";
import { recordRecipients } from "../approvals/recipients.js";
import { config } from "../config.js";
import { required } from "../guards.js";
import { isNonEmpty } from "../strings.js";
import { UpstreamServiceError } from "../upstreams-service.js";
import { splitNamespacedId } from "./catalog.js";
import {
  applyApproval,
  prepareCall,
  upstreamFailure,
  auditKind,
} from "./gateway-call.js";
import {
  contextSchema,
  errorResult,
  explainApprovalOperation,
  type GatewayState,
  jsonResult,
  type PreparedCall,
  type ToolResult,
  untrustedText,
  wrapUntrusted,
  softenResult,
} from "./gateway-core.js";
import {
  explainApproval,
  executeBatch,
  holdManageChange,
} from "./gateway-manage.js";
import { executeGatewayOp } from "./gateway-ops.js";
import { connectionStatus, statusOperation } from "./gateway-status.js";
import { type UpstreamConn } from "./upstream.js";

export function registerExecuteTool(server: McpServer, s: GatewayState): void {
  server.registerTool(
    "execute",
    {
      title: "Execute a gateway operation",
      description:
        'Execute an operation by namespaced ID ("<server>:<operation>", exactly as returned by `search`) ' +
        "with arguments matching its JSON Schema. The call is forwarded to the connected server that owns it.",
      inputSchema: {
        operation_id: z
          .string()
          .describe(
            'Namespaced operation ID from `search`, e.g. "spotify:playMusic"',
          ),
        input: z
          .record(z.string(), z.unknown())
          .optional()
          .describe(
            "Operation arguments; omit for operations whose schema has no properties",
          ),
        context: contextSchema(
          'Per-upstream call context keyed by server slug, e.g. { "workspace": { "projectId": "…" } } ' +
            "(a JSON string is also accepted). The target server's fields are merged onto its execute " +
            "envelope (a sibling of `input`), not into the operation's arguments. Use it to pass " +
            "routing/scope context (e.g. a projectId) over one shared connection. Ignored by " +
            "plain (non-gateway) servers.",
        ),
      },
      annotations: { readOnlyHint: false },
    },
    async (args) =>
      softenResult(await executeOperation(s, args), s.ctx.softErrors),
  );
}

interface ExecuteArgs {
  operation_id: string;
  input?: Record<string, unknown> | undefined;
  context?: Record<string, Record<string, unknown>> | undefined;
}

async function executeOperation(
  s: GatewayState,
  args: ExecuteArgs,
): Promise<ToolResult> {
  const split = splitNamespacedId(args.operation_id);
  if (!split) {
    return errorResult(
      `Operation ID must be namespaced as "<server>:<operation>" (got "${args.operation_id}"). ` +
        `Connected servers: ${s.slugs}. Use \`search\` to list operations.`,
    );
  }
  const { slug, operationId } = split;
  s.ctx.onExecute?.(args.operation_id, auditKind(slug, operationId));
  if (slug === "gateway") {
    const builtin = await runBuiltinOperation(s, operationId, args.input);
    if (builtin) return builtin;
  }
  const prepared = await prepareCall(
    s,
    slug,
    operationId,
    args.input,
    args.context,
  );
  if ("error" in prepared) return prepared.error;
  if (slug === "gateway")
    return executeGatewayManage(s, operationId, prepared, args.input);
  return forwardToUpstream(s, prepared, args.input);
}

/** Run `fn`, turning a validation failure of the operation's input into an error result. */
async function withInputErrors(
  operationId: string,
  fn: () => Promise<ToolResult>,
): Promise<ToolResult> {
  try {
    return await fn();
  } catch (err) {
    if (err instanceof z.ZodError) {
      return errorResult(
        `Invalid input for "gateway:${operationId}": ${z.prettifyError(err)}`,
      );
    }
    throw err;
  }
}

/** The gateway's own read-style operations; null when `operationId` is not one of them. */
async function runBuiltinOperation(
  s: GatewayState,
  operationId: string,
  input: Record<string, unknown> | undefined,
): Promise<ToolResult | null> {
  const { ctx, allUpstreams } = s;
  switch (operationId) {
    case statusOperation.operation_id:
      return withInputErrors(operationId, async () =>
        jsonResult(await connectionStatus(allUpstreams, input)),
      );
    case approvalResultOperation.operation_id:
      return withInputErrors(operationId, () =>
        approvalResult(ctx.userId, input, wrapUntrusted),
      );
    case batchResultOperation.operation_id:
      return withInputErrors(operationId, () =>
        batchResult(ctx.userId, input, wrapUntrusted),
      );
    // The batch itself is never gated: each item is evaluated (and gated)
    // individually, and all of them share one approval.
    case executeBatchOperation.operation_id:
      return executeBatch(s, input);
    case explainApprovalOperation.operation_id:
      return explainApproval(s, input);
    case listApprovalsOperation.operation_id:
      return withInputErrors(operationId, async () =>
        jsonResult(await listApprovals(ctx.userId, input)),
      );
    default:
      return null;
  }
}

/** Whether a gateway:* change from this call must be held for a passkey approval. */
function manageChangeHeld(
  s: GatewayState,
  operationId: string,
  input: Record<string, unknown> | undefined,
): boolean {
  if (isAutoApprovedManageChange(operationId, input)) return false;
  // Turning on a loosened mode is always passkey-held, for every token
  // (a real manage token included): no session can loosen itself.
  if (!s.manageGated) return operationId === "set_approval_mode";
  return isManageChange(operationId);
}

/** A gateway:* configuration operation: held, gated by policy, or run. */
async function executeGatewayManage(
  s: GatewayState,
  operationId: string,
  prepared: PreparedCall,
  input: Record<string, unknown> | undefined,
): Promise<ToolResult> {
  const { ctx, manageGated } = s;
  if (prepared.known && manageChangeHeld(s, operationId, input))
    return holdManageChange(s, operationId, input);
  if (
    prepared.known &&
    !(
      (manageGated || operationId === "set_approval_mode") &&
      isAutoApprovedManageChange(operationId, input)
    )
  ) {
    const approval = await applyApproval(
      s,
      "gateway",
      operationId,
      prepared.readOnly,
      input,
      undefined,
    );
    if ("held" in approval) return approval.held;
  }
  try {
    return jsonResult(await executeGatewayOp(ctx.userId, operationId, input));
  } catch (err) {
    if (err instanceof UpstreamServiceError) return errorResult(err.message);
    const reference = crypto.randomUUID();
    console.error(`[gateway-manage:${reference}] ${operationId} failed`, err);
    return errorResult(`Gateway operation failed (reference ${reference}).`);
  }
}

/** The text content of an upstream result, wrapped as untrusted, plus notices. */
function upstreamContent(
  result: Awaited<ReturnType<GatewayState["executeFor"]>>,
  prepared: PreparedCall,
  up: UpstreamConn,
) {
  const { slug } = prepared;
  const content = (result.content ?? [])
    .filter(
      (
        c,
      ): c is { type: string; text?: string } & {
        type: "text";
        text: string;
      } => c.type === "text" && typeof c.text === "string",
    )
    .map((c) => ({
      type: "text" as const,
      text: untrustedText(`upstream:${slug}:result`, c.text, 1_000_000),
    }));
  if (isNonEmpty(prepared.warning))
    content.push({
      type: "text",
      text: `Gateway validation notice: ${prepared.warning}`,
    });
  // A failed call is exactly when curated quirks pay off — append the
  // server's notes so the caller can self-correct without re-searching.
  if (result.isError === true && isNonEmpty(up.notes)) {
    content.push({
      type: "text" as const,
      text: untrustedText(`upstream:${slug}:notes`, up.notes),
    });
  }
  return content.length > 0
    ? content
    : [{ type: "text" as const, text: "(empty response)" }];
}

/** Gate, run and wrap one call to a connected upstream. */
async function forwardToUpstream(
  s: GatewayState,
  prepared: PreparedCall,
  input: Record<string, unknown> | undefined,
): Promise<ToolResult> {
  const { slug, operationId } = prepared;
  const up = required(prepared.up, "upstream connection");
  try {
    const approval = await applyApproval(
      s,
      slug,
      operationId,
      prepared.readOnly,
      input,
      prepared.context,
    );
    if ("held" in approval) return approval.held;
    const result = await s.executeFor(up, operationId, input, prepared.context);
    // A send that passed (or, in shadow mode, would have needed) a
    // new_recipient check: its recipients are known from now on.
    if (result.isError !== true && approval.recipientKeys)
      await recordRecipients(
        s.ctx.userId,
        slug,
        approval.recipientKeys,
        config.APPROVALS_MODE === "enforce" ? "sent" : "shadow",
      );
    return {
      ...(result.isError === true ? { isError: true } : {}),
      content: upstreamContent(result, prepared, up),
    };
  } catch (err) {
    return upstreamFailure(up, slug, err);
  }
}
