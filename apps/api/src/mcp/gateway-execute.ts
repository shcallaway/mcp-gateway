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
import { UpstreamServiceError } from "../upstreams-service.js";
import { splitNamespacedId } from "./catalog.js";
import {
  applyApproval,
  prepareCall,
  upstreamFailure,
  auditKind,
} from "./gateway-call.js";
import {
  explainApprovalOperation,
  jsonResult,
  errorResult,
  untrustedText,
  contextSchema,type GatewayState,wrapUntrusted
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
  const { ctx, allUpstreams, executeFor, manageGated, slugs } = s;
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
    async (args) => {
      const split = splitNamespacedId(args.operation_id);
      if (!split) {
        return errorResult(
          `Operation ID must be namespaced as "<server>:<operation>" (got "${args.operation_id}"). ` +
            `Connected servers: ${slugs}. Use \`search\` to list operations.`,
        );
      }
      const { slug, operationId } = split;
      ctx.onExecute?.(args.operation_id, auditKind(slug, operationId));

      if (slug === "gateway" && operationId === statusOperation.operation_id) {
        try {
          return jsonResult(await connectionStatus(allUpstreams, args.input));
        } catch (err) {
          if (err instanceof z.ZodError) {
            return errorResult(
              `Invalid input for "gateway:status": ${z.prettifyError(err)}`,
            );
          }
          throw err;
        }
      }

      if (
        slug === "gateway" &&
        (operationId === approvalResultOperation.operation_id ||
          operationId === batchResultOperation.operation_id)
      ) {
        try {
          return operationId === batchResultOperation.operation_id
            ? await batchResult(ctx.userId, args.input, wrapUntrusted)
            : await approvalResult(ctx.userId, args.input, wrapUntrusted);
        } catch (err) {
          if (err instanceof z.ZodError) {
            return errorResult(
              `Invalid input for "gateway:${operationId}": ${z.prettifyError(err)}`,
            );
          }
          throw err;
        }
      }

      // The batch itself is never gated: each item is evaluated (and gated)
      // individually, and all of them share one approval.
      if (
        slug === "gateway" &&
        operationId === executeBatchOperation.operation_id
      ) {
        return executeBatch(s, args.input);
      }

      if (
        slug === "gateway" &&
        operationId === explainApprovalOperation.operation_id
      ) {
        return explainApproval(s, args.input);
      }

      if (
        slug === "gateway" &&
        operationId === listApprovalsOperation.operation_id
      ) {
        try {
          return jsonResult(await listApprovals(ctx.userId, args.input));
        } catch (err) {
          if (err instanceof z.ZodError)
            return errorResult(
              `Invalid input for "gateway:list_approvals": ${z.prettifyError(err)}`,
            );
          throw err;
        }
      }

      const prepared = await prepareCall(
        s,
        slug,
        operationId,
        args.input,
        args.context,
      );
      if ("error" in prepared) return prepared.error;

      if (slug === "gateway") {
        // Turning on a loosened mode is always passkey-held, for every token
        // (a real manage token included): no session can loosen itself.
        if (
          prepared.known &&
          !manageGated &&
          operationId === "set_approval_mode" &&
          !isAutoApprovedManageChange(operationId, args.input)
        )
          return holdManageChange(s, operationId, args.input);
        if (
          prepared.known &&
          manageGated &&
          isManageChange(operationId) &&
          !isAutoApprovedManageChange(operationId, args.input)
        )
          return holdManageChange(s, operationId, args.input);
        if (
          prepared.known &&
          !(
            (manageGated || operationId === "set_approval_mode") &&
            isAutoApprovedManageChange(operationId, args.input)
          )
        ) {
          const approval = await applyApproval(
            s,
            "gateway",
            operationId,
            prepared.readOnly,
            args.input,
            undefined,
          );
          if ("held" in approval) return approval.held;
        }
        try {
          return jsonResult(
            await executeGatewayOp(ctx.userId, operationId, args.input),
          );
        } catch (err) {
          if (err instanceof UpstreamServiceError)
            return errorResult(err.message);
          const reference = crypto.randomUUID();
          console.error(
            `[gateway-manage:${reference}] ${operationId} failed`,
            err,
          );
          return errorResult(
            `Gateway operation failed (reference ${reference}).`,
          );
        }
      }

      const up = prepared.up as UpstreamConn;
      try {
        const approval = await applyApproval(
          s,
          slug,
          operationId,
          prepared.readOnly,
          args.input,
          prepared.context,
        );
        if ("held" in approval) return approval.held;
        const result = await executeFor(
          up,
          operationId,
          args.input,
          prepared.context as Record<string, unknown> | undefined,
        );
        // A send that passed (or, in shadow mode, would have needed) a
        // new_recipient check: its recipients are known from now on.
        if (!result.isError && approval.recipientKeys)
          await recordRecipients(
            ctx.userId,
            slug,
            approval.recipientKeys,
            config.APPROVALS_MODE === "enforce" ? "sent" : "shadow",
          );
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
        if (prepared.warning)
          content.push({
            type: "text",
            text: `Gateway validation notice: ${prepared.warning}`,
          });
        // A failed call is exactly when curated quirks pay off — append the
        // server's notes so the caller can self-correct without re-searching.
        if (result.isError && up.notes) {
          content.push({
            type: "text" as const,
            text: untrustedText(`upstream:${slug}:notes`, up.notes),
          });
        }
        return {
          ...(result.isError ? { isError: true } : {}),
          content:
            content.length > 0
              ? content
              : [{ type: "text" as const, text: "(empty response)" }],
        };
      } catch (err) {
        return upstreamFailure(up, slug, err);
      }
    },
  );
}
