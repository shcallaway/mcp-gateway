/** The gateway:* management operations (split from gateway.ts). */
import { networkOfInput, type UpstreamNetwork } from "shared";
import { z } from "zod";

import { type BatchItemInput } from "../approvals/batch-core.js";
import { createBatch } from "../approvals/batch-create.js";
import {
  executeBatchInputSchema,
  holdBatch,
  notifyBatch,
} from "../approvals/batch-mcp.js";
import { runBatch } from "../approvals/batch-run.js";
import { holdForDecision } from "../approvals/hold.js";
import {
  isAutoApprovedManageChange,
  MANAGE_AUTO_DECISION,
  isManageChange,
  type ManageHold,
  manageHold,
  type PendingAdds,
} from "../approvals/manage.js";
import { activeMode, applyMode } from "../approvals/modes.js";
import {
  decideCall,
  effectiveMode,
  type GateOutcome,
  getPolicy,
} from "../approvals/policy-store.js";
import {
  builtinRecipientSpec,
  describeRecipients,
} from "../approvals/recipients.js";
import { describeError } from "../log.js";
import { isNonEmpty } from "../strings.js";
import { UpstreamServiceError } from "../upstreams-service.js";
import { splitNamespacedId } from "./catalog.js";
import { prepareCall, recipientLookupFor, auditKind } from "./gateway-call.js";
import {
  type GatewayContext,
  BATCH_EXCLUDED_GATEWAY_OPS,
  explainApprovalInputSchema,
  type ToolResult,
  jsonResult,
  errorResult,
  type GatewayState,
  wrapUntrusted,
} from "./gateway-core.js";

type Decided = Awaited<ReturnType<typeof decideCall>>;

/** How a new_recipient rule applied to the call's recipients. */
function recipientSummary(
  recipient: NonNullable<Decided["decision"]["recipient"]>,
  spec: ReturnType<typeof builtinRecipientSpec> | undefined,
  values: Decided["values"],
  unknown: Decided["unknown"],
) {
  return {
    keys_from: recipient.spec ? "policy" : "built-in",
    keys: spec?.keys ?? null,
    lookup: spec?.lookup?.operation ?? null,
    values: values.length,
    known: values.length - unknown.length,
    new: unknown.length > 0 ? describeRecipients(unknown) : null,
  };
}

type ModeVerdict = ReturnType<typeof applyMode> | null;

function modeEffect(verdict: ModeVerdict): string {
  if (verdict?.action === "pass")
    return `runs without approval (${verdict.via})`;
  if (verdict?.action === "judge") return "sent to the judge model first";
  return "mode does not apply: normal approval";
}

/** The explanation for a gateway change from a manage_gated token, or null when no special rule applies. */
function explainManageGated(
  operation: string,
  mode: string,
  operationId: string,
  input: Record<string, unknown>,
): ToolResult | null {
  if (isAutoApprovedManageChange(operationId, input))
    return jsonResult({
      operation,
      mode,
      gated: false,
      would_hold: false,
      rule: MANAGE_AUTO_DECISION.rule,
    });
  if (isManageChange(operationId))
    return jsonResult({
      operation,
      mode,
      gated: true,
      rule: "manage_gated: every gateway change from this token waits for approval",
    });
  return null;
}

/** gateway:explain_approval: the policy decision for a call, without running it. */
export async function explainApproval(
  s: GatewayState,
  rawInput: unknown,
): Promise<ToolResult> {
  const { ctx, manageGated } = s;
  const parsed = explainApprovalInputSchema.safeParse(rawInput ?? {});
  if (!parsed.success)
    return errorResult(
      `Invalid input for "gateway:explain_approval": ${z.prettifyError(parsed.error)}`,
    );
  const split = splitNamespacedId(parsed.data.operation_id);
  if (!split)
    return errorResult('operation_id must be "<server>:<operation>".');
  const { slug, operationId } = split;
  const input = parsed.data.input ?? {};
  const prepared = await prepareCall(
    s,
    slug,
    operationId,
    input,
    parsed.data.context ? { [slug]: parsed.data.context } : undefined,
  );
  if ("error" in prepared) return prepared.error;
  const mode = ctx.approvalGate ? await effectiveMode(ctx.userId) : "off";
  if (slug === "gateway" && manageGated) {
    const held = explainManageGated(
      parsed.data.operation_id,
      mode,
      operationId,
      input,
    );
    if (held) return held;
  }
  const policy = await getPolicy(ctx.userId, slug);
  const { decision, values, unknown } = await decideCall(
    {
      userId: ctx.userId,
      slug,
      operationId,
      readOnly: prepared.readOnly,
      input,
      ...(slug !== "gateway"
        ? { lookup: recipientLookupFor(s, slug, prepared.context) }
        : {}),
    },
    policy,
  );
  const spec = decision.recipient
    ? (decision.recipient.spec ?? builtinRecipientSpec(slug, operationId))
    : undefined;
  // An approval mode on this token (modes.ts) may wave a gated call through.
  const active =
    mode === "enforce" && ctx.credential && slug !== "gateway"
      ? await activeMode(ctx.userId, ctx.credential.id, slug).catch(() => null)
      : null;
  const verdict =
    active && decision.gated
      ? applyMode(active.mode, { readOnly: prepared.readOnly }, decision)
      : null;
  return jsonResult({
    operation: parsed.data.operation_id,
    mode,
    gated: mode === "off" ? false : decision.gated,
    would_hold:
      mode === "enforce" && decision.gated && verdict?.action !== "pass",
    ...(active
      ? {
          approval_mode: {
            mode: active.mode,
            server: active.serverSlug || null,
            expires_at: active.expiresAt.toISOString(),
            effect: modeEffect(verdict),
          },
        }
      : {}),
    rule: decision.rule,
    strength: decision.strength,
    ...(decision.recipient
      ? {
          recipient: recipientSummary(
            decision.recipient,
            spec,
            values,
            unknown,
          ),
        }
      : {}),
  });
}

/** Why approval-gated changes can't be queued right now, or null. */
async function manageUnavailable(s: GatewayState): Promise<ToolResult | null> {
  const { ctx } = s;
  if (ctx.approvalGate && (await effectiveMode(ctx.userId)) === "enforce")
    return null;
  return errorResult(
    "Approval-gated management is unavailable: it needs enforced approvals (APPROVALS_MODE=enforce) and a " +
      "registered passkey. Nothing was run; ask the operator to make this change in the gateway dashboard.",
  );
}

/** Validate a gated change and describe it, or the error to return. */
async function describeManageChange(
  s: GatewayState,
  operationId: string,
  input: unknown,
  pendingAdds?: PendingAdds,
): Promise<ManageHold | { error: ToolResult }> {
  const { ctx } = s;
  try {
    return await manageHold(ctx.userId, operationId, input, pendingAdds);
  } catch (err) {
    if (err instanceof UpstreamServiceError)
      return { error: errorResult(err.message) };
    if (err instanceof z.ZodError)
      return {
        error: errorResult(
          `Invalid input for "gateway:${operationId}": ${z.prettifyError(err)}`,
        ),
      };
    throw err;
  }
}

/**
 * A gateway:* change from a manage_gated token: always held for approval
 * (no policy can exempt it); refused outright when approvals aren't enforced.
 */
export async function holdManageChange(
  s: GatewayState,
  operationId: string,
  input: unknown,
): Promise<ToolResult> {
  const { ctx } = s;
  const refusal = await manageUnavailable(s);
  if (refusal) return refusal;
  const described = await describeManageChange(s, operationId, input);
  if ("error" in described) return described.error;
  let outcome: GateOutcome;
  try {
    outcome = await (
      ctx.approvalGate as NonNullable<GatewayContext["approvalGate"]>
    )({
      slug: "gateway",
      operationId,
      readOnly: false,
      input: input ?? {},
      context: undefined,
      forced: described.decision,
      preview: described.preview,
    });
  } catch (err) {
    const reference = crypto.randomUUID();
    console.error(
      `[approvals:${reference}] gated management hold failed for gateway:${operationId}`,
      describeError(err),
    );
    return errorResult(
      `Approval request failed (reference ${reference}); the change was not run. Tell the user.`,
    );
  }
  if (outcome.kind !== "enforce")
    return errorResult(
      "Approval-gated management needs enforced approvals; the change was not run.",
    );
  return holdForDecision(ctx.userId, outcome, wrapUntrusted);
}

function forcedDecision(
  gatedHold: ManageHold | undefined,
  autoApproved: boolean,
) {
  if (gatedHold)
    return { forced: gatedHold.decision, preview: gatedHold.preview };
  return autoApproved ? { forced: MANAGE_AUTO_DECISION } : {};
}

type BatchItemArg = z.infer<typeof executeBatchInputSchema>["items"][number];

/** Validate one batch item and describe how it is gated, or the rejection to return. */
async function prepareBatchItem(
  s: GatewayState,
  item: BatchItemArg,
  i: number,
  pendingAdds: PendingAdds,
): Promise<BatchItemInput | ToolResult> {
  const { manageGated } = s;
  const label = `item ${i + 1} (${item.operation_id})`;
  const split = splitNamespacedId(item.operation_id);
  if (!split)
    return errorResult(
      `Batch rejected, nothing created: ${label}: operation ID must be "<server>:<operation>".`,
    );
  if (
    split.slug === "gateway" &&
    BATCH_EXCLUDED_GATEWAY_OPS.has(split.operationId)
  )
    return errorResult(
      `Batch rejected, nothing created: ${label} can't be part of a batch.`,
    );
  const prepared = await prepareCall(
    s,
    split.slug,
    split.operationId,
    item.input,
    item.context ? { [split.slug]: item.context } : undefined,
  );
  if ("error" in prepared) {
    const reason = prepared.error.content.map((c) => c.text).join(" ");
    return errorResult(`Batch rejected, nothing created: ${label}: ${reason}`);
  }
  if (!prepared.known)
    return errorResult(
      `Batch rejected, nothing created: ${label}: unknown operation.`,
    );
  let gatedHold: ManageHold | undefined;
  if (
    manageGated &&
    split.slug === "gateway" &&
    isManageChange(split.operationId) &&
    !isAutoApprovedManageChange(split.operationId, item.input)
  ) {
    const described = await describeManageChange(
      s,
      split.operationId,
      item.input,
      pendingAdds,
    );
    if ("error" in described) {
      const reason = described.error.content.map((c) => c.text).join(" ");
      return errorResult(
        `Batch rejected, nothing created: ${label}: ${reason}`,
      );
    }
    gatedHold = described;
  }
  if (
    manageGated &&
    split.slug === "gateway" &&
    split.operationId === "add_server"
  ) {
    const added = item.input as {
      slug: string;
      name: string;
      url: string;
      authType?: string;
      network?: UpstreamNetwork;
      useTailnet?: boolean;
    };
    pendingAdds.set(added.slug, {
      name: added.name,
      url: added.url,
      authType: added.authType ?? "bearer",
      network: networkOfInput(added) ?? "public",
    });
  }
  const autoApproved =
    manageGated &&
    split.slug === "gateway" &&
    isAutoApprovedManageChange(split.operationId, item.input);
  return {
    ...forcedDecision(gatedHold, autoApproved),
    slug: split.slug,
    operationId: split.operationId,
    readOnly: prepared.readOnly,
    input: item.input,
    context: prepared.context,
    ...(isNonEmpty(item.note) ? { note: item.note } : {}),
    ...(split.slug !== "gateway"
      ? { lookup: recipientLookupFor(s, split.slug, prepared.context) }
      : {}),
  };
}

/** gateway:execute_batch (approvals/batch.ts). */
export async function executeBatch(
  s: GatewayState,
  rawInput: unknown,
): Promise<ToolResult> {
  const { ctx } = s;
  const parsed = executeBatchInputSchema.safeParse(rawInput ?? {});
  if (!parsed.success)
    return errorResult(
      `Invalid input for "gateway:execute_batch": ${z.prettifyError(parsed.error)}`,
    );
  const items: BatchItemInput[] = [];
  const pendingAdds: PendingAdds = new Map();
  for (const [i, item] of parsed.data.items.entries()) {
    const prepared = await prepareBatchItem(s, item, i, pendingAdds);
    if ("content" in prepared) return prepared;
    items.push(prepared);
  }
  if (items.some((item) => item.forced?.gated === true)) {
    const refusal = await manageUnavailable(s);
    if (refusal) return refusal;
  }
  for (const item of items)
    ctx.onExecute?.(
      `${item.slug}:${item.operationId}`,
      auditKind(item.slug, item.operationId),
    );
  let batch: Awaited<ReturnType<typeof createBatch>>;
  try {
    batch = await createBatch({
      userId: ctx.userId,
      credential: ctx.credential ?? {
        kind: "pat",
        id: "unknown",
        label: "unknown credential",
      },
      clientLabel: ctx.clientLabel ?? null,
      title: parsed.data.title,
      items,
      mode: ctx.approvalGate ? await effectiveMode(ctx.userId) : "off",
    });
  } catch (err) {
    const reference = crypto.randomUUID();
    console.error(
      `[approvals:${reference}] batch creation failed`,
      describeError(err),
    );
    return errorResult(
      `Batch creation failed (reference ${reference}); nothing was run. Tell the user.`,
    );
  }
  let notified: Promise<void> = Promise.resolve();
  if (batch.status === "pending") {
    notified = notifyBatch(batch).catch((err: unknown) => {
      console.error("[approvals] batch notify failed", describeError(err));
    });
  } else {
    void runBatch(batch.id);
  }
  return holdBatch(ctx.userId, batch, wrapUntrusted, notified);
}
