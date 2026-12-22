/** Preparing, gating and failing a single gateway call (split from gateway.ts). */
import { McpError } from "@modelcontextprotocol/sdk/types.js";
import { HEALTH_LABEL } from "shared";

import { holdForDecision } from "../approvals/hold.js";
import { type GateOutcome } from "../approvals/policy-store.js";
import { type RecipientLookup } from "../approvals/recipients.js";
import { config } from "../config.js";
import { parseJson } from "../guards.js";
import { describeError } from "../log.js";
import { isNonEmpty } from "../strings.js";
import { reservedContextKeys } from "./catalog.js";
import { UpstreamAuthError } from "./errors.js";
import {
  type PreparedCall,
  type ToolResult,
  errorResult,
  operationAllowed,
  exactSearchQueries,
  unknownOperationText,
  type GatewayState,
  wrapUntrusted,
} from "./gateway-core.js";
import { gatewayOpsCatalog } from "./gateway-ops.js";
import { cannotDial, healthOf } from "./gateway-status.js";
import {
  classifyError,
  describeHealth,
  fixFor,
  type HealthOutcome,
  isCallRejection,
} from "./health-core.js";
import { DASHBOARD_ATTENTION_URL } from "./health.js";
import { validateOperationInput } from "./input-validation.js";
import { type UpstreamConn } from "./upstream.js";

/**
 * Apply the approval policy to one call. Returns a result to send instead
 * of running the call (enforced + gated), or null to run it now (not gated,
 * or shadow mode). Shadow-mode failures never block the call.
 */
export async function applyApproval(
  s: GatewayState,
  slug: string,
  operationId: string,
  readOnly: boolean | undefined,
  input: unknown,
  context: unknown,
): Promise<{ held: ToolResult } | { recipientKeys?: string[] }> {
  const { ctx } = s;
  if (!ctx.approvalGate) return {};
  let outcome: GateOutcome;
  try {
    outcome = await ctx.approvalGate({
      slug,
      operationId,
      readOnly,
      input,
      context,
      ...(slug !== "gateway"
        ? { lookup: recipientLookupFor(s, slug, context) }
        : {}),
    });
  } catch (err) {
    const reference = crypto.randomUUID();
    console.error(
      `[approvals:${reference}] policy check failed for ${slug}:${operationId}`,
      describeError(err),
    );
    // Fail open only in shadow mode; enforcement fails closed.
    if (config.APPROVALS_MODE !== "enforce") return {};
    return {
      held: errorResult(
        `Approval check failed (reference ${reference}); the call was not run. Tell the user.`,
      ),
    };
  }
  if (outcome.kind === "allow")
    return outcome.recipientKeys
      ? { recipientKeys: outcome.recipientKeys }
      : {};
  if (outcome.kind === "shadow")
    return outcome.decision.recipientKeys
      ? { recipientKeys: outcome.decision.recipientKeys }
      : {};
  return { held: await holdForDecision(ctx.userId, outcome, wrapUntrusted) };
}

/**
 * Read-only lookup on `slug` for new_recipient rules (e.g. Superhuman
 * get_draft): the operation must be marked read-only in the catalog and
 * pass the same token checks as a normal call. Throws on any failure, which
 * gates the call.
 */
export function recipientLookupFor(
  s: GatewayState,
  slug: string,
  context: unknown,
): RecipientLookup {
  const { executeFor } = s;
  return async (operation, args) => {
    const prepared = await prepareCall(
      s,
      slug,
      operation,
      args,
      context !== null && typeof context === "object"
        ? { [slug]: context as Record<string, unknown> }
        : undefined,
    );
    if ("error" in prepared)
      throw new Error(prepared.error.content.map((c) => c.text).join(" "));
    if (!prepared.up || prepared.readOnly !== true)
      throw new Error(`${operation} is not a read-only operation`);
    const result = await executeFor(
      prepared.up,
      operation,
      args,
      prepared.context,
    );
    const text = (result.content ?? []).find(
      (c): c is { type: "text"; text: string } =>
        c.type === "text" && typeof (c as { text?: unknown }).text === "string",
    )?.text;
    if (result.isError === true || !isNonEmpty(text))
      throw new Error(`${operation} returned an error`);
    const start = text.search(/[[{]/);
    if (start < 0) throw new Error(`${operation} returned no JSON`);
    return parseJson(text.slice(start));
  };
}

export function upstreamFailure(
  up: UpstreamConn,
  slug: string,
  err: unknown,
): ToolResult {
  const reference = crypto.randomUUID();
  console.error(
    `[gateway-execute:${reference}] ${slug} failed`,
    describeError(err),
  );
  if (err instanceof UpstreamAuthError && err.kind === "insufficient_scope") {
    return errorResult(
      `Upstream "${slug}" ${err.reason ?? "refused this call for lack of a scope"} (reference ${reference}).`,
    );
  }
  if (isCallRejection(err)) {
    const code = err instanceof McpError ? ` (code ${err.code})` : "";
    return errorResult(
      `Upstream "${slug}" rejected the call${code} — check the operation ID and input against ` +
        `its schema from \`search\` (reference ${reference}).`,
    );
  }
  return errorResult(
    `Upstream call failed — ${failureText(up, classifyError(err))} (reference ${reference}). ` +
      "Tell the user if it persists.",
  );
}

function prepareGatewayCall(
  s: GatewayState,
  slug: string,
  operationId: string,
): { error: ToolResult } | PreparedCall {
  const { ctx } = s;
  if (!ctx.canManage && ctx.canManageGated !== true) {
    return {
      error: errorResult(
        'This access token lacks the "manage" (or approval-gated "manage_gated") scope required for ' +
          'gateway:* operations. Tick "Manage servers with approval" on the token in the dashboard.',
      ),
    };
  }
  const gatewayOperation = gatewayOpsCatalog.find(
    (operation) => operation.operation_id === operationId,
  );
  if (
    ctx.readOnly &&
    (gatewayOperation?.read_only !== true ||
      gatewayOperation.destructive === true)
  ) {
    return { error: errorResult("This token is read-only.") };
  }
  return {
    slug,
    operationId,
    known: Boolean(gatewayOperation),
    readOnly: gatewayOperation?.read_only,
    context: undefined,
  };
}

/**
 * Everything that decides whether a call may run, short of the approval
 * policy: scopes, read-only tokens, the operation existing (catalog or
 * query-first exact search) and its input passing the schema. Shared by
 * execute and every execute_batch item.
 */
export async function prepareCall(
  s: GatewayState,
  slug: string,
  operationId: string,
  input: Record<string, unknown> | undefined,
  contextBySlug: Record<string, Record<string, unknown>> | undefined,
): Promise<{ error: ToolResult } | PreparedCall> {
  const { ctx, upstreams, catalogFor, searchFor, slugs } = s;
  if (slug === "gateway") return prepareGatewayCall(s, slug, operationId);
  const up = upstreams.find((u) => u.slug === slug);
  if (!up) {
    return {
      error: errorResult(
        `Unknown server "${slug}". Connected servers: ${slugs}.`,
      ),
    };
  }
  if (cannotDial(up)) {
    return {
      error: errorResult(
        `Upstream "${slug}" can't be called right now — ${failureText(up, healthOf(up))}. Tell the user.`,
      ),
    };
  }
  const context = contextBySlug?.[slug];
  const reserved = reservedContextKeys(context);
  if (reserved.length > 0) {
    return {
      error: errorResult(
        `context.${slug} may not contain execute-envelope keys (${reserved.join(", ")}); ` +
          "put operation arguments in `input`.",
      ),
    };
  }
  try {
    const catalog = await catalogFor(up);
    let operation = catalog.operations.find(
      (candidate) => candidate.operation_id === operationId,
    );
    if (!operation && catalog.queryFirst) {
      for (const query of exactSearchQueries(operationId)) {
        const matches = await searchFor(up, query, 100, context);
        operation = matches.find(
          (candidate) => candidate.operation_id === operationId,
        );
        if (operation) break;
      }
      // Only operations the upstream's own search returns are callable:
      // without the match there is no schema to validate against and no
      // read-only metadata for approvals and read-only tokens.
      if (!operation) {
        return {
          error: errorResult(
            `Unknown operation "${operationId}" on "${slug}": its search returned no exact match. ` +
              `Use \`search\` with server "${slug}" to find the operation ID.`,
          ),
        };
      }
    }
    if (!operation && !catalog.queryFirst) {
      // The catalog is the upstream's full tool list. Refresh once in case
      // it changed since we cached it; if the operation still isn't there,
      // answer locally. Forwarding a typo makes the upstream reply
      // tool_not_found, which counted against its health and flagged a
      // working server as "recent calls failing".
      const fresh = await catalogFor(up, true).catch(() => catalog);
      operation = fresh.operations.find(
        (candidate) => candidate.operation_id === operationId,
      );
      if (!operation) {
        return {
          error: errorResult(
            unknownOperationText(slug, operationId, fresh.operations),
          ),
        };
      }
    }
    if (ctx.readOnly) {
      if (!operation || !operationAllowed(operation, true)) {
        return {
          error: errorResult(
            "This token is read-only and the operation is not explicitly marked read-only.",
          ),
        };
      }
    }
    const validation = validateOperationInput(operation?.input_schema, input);
    if (isNonEmpty(validation.error))
      return {
        error: errorResult(
          `Invalid input for "${slug}:${operationId}": ${validation.error}`,
        ),
      };
    return {
      slug,
      operationId,
      known: true,
      readOnly: operation?.read_only,
      context,
      up,
      ...(isNonEmpty(validation.warning)
        ? { warning: validation.warning }
        : {}),
    };
  } catch (err) {
    return { error: upstreamFailure(up, slug, err) };
  }
}

export const auditKind = (slug: string, operationId: string) =>
  slug === "gateway" &&
  gatewayOpsCatalog.some(
    (op) => op.operation_id === operationId && op.read_only !== true,
  )
    ? ("manage" as const)
    : ("execute" as const);

export /** One health problem, as reported in search results. */
const attentionEntry = (
  up: UpstreamConn,
  outcome: HealthOutcome,
  reference?: string,
) => ({
  server: up.slug,
  status: outcome.status,
  label: HEALTH_LABEL[outcome.status],
  ...(isNonEmpty(outcome.reason) ? { reason: outcome.reason } : {}),
  fix: fixFor(
    outcome.status,
    {
      transport: up.transport,
      authType: up.authType ?? "none",
      network: up.network ?? "public",
      oauthRedirectMode: up.oauthRedirectMode,
    },
    DASHBOARD_ATTENTION_URL,
  ),
  ...(isNonEmpty(reference) ? { reference } : {}),
});

/** Human-readable failure for an upstream that can't be called. */
const failureText = (up: UpstreamConn, outcome: HealthOutcome) =>
  describeHealth(up.slug, up.name, {
    ...outcome,
    fix: attentionEntry(up, outcome).fix,
  });
