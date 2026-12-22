import type { ToolHealth, UpstreamHealthStatus } from "shared";

import { prop } from "../guards.js";
import { isNonEmpty } from "../strings.js";

/**
 * Error codes in the custom-server result envelope ({ok:false, error:{code}})
 * that point at the server or its credentials rather than at the caller's
 * input. Upstreams return these as normal (non-isError) tool results, so
 * without this check a server whose provider credential was revoked looks
 * healthy. Caller mistakes (invalid_input, not_found, ambiguous, conflict)
 * and transient rate limits are deliberately excluded.
 */
const SERVER_FAULT_CODES = new Set([
  "forbidden",
  "unauthorized",
  "not_configured",
  "upstream_error",
]);

/** Cap on how much result text is parsed when sniffing for the envelope. */
const MAX_ENVELOPE_BYTES = 64 * 1024;

/** Whether a successful tool result carries a server-side failure envelope. */
export function envelopeFault(result: unknown): boolean {
  const content = prop(result, "content");
  if (!Array.isArray(content)) return false;
  const first: unknown = content[0];
  const firstText = prop(first, "text");
  if (prop(first, "type") !== "text" || typeof firstText !== "string")
    return false;
  const text = firstText.trimStart();
  if (!text.startsWith("{") || text.length > MAX_ENVELOPE_BYTES) return false;
  try {
    const parsed = JSON.parse(text) as {
      ok?: unknown;
      error?: { code?: unknown };
    } | null;
    return (
      parsed?.ok === false &&
      typeof parsed.error?.code === "string" &&
      SERVER_FAULT_CODES.has(parsed.error.code)
    );
  } catch {
    return false;
  }
}

/** Operations tracked per sticky auth failure; bounds persisted state. */
const MAX_AUTH_OPERATIONS = 5;

/**
 * Sticky auth state after one operation's result. A credential rejection
 * records (or extends) it; a success of that operation clears just that
 * operation; anything else leaves it alone.
 */
function nextAuthFailure(
  previous: ToolHealth["authFailure"],
  operation: string,
  isError: boolean,
  authReason: string | undefined,
  at: string,
): ToolHealth["authFailure"] {
  if (isError && isNonEmpty(authReason)) {
    return {
      at: previous?.at ?? at,
      operations: [
        ...new Set([...(previous?.operations ?? []), operation]),
      ].slice(0, MAX_AUTH_OPERATIONS),
      reason: authReason,
    };
  }
  if (isError || !previous) return previous;
  const operations = previous.operations.filter((op) => op !== operation);
  return operations.length > 0 ? { ...previous, operations } : undefined;
}

/**
 * Only real operation results contribute; catalogs and search do not.
 * `authReason` marks a failure as a credential rejection (see
 * ToolHealth.authFailure).
 */
export function nextToolHealth(
  previous: ToolHealth | null,
  operation: string,
  isError: boolean,
  authReason?: string,
  at = new Date().toISOString(),
): ToolHealth {
  const authFailure = nextAuthFailure(
    previous?.authFailure,
    operation,
    isError,
    authReason,
    at,
  );
  const consecutiveErrors = isError
    ? Math.min((previous?.consecutiveErrors ?? 0) + 1, 1_000_000)
    : 0;
  // Two distinct IDs suffice for the degradation threshold; bound persisted state.
  const failedOperations = isError
    ? [...new Set([...(previous?.failedOperations ?? []), operation])].slice(
        0,
        2,
      )
    : [];
  return {
    checkedAt: at,
    lastOkAt: isError ? (previous?.lastOkAt ?? null) : at,
    consecutiveErrors,
    failedOperations,
    degradedSince:
      consecutiveErrors >= 3 && failedOperations.length >= 2
        ? (previous?.degradedSince ?? at)
        : null,
    ...(authFailure ? { authFailure } : {}),
  };
}

/** Functional evidence is independent of the catalog; only successful connectivity can expose it. */
export function functionalOutcome(tool?: ToolHealth | null): {
  status: UpstreamHealthStatus;
  reason: string | null;
  since: string | null;
} | null {
  if (
    tool &&
    tool.consecutiveErrors >= 3 &&
    tool.failedOperations.length >= 2
  ) {
    return {
      status: "degraded",
      reason: `its last ${tool.consecutiveErrors} tool calls returned errors across multiple operations`,
      since: tool.degradedSince ?? null,
    };
  }
  if (
    typeof tool?.lastOkAt === "string" &&
    tool.lastOkAt !== "" &&
    tool.consecutiveErrors === 0 &&
    Date.now() - Date.parse(tool.lastOkAt) < 30 * 60_000
  ) {
    return { status: "healthy", reason: null, since: tool.lastOkAt };
  }
  return null;
}
