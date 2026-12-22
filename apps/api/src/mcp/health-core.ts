import { UnauthorizedError } from "@modelcontextprotocol/sdk/client/auth.js";
import { StreamableHTTPError } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import {
  OAuthError,
  ServerError,
  TemporarilyUnavailableError,
  TooManyRequestsError,
} from "@modelcontextprotocol/sdk/server/auth/errors.js";
import { ErrorCode, McpError } from "@modelcontextprotocol/sdk/types.js";
import {
  HEALTH_LABEL,
  needsAttention,
  type ToolHealth,
  type UpstreamHealth,
  type UpstreamHealthStatus,
} from "shared";

import { OutboundPolicyError } from "../network-policy.js";
/**
 * Pure connection-health logic: classify upstream failures into a small set of
 * statuses with log-safe reasons, and derive the effective health shown to
 * users (stored health + live agent presence + OAuth state). No DB access.
 *
 * Reasons are always gateway-authored text (plus an HTTP status or a network
 * error code) — raw upstream error messages can carry URLs, tokens or
 * attacker-controlled text and only ever go to the logs.
 */
import { nonEmpty } from "../text.js";
import {
  AgentOfflineError,
  AgentRpcError,
  TailnetUnavailableError,
  UpstreamAuthError,
  UpstreamSearchError,
  UpstreamTimeoutError,
} from "./errors.js";
import { functionalOutcome } from "./tool-health.js";

export interface HealthOutcome {
  status: UpstreamHealthStatus;
  reason: string | null;
}

const MAX_CAUSES = 5;

/** The error and its cause chain (bounded). */
function chain(err: unknown): unknown[] {
  const out: unknown[] = [];
  let cur: unknown = err;
  for (let i = 0; cur !== undefined && cur !== null && i <= MAX_CAUSES; i++) {
    out.push(cur);
    cur = cur instanceof Error ? cur.cause : undefined;
  }
  return out;
}

/** A network error code safe to show (e.g. "ECONNREFUSED", "ConnectionRefused"). */
function networkCode(err: unknown): string | null {
  const code = (err as { code?: unknown } | null)?.code;
  return typeof code === "string" && /^[A-Za-z][A-Za-z0-9_]{1,40}$/.test(code)
    ? code
    : null;
}

function httpOutcome(status: number): HealthOutcome {
  if (status === 401 || status === 403) {
    return {
      status: "needs_auth",
      reason: `the server rejected the gateway's credentials (HTTP ${status})`,
    };
  }
  if (status === 404 || status === 405 || status === 410) {
    return {
      status: "error",
      reason: `no MCP endpoint at the configured URL (HTTP ${status})`,
    };
  }
  if (status === 408 || status === 429) {
    return {
      status: "unreachable",
      reason: `the server is not accepting requests right now (HTTP ${status})`,
    };
  }
  if (status >= 500) {
    return { status: "unreachable", reason: `server error (HTTP ${status})` };
  }
  if (status === -1) {
    return {
      status: "error",
      reason: "the server answered with an unexpected content type",
    };
  }
  return {
    status: "error",
    reason: `the server rejected the request (HTTP ${status})`,
  };
}

/** A standard OAuth error code (e.g. "invalid_grant"), safe to show. */
function oauthCode(err: OAuthError): string {
  const code = err.errorCode;
  return typeof code === "string" && /^[a-z_]{1,40}$/.test(code)
    ? ` (${code})`
    : "";
}

/**
 * Plain Errors the MCP SDK's OAuth client raises during discovery, refresh or
 * registration (client/auth.js) — matched on its fixed message text.
 */
const OAUTH_FLOW_FAILURE =
  /trying to load (well-known OAuth|OAuth|OpenID provider)|Protected Resource Metadata|Protected resource .* does not match|Incompatible auth server|OAuth client information|client authentication method|client_secret_basic/;
// McpError.code is a plain number; compare against numbers, not enum members.
const REQUEST_TIMEOUT: number = ErrorCode.RequestTimeout;
const CONNECTION_CLOSED: number = ErrorCode.ConnectionClosed;

const AUTH_SERVER_DOWN = /^HTTP (5\d\d) trying to load/;

/** Health outcome for the MCP protocol errors that mean a timeout or a dropped connection. */
function mcpErrorOutcome(e: unknown): HealthOutcome | null {
  if (!(e instanceof McpError)) return null;
  if (e.code === REQUEST_TIMEOUT)
    return { status: "unreachable", reason: "the request timed out" };
  if (e.code === CONNECTION_CLOSED)
    return { status: "unreachable", reason: "the connection was closed" };
  return null;
}

/** Health outcome for the plain-Error messages the SDK's OAuth client raises, if `message` is one. */
function oauthFlowOutcome(message: string): HealthOutcome | null {
  const down = AUTH_SERVER_DOWN.exec(message);
  if (down) {
    return {
      status: "unreachable",
      reason: `the OAuth provider is unavailable (HTTP ${down[1]})`,
    };
  }
  if (OAUTH_FLOW_FAILURE.test(message)) {
    return {
      status: "needs_auth",
      reason:
        "the OAuth flow with the provider failed — reconnecting usually fixes it",
    };
  }
  return null;
}

/** Map any failure talking to an upstream onto a health status + safe reason. */
export function classifyError(err: unknown): HealthOutcome {
  const errors = chain(err);
  for (const e of errors) {
    if (e instanceof UpstreamAuthError || e instanceof UnauthorizedError) {
      return {
        status: "needs_auth",
        reason:
          nonEmpty(e instanceof UpstreamAuthError ? e.reason : undefined) ??
          "authorization was rejected or has expired",
      };
    }
    if (
      e instanceof ServerError ||
      e instanceof TemporarilyUnavailableError ||
      e instanceof TooManyRequestsError
    ) {
      return {
        status: "unreachable",
        reason: `the OAuth provider is unavailable${oauthCode(e)}`,
      };
    }
    if (e instanceof OAuthError) {
      return {
        status: "needs_auth",
        reason: `the OAuth provider rejected the gateway's authorization${oauthCode(e)}`,
      };
    }
    if (e instanceof Error && !(e instanceof McpError)) {
      const flow = oauthFlowOutcome(e.message);
      if (flow) return flow;
    }
    if (e instanceof StreamableHTTPError && typeof e.code === "number") {
      return httpOutcome(e.code);
    }
    if (e instanceof AgentOfflineError) {
      return {
        status: "offline",
        reason: "the local agent that provides it is not connected",
      };
    }
    if (e instanceof UpstreamTimeoutError) {
      return {
        status: "unreachable",
        reason: `no response within ${Math.round(e.timeoutMs / 1000)}s`,
      };
    }
    const mcpOutcome = mcpErrorOutcome(e);
    if (mcpOutcome) return mcpOutcome;
    if (e instanceof TailnetUnavailableError) {
      return {
        status: "unreachable",
        reason: `it dials via the ${e.network} tailnet, which isn't connected or isn't available to its owner`,
      };
    }
    if (e instanceof OutboundPolicyError) {
      return {
        status: "error",
        reason:
          "its address is blocked by the gateway's outbound network policy",
      };
    }
    if (e instanceof UpstreamSearchError) {
      return {
        status: "error",
        reason: "the server's own search tool returned an error",
      };
    }
  }
  for (const e of errors) {
    const code = networkCode(e);
    if (typeof code === "string" && code !== "") {
      return { status: "unreachable", reason: `network error (${code})` };
    }
    if (e instanceof Error && e.name === "TimeoutError") {
      return { status: "unreachable", reason: "the request timed out" };
    }
  }
  if (
    errors.some(
      (e) =>
        e instanceof TypeError &&
        /fetch failed|unable to connect/i.test(e.message),
    )
  ) {
    return { status: "unreachable", reason: "network error" };
  }
  for (const e of errors) {
    if (e instanceof McpError) {
      return {
        status: "error",
        reason: `the server returned a protocol error (code ${e.code})`,
      };
    }
  }
  return {
    status: "error",
    reason: "unexpected error talking to the server — see the gateway logs",
  };
}

/**
 * The server answered, but rejected this particular call (bad arguments,
 * unknown tool, its own search erroring on a query). Says nothing about the
 * connection's health — only catalog fetches treat these as failures.
 */
export function isCallRejection(err: unknown): boolean {
  if (err instanceof UpstreamSearchError) return !err.duringCatalog;
  // The credentials work; this one call needs a scope they lack.
  if (err instanceof UpstreamAuthError)
    return err.kind === "insufficient_scope";
  // A local tool call that threw: bad arguments as often as a broken server.
  if (err instanceof AgentRpcError && err.method === "call_tool") return true;
  return (
    err instanceof McpError &&
    err.code !== REQUEST_TIMEOUT &&
    err.code !== CONNECTION_CLOSED
  );
}

/** Health implied by a freshly fetched catalog. */
export function catalogOutcome(catalog: {
  mode: "gateway" | "tools";
  operations: unknown[];
  queryFirst?: boolean;
}): HealthOutcome {
  if (catalog.operations.length > 0 || catalog.queryFirst === true) {
    return { status: "ok", reason: null };
  }
  return {
    status: "no_operations",
    reason:
      catalog.mode === "gateway"
        ? "it's reachable, but its search returned an empty catalog"
        : "it's reachable, but its tool list is empty",
  };
}

/**
 * A recorded credential rejection outranks a success that can't disprove it:
 * catalog fetches, monitor probes and calls of other operations all report
 * "ok" for servers where only some operations need credentials (AWS answers
 * tools/list and public operations anonymously). Only a reconnect, or a
 * successful call of the rejected operation, clears it (see tool-health.ts).
 */
export function withStickyAuthFailure(
  outcome: HealthOutcome,
  tool?: ToolHealth | null,
): HealthOutcome {
  return outcome.status === "ok" && tool?.authFailure
    ? { status: "needs_auth", reason: tool.authFailure.reason }
    : outcome;
}

/** What a stored upstreams row contributes to health (a structural subset). */
export interface HealthRow {
  transport: string;
  authType: string;
  network: string;
  enabled: boolean;
  oauthTokensCiphertext: string | null;
  /** oauth upstreams: 'gateway' | 'loopback' (paste-back sign-in). */
  oauthRedirectMode?: string | undefined;
  toolHealth?: ToolHealth | null | undefined;
  healthStatus: string;
  healthReason: string | null;
  healthCheckedAt: Date | null;
  healthOkAt: Date | null;
  healthSince: Date | null;
}

function asStatus(value: string): UpstreamHealthStatus {
  return value in HEALTH_LABEL ? (value as UpstreamHealthStatus) : "unknown";
}

function needsAuthFix(
  row: Pick<HealthRow, "authType" | "oauthRedirectMode">,
  dashboardUrl: string,
): string {
  if (row.authType === "oauth") {
    return row.oauthRedirectMode === "loopback"
      ? `Reconnect it (Connect) at ${dashboardUrl}, approve, then paste the address of the page that fails to load into Finish sign-in`
      : `Reconnect it (Connect) at ${dashboardUrl}`;
  }
  if (row.authType === "bearer")
    return `Replace its bearer token (Edit) at ${dashboardUrl}`;
  return `It now requires credentials — edit it at ${dashboardUrl}`;
}

/** Actionable next step for a status, pointing at the dashboard. */
export function fixFor(
  status: UpstreamHealthStatus,
  row: Pick<
    HealthRow,
    "transport" | "authType" | "network" | "oauthRedirectMode"
  >,
  dashboardUrl: string,
): string | null {
  switch (status) {
    case "needs_auth":
      return needsAuthFix(row, dashboardUrl);
    case "unreachable":
      return row.network !== "public"
        ? `Check the server and the gateway's ${row.network} tailnet connection, then Test it at ${dashboardUrl}`
        : `Check that the server is up, then Test it at ${dashboardUrl}`;
    case "offline":
      return "Start the local agent on the machine that hosts it";
    case "no_operations":
      return `Check the server's configuration — it exposes no tools. Test it at ${dashboardUrl}`;
    case "degraded":
      return `Inspect recent tool inputs and upstream permissions at ${dashboardUrl}`;
    case "error":
      return `Check its URL and configuration, then Test it at ${dashboardUrl}`;
    case "ok":
    case "healthy":
    case "unknown":
    case "disabled":
    default:
      return null;
  }
}

/**
 * Effective health: the stored status, overridden by facts known without a
 * probe — agent presence (live) and missing OAuth tokens.
 */
export function effectiveHealth(
  row: HealthRow,
  opts: { online: boolean | null; dashboardUrl: string },
): UpstreamHealth {
  const stored = asStatus(row.healthStatus);
  let status = stored;
  let reason = row.healthReason;
  let since = row.healthSince;

  if (row.transport === "agent" && opts.online === false) {
    status = "offline";
    reason = "the local agent that provides it is not connected";
    if (stored !== "offline") since = null;
  } else if (row.transport === "agent" && stored === "offline") {
    // Agent is back; it hasn't been re-checked yet.
    status = "unknown";
    reason = null;
  } else if (row.authType === "oauth" && row.oauthTokensCiphertext === null) {
    status = "needs_auth";
    if (
      stored !== "needs_auth" ||
      typeof reason !== "string" ||
      reason === ""
    ) {
      reason = row.healthOkAt
        ? "authorization expired or was revoked"
        : "OAuth authorization hasn't been completed yet";
    }
    if (stored !== "needs_auth") since = null;
  }

  // Normally already stored as needs_auth (see writeHealth); this covers a
  // row written between the failure and the next health write.
  ({ status, reason } = withStickyAuthFailure(
    { status, reason },
    row.toolHealth,
  ));
  const connectivityStatus = status;
  if (!row.enabled) {
    status = "disabled";
    reason = "disabled in the gateway configuration";
  } else if (status === "ok") {
    const functional = functionalOutcome(row.toolHealth);
    if (functional) {
      status = functional.status;
      reason = functional.reason;
      since =
        typeof functional.since === "string" && functional.since !== ""
          ? new Date(functional.since)
          : null;
    }
  }
  return {
    connectivityStatus,
    ...(row.toolHealth ? { tool: row.toolHealth } : {}),
    status,
    reason: status === "ok" || status === "unknown" ? null : reason,
    fix: fixFor(status, row, opts.dashboardUrl),
    checkedAt: row.healthCheckedAt?.toISOString() ?? null,
    lastOkAt: row.healthOkAt?.toISOString() ?? null,
    since: since?.toISOString() ?? null,
  };
}

export function rowNeedsAttention(row: HealthRow, health: UpstreamHealth) {
  return row.enabled && needsAttention(health.status);
}

/** One line for agents and emails: "gcal (Google Calendar): needs auth — … Fix: …". */
export function describeHealth(
  slug: string,
  name: string,
  health: Pick<UpstreamHealth, "status" | "reason" | "fix">,
): string {
  const label = HEALTH_LABEL[health.status];
  const title = name && name !== slug ? `${slug} (${name})` : slug;
  return `${title}: ${label}${typeof health.reason === "string" && health.reason !== "" ? ` — ${health.reason}` : ""}${
    typeof health.fix === "string" && health.fix !== ""
      ? `. Fix: ${health.fix}`
      : ""
  }`;
}

// ---- alerting -----------------------------------------------------------------

/** Statuses worth an email. Offline agents are routine (laptops sleep) — dashboard/MCP only. */
const ALERTABLE: ReadonlySet<UpstreamHealthStatus> = new Set([
  "needs_auth",
  "unreachable",
  "no_operations",
  "error",
]);
/** Transient statuses must fail this many checks in a row before alerting. */
const ALERT_MIN_FAILURES = 2;
/** Never email about the same server more often than this. */
const ALERT_COOLDOWN_MS = 6 * 60 * 60_000;

export interface AlertRow extends HealthRow {
  healthFailures: number;
  healthAlertedStatus: string | null;
  healthAlertedAt: Date | null;
}

/** Whether the owner should be emailed about this server now. */
export function shouldAlert(row: AlertRow, now: number): boolean {
  const status = asStatus(row.healthStatus);
  if (!row.enabled || !ALERTABLE.has(status)) return false;
  if (row.healthAlertedStatus === status) return false;
  if (
    row.healthAlertedAt &&
    now - row.healthAlertedAt.getTime() < ALERT_COOLDOWN_MS
  ) {
    return false;
  }
  // An OAuth server that has never been connected is setup in progress, not breakage.
  if (
    status === "needs_auth" &&
    row.authType === "oauth" &&
    row.oauthTokensCiphertext === null &&
    row.healthOkAt === null
  ) {
    return false;
  }
  // Auth failures don't heal on their own; everything else may be a blip.
  return status === "needs_auth" || row.healthFailures >= ALERT_MIN_FAILURES;
}
