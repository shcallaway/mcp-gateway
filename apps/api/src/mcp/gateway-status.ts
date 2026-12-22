import {
  HEALTH_LABEL,
  needsAttention,
  type CatalogOperation,
  type UpstreamHealth,
} from "shared";
/**
 * Connection health as the gateway's MCP server presents it: initialize
 * `instructions`, the server list in the `search` tool description, and the
 * `gateway:status` operation (available to every credential, scoped to the
 * servers it can use).
 */
import { z } from "zod";

import { withTimeout } from "./errors.js";
import {
  catalogOutcome,
  classifyError,
  describeHealth,
  fixFor,
  type HealthOutcome,
} from "./health-core.js";
import { DASHBOARD_ATTENTION_URL } from "./health.js";
import { functionalOutcome } from "./tool-health.js";
import { getCatalog, type UpstreamConn } from "./upstream.js";

const UNKNOWN: UpstreamHealth = {
  status: "unknown",
  reason: null,
  fix: null,
  checkedAt: null,
  lastOkAt: null,
  since: null,
};

export function healthOf(up: UpstreamConn): UpstreamHealth {
  if (up.enabled === false)
    return {
      ...UNKNOWN,
      ...up.health,
      status: "disabled",
      reason: "disabled in the gateway configuration",
      fix: null,
    };
  return up.health ?? UNKNOWN;
}

function attentionUpstreams(upstreams: UpstreamConn[]): UpstreamConn[] {
  return upstreams.filter((up) => needsAttention(healthOf(up).status));
}

/** A call to this upstream can't succeed — skip dialing it. */
export function cannotDial(up: UpstreamConn): boolean {
  return (
    up.enabled === false ||
    (up.transport === "http" &&
      up.authType === "oauth" &&
      up.oauthConnected === false) ||
    (up.transport === "agent" && healthOf(up).status === "offline")
  );
}

/** "spotify, gcal [needs auth]" — the search tool's server list. */
export function describeServerList(upstreams: UpstreamConn[]): string {
  const items = upstreams.map((up) => {
    const status = healthOf(up).status;
    return needsAttention(status)
      ? `${up.slug} [${HEALTH_LABEL[status]}]`
      : up.slug;
  });
  // The built-in gateway:* server (gateway:status is open to every credential).
  items.push("gateway");
  return items.join(", ");
}

/** Initialize instructions: what the gateway is, and what's broken right now. */
export function buildInstructions(
  upstreams: UpstreamConn[],
  options: { manageGated?: boolean } = {},
): string {
  const lines = [
    `mcp-gateway: one connection to ${upstreams.length} MCP server${
      upstreams.length === 1 ? "" : "s"
    } (${upstreams.map((up) => up.slug).join(", ") || "none connected"}). ` +
      'Use `search` to discover operations (namespaced "<server>:<operation>") and `execute` to call them.',
  ];
  const broken = attentionUpstreams(upstreams);
  if (broken.length > 0) {
    lines.push(
      "",
      `⚠ ${broken.length} of ${upstreams.length} connection${
        upstreams.length === 1 ? "" : "s"
      } need${broken.length === 1 ? "s" : ""} attention — operations from ${
        broken.length === 1 ? "it" : "them"
      } will fail or be missing. Tell the user about these up front rather than waiting for a call to fail:`,
      ...broken.map(
        (up) => `- ${describeHealth(up.slug, up.name, healthOf(up))}`,
      ),
      "",
      'For live details, call `execute` with operation_id "gateway:status" (input {"recheck": true} re-checks now).',
    );
  } else if (upstreams.length > 0) {
    lines.push(
      "",
      'No connection problems are known. `execute` "gateway:status" reports each connection\'s health.',
    );
  }
  if (options.manageGated === true) {
    lines.push(
      "",
      "Gateway configuration (gateway:* ops): reads (list_servers, test_server, get_notes, get_tailnet) run directly. " +
        "Every change (add_server, update_server, remove_server, set_notes, set_tailnet, connect_oauth) is held for " +
        'the operator\'s approval and returns {status: "pending_approval", approval_url}: send the operator the link, then call ' +
        "gateway:approval_result. Batch several changes into one gateway:execute_batch so he approves once. " +
        "Approval-policy changes (update_server patch.approval) are allowed too; they always need his passkey.",
    );
  }
  return lines.join("\n");
}

const statusInputSchema = z.strictObject({
  recheck: z
    .boolean()
    .optional()
    .describe(
      "Re-check every connection now instead of reporting last-known health (slower)",
    ),
});

export const statusOperation: CatalogOperation = {
  operation_id: "status",
  title: "Connection status",
  description:
    "Health of each configured MCP server visible to this credential: status (ok/connected, healthy, degraded, disabled, needs_auth, unreachable, offline, " +
    "no_operations, error, unknown), why, how to fix it, and when it was last checked and last working. " +
    'Tell the user about any connection that needs attention. Pass {"recheck": true} to re-check now.',
  read_only: true,
  destructive: false,
  input_schema: z.toJSONSchema(statusInputSchema),
};

const RECHECK_TIMEOUT_MS = 12_000;

/** Re-check one upstream now, returning its fresh health. */
async function recheck(up: UpstreamConn): Promise<UpstreamHealth> {
  const prev = healthOf(up);
  if (cannotDial(up)) return prev;
  let outcome: HealthOutcome;
  try {
    outcome = catalogOutcome(
      await withTimeout(getCatalog(up, true), RECHECK_TIMEOUT_MS),
    );
  } catch (err) {
    outcome = classifyError(err);
  }
  return recheckedHealth(up, outcome);
}

export function recheckedHealth(
  up: UpstreamConn,
  outcome: HealthOutcome,
): UpstreamHealth {
  const prev = healthOf(up);
  const now = new Date().toISOString();
  const functional =
    outcome.status === "ok" ? functionalOutcome(prev.tool) : null;
  const effective = functional ?? outcome;
  return {
    ...prev,
    connectivityStatus: outcome.status,
    status: effective.status,
    reason: effective.reason,
    fix: fixFor(
      effective.status,
      {
        transport: up.transport,
        authType: up.authType ?? "none",
        network: up.network ?? "public",
        oauthRedirectMode: up.oauthRedirectMode,
      },
      DASHBOARD_ATTENTION_URL,
    ),
    checkedAt: now,
    lastOkAt: outcome.status === "ok" ? now : prev.lastOkAt,
    since:
      functional?.since ??
      (effective.status === prev.status ? prev.since : now),
  };
}

export async function connectionStatus(
  upstreams: UpstreamConn[],
  input: unknown,
): Promise<unknown> {
  const { recheck: doRecheck } = statusInputSchema.parse(input ?? {});
  const healths = await Promise.all(
    upstreams.map((up) =>
      doRecheck === true ? recheck(up) : Promise.resolve(healthOf(up)),
    ),
  );
  const servers = upstreams.map((up, i) => {
    const health = healths[i] ?? UNKNOWN;
    return {
      server: up.slug,
      connectivity_status: health.connectivityStatus ?? health.status,
      tool_health: health.tool ?? null,
      name: up.name,
      status: health.status,
      label: HEALTH_LABEL[health.status],
      needs_attention: needsAttention(health.status),
      reason: health.reason,
      fix: health.fix,
      since: health.since,
      last_checked_at: health.checkedAt,
      last_ok_at: health.lastOkAt,
    };
  });
  const broken = servers.filter((s) => s.needs_attention);
  return {
    summary:
      broken.length === 0
        ? `All ${servers.length} connections have no known problems (catalog connectivity is separate from tool health).`
        : `${broken.length} of ${servers.length} connections need attention — tell the user.`,
    ...(broken.length > 0
      ? {
          attention: broken.map((s) =>
            describeHealth(s.server, s.name, {
              status: s.status,
              reason: s.reason,
              fix: s.fix,
            }),
          ),
        }
      : {}),
    servers,
  };
}
