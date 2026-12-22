import { open } from "../crypto.js";
import type { upstreams } from "../db/schema.js";
import { networkOfRow } from "../network-hosts.js";
import { isAgentOnline } from "./agents.js";
import { effectiveHealth } from "./health-core.js";
import { DASHBOARD_ATTENTION_URL } from "./health.js";
import { DbOAuthProvider } from "./oauth.js";
import type { UpstreamConn } from "./upstream.js";

type UpstreamRow = typeof upstreams.$inferSelect;

/** Effective health of a row right now (stored health + live agent presence + OAuth state). */
export function healthOfRow(row: UpstreamRow) {
  return effectiveHealth(row, {
    online:
      row.transport === "agent" ? isAgentOnline(row.userId, row.slug) : null,
    dashboardUrl: DASHBOARD_ATTENTION_URL,
  });
}

/** Build a connection descriptor from a DB row, wiring the right transport and auth. */
export function connFromRow(row: UpstreamRow): UpstreamConn {
  const base = {
    id: row.id,
    enabled: row.enabled,
    slug: row.slug,
    name: row.name,
    description: row.description ?? undefined,
    notes: row.notes ?? undefined,
    userId: row.userId,
    authType: row.authType,
    health: healthOfRow(row),
  };
  if (!row.enabled)
    return { ...base, transport: row.transport as "http" | "agent" };
  if (row.transport === "agent") {
    return { ...base, transport: "agent" as const };
  }
  const http = {
    ...base,
    transport: "http" as const,
    url: row.url ?? undefined,
    network: networkOfRow(row),
  };
  if (row.authType === "oauth") {
    return {
      ...http,
      oauthConnected: row.oauthTokensCiphertext !== null,
      oauthRedirectMode: row.oauthRedirectMode,
      authProvider: new DbOAuthProvider(row),
    };
  }
  if (
    row.authType === "none" ||
    typeof row.authTokenCiphertext !== "string" ||
    row.authTokenCiphertext === ""
  ) {
    return http;
  }
  return { ...http, authToken: open(row.authTokenCiphertext) };
}
