import type { Status, StatusValue } from "@shcallaway/gui";
import { useQuery } from "@tanstack/react-query";
import type { UpstreamHealthStatus, UpstreamView } from "shared";
import { upstreamViewSchema } from "shared";
import { z } from "zod";

import { apiTyped } from "./api";
import { isNonEmpty } from "./strings";

/**
 * The signed-in user's servers. Shared by the Servers page, the nav's
 * attention count, and the attention banner; polled so a connection that
 * breaks while the dashboard is open shows up without a reload.
 */
export function useUpstreams({ enabled = true }: { enabled?: boolean } = {}) {
  return useQuery({
    enabled,
    queryKey: ["upstreams"],
    queryFn: () => apiTyped("/api/upstreams", z.array(upstreamViewSchema)),
    refetchInterval: 60_000,
    retry: 3,
    retryDelay: (attempt) => Math.min(1000 * 2 ** attempt, 8000),
  });
}

export function attentionRows(rows: UpstreamView[] | undefined) {
  return (rows ?? []).filter((u) => u.attention);
}

/**
 * Mirrors shared's HEALTH_LABEL — kept here because the dashboard imports only
 * types from "shared" (a runtime import would bundle its zod schemas).
 */
export const HEALTH_LABEL = {
  ok: "connected",
  healthy: "healthy",
  degraded: "recent calls failing",
  disabled: "disabled",
  needs_auth: "needs auth",
  unreachable: "unreachable",
  offline: "offline",
  no_operations: "no operations",
  error: "failing",
  unknown: "not checked",
} as const satisfies Record<UpstreamHealthStatus, string>;

/** gui status per health: auth gaps and routine issues are attention, outages are failing. */
const HEALTH_TONE = {
  ok: "ok",
  healthy: "ok",
  degraded: "attention",
  disabled: "off",
  unknown: "pending",
  needs_auth: "attention",
  unreachable: "failing",
  error: "failing",
  offline: "attention",
  no_operations: "attention",
} as const satisfies Record<UpstreamHealthStatus, Status>;

/** The badge for a server: the tone above and the gateway's own word for the health. */
export function healthStatus(status: UpstreamHealthStatus): StatusValue {
  const word = HEALTH_LABEL[status];
  return {
    tone: HEALTH_TONE[status],
    label: `${word.charAt(0).toUpperCase()}${word.slice(1)}`,
  };
}

/** A server's badge: off when it is disabled, otherwise its health. */
export function serverStatus(u: UpstreamView): StatusValue {
  return u.enabled
    ? healthStatus(u.health.status)
    : { tone: "off", label: "Disabled" };
}

export function isFailing(status: UpstreamHealthStatus): boolean {
  return HEALTH_TONE[status] === "failing";
}

/** "just now", "5 min ago", "3 h ago", "2 d ago". */
export function timeAgo(iso: string | null, now = Date.now()): string | null {
  if (!isNonEmpty(iso)) return null;
  const seconds = Math.max(
    0,
    Math.round((now - new Date(iso).getTime()) / 1000),
  );
  if (seconds < 60) return "just now";
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours} h ago`;
  return `${Math.round(hours / 24)} d ago`;
}
