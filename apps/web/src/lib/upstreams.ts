import type { Status } from "@shcallaway/gui";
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

/**
 * Status tone per health (gui's shared Badge/StatusDot tone): auth and
 * outages are danger, routine gaps are warning.
 */
export const HEALTH_STATUS = {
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

/**
 * Status tone per health (gui's shared Badge/StatusDot tone): auth and
 * outages are danger, routine gaps are warning.
 */
export const HEALTH_TONE = {
  ok: "success",
  healthy: "success",
  degraded: "warning",
  disabled: "neutral",
  unknown: "neutral",
  needs_auth: "danger",
  unreachable: "danger",
  error: "danger",
  offline: "warning",
  no_operations: "warning",
} as const satisfies Record<UpstreamHealthStatus, string>;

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
