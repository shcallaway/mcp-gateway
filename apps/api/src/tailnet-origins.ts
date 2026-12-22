import { isNonEmpty } from "./strings.js";
/**
 * The tailnet names the gateway's own apps are served on once they move off
 * their public hosts, derived from ONE parameter: TS_TAILNET_SUFFIX (the
 * MagicDNS suffix, e.g. `<tailnet>.ts.net`). Renaming the tailnet is a
 * one-line env change; no hostname is spelled out anywhere else.
 *
 * One tailnet node per app (served directly or through a Tailscale sidecar): Tailscale certificates cover only `<node>.<suffix>`,
 * so names can't nest.
 */

/** Dashboard (apps/web served by its static server). */
const GATEWAY_UI_NODE = "gateway";
/** This API: /mcp, /auth/*, /oauth/*, /approvals/api/*, /api/*. */
const GATEWAY_API_NODE = "gateway-api";
/** The approvals app. */
const APPROVALS_NODE = "approvals";

const SUFFIX =
  /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;

export interface TailnetOrigins {
  /** Normalized suffix, no leading dot. */
  suffix: string;
  ui: string;
  api: string;
  approvals: string;
}

/** Null when `raw` is unset (feature off, behaviour unchanged). Throws on a malformed suffix. */
export function tailnetOriginsFor(
  raw: string | undefined,
): TailnetOrigins | null {
  const suffix = raw
    ?.trim()
    .replace(/^\.+|\.+$/g, "")
    .toLowerCase();
  if (!isNonEmpty(suffix)) return null;
  if (!SUFFIX.test(suffix))
    throw new Error(
      "TS_TAILNET_SUFFIX must be a DNS suffix like <tailnet>.ts.net (no scheme, no leading dot)",
    );
  const origin = (node: string) => `https://${node}.${suffix}`;
  return {
    suffix,
    ui: origin(GATEWAY_UI_NODE),
    api: origin(GATEWAY_API_NODE),
    approvals: origin(APPROVALS_NODE),
  };
}
