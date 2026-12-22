import { isNonEmpty } from "./strings.js";
import { parseTailnetStatus } from "./tailnet-status.js";
import { nonEmpty } from "./text.js";

/**
 * Pure configuration for the PERSONAL-tailnet Tailscale instance
 * (tailnet-serve.ts), env-configured via TS_SERVE_*.
 *
 * This is a second tailscaled, separate from the DB-configured organization daemon in
 * tailnet.ts: its own socket, in-memory state and state dir, WireGuard port,
 * outbound proxy port and shim port, so the two never collide and a name can
 * never be dialed through the wrong tailnet. One node (mcp-gateway, tag:mcp)
 * serves both directions: `tailscale serve` publishes the API on
 * https://<hostname>.<tailnet>.ts.net (inbound), and an outbound HTTP proxy +
 * resolving CONNECT shim carry `network: personal` upstream dials.
 */

export const SERVE_SOCKET = "/tmp/tailscaled-serve.sock";
const SERVE_STATE_DIR = "/tmp/tailscaled-serve";
/** Own WireGuard UDP port: the organization instance keeps tailscaled's default 41641. */
const SERVE_WG_PORT = 41642;
/** tailscaled's outbound HTTP proxy for this node (the organization’s is 1055). */
export const SERVE_PROXY_PORT = 1057;
/** Resolving CONNECT shim that personal upstream dials go through (the organization’s is 1056). */
export const SERVE_SHIM_PORT = 1058;

/**
 * Path MTU clamp for tailscaled (TS_DEBUG_MTU). The personal node reaches home
 * links whose direct UDP path black-holes full-size
 * WireGuard packets: TLS handshakes to the mini then hang until the gateway
 * times out. A smaller MTU avoids this failure.
 * It lives in code, not only in a Railway variable, so a variable cleanup can't
 * regress it. An explicit TS_DEBUG_MTU env value still wins.
 */
const SERVE_DEBUG_MTU = "1200";

const HOSTNAME = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TAG = /^tag:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export interface TailnetServeConfig {
  authKey: string;
  hostname: string;
  tag: string;
  socket: string;
  stateDir: string;
}

/**
 * OAuth client secrets (tskey-client-…) need explicit node attributes; a
 * plain auth key is passed through untouched. Query params the operator
 * already set win.
 */
function normalizeAuthKey(raw: string): string {
  const key = raw.trim();
  if (!key.startsWith("tskey-client-") || key.includes("?")) return key;
  return `${key}?ephemeral=true&preauthorized=true`;
}

/** null = disabled (TS_SERVE_AUTHKEY unset). Throws on invalid hostname/tag. */
export function serveConfigFromEnv(
  env: Record<string, string | undefined>,
): TailnetServeConfig | null {
  const raw = env.TS_SERVE_AUTHKEY?.trim();
  if (!isNonEmpty(raw)) return null;
  const hostname = (
    nonEmpty(env.TS_SERVE_HOSTNAME?.trim()) ?? "mcp-gateway"
  ).toLowerCase();
  const tag = nonEmpty(env.TS_SERVE_TAG?.trim()) ?? "tag:mcp";
  if (!HOSTNAME.test(hostname)) {
    throw new Error("TS_SERVE_HOSTNAME must be a DNS label (a-z, 0-9, -)");
  }
  if (!TAG.test(tag)) throw new Error("TS_SERVE_TAG must look like tag:name");
  return {
    authKey: normalizeAuthKey(raw),
    hostname,
    tag,
    socket: SERVE_SOCKET,
    stateDir: SERVE_STATE_DIR,
  };
}

export function serveDaemonArgs(cfg: TailnetServeConfig): string[] {
  return [
    "tailscaled",
    "--tun=userspace-networking",
    "--state=mem:",
    `--statedir=${cfg.stateDir}`,
    `--socket=${cfg.socket}`,
    // Distinct from the organization instance's default 41641.
    `--port=${SERVE_WG_PORT}`,
    // Outbound path for `network: personal` upstreams (reached via the shim).
    `--outbound-http-proxy-listen=127.0.0.1:${SERVE_PROXY_PORT}`,
  ];
}

/** Environment for the personal tailscaled child: the parent's env plus the MTU clamp. */
export function serveDaemonEnv(
  env: Record<string, string | undefined>,
): Record<string, string | undefined> {
  return {
    ...env,
    TS_DEBUG_MTU: nonEmpty(env.TS_DEBUG_MTU?.trim()) ?? SERVE_DEBUG_MTU,
  };
}

export function serveUpArgs(
  cfg: TailnetServeConfig,
  authKeyPath: string,
): string[] {
  return [
    "tailscale",
    `--socket=${cfg.socket}`,
    "up",
    `--authkey=file:${authKeyPath}`,
    `--hostname=${cfg.hostname}`,
    `--advertise-tags=${cfg.tag}`,
    "--accept-dns=false",
    "--accept-routes=false",
  ];
}

export function serveServeArgs(
  cfg: TailnetServeConfig,
  port: number,
): string[] {
  return [
    "tailscale",
    `--socket=${cfg.socket}`,
    "serve",
    "--bg",
    "--https=443",
    `http://127.0.0.1:${port}`,
  ];
}

export function serveStatusArgs(cfg: TailnetServeConfig): string[] {
  return ["tailscale", `--socket=${cfg.socket}`, "status", "--json"];
}

/** Origin the API is reachable on through serve, from `tailscale status --json`. */
export function servedOriginFromStatus(stdout: string): string | null {
  try {
    const parsed = parseTailnetStatus(stdout);
    const name = parsed.Self?.DNSName?.replace(/\.$/, "");
    return isNonEmpty(name) ? `https://${name}` : null;
  } catch {
    return null;
  }
}

/** Strip anything key-shaped before output reaches the logs. */
export function redactSecrets(text: string): string {
  return text.replace(
    /tskey-[A-Za-z0-9_-]+(?:\?[^\s"']*)?/g,
    "tskey-[redacted]",
  );
}
