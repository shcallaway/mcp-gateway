/**
 * Supervisor for the PERSONAL-tailnet Tailscale instance (see
 * tailnet-serve-config.ts): inbound `tailscale serve` plus the outbound proxy
 * and resolving shim that `network: personal` upstream dials go through.
 * Enabled only when TS_SERVE_AUTHKEY is set; otherwise a no-op (the personal
 * network is then "disabled" and personal upstreams error — never dial public).
 *
 * Every failure — daemon crash, `tailscale up`/`serve` failure — tears the
 * daemon down and restarts the whole sequence on the shared capped backoff
 * (1s … 60s), so it can never stay down silently. The daemon's output goes
 * straight to stdout with a [tailnet-serve] prefix (secrets redacted).
 */

import { mkdir, mkdtemp, rmdir, unlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import type { Subprocess } from "bun";
import type { TailnetNetworkState } from "shared";

import { ignoreError } from "./async-utils.js";
import { config } from "./config.js";
import { hostSuffixesFor, normalizeSuffixes } from "./network-hosts.js";
import {
  redactSecrets,
  servedOriginFromStatus,
  SERVE_PROXY_PORT,
  SERVE_SHIM_PORT,
  SERVE_SOCKET,
  serveConfigFromEnv,
  serveDaemonArgs,
  serveDaemonEnv,
  serveServeArgs,
  serveStatusArgs,
  serveUpArgs,
  type TailnetServeConfig,
} from "./tailnet-serve-config.js";
import { dnsQueryResolver, run, startShim } from "./tailnet-shim.js";
import {
  describeExit,
  RESTART_STABLE_MS,
  restartDelayMs,
} from "./tailnet-supervision.js";

type Phase = "disabled" | "starting" | "serving" | "restarting";

let phase: Phase = "disabled";
let servedOrigin: string | null = null;
let attempts = 0;
let configured = false;
/** Why the node is not serving (last restart reason); null while healthy. */
let lastError: string | null = null;
/** This node's own tailnet identity, captured once it is serving. */
let selfDnsName: string | null = null;
let selfIps: string[] = [];

const log = (msg: string) => {
  console.log(`[tailnet-serve] ${redactSecrets(msg)}`);
};

/** https://<host>.<tailnet>.ts.net once serving, else null. */
export function tailnetServeOrigin(): string | null {
  return phase === "serving" ? servedOrigin : null;
}

// ---- outbound (network: personal) -------------------------------------------

const PERSONAL_PROXY_URL = `http://127.0.0.1:${SERVE_SHIM_PORT}`;

/** Loopback shim URL for personal upstream dials; null unless the node is up (fail closed). */
export function personalProxyUrl(): string | null {
  return phase === "serving" ? PERSONAL_PROXY_URL : null;
}

/**
 * Personal-tailnet host suffixes: the configured list plus the MagicDNS suffix
 * of this gateway's own node while it is up. The own suffix follows a tailnet
 * rename without a config change or restart (the node re-reads its name every
 * SELF_REFRESH_MS), and a personal upstream can only ever live in the tailnet
 * this node belongs to.
 */
export function currentPersonalSuffixes(): string[] {
  const own = ownSuffix(selfDnsName);
  return typeof own === "string" && own !== ""
    ? [
        ...new Set([
          ...config.personalHostSuffixes,
          ...normalizeSuffixes([own]),
        ]),
      ]
    : [...config.personalHostSuffixes];
}

/** `.example.ts.net` from `node.example.ts.net`; null for anything else. */
function ownSuffix(dnsName: string | null): string | null {
  if (typeof dnsName !== "string" || dnsName === "") return null;
  const name = dnsName.replace(/\.$/, "").toLowerCase();
  const dot = name.indexOf(".");
  const suffix = dot > 0 ? name.slice(dot) : "";
  return suffix.endsWith(".ts.net") && suffix !== ".ts.net" ? suffix : null;
}

const SELF_REFRESH_MS = 60_000;

/** Whether TS_SERVE_AUTHKEY is set, and why the node isn't serving when it isn't. */
export function personalTailnetState(
  personalSuffixes: readonly string[],
): TailnetNetworkState {
  const hostSuffixes = hostSuffixesFor("personal", personalSuffixes);
  if (!configured)
    return { configured: false, status: "disabled", hostSuffixes };
  if (phase === "serving") {
    return {
      configured: true,
      status: "connected",
      hostSuffixes,
      ...(typeof selfDnsName === "string" && selfDnsName !== ""
        ? { dnsName: selfDnsName }
        : {}),
      ...(selfIps.length ? { ips: selfIps } : {}),
    };
  }
  if (
    phase === "starting" &&
    (typeof lastError !== "string" || lastError === "")
  )
    return { configured: true, status: "starting", hostSuffixes };
  return {
    configured: true,
    status: "error",
    hostSuffixes,
    error: lastError ?? "tailnet node is restarting",
  };
}

const IPV4 = /^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/;

/** 100.64.0.0/10 — the only space a tailnet node can have. Anything else is refused. */
function isTailscaleIPv4(ip: string): boolean {
  const m = IPV4.exec(ip);
  if (!m) return false;
  const a = Number(m[1]);
  const b = Number(m[2]);
  return a === 100 && b >= 64 && b <= 127;
}

const dnsResolver = dnsQueryResolver(SERVE_SOCKET);
const PEER_TTL_MS = 10_000;
let peerCache: { at: number; byName: Map<string, string> } | null = null;

/** MagicDNS name -> tailnet IPv4 from `tailscale status --json` peers (no DNS config needed). */
async function peerAddress(host: string): Promise<string | null> {
  if (!peerCache || Date.now() - peerCache.at > PEER_TTL_MS) {
    const status = await run([
      "tailscale",
      `--socket=${SERVE_SOCKET}`,
      "status",
      "--json",
    ]);
    const byName = new Map<string, string>();
    if (status.ok) {
      try {
        const parsed = JSON.parse(status.stdout) as {
          Peer?: Record<string, { DNSName?: string; TailscaleIPs?: string[] }>;
        };
        for (const peer of Object.values(parsed.Peer ?? {})) {
          const name = peer.DNSName?.replace(/\.$/, "").toLowerCase();
          const ip = peer.TailscaleIPs?.find(isTailscaleIPv4);
          if (
            typeof name === "string" &&
            name !== "" &&
            typeof ip === "string" &&
            ip !== ""
          )
            byName.set(name, ip);
        }
      } catch {
        // Fall back to a DNS query below.
      }
    }
    peerCache = { at: Date.now(), byName };
  }
  return peerCache.byName.get(host) ?? null;
}

/**
 * Resolver for the personal shim. Refuses hosts outside the personal suffixes
 * (the shim is loopback-only, but this keeps the allowlist true at the last
 * hop), resolves from the peer list first and `tailscale dns query` second,
 * and only ever returns tailnet-range addresses.
 */
async function resolvePersonal(host: string): Promise<string | null> {
  if (phase !== "serving") return null;
  const name = host.toLowerCase();
  const allowed = currentPersonalSuffixes().some(
    (s) => name.endsWith(s) && name.length > s.length,
  );
  if (!allowed) return null;
  const ip = (await peerAddress(name)) ?? (await dnsResolver(name));
  return typeof ip === "string" && ip !== "" && isTailscaleIPv4(ip) ? ip : null;
}

async function pipeToLog(stream: ReadableStream<Uint8Array> | undefined) {
  if (!stream) return;
  const decoder = new TextDecoder();
  let buf = "";
  try {
    for await (const chunk of stream) {
      buf += decoder.decode(chunk, { stream: true });
      let nl = buf.indexOf("\n");
      while (nl >= 0) {
        const line = buf.slice(0, nl).trim();
        if (line) log(`tailscaled: ${line.slice(0, 400)}`);
        buf = buf.slice(nl + 1);
        nl = buf.indexOf("\n");
      }
      if (buf.length > 4000) buf = "";
    }
  } catch {
    // Stream ends with the process.
  }
}

/** `tailscale up` races tailscaled's control socket right after spawn. */
async function up(cfg: TailnetServeConfig) {
  const dir = await mkdtemp(join(tmpdir(), "mcp-gateway-ts-serve-"));
  const keyPath = join(dir, "auth-key");
  await writeFile(keyPath, cfg.authKey, { mode: 0o600 });
  try {
    let last = await run(serveUpArgs(cfg, keyPath));
    for (let i = 1; !last.ok && i <= 4; i++) {
      await Bun.sleep(500 * i);
      last = await run(serveUpArgs(cfg, keyPath));
    }
    return last;
  } finally {
    await unlink(keyPath).catch(ignoreError);
    await rmdir(dir).catch(ignoreError);
  }
}

let refreshTimer: ReturnType<typeof setInterval> | null = null;

/** Re-read this node's MagicDNS name (it changes when the tailnet is renamed). */
async function refreshSelf(cfg: TailnetServeConfig): Promise<void> {
  if (phase !== "serving") return;
  const status = await run(serveStatusArgs(cfg));
  if (!status.ok) return;
  try {
    const self = (JSON.parse(status.stdout) as { Self?: { DNSName?: string } })
      .Self;
    const name = self?.DNSName?.replace(/\.$/, "");
    if (typeof name === "string" && name !== "" && name !== selfDnsName) {
      log(`node name is now ${name}`);
      selfDnsName = name;
      peerCache = null;
    }
  } catch {
    // Keep the last known name.
  }
}

async function runOnce(cfg: TailnetServeConfig, port: number): Promise<string> {
  phase = "starting";
  servedOrigin = null;
  await mkdir(cfg.stateDir, { recursive: true, mode: 0o700 }).catch(
    ignoreError,
  );
  const child: Subprocess = Bun.spawn(serveDaemonArgs(cfg), {
    env: serveDaemonEnv(process.env),
    stdout: "pipe",
    stderr: "pipe",
  });
  void pipeToLog(child.stdout as ReadableStream<Uint8Array>);
  void pipeToLog(child.stderr as ReadableStream<Uint8Array>);
  const startedAt = Date.now();
  try {
    const joined = await up(cfg);
    if (!joined.ok) return `tailscale up failed: ${joined.stderr.trim()}`;
    const served = await run(serveServeArgs(cfg, port));
    if (!served.ok) return `tailscale serve failed: ${served.stderr.trim()}`;
    const status = await run(serveStatusArgs(cfg));
    servedOrigin = status.ok ? servedOriginFromStatus(status.stdout) : null;
    if (status.ok) {
      try {
        const self = (
          JSON.parse(status.stdout) as {
            Self?: { DNSName?: string; TailscaleIPs?: string[] };
          }
        ).Self;
        selfDnsName = self?.DNSName?.replace(/\.$/, "") ?? null;
        selfIps = self?.TailscaleIPs ?? [];
      } catch {
        // Identity details are cosmetic.
      }
    }
    lastError = null;
    phase = "serving";
    log(
      `serving http://127.0.0.1:${port} at ${servedOrigin ?? "(unknown name)"}`,
    );
    refreshTimer = setInterval(() => void refreshSelf(cfg), SELF_REFRESH_MS);
    const code = await child.exited;
    if (Date.now() - startedAt >= RESTART_STABLE_MS) attempts = 0;
    return `tailscaled exited (${describeExit(code, child.signalCode)})`;
  } finally {
    if (refreshTimer) clearInterval(refreshTimer);
    refreshTimer = null;
    servedOrigin = null;
    selfDnsName = null;
    selfIps = [];
    peerCache = null;
    dnsResolver.clear();
    if (child.exitCode === null && child.signalCode === null) {
      child.kill();
      await child.exited.catch(ignoreError);
    }
  }
}

/** Boot: start the inbound instance if TS_SERVE_AUTHKEY is set. Never throws. */
export function initTailnetServe(
  port: number,
  env: Record<string, string | undefined> = process.env,
): void {
  let cfg: TailnetServeConfig | null;
  try {
    cfg = serveConfigFromEnv(env);
  } catch (err) {
    log(`disabled: ${err instanceof Error ? err.message : String(err)}`);
    return;
  }
  if (!cfg) return;
  const active = cfg;
  configured = true;
  try {
    startShim({
      listenPort: SERVE_SHIM_PORT,
      proxyPort: SERVE_PROXY_PORT,
      resolve: resolvePersonal,
    });
  } catch (err) {
    log(
      `outbound shim failed to start: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  log(`starting as ${active.hostname} (${active.tag})`);
  void (async () => {
    for (;;) {
      let reason: string;
      try {
        reason = await runOnce(active, port);
      } catch (err) {
        reason = err instanceof Error ? err.message : String(err);
      }
      attempts++;
      const delay = restartDelayMs(attempts);
      phase = "restarting";
      lastError = reason;
      log(`${reason}; restarting in ${delay / 1000}s (attempt ${attempts})`);
      await Bun.sleep(delay);
    }
  })();
}
