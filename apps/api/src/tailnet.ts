import { mkdtemp, rmdir, unlink, writeFile } from "node:fs/promises";
/**
 * Gateway-wide Tailscale connection, managed at runtime from stored settings
 * (tailnet_settings) rather than boot-time env vars.
 *
 * The API process owns the tailscaled child: enabling spawns
 * `tailscaled --tun=userspace-networking` (no TUN device, so it runs on
 * unprivileged PaaS containers) with an outbound HTTP proxy, then joins the
 * tailnet with the stored auth key. Upstreams marked useTailnet dial through
 * that proxy (mcp/upstream.ts). `--state=mem:` + an ephemeral auth key means
 * the node vanishes from the tailnet when disabled or the container stops.
 *
 * The tailscaled process is container-global, but the connection is OWNED by
 * the user who configured it (tailnet_settings.userId, claimed on first
 * write): only the owner may read/update the settings, and only the owner's
 * upstreams dial through the proxy. Other users fail closed.
 *
 * tailscaled is supervised: its output is kept in a bounded ring, and when an
 * established connection's daemon dies the exit is logged with that output and
 * the connection is restarted on a capped backoff. Startup failures (bad key,
 * unreachable control plane) still park in an error state — retrying those
 * forever would hammer Tailscale with a credential only the owner can fix.
 */
import { tmpdir } from "node:os";
import { join } from "node:path";

import type { Subprocess, TCPSocketListener } from "bun";
import { and, eq, isNull, or } from "drizzle-orm";
import type {
  TailnetNetworkState,
  TailnetSettingsUpdate,
  TailnetView,
} from "shared";

import { ignoreError, sleep } from "./async-utils.js";
import { config } from "./config.js";
import { open, seal } from "./crypto.js";
import { db } from "./db/client.js";
import { tailnetSettings, user } from "./db/schema.js";
import { hostSuffixesFor } from "./network-hosts.js";
import { isNonEmpty } from "./strings.js";
import {
  currentPersonalSuffixes,
  personalTailnetState,
} from "./tailnet-serve.js";
import { dnsQueryResolver, run, startShim } from "./tailnet-shim.js";
import { parseTailnetStatus } from "./tailnet-status.js";
import {
  describeExit,
  OutputRing,
  RESTART_STABLE_MS,
  restartDelayMs,
} from "./tailnet-supervision.js";

const SETTINGS_ID = "default";
const SOCKET = "/tmp/tailscaled.sock";
/** tailscaled's own outbound HTTP proxy — takes CONNECT by IP only (see shim below). */
const TAILSCALED_PROXY_PORT = 1055;
/** The resolving CONNECT shim upstream dials actually go through. */
const SHIM_PORT = 1056;
const PROXY_URL = `http://127.0.0.1:${SHIM_PORT}`;

type RunState =
  | { phase: "disabled" }
  | { phase: "starting" }
  | { phase: "connected" }
  | { phase: "error"; message: string };

let state: RunState = { phase: "disabled" };
let daemon: Subprocess | null = null;
/** Serializes enable/disable transitions so a rapid toggle can't interleave. */
let transition: Promise<void> = Promise.resolve();
/** Mirror of tailnet_settings.userId, refreshed on every reconcile — the dial path checks it synchronously. */
let ownerUserId: string | null = null;
/** Last lines of the current daemon's output, dumped when it dies unexpectedly. */
const daemonOutput = new OutputRing();
/** Consecutive crash-restarts without a stable connection in between. */
let restartAttempts = 0;
let restartTimer: ReturnType<typeof setTimeout> | null = null;

/** A user touched tailnet settings they don't own. Routes map this to 403. */
export class TailnetAccessError extends Error {
  constructor(
    message = "the tailnet is configured by another user on this gateway",
  ) {
    super(message);
  }
}

/**
 * Proxy URL for a user's useTailnet upstream dials. The tailnet is a single
 * container-wide connection owned by the user who configured it — every other
 * user gets null (their upstreams cannot ride someone else's network).
 */
export function tailnetProxyUrl(userId: string): string | null {
  if (state.phase !== "connected") return null;
  return ownerUserId === userId ? PROXY_URL : null;
}

/** Whether the tailnet is owned by someone else — distinguishes "not up" from "not yours" in errors. */
export function tailnetOwnedByOther(userId: string): boolean {
  return ownerUserId !== null && ownerUserId !== userId;
}

/**
 * Whether `userId` may dial the PERSONAL tailnet: the personal connection is
 * env-configured and container-wide, so it is reserved for the gateway's
 * tailnet administrator (the user who owns these settings). Locally (not
 * deployed) any signed-in user may, matching tailnetAdminAllowed.
 */
/**
 * Save-time gate for putting an upstream on the personal tailnet: the same
 * administrator rule as the tailnet settings (TAILNET_ADMIN_EMAILS, or the
 * owner of the settings row when unset in a deployed environment).
 */
export async function assertMayUsePersonalTailnet(
  userId: string,
): Promise<void> {
  await assertTailnetAdmin(userId, await getRow());
}

export function mayUsePersonalTailnet(userId: string): boolean {
  return !config.deployed || ownerUserId === userId;
}

type SettingsRow = typeof tailnetSettings.$inferSelect;

/**
 * Who may read or change the gateway-wide tailnet settings (REST and MCP both
 * go through tailnetView/updateTailnetSettings, so this is the one gate):
 *  - TAILNET_ADMIN_EMAILS set: only those addresses.
 *  - Unset in a deployed environment: fail closed — nobody may claim an
 *    unclaimed connection, and only its existing owner keeps access.
 *  - Unset locally: anyone signed in (single-user dev).
 * Ownership (first write claims) still applies on top of this.
 */
function tailnetAdminAllowed(input: {
  email: string | null;
  allowlist: ReadonlySet<string>;
  deployed: boolean;
  userId: string;
  ownerUserId: string | null;
}): boolean {
  if (input.allowlist.size > 0)
    return (
      input.email !== null && input.allowlist.has(input.email.toLowerCase())
    );
  if (!input.deployed) return true;
  return input.ownerUserId !== null && input.ownerUserId === input.userId;
}

async function assertTailnetAdmin(
  userId: string,
  row: SettingsRow,
): Promise<void> {
  const rows = await db
    .select({ email: user.email })
    .from(user)
    .where(eq(user.id, userId))
    .limit(1);
  if (
    !tailnetAdminAllowed({
      email: rows[0]?.email ?? null,
      allowlist: config.tailnetAdminEmails,
      deployed: config.deployed,
      userId,
      ownerUserId: row.userId,
    })
  ) {
    throw new TailnetAccessError(
      "tailnet settings are restricted to gateway administrators",
    );
  }
}

async function getRow(): Promise<SettingsRow> {
  const rows = await db.select().from(tailnetSettings).limit(1);
  if (rows[0]) return rows[0];
  await db
    .insert(tailnetSettings)
    .values({ id: SETTINGS_ID })
    .onConflictDoNothing();
  const inserted = await db.select().from(tailnetSettings).limit(1);
  const row = inserted[0];
  if (!row) throw new Error("tailnet settings row could not be created");
  return row;
}

/**
 * An OAuth client secret (`tskey-client-…`) used as an auth key must advertise the tags it
 * mints the node under. Tags come from `TAILNET_ORG_ADVERTISE_TAGS` (default `tag:sazabi`).
 * Plain auth keys carry their own tags, so nothing is added for them.
 */
function oauthKeyArgs(authKey: string): string[] {
  if (!authKey.trim().startsWith("tskey-client-")) return [];
  const tags = (process.env.TAILNET_ORG_ADVERTISE_TAGS ?? "tag:sazabi").trim();
  return tags ? [`--advertise-tags=${tags}`] : [];
}

/** `tailscale up` right after spawning tailscaled races its control socket — retry briefly. */
async function upWithRetry(authKey: string, hostname: string) {
  const directory = await mkdtemp(join(tmpdir(), "mcp-gateway-tailscale-"));
  const authKeyPath = join(directory, "auth-key");
  await writeFile(authKeyPath, authKey, { mode: 0o600 });
  try {
    const upArgs = [
      "tailscale",
      `--socket=${SOCKET}`,
      "up",
      `--authkey=file:${authKeyPath}`,
      `--hostname=${hostname}`,
      ...oauthKeyArgs(authKey),
    ];
    let last = await run(upArgs);
    for (let attempt = 1; !last.ok && attempt <= 4; attempt++) {
      await sleep(500 * attempt);
      last = await run(upArgs);
    }
    return last;
  } finally {
    await unlink(authKeyPath).catch(ignoreError);
    await rmdir(directory).catch(ignoreError);
  }
}

const dnsResolver = dnsQueryResolver(SOCKET);

let shim: TCPSocketListener | null = null;

function ensureShim(): void {
  if (shim) return;
  shim = startShim({
    listenPort: SHIM_PORT,
    proxyPort: TAILSCALED_PROXY_PORT,
    resolve: dnsResolver,
  });
}

async function stop(): Promise<void> {
  // A deliberate transition supersedes any pending crash-restart.
  if (restartTimer) {
    clearTimeout(restartTimer);
    restartTimer = null;
  }
  const child = daemon;
  daemon = null;
  if (child) {
    await run(["tailscale", `--socket=${SOCKET}`, "down"]).catch(ignoreError);
    child.kill();
    await child.exited.catch(ignoreError);
  }
  dnsResolver.clear();
  state = { phase: "disabled" };
}

async function drainInto(
  stream: ReadableStream<Uint8Array> | undefined,
  ring: OutputRing,
): Promise<void> {
  if (!stream) return;
  const decoder = new TextDecoder();
  try {
    for await (const chunk of stream) {
      ring.push(decoder.decode(chunk, { stream: true }));
    }
  } catch {
    // The stream ending (or erroring) with the process is fine either way.
  }
}

/** The daemon of an established connection died — log why and come back up. */
function onDaemonCrash(
  code: number | null,
  signal: string | number | null,
): void {
  const detail = describeExit(code, signal);
  const output = daemonOutput.snapshot();
  restartAttempts++;
  const delay = restartDelayMs(restartAttempts);
  console.error(
    `[tailnet] tailscaled exited unexpectedly (${detail}); restarting in ${delay / 1000}s (attempt ${restartAttempts})${
      output.length ? `; last output:\n${output.join("\n")}` : ""
    }`,
  );
  state = {
    phase: "error",
    message: `tailscaled exited unexpectedly (${detail}); restarting in ${delay / 1000}s (attempt ${restartAttempts})`,
  };
  restartTimer = setTimeout(() => {
    restartTimer = null;
    // Still down and still ours to fix — a deliberate transition in the
    // meantime would have cleared this timer or brought the daemon back.
    if (daemon === null && state.phase === "error") void queueReconcile();
  }, delay);
}

async function start(authKey: string, hostname: string): Promise<void> {
  state = { phase: "starting" };
  daemonOutput.clear();
  const startedAt = Date.now();
  const child = Bun.spawn(
    [
      "tailscaled",
      "--tun=userspace-networking",
      "--state=mem:",
      `--socket=${SOCKET}`,
      `--outbound-http-proxy-listen=127.0.0.1:${TAILSCALED_PROXY_PORT}`,
    ],
    { stdout: "pipe", stderr: "pipe" },
  );
  void drainInto(child.stdout, daemonOutput);
  void drainInto(child.stderr, daemonOutput);
  ensureShim();
  daemon = child;
  void child.exited.then((code) => {
    // Only the CURRENT daemon exiting is unexpected — stop() clears `daemon`
    // before killing, so a deliberate shutdown never lands here.
    if (daemon !== child) return;
    daemon = null;
    if (state.phase !== "connected") {
      // Died during startup: upWithRetry is still running and will surface
      // `tailscale up`'s stderr as the parked error. Restarting here would
      // race that path for no benefit.
      return;
    }
    // A run long enough to count as stable restarts the backoff ladder.
    if (Date.now() - startedAt >= RESTART_STABLE_MS) restartAttempts = 0;
    onDaemonCrash(code, child.signalCode);
  });
  const up = await upWithRetry(authKey, hostname);
  if (!up.ok) {
    const message = up.stderr.trim() || "tailscale up failed";
    await stop();
    state = { phase: "error", message };
    return;
  }
  state = { phase: "connected" };
}

/** Bring the running connection in line with stored settings (restart from scratch). */
async function reconcile(): Promise<void> {
  const row = await getRow();
  ownerUserId = row.userId;
  await stop();
  if (!row.enabled) return;
  if (!isNonEmpty(row.authKeyCiphertext)) {
    state = { phase: "error", message: "enabled, but no auth key is stored" };
    return;
  }
  await start(open(row.authKeyCiphertext), row.hostname);
}

function queueReconcile(): Promise<void> {
  transition = transition.then(reconcile).catch((err: unknown) => {
    state = {
      phase: "error",
      message: err instanceof Error ? err.message : String(err),
    };
  });
  return transition;
}

/** Boot: join the tailnet when stored settings say so. Never throws — a bad
 * key must not take the API down. */
export function initTailnet(): void {
  void queueReconcile();
}

export async function updateTailnetSettings(
  userId: string,
  patch: TailnetSettingsUpdate,
): Promise<TailnetView> {
  const row = await getRow();
  await assertTailnetAdmin(userId, row);
  if (row.userId !== null && row.userId !== userId)
    throw new TailnetAccessError();
  const set: Partial<typeof tailnetSettings.$inferInsert> = {
    // First write claims ownership.
    userId: row.userId ?? userId,
    updatedAt: new Date(),
  };
  if (patch.enabled !== undefined) set.enabled = patch.enabled;
  if (patch.hostname !== undefined) set.hostname = patch.hostname;
  if (patch.authKey !== undefined) {
    set.authKeyCiphertext = patch.authKey === null ? null : seal(patch.authKey);
  }
  // Conditional on ownership so two first writers can't both claim it.
  const updated = await db
    .update(tailnetSettings)
    .set(set)
    .where(
      and(
        eq(tailnetSettings.id, row.id),
        or(isNull(tailnetSettings.userId), eq(tailnetSettings.userId, userId)),
      ),
    )
    .returning({ id: tailnetSettings.id });
  if (updated.length === 0) throw new TailnetAccessError();
  await queueReconcile();
  return tailnetView(userId);
}

export async function tailnetView(userId: string): Promise<TailnetView> {
  const row = await getRow();
  await assertTailnetAdmin(userId, row);
  if (row.userId !== null && row.userId !== userId)
    throw new TailnetAccessError();
  const org: TailnetNetworkState = {
    configured: row.enabled,
    status: state.phase,
    hostSuffixes: hostSuffixesFor("org", config.personalHostSuffixes),
  };
  if (state.phase === "error") org.error = state.message;
  if (state.phase === "connected") {
    const status = await run([
      "tailscale",
      `--socket=${SOCKET}`,
      "status",
      "--json",
    ]);
    if (status.ok) {
      try {
        const parsed = parseTailnetStatus(status.stdout);
        if (
          typeof parsed.Self?.DNSName === "string" &&
          parsed.Self.DNSName !== ""
        ) {
          org.dnsName = parsed.Self.DNSName.replace(/\.$/, "");
        }
        if (parsed.Self?.TailscaleIPs) org.ips = parsed.Self.TailscaleIPs;
      } catch {
        // Status details are cosmetic; "connected" stands on its own.
      }
    }
  }
  // Top-level fields keep describing the org connection (the Settings page
  // and older callers read them); `networks` reports both side by side.
  const view: TailnetView = {
    networks: {
      org,
      personal: personalTailnetState(currentPersonalSuffixes()),
    },
    enabled: row.enabled,
    authKeySet: row.authKeyCiphertext !== null,
    hostname: row.hostname,
    status: org.status,
  };
  if (isNonEmpty(org.error)) view.error = org.error;
  if (isNonEmpty(org.dnsName)) view.dnsName = org.dnsName;
  if (org.ips) view.ips = org.ips;
  return view;
}
