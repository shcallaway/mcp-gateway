/**
 * Credential-use audit trail, network novelty alerts and per-token IP locks.
 *
 * Threat model: a stolen gateway credential is indistinguishable from the
 * owner. These controls make theft visible (audit + "new network" alerts) and,
 * for tokens that opt in, useless off the allowed networks (IP lock).
 */

import { randomUUID } from "node:crypto";
import { BlockList, isIPv4, isIPv6 } from "node:net";

import { and, lt, sql } from "drizzle-orm";
import { parseCidr } from "shared";

import { config } from "./config.js";
import { db } from "./db/client.js";
import { auditEvents, credentialNetworks } from "./db/schema.js";
import { truncate } from "./json-safe.js";
import { describeError } from "./log.js";

type CredentialKind = "pat" | "oauth" | "session";

export interface Credential {
  kind: CredentialKind;
  id: string;
  label: string;
}

export interface RequestOrigin {
  ip: string;
  userAgent: string | null;
}

export type AuditEvent =
  | "execute"
  | "manage"
  | "denied_ip"
  | "agent_connect"
  | "token_created"
  | "token_revoked"
  | "token_updated"
  | "approval_shadow"
  | "approval_requested"
  | "approval_approved"
  | "approval_denied"
  | "approval_expired"
  | "approval_executed"
  | "approval_batch_created"
  | "approval_batch_decided"
  | "approval_batch_finished"
  | "approval_bulk_decided"
  | "passkey_registered"
  | "oauth_loopback_connected"
  | "passkey_removed"
  | "approval_policy_set"
  | "approval_policy_removed"
  | "approval_mode_set"
  | "approval_mode_ended"
  | "approval_mode_pass"
  | "approval_auto"
  | "approval_window_set"
  | "approval_window_pass"
  | "approval_window_ended"
  | "pin_set"
  | "pin_cleared";

const AUDIT_RETENTION_DAYS = 90;

/** Strip an IPv4-mapped IPv6 prefix so "::ffff:1.2.3.4" matches 1.2.3.4 rules. */
function normalizeIp(ip: string): string {
  const trimmed = ip.trim();
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(trimmed);
  return mapped?.[1] ?? trimmed;
}

function ipFamily(address: string): "ipv4" | "ipv6" | null {
  if (isIPv4(address)) return "ipv4";
  return isIPv6(address) ? "ipv6" : null;
}

/** True when `ip` falls inside any of `cidrs`. Unparseable inputs never match. */
function ipAllowed(ip: string, cidrs: readonly string[]): boolean {
  const address = normalizeIp(ip);
  const family = ipFamily(address);
  if (!family) return false;
  const list = new BlockList();
  let rules = 0;
  for (const cidr of cidrs) {
    const parsed = parseCidr(cidr);
    if (!parsed || parsed.family !== family) continue;
    try {
      list.addSubnet(parsed.address, parsed.prefix, parsed.family);
      rules += 1;
    } catch {
      // ignore malformed rule; others still apply
    }
  }
  return rules > 0 && list.check(address, family);
}

function expandIpv6(address: string): string[] | null {
  const [head = "", tail, ...rest] = address.split("::");
  if (rest.length > 0) return null;
  const left = head ? head.split(":") : [];
  const right = typeof tail === "string" && tail !== "" ? tail.split(":") : [];
  const missing = tail === undefined ? 0 : 8 - left.length - right.length;
  const groups = [
    ...left,
    ...Array.from({ length: Math.max(0, missing) }, () => "0"),
    ...right,
  ];
  return groups.length === 8 ? groups : null;
}

/** Coarse network bucket used for novelty alerts: /24 for IPv4, /48 for IPv6. */
function networkOf(ip: string): string {
  const address = normalizeIp(ip);
  if (isIPv4(address)) {
    const [a, b, c] = address.split(".");
    return `${a}.${b}.${c}.0/24`;
  }
  if (isIPv6(address)) {
    const groups = expandIpv6(address.split("%")[0] ?? address);
    if (groups) {
      return `${groups
        .slice(0, 3)
        .map((g) => Number.parseInt(g || "0", 16).toString(16))
        .join(":")}::/48`;
    }
  }
  return "unknown";
}

// ---- alerts --------------------------------------------------------------------

const alertThrottle = new Map<string, number>();

/** Post a security alert (Discord webhook); `throttleKey` limits repeats. */
export async function sendSecurityAlert(
  text: string,
  throttle?: { key: string; ms: number },
  now = Date.now(),
): Promise<void> {
  if (throttle) {
    const last = alertThrottle.get(throttle.key);
    if (last !== undefined && now - last < throttle.ms) return;
    alertThrottle.set(throttle.key, now);
    if (alertThrottle.size > 5_000) alertThrottle.clear();
  }
  console.warn(`[security-alert] ${text}`);
  const url = config.SECURITY_ALERT_WEBHOOK_URL;
  if (typeof url !== "string" || url === "") return;
  try {
    const response = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        content: truncate(text, 1_900),
        allowed_mentions: { parse: [] },
      }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!response.ok) {
      console.error(`[security-alert] webhook returned ${response.status}`);
    }
  } catch (err) {
    console.error("[security-alert] webhook failed", describeError(err));
  }
}

function clean(value: string, max = 120): string {
  // Keep alert text inert: no markdown/mention syntax from client-supplied values.
  return truncate(value.replace(/[`*_~|<>@\r\n]/g, " "), max);
}

const KIND_LABEL: Record<CredentialKind, string> = {
  pat: "token",
  oauth: "OAuth client",
  session: "dashboard session",
};

function describeCredential(credential: Credential): string {
  const kind = KIND_LABEL[credential.kind];
  return `${kind} **${clean(credential.label, 80)}**`;
}

// ---- network novelty -----------------------------------------------------------

const seenNetworks = new Set<string>();

/**
 * Remember which network a credential was used from; alert the first time a
 * credential shows up on a network it has never used before.
 */
export async function noteCredentialNetwork(
  credential: Credential,
  origin: RequestOrigin,
  operation: string | null,
): Promise<void> {
  const network = networkOf(origin.ip);
  const key = `${credential.id}|${network}`;
  if (seenNetworks.has(key)) return;
  const rows = await db
    .insert(credentialNetworks)
    .values({ credentialId: credential.id, network })
    .onConflictDoUpdate({
      target: [credentialNetworks.credentialId, credentialNetworks.network],
      set: { lastSeenAt: sql`now()` },
    })
    .returning({ inserted: sql<boolean>`(xmax = 0)` });
  seenNetworks.add(key);
  if (seenNetworks.size > 50_000) seenNetworks.clear();
  if (rows[0]?.inserted === true) {
    await sendSecurityAlert(
      `🚨 **mcp-gateway**: ${describeCredential(credential)} used from a new network \`${clean(origin.ip, 60)}\` (${network})` +
        (typeof operation === "string" && operation !== ""
          ? ` · ${clean(operation, 100)}`
          : "") +
        (typeof origin.userAgent === "string" && origin.userAgent !== ""
          ? ` · UA ${clean(origin.userAgent, 80)}`
          : "") +
        "\nIf this wasn't you, revoke it on the dashboard's Access tokens page.",
      { key: `net:${credential.id}`, ms: 10 * 60_000 },
    );
  }
}

// ---- audit log -----------------------------------------------------------------

export async function recordAudit(
  entry: {
    userId: string | null;
    credential: Credential;
    event: AuditEvent;
    operation?: string | null;
    approvalRequestId?: string | null;
    /** Approval decisions: the frontend used (web | discord | webhook:<name>). */
    via?: string | null;
  },
  origin: RequestOrigin | null,
): Promise<void> {
  await db.insert(auditEvents).values({
    id: randomUUID(),
    userId: entry.userId,
    credentialKind: entry.credential.kind,
    credentialId: entry.credential.id,
    credentialLabel: truncate(entry.credential.label, 200),
    event: entry.event,
    operation:
      typeof entry.operation === "string" && entry.operation !== ""
        ? truncate(entry.operation, 300)
        : null,
    ip: origin?.ip.slice(0, 100) ?? null,
    userAgent:
      typeof origin?.userAgent === "string" && origin.userAgent !== ""
        ? truncate(origin.userAgent, 300)
        : null,
    approvalRequestId: entry.approvalRequestId ?? null,
    via:
      typeof entry.via === "string" && entry.via !== ""
        ? truncate(entry.via, 100)
        : null,
  });
}

/**
 * Fire-and-forget audit + novelty check for one credential use. Never throws:
 * an audit hiccup must not fail the caller's request.
 */
export function auditCredentialUse(
  entry: {
    userId: string;
    credential: Credential;
    event: "execute" | "manage";
    operation: string;
  },
  origin: RequestOrigin,
): void {
  void recordAudit(entry, origin).catch((err: unknown) => {
    console.error("[audit] insert failed", describeError(err));
  });
  void noteCredentialNetwork(entry.credential, origin, entry.operation).catch(
    (err: unknown) => {
      console.error("[audit] network check failed", describeError(err));
    },
  );
  if (entry.event === "manage") {
    void sendSecurityAlert(
      `⚠️ **mcp-gateway**: ${describeCredential(entry.credential)} ran \`${clean(entry.operation, 100)}\` from \`${clean(origin.ip, 60)}\``,
    );
  }
}

/** Delete audit rows past retention. */
async function pruneAudit(now = new Date()): Promise<void> {
  const cutoff = new Date(now.getTime() - AUDIT_RETENTION_DAYS * 86_400_000);
  await db.delete(auditEvents).where(and(lt(auditEvents.createdAt, cutoff)));
}

const pruneAuditTick = (): void => {
  pruneAudit().catch((err: unknown) => {
    console.error("[audit] prune failed", describeError(err));
  });
};

export function startAuditPruner(): void {
  setTimeout(pruneAuditTick, 60_000).unref();
  setInterval(pruneAuditTick, 6 * 60 * 60_000).unref();
}

/**
 * Enforce a credential's optional IP lock. Returns true when the request may
 * proceed; on denial, records the attempt and alerts (at most hourly per
 * credential, since a stolen token may be retried in a loop).
 */
export function passesIpLock(
  userId: string,
  credential: Credential,
  allowedCidrs: readonly string[] | null,
  origin: RequestOrigin,
): boolean {
  if (allowedCidrs === null) return true;
  if (ipAllowed(origin.ip, allowedCidrs)) return true;
  void recordAudit(
    { userId, credential, event: "denied_ip", operation: null },
    origin,
  ).catch((err: unknown) => {
    console.error("[audit] insert failed", describeError(err));
  });
  void sendSecurityAlert(
    `🚨 **mcp-gateway**: blocked ${describeCredential(credential)} from \`${clean(origin.ip, 60)}\`, outside its IP allowlist` +
      (typeof origin.userAgent === "string" && origin.userAgent !== ""
        ? ` · UA ${clean(origin.userAgent, 80)}`
        : "") +
      "\nThe token may be stolen. Revoke it on the dashboard's Access tokens page if this wasn't you.",
    { key: `deny:${credential.id}`, ms: 60 * 60_000 },
  );
  return false;
}
