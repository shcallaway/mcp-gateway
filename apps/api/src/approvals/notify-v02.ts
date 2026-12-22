import { createHmac, randomBytes, randomUUID } from "node:crypto";
import { Resolver } from "node:dns/promises";
import { request } from "node:https";

import type { CreatedSubscription } from "@shcallaway/approvals-protocol";
import { and, eq, sql } from "drizzle-orm";

import { config } from "../config.js";
import { open, seal } from "../crypto.js";
import { db } from "../db/client.js";
import {
  approvalNotifyDeliveries,
  approvalNotifySubscriptions,
} from "../db/schema.js";
import { isNonEmpty } from "../strings.js";
import { expireStale } from "./store.js";

const resolver = new Resolver({ timeout: 2_000, tries: 1 });
const maxAgeMs = 24 * 60 * 60 * 1_000;
const allowed = new Set(
  (config.APPROVAL_NOTIFY_URLS ?? "")
    .split(",")
    .map((url) => url.trim())
    .filter(Boolean),
);

export function callbackUrl(input: string): URL | null {
  if (!allowed.has(input) || input.includes("#")) return null;
  try {
    const url = new URL(input);
    return url.protocol === "https:" &&
      !url.username &&
      !url.password &&
      !url.port &&
      /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(url.hostname)
      ? url
      : null;
  } catch {
    return null;
  }
}

// IPv4-only egress. Exclude IANA special-use blocks and provider/platform
// virtual IPs; never try IPv6 (including mapped addresses) or fall back to DNS.
function publicIpv4(ip: string): boolean {
  const [a, b, c] = ip.split(".").map(Number);
  if (a === undefined || b === undefined || c === undefined) return false;
  return a > 0 && a < 224 && !reservedIpv4(a, b, c) && ip !== "168.63.129.16";
}

/** IANA special-use blocks (private, loopback, link-local, CGNAT, test nets). */
function reservedIpv4(a: number, b: number, c: number): boolean {
  if (a === 10 || a === 127) return true;
  if (a === 100) return b >= 64 && b <= 127;
  if (a === 169) return b === 254;
  if (a === 172) return b >= 16 && b <= 31;
  if (a === 192)
    return (
      b === 168 || (b === 0 && (c === 0 || c === 2)) || (b === 88 && c === 99)
    );
  if (a === 198) return b === 18 || b === 19 || (b === 51 && c === 100);
  return a === 203 && b === 0 && c === 113;
}

export async function callbackAddress(url: URL): Promise<string | null> {
  const addresses = await resolver.resolve4(url.hostname);
  return addresses.every(publicIpv4) ? (addresses[0] ?? null) : null;
}

export function allowedNotifyUrls(): string[] {
  return [...allowed].filter((url) => callbackUrl(url) !== null);
}

type NotifyTransaction = Parameters<Parameters<typeof db.transaction>[0]>[0];

export async function insertNotify(
  tx: NotifyTransaction,
  userId: string,
  accountId: string,
  url: string,
  label?: string,
): Promise<CreatedSubscription | null> {
  await tx.execute(
    sql`SELECT pg_advisory_xact_lock(hashtextextended(${accountId}, 0))`,
  );
  const existing = await tx
    .select({ id: approvalNotifySubscriptions.id })
    .from(approvalNotifySubscriptions)
    .where(eq(approvalNotifySubscriptions.accountId, accountId))
    .limit(10);
  if (existing.length >= 10) return null;
  const id = randomUUID();
  const signing_secret = randomBytes(32).toString("base64url");
  await tx.insert(approvalNotifySubscriptions).values({
    id,
    userId,
    accountId,
    url,
    label,
    secretCiphertext: seal(signing_secret),
  });
  return { id, signing_secret };
}

export function registerNotify(userId: string, accountId: string, url: string) {
  return db.transaction((tx) => insertNotify(tx, userId, accountId, url));
}

export async function rotateNotify(
  userId: string,
  accountId: string,
  id: string,
) {
  const signing_secret = randomBytes(32).toString("base64url");
  const [row] = await db
    .update(approvalNotifySubscriptions)
    .set({ secretCiphertext: seal(signing_secret), lastUsedAt: null })
    .where(
      and(
        eq(approvalNotifySubscriptions.userId, userId),
        eq(approvalNotifySubscriptions.accountId, accountId),
        eq(approvalNotifySubscriptions.id, id),
      ),
    )
    .returning({
      id: approvalNotifySubscriptions.id,
      url: approvalNotifySubscriptions.url,
    });
  return row ? { ...row, signing_secret } : null;
}

export async function deleteNotify(userId: string, id: string): Promise<void> {
  await db
    .delete(approvalNotifySubscriptions)
    .where(
      and(
        eq(approvalNotifySubscriptions.userId, userId),
        eq(approvalNotifySubscriptions.id, id),
      ),
    );
}

function post(
  url: URL,
  ip: string,
  secret: string,
  body: string,
): Promise<number> {
  const timestamp = Math.floor(Date.now() / 1_000).toString();
  const signature = createHmac("sha256", Buffer.from(secret, "base64url"))
    .update(`${timestamp}.${body}`)
    .digest("hex");
  return new Promise((resolve, reject) => {
    const req = request(
      {
        hostname: ip,
        servername: url.hostname,
        port: 443,
        agent: false,
        rejectUnauthorized: true,
        path: `${url.pathname}${url.search}`,
        method: "POST",
        signal: AbortSignal.timeout(5_000),
        headers: {
          host: url.host,
          "content-type": "application/json",
          "content-length": Buffer.byteLength(body),
          "x-approvals-timestamp": timestamp,
          "x-approvals-signature": `v1=${signature}`,
        },
      },
      (res) => {
        // Only the status matters. Do not buffer or parse a response body.
        resolve(res.statusCode ?? 0);
        res.destroy();
      },
    );
    req.on("error", reject);
    req.end(body);
  });
}

// A durable claim leases each attempt before doing network I/O. Another
// replica can recover a crashed worker; retries keep the exact stored body.
async function sendDue(): Promise<void> {
  const expiredBefore = new Date(Date.now() - maxAgeMs).toISOString();
  await db.execute(
    sql`DELETE FROM approval_notify_deliveries WHERE created_at <= ${expiredBefore}::timestamptz`,
  );
  const claimed = await db.execute<{
    id: string;
    attempts: number;
    created_at: Date;
  }>(sql`
    UPDATE approval_notify_deliveries SET attempts = attempts + 1, next_at = now() + interval '1 minute'
    WHERE id IN (SELECT id FROM approval_notify_deliveries WHERE next_at <= now()
      ORDER BY next_at LIMIT 20 FOR UPDATE SKIP LOCKED)
    RETURNING id, attempts, created_at
  `);
  await Promise.all(
    claimed.rows.map(async ({ id, attempts, created_at }) => {
      const [delivery] = await db
        .select({
          body: approvalNotifyDeliveries.body,
          subscription: approvalNotifySubscriptions,
        })
        .from(approvalNotifyDeliveries)
        .innerJoin(
          approvalNotifySubscriptions,
          eq(
            approvalNotifySubscriptions.id,
            approvalNotifyDeliveries.subscriptionId,
          ),
        )
        .where(eq(approvalNotifyDeliveries.id, id));
      if (!delivery) return; // The subscription or linked account was deleted.
      const { subscription, body } = delivery;
      const url = callbackUrl(subscription.url);
      let retry = false;
      if (url) {
        try {
          const ip = await callbackAddress(url);
          if (
            isNonEmpty(ip) &&
            Date.now() < new Date(created_at).getTime() + maxAgeMs
          ) {
            // Recheck revocation after DNS resolution and before starting the attempt.
            const [active] = await db
              .select({
                secretCiphertext: approvalNotifySubscriptions.secretCiphertext,
              })
              .from(approvalNotifySubscriptions)
              .where(eq(approvalNotifySubscriptions.id, subscription.id));
            if (active) {
              const status = await post(
                url,
                ip,
                open(active.secretCiphertext),
                body,
              );
              if (status >= 200 && status < 300) {
                await db
                  .update(approvalNotifySubscriptions)
                  .set({ lastUsedAt: new Date() })
                  .where(
                    and(
                      eq(approvalNotifySubscriptions.id, subscription.id),
                      eq(
                        approvalNotifySubscriptions.secretCiphertext,
                        active.secretCiphertext,
                      ),
                    ),
                  );
              }
              retry =
                status === 0 ||
                status === 408 ||
                status === 429 ||
                status >= 500;
            }
          }
        } catch {
          retry = true; // Do not include callback URLs or sensitive headers in logs.
        }
      }
      const claim = and(
        eq(approvalNotifyDeliveries.id, id),
        eq(approvalNotifyDeliveries.attempts, attempts),
      );
      const delay = Math.min(
        15 * 60_000,
        5_000 * 2 ** Math.min(attempts - 1, 8),
      );
      const nextAt = new Date(Date.now() + delay);
      if (retry && nextAt.getTime() < new Date(created_at).getTime() + maxAgeMs)
        await db.update(approvalNotifyDeliveries).set({ nextAt }).where(claim);
      else await db.delete(approvalNotifyDeliveries).where(claim);
    }),
  );
}

export function startApprovalNotify(): void {
  if (!allowed.size) return;
  let lastExpirySweep = 0;
  async function tick() {
    try {
      if (Date.now() - lastExpirySweep > 60_000) {
        await expireStale();
        lastExpirySweep = Date.now();
      }
      await sendDue();
    } catch {
      console.error("[approvals] protocol notification worker failed");
    }
  }
  const schedule = (): void => {
    setTimeout(runTick, 2_000).unref();
  };
  // tick() reports its own failures, so the next run is always scheduled.
  function runTick(): void {
    tick().then(schedule, schedule);
  }
  runTick();
}
