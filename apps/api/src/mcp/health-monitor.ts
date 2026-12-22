/**
 * Background connection-health monitor: periodically checks every enabled
 * upstream so a broken connection is noticed (and shown in the dashboard and
 * to MCP clients) before someone's call runs into it, then emails each owner
 * a digest of newly broken connections.
 *
 * Process-local, like agent presence: the deployment runs one API instance.
 */

import { eq, inArray } from "drizzle-orm";

import { config } from "../config.js";
import { db } from "../db/client.js";
import { upstreams, user } from "../db/schema.js";
import { healthAlertEmail, sendEmail } from "../email.js";
import { describeError } from "../log.js";
import { isAgentOnline } from "./agents.js";
import { connFromRow, healthOfRow } from "./conn.js";
import { dialThrottle } from "./dial-control.js";
import { withTimeout } from "./errors.js";
import { catalogOutcome, classifyError, shouldAlert } from "./health-core.js";
import { DASHBOARD_ATTENTION_URL, recordHealth } from "./health.js";
import { getCatalog } from "./upstream.js";

type UpstreamRow = typeof upstreams.$inferSelect;

const SWEEP_INTERVAL_MS = 10 * 60_000;
/** After boot: lets local agents reconnect before they'd be recorded offline. */
const FIRST_SWEEP_DELAY_MS = 90_000;
const PROBE_TIMEOUT_MS = 30_000;
const PROBE_CONCURRENCY = 4;

/**
 * Check one upstream and record its health. Never throws. A catalog fetched
 * within the cache TTL counts as a recent successful check.
 */
async function probeRow(row: UpstreamRow): Promise<void> {
  try {
    if (!row.enabled) return;
    if (row.transport === "agent" && !isAgentOnline(row.userId, row.slug)) {
      await recordHealth(row.id, {
        status: "offline",
        reason: "the local agent that provides it is not connected",
      });
      return;
    }
    if (row.authType === "oauth" && row.oauthTokensCiphertext === null) {
      // Nothing to dial with; effectiveHealth already words the reason.
      const { status, reason } = healthOfRow(row);
      await recordHealth(row.id, { status, reason });
      return;
    }
    // getCatalog also records a real fetch's outcome; recording it here too
    // coalesces with that write and waits for it, so alerts read fresh rows
    // (and a cached catalog refreshes the check time).
    // A refused dial is not an outage: while the shared 429 pause runs, keep the
    // last recorded health instead of probing (and timing out on) every upstream.
    if (row.transport === "http" && dialThrottle.remainingMs() > 0) return;
    // `force`: a probe must reach the upstream, not read a stale cached catalog.
    const catalog = await withTimeout(
      getCatalog(connFromRow(row), true),
      PROBE_TIMEOUT_MS,
    );
    await recordHealth(row.id, catalogOutcome(catalog));
  } catch (err) {
    await recordHealth(row.id, classifyError(err)).catch(
      (writeErr: unknown) => {
        console.error(
          `[health] failed to record probe of ${row.slug}:`,
          describeError(writeErr),
        );
      },
    );
  }
}

/** Re-check one upstream in the background (after create/edit/reconnect). */
export function probeUpstreamSoon(upstreamId: string): void {
  void (async () => {
    const rows = await db
      .select()
      .from(upstreams)
      .where(eq(upstreams.id, upstreamId))
      .limit(1);
    if (rows[0]) await probeRow(rows[0]);
  })().catch((err: unknown) => {
    console.error(
      `[health] probe of ${upstreamId} failed:`,
      describeError(err),
    );
  });
}

async function pool<T>(
  items: T[],
  limit: number,
  fn: (item: T) => Promise<void>,
): Promise<void> {
  let next = 0;
  const workers = Array.from(
    { length: Math.min(limit, items.length) },
    async () => {
      while (next < items.length) {
        const item = items[next++] as T;
        await fn(item);
      }
    },
  );
  await Promise.all(workers);
}

/** Email each owner one digest of servers that newly need attention. */
async function sendHealthAlerts(now = Date.now()): Promise<number> {
  if (config.HEALTH_ALERT_EMAILS === "off") return 0;
  const rows = await db
    .select()
    .from(upstreams)
    .where(eq(upstreams.enabled, true));
  const due = rows.filter((row) => shouldAlert(row, now));
  if (due.length === 0) return 0;

  const byUser = new Map<string, UpstreamRow[]>();
  for (const row of due) {
    byUser.set(row.userId, [...(byUser.get(row.userId) ?? []), row]);
  }
  const owners = await db
    .select({ id: user.id, email: user.email })
    .from(user)
    .where(inArray(user.id, [...byUser.keys()]));

  let sent = 0;
  for (const owner of owners) {
    const broken = byUser.get(owner.id) ?? [];
    const items = broken.map((row) => ({
      slug: row.slug,
      name: row.name,
      health: healthOfRow(row),
    }));
    const result = await sendEmail(
      healthAlertEmail(owner.email, items, DASHBOARD_ATTENTION_URL),
    );
    if (!result.ok) {
      // Left un-marked, so the next sweep retries.
      console.error(
        `[health] alert email to user ${owner.id} failed: ${result.error}`,
      );
      continue;
    }
    sent++;
    for (const row of broken) {
      await db
        .update(upstreams)
        .set({
          healthAlertedStatus: row.healthStatus,
          healthAlertedAt: new Date(now),
        })
        .where(eq(upstreams.id, row.id));
    }
  }
  return sent;
}

let sweeping = false;

/** Check every enabled upstream, then send alerts. */
async function sweep(): Promise<void> {
  if (sweeping) return;
  sweeping = true;
  try {
    const rows = await db
      .select()
      .from(upstreams)
      .where(eq(upstreams.enabled, true));
    await pool(rows, PROBE_CONCURRENCY, probeRow);
    await sendHealthAlerts();
  } catch (err) {
    console.error("[health] sweep failed:", describeError(err));
  } finally {
    sweeping = false;
  }
}

export function startHealthMonitor(): void {
  setTimeout(() => {
    void sweep();
    setInterval(() => void sweep(), SWEEP_INTERVAL_MS);
  }, FIRST_SWEEP_DELAY_MS);
}
