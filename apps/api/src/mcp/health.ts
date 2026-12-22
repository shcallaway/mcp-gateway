/**
 * Persists connection health on the upstreams row. Called from every place the
 * gateway talks to an upstream (catalog fetches, calls, the monitor, Test,
 * OAuth flows, agent presence). Writes are fire-and-forget from hot paths —
 * a slow or failing DB must never fail or delay an upstream call — and
 * repeated identical outcomes are coalesced in memory so a busy upstream
 * costs at most one write per COALESCE_MS.
 */

import { eq, sql } from "drizzle-orm";

import { config } from "../config.js";
import { db } from "../db/client.js";
import { upstreams } from "../db/schema.js";
import { describeError } from "../log.js";
import { type HealthOutcome, withStickyAuthFailure } from "./health-core.js";
import { nextToolHealth } from "./tool-health.js";

/** Where the dashboard lists connections needing attention. */
export const DASHBOARD_ATTENTION_URL = `${config.APP_URL}/?attention=1`;

const COALESCE_MS = 60_000;
const lastWritten = new Map<
  string,
  { status: string; reason: string | null; at: number; write: Promise<void> }
>();

/**
 * Record an outcome; resolves once written. An identical outcome recorded
 * within COALESCE_MS shares the earlier write instead of issuing another.
 */
export function recordHealth(
  upstreamId: string,
  outcome: HealthOutcome,
): Promise<void> {
  const prev = lastWritten.get(upstreamId);
  const now = Date.now();
  if (
    prev &&
    prev.status === outcome.status &&
    prev.reason === outcome.reason &&
    now - prev.at < COALESCE_MS
  ) {
    return prev.write;
  }
  const write = writeHealth(upstreamId, outcome);
  const entry = { ...outcome, at: now, write };
  lastWritten.set(upstreamId, entry);
  write.catch(() => {
    if (lastWritten.get(upstreamId) === entry) lastWritten.delete(upstreamId);
  });
  return write;
}

async function writeHealth(
  upstreamId: string,
  reported: HealthOutcome,
): Promise<void> {
  // Under the row lock that serializes tool results, so a sticky auth failure
  // recorded there can't be overwritten by an "ok" written alongside it.
  await db.transaction(async (tx) => {
    const [row] = await tx
      .select({ toolHealth: upstreams.toolHealth })
      .from(upstreams)
      .where(eq(upstreams.id, upstreamId))
      .for("update");
    if (!row) return;
    const outcome = withStickyAuthFailure(reported, row.toolHealth);
    const ok = outcome.status === "ok";
    await tx
      .update(upstreams)
      .set({
        healthStatus: outcome.status,
        healthReason: ok ? null : outcome.reason,
        healthCheckedAt: sql`now()`,
        healthOkAt: ok ? sql`now()` : sql`${upstreams.healthOkAt}`,
        healthSince: sql`case when ${upstreams.healthStatus} is distinct from ${outcome.status} or ${upstreams.healthSince} is null then now() else ${upstreams.healthSince} end`,
        healthFailures: ok ? 0 : sql`${upstreams.healthFailures} + 1`,
        // Recovery re-arms alerting for the next failure.
        healthAlertedStatus: ok ? null : sql`${upstreams.healthAlertedStatus}`,
      })
      .where(eq(upstreams.id, upstreamId));
  });
}

/**
 * A call succeeded: the server is reachable and authorized. Heals a recorded
 * failure, but leaves no_operations alone — that comes from the catalog,
 * which a working call says nothing about.
 */
export function noteCallSuccess(upstreamId: string): void {
  if (lastWritten.get(upstreamId)?.status === "no_operations") return;
  noteHealth(upstreamId, { status: "ok", reason: null });
}

/** Fire-and-forget recordHealth for hot paths. */
export function noteHealth(upstreamId: string, outcome: HealthOutcome): void {
  recordHealth(upstreamId, outcome).catch((err: unknown) => {
    console.error(
      `[health] failed to record ${outcome.status} for upstream ${upstreamId}:`,
      describeError(err),
    );
  });
}

/**
 * Forget the last-known health after a configuration change (new URL,
 * credentials, reconnect, agent back online) — it no longer describes the
 * server. The next check records fresh health. Best-effort: never throws, so
 * it can't fail the change that triggered it.
 */
export async function resetHealth(upstreamId: string): Promise<void> {
  lastWritten.delete(upstreamId);
  try {
    await db
      .update(upstreams)
      .set({
        toolHealth: null,
        healthStatus: "unknown",
        healthReason: null,
        healthSince: sql`now()`,
        healthFailures: 0,
        healthAlertedStatus: null,
      })
      .where(eq(upstreams.id, upstreamId));
  } catch (err) {
    console.error(
      `[health] failed to reset upstream ${upstreamId}:`,
      describeError(err),
    );
  }
}

/**
 * Persist separately from connectivity, serializing concurrent results with a
 * row lock. `authReason` marks a credential rejection (sticky needs_auth, see
 * ToolHealth.authFailure). Never rejects; resolves once written, so callers can
 * sequence a connectivity write after it.
 */
export function noteToolResult(
  upstreamId: string,
  operation: string,
  isError: boolean,
  authReason?: string,
): Promise<void> {
  return recordToolResult(upstreamId, operation, isError, authReason).catch(
    (err: unknown) => {
      console.error(
        `[health] failed to record tool result for ${upstreamId}:`,
        describeError(err),
      );
    },
  );
}

async function recordToolResult(
  upstreamId: string,
  operation: string,
  isError: boolean,
  authReason?: string,
): Promise<void> {
  await db.transaction(async (tx) => {
    const [row] = await tx
      .select({ toolHealth: upstreams.toolHealth })
      .from(upstreams)
      .where(eq(upstreams.id, upstreamId))
      .for("update");
    if (!row) return;
    await tx
      .update(upstreams)
      .set({
        toolHealth: nextToolHealth(
          row.toolHealth,
          operation,
          isError,
          authReason,
        ),
      })
      .where(eq(upstreams.id, upstreamId));
  });
}
