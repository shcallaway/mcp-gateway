import { randomBytes } from "node:crypto";
/**
 * Auto-approve windows (PRDs/Approvals app, "Auto-approve"): a revocable
 * grant that lets gated calls on chosen servers run without a hold. The rule lives here, in the gateway, where calls are held;
 * the approvals app is only the switch (create with a passkey step-up,
 * one-tap revoke), so a frontend can never approve on its own.
 *
 * Deliberately NOT reachable from MCP: no gateway:* operation, token or
 * credential can create, extend, list or revoke a window. Only the Frontend
 * API v1 (a dashboard session or the approvals bearer) calls createWindow and
 * friends; scripts/check-auto-approve-guard.ts fails the build if anything
 * under src/mcp touches this module.
 *
 * Floor no window lifts: strong requests, pinned tools, new-recipient and
 * outside-owner rules, forced holds (approval-gated management) and gateway:*
 * operations always ask. A batch runs only when every gated item is covered.
 * Any failure reading the table leaves the call held (fail closed).
 *
 * Every call a window waves through is a done approval_requests row with
 * decision_via `auto:<windowId>` plus an audit event, and sends no push.
 * One push goes out only when a timed window expires.
 *
 * Two kinds. `all` runs every covered call. `ai` sends each
 * covered call to the judge (auto.ts, the same engine as auto approval mode):
 * a clean low-risk approve runs it (decision_via is still `auto:<windowId>`,
 * with the judge's reason and model on the row), anything else is held as a
 * normal pending approval carrying the judge's note. The judge's breakers end
 * the window. Everything above (the floor, fail-closed, not on MCP) holds for
 * both kinds; batches are only ever waved through by `all` windows.
 */

import {
  and,
  desc,
  eq,
  gt,
  gte,
  isNull,
  like,
  lt,
  notLike,
  or,
  sql,
} from "drizzle-orm";
import {
  AUTO_APPROVE_MAX_SECONDS,
  AUTO_APPROVE_MIN_SECONDS,
  type AutoApproveKind,
  type AutoApproveScopeEntry,
  type AutoApproveStateV1,
  type AutoApproveWindowV1,
} from "shared";

import { ignoreError } from "../async-utils.js";
import { config } from "../config.js";
import { db } from "../db/client.js";
import {
  approvalBatches,
  approvalRequests,
  autoApproveWindows,
  upstreams,
  user,
} from "../db/schema.js";
import { describeError } from "../log.js";
import { recordAudit } from "../security.js";
import { isNonEmpty } from "../strings.js";
import { nonEmpty } from "../text.js";
import type { ItemPreview } from "./batch-core.js";
import { type GateInput, loadPolicies, requestValues } from "./policy-store.js";
import type { GateDecision } from "./policy.js";

export type WindowRow = typeof autoApproveWindows.$inferSelect;

export class WindowError extends Error {
  constructor(
    readonly status: 400 | 403 | 404,
    message: string,
  ) {
    super(message);
  }
}

/** decision_via of every call window `id` waved through. */
export const windowVia = (id: string) => `auto:${id}`;
/** Matches the decision_via of any window (not the judge's `auto:model`). */
const WINDOW_VIA_PREFIX = "auto:apw_";

const notExpired = (now: Date) =>
  or(
    isNull(autoApproveWindows.expiresAt),
    gt(autoApproveWindows.expiresAt, now),
  );

// ---- resolution -----------------------------------------------------------------

/**
 * The user's window in force right now (not revoked, not expired), newest
 * first. Throws when the table can't be read: callers hold the call.
 */
async function activeWindow(
  userId: string,
  now = new Date(),
): Promise<WindowRow | null> {
  const [row] = await db
    .select()
    .from(autoApproveWindows)
    .where(
      and(
        eq(autoApproveWindows.userId, userId),
        isNull(autoApproveWindows.revokedAt),
        notExpired(now),
      ),
    )
    .orderBy(desc(autoApproveWindows.createdAt))
    .limit(1);
  return row ?? null;
}

/** Whether a window's scope names this operation (empty scope = every server). */
function windowCovers(
  scope: readonly AutoApproveScopeEntry[],
  slug: string,
  operationId: string,
): boolean {
  if (scope.length === 0) return true;
  const entry = scope.find((e) => e.slug === slug);
  if (!entry) return false;
  return !entry.tools || entry.tools.length === 0
    ? true
    : entry.tools.includes(operationId);
}

/**
 * The floor: whether a window may ever wave this call through, whatever its
 * scope. Mirrors the approval modes' floor (modes.ts) plus a refusal of
 * anything strong.
 */
export function windowEligible(
  call: { slug: string; forced?: object },
  decision: GateDecision,
): boolean {
  return (
    decision.gated &&
    call.slug !== "gateway" &&
    call.forced === undefined &&
    decision.strength !== "strong" &&
    decision.pinned !== true &&
    decision.recipient === undefined &&
    decision.outsideOwner !== true
  );
}

/**
 * The window that covers one gated call, or null (hold it). Fails closed: a
 * table that can't be read is logged and the call is held, never run.
 */
export async function coveringWindow(
  userId: string,
  call: { slug: string; operationId: string; forced?: object },
  decision: GateDecision,
  /** Kinds that may cover this call (batches accept only `all`). */
  kinds: readonly AutoApproveKind[] = ["all", "ai"],
): Promise<WindowRow | null> {
  if (!windowEligible(call, decision)) return null;
  try {
    const window = await activeWindow(userId);
    return window &&
      kinds.includes(window.kind) &&
      windowCovers(window.scope, call.slug, call.operationId)
      ? window
      : null;
  } catch (err) {
    console.error(
      "[approvals] auto-approve window check failed, holding the call",
      describeError(err),
    );
    return null;
  }
}

// ---- audit ------------------------------------------------------------------------

/**
 * Record one call a window waved through: an approval_requests row that is
 * already done (no args kept beyond the redacted preview), named by
 * decision_via `auto:<windowId>`, plus an audit event. The call then runs on
 * the normal ungated path. Throws on failure so the caller holds the call.
 */
export async function recordWindowPass(
  call: GateInput,
  decision: GateDecision,
  windowId: string,
  note?: string,
  judge?: { model: string; reason: string },
  /** The batch this call was an item of, when it was. */
  autoBatchId?: string,
): Promise<void> {
  const id = `apr_${randomBytes(12).toString("base64url")}`;
  const now = new Date();
  const via = windowVia(windowId);
  const values = requestValues(call, decision, true, id, now);
  await db.insert(approvalRequests).values({
    ...values,
    status: "done",
    argsCiphertext: null,
    recipientKeys: null,
    decidedAt: now,
    decidedBy: null,
    decisionMethod: via,
    decisionVia: via,
    rule: `${values.rule} (auto-approve window${isNonEmpty(note) ? `; ${note}` : ""})`.slice(
      0,
      500,
    ),
    judgeReason: judge?.reason.slice(0, 500) ?? null,
    judgeModel: judge?.model ?? null,
    autoBatchId: autoBatchId ?? null,
  });
  void recordAudit(
    {
      userId: call.userId,
      credential: call.credential,
      event: "approval_window_pass",
      operation: `${call.slug}:${call.operationId}`,
      approvalRequestId: id,
      via,
    },
    null,
  ).catch((err: unknown) => {
    console.error("[approvals] window audit failed", describeError(err));
  });
}

// ---- views ------------------------------------------------------------------------

async function callCount(windowId: string): Promise<number> {
  const [row] = await db
    .select({ n: sql<number>`count(*)::int` })
    .from(approvalRequests)
    .where(eq(approvalRequests.decisionVia, windowVia(windowId)));
  return row?.n ?? 0;
}

/** Calls the judge held for a normal approval while this window ran. */
async function heldCount(row: WindowRow): Promise<number> {
  if (row.kind !== "ai") return 0;
  const until = row.revokedAt ?? row.expiresAt ?? new Date();
  const [r] = await db
    .select({ n: sql<number>`count(*)::int` })
    .from(approvalRequests)
    .where(
      and(
        eq(approvalRequests.userId, row.userId),
        sql`${approvalRequests.judgeModel} is not null`,
        or(
          sql`${approvalRequests.decisionVia} is null`,
          notLike(approvalRequests.decisionVia, "auto:%"),
        ),
        gte(approvalRequests.createdAt, row.createdAt),
        sql`${approvalRequests.createdAt} <= ${until}`,
      ),
    );
  return r?.n ?? 0;
}

async function windowView(row: WindowRow): Promise<AutoApproveWindowV1> {
  return {
    id: row.id,
    kind: row.kind,
    servers: row.scope,
    created_at: row.createdAt.toISOString(),
    expires_at: row.expiresAt?.toISOString() ?? null,
    seconds_left: row.expiresAt
      ? Math.max(0, Math.round((row.expiresAt.getTime() - Date.now()) / 1000))
      : null,
    created_via: row.createdVia,
    reason: row.reason,
    calls: await callCount(row.id),
    held: await heldCount(row),
  };
}

/** Server slugs whose policy can hold a call: what a window can usefully cover. */
async function gatedServers(userId: string): Promise<string[]> {
  const [registered, policies] = await Promise.all([
    db
      .select({ slug: upstreams.slug })
      .from(upstreams)
      .where(eq(upstreams.userId, userId)),
    loadPolicies(userId),
  ]);
  const gated = new Set<string>();
  for (const [slug, policy] of policies)
    if (
      policy.default !== "none" ||
      Object.values(policy.tools).some((rule) => rule !== "never")
    )
      gated.add(slug);
  return registered
    .map((r) => r.slug)
    .filter((slug) => slug !== "gateway" && gated.has(slug))
    .toSorted();
}

const RECENT_LIMIT = 50;
const RECENT_BATCH_LIMIT = 20;

/** What the app shows: the window in force, the calls windows ran, and what can be covered. */
function lastDurationSeconds(
  createdAt: Date,
  expiresAt: Date | null,
): number | null {
  if (!expiresAt) return null;
  return Math.round((expiresAt.getTime() - createdAt.getTime()) / 1000);
}

export async function autoApproveState(
  userId: string,
): Promise<AutoApproveStateV1> {
  const [window, recent, servers, batches, [last]] = await Promise.all([
    activeWindow(userId),
    db
      .select({
        id: approvalRequests.id,
        via: approvalRequests.decisionVia,
        operationId: approvalRequests.operationId,
        slug: approvalRequests.upstreamSlug,
        requestedBy: approvalRequests.credentialLabel,
        judgeReason: approvalRequests.judgeReason,
        createdAt: approvalRequests.createdAt,
      })
      .from(approvalRequests)
      .where(
        and(
          eq(approvalRequests.userId, userId),
          like(approvalRequests.decisionVia, `${WINDOW_VIA_PREFIX}%`),
          // Items of a batch are listed under their batch.
          isNull(approvalRequests.autoBatchId),
        ),
      )
      .orderBy(desc(approvalRequests.createdAt))
      .limit(RECENT_LIMIT),
    gatedServers(userId),
    db
      .select()
      .from(approvalBatches)
      .where(
        and(
          eq(approvalBatches.userId, userId),
          like(approvalBatches.decisionVia, "auto:%"),
        ),
      )
      .orderBy(desc(approvalBatches.createdAt))
      .limit(RECENT_BATCH_LIMIT),
    db
      .select({
        createdAt: autoApproveWindows.createdAt,
        expiresAt: autoApproveWindows.expiresAt,
      })
      .from(autoApproveWindows)
      .where(eq(autoApproveWindows.userId, userId))
      .orderBy(desc(autoApproveWindows.createdAt))
      .limit(1),
  ]);
  return {
    window: window ? await windowView(window) : null,
    recent: recent.map((r) => ({
      id: r.id,
      window_id: (r.via ?? "").slice("auto:".length),
      // The column already holds the namespaced "<slug>:<operation>".
      operation: r.operationId,
      slug: r.slug,
      requested_by: r.requestedBy,
      created_at: r.createdAt.toISOString(),
      judge_reason: r.judgeReason,
    })),
    recent_batches: batches.map((b) => ({
      id: b.id,
      title: b.title,
      window_id:
        b.decisionVia?.startsWith(WINDOW_VIA_PREFIX) === true
          ? b.decisionVia.slice("auto:".length)
          : null,
      requested_by: b.credentialLabel,
      created_at: b.createdAt.toISOString(),
      status:
        b.status as AutoApproveStateV1["recent_batches"][number]["status"],
      items: (b.itemsPreview as ItemPreview[]).map((p) => ({
        index: p.index,
        operation: p.operation_id,
        note: p.note,
        reason: p.judge?.reason ?? null,
      })),
    })),
    servers,
    max_seconds: AUTO_APPROVE_MAX_SECONDS,
    ai_max_seconds: AUTO_APPROVE_MAX_SECONDS,
    last_duration_seconds: last
      ? lastDurationSeconds(last.createdAt, last.expiresAt)
      : undefined,
    ai_live:
      Boolean(config.APPROVAL_JUDGE_API_KEY) &&
      config.APPROVAL_JUDGE_ACTION === "live",
  };
}

// ---- create / revoke ----------------------------------------------------------------

/**
 * Turn a window on. The caller has already verified the passkey step-up. The
 * lifetime is validated here too (the DB check is the last line), and a new
 * window replaces any one still running, silently.
 */
export async function createWindow(p: {
  userId: string;
  kind: AutoApproveKind;
  servers: AutoApproveScopeEntry[];
  durationSeconds: number | null;
  reason?: string | undefined;
  via: string;
  actor: { id: string; label: string };
}): Promise<AutoApproveWindowV1> {
  if (
    p.durationSeconds !== null &&
    (!Number.isInteger(p.durationSeconds) ||
      p.durationSeconds < AUTO_APPROVE_MIN_SECONDS)
  )
    throw new WindowError(
      400,
      `a window lasts at least ${AUTO_APPROVE_MIN_SECONDS / 60} minute`,
    );
  if (
    p.durationSeconds !== null &&
    p.durationSeconds > AUTO_APPROVE_MAX_SECONDS
  )
    throw new WindowError(
      400,
      `a timed window lasts at most ${AUTO_APPROVE_MAX_SECONDS / 3600} hours`,
    );
  if (new Set(p.servers.map((s) => s.slug)).size !== p.servers.length)
    throw new WindowError(400, "each server can be listed once");
  const known = new Set(
    (
      await db
        .select({ slug: upstreams.slug })
        .from(upstreams)
        .where(eq(upstreams.userId, p.userId))
    ).map((r) => r.slug),
  );
  for (const entry of p.servers)
    if (!known.has(entry.slug))
      throw new WindowError(400, `unknown server "${entry.slug}"`);

  const row = await db.transaction(async (tx) => {
    // Serialize replacements so an older window cannot resurface after revoking a newer one.
    await tx
      .select({ id: user.id })
      .from(user)
      .where(eq(user.id, p.userId))
      .for("no key update");
    const now = new Date();
    await tx
      .update(autoApproveWindows)
      .set({ revokedAt: now })
      .where(
        and(
          eq(autoApproveWindows.userId, p.userId),
          isNull(autoApproveWindows.revokedAt),
          notExpired(now),
        ),
      );
    const [inserted] = await tx
      .insert(autoApproveWindows)
      .values({
        id: `apw_${randomBytes(12).toString("base64url")}`,
        userId: p.userId,
        scope: p.servers,
        kind: p.kind,
        createdAt: now,
        expiresAt:
          p.durationSeconds === null
            ? null
            : new Date(now.getTime() + p.durationSeconds * 1000),
        createdVia: p.via,
        reason: nonEmpty(p.reason?.trim()) ?? null,
      })
      .returning();
    if (!inserted) throw new Error("window insert returned nothing");
    return inserted;
  });
  const scope =
    row.scope.length === 0
      ? "every server"
      : row.scope.map((s) => s.slug).join(",");
  const duration =
    p.durationSeconds === null
      ? "until turned off"
      : `for ${Math.round(p.durationSeconds / 60)}m`;
  void recordAudit(
    {
      userId: p.userId,
      credential: { kind: "session", id: p.actor.id, label: p.actor.label },
      event: "approval_window_set",
      operation:
        `auto-approve ${row.kind} ${row.id} on ${scope} ${duration}`.slice(
          0,
          500,
        ),
      via: p.via,
    },
    null,
  ).catch((err: unknown) => {
    console.error("[approvals] window audit failed", describeError(err));
  });
  return windowView(row);
}

/** Audit the end of a window; only a scheduled expiry sends a push. */
async function announceEnd(
  row: WindowRow,
  reason: "revoked" | "expired",
): Promise<number> {
  const calls = await callCount(row.id);
  void recordAudit(
    {
      userId: row.userId,
      credential: { kind: "session", id: row.userId, label: "gateway" },
      event: "approval_window_ended",
      operation: `auto-approve ${row.id} ${reason}, ${calls} calls ran`,
      via: "gateway",
    },
    null,
  ).catch(ignoreError);
  // Lazy: notifier.ts imports store.ts, which imports this module.
  if (reason === "expired") {
    const { notifyWindowEnded } = await import("./notifier.js");
    notifyWindowEnded({ userId: row.userId, windowId: row.id, calls, reason });
  }
  return calls;
}

/**
 * One-tap turn-off. Returns how many calls the window ran, or null when it
 * isn't running (unknown id, already revoked or expired).
 */
export async function revokeWindow(
  userId: string,
  id: string,
): Promise<number | null> {
  const now = new Date();
  const [row] = await db
    .update(autoApproveWindows)
    .set({ revokedAt: now })
    .where(
      and(
        eq(autoApproveWindows.id, id),
        eq(autoApproveWindows.userId, userId),
        isNull(autoApproveWindows.revokedAt),
        isNull(autoApproveWindows.endNotifiedAt),
        notExpired(now),
      ),
    )
    .returning();
  if (!row) return null;
  return announceEnd(row, "revoked").catch((err: unknown) => {
    console.error("[approvals] window end audit failed", describeError(err));
    return 0;
  });
}

/** Announce windows that ran out. The update is the claim, so each ends once. */
async function sweepExpiredWindows(): Promise<void> {
  const rows = await db
    .update(autoApproveWindows)
    .set({ endNotifiedAt: new Date() })
    .where(
      and(
        isNull(autoApproveWindows.endNotifiedAt),
        isNull(autoApproveWindows.revokedAt),
        lt(autoApproveWindows.expiresAt, new Date()),
      ),
    )
    .returning();
  for (const row of rows)
    void announceEnd(row, "expired").catch((err: unknown) => {
      console.error(
        "[approvals] window expiry alert failed",
        describeError(err),
      );
    });
}

const sweepWindowsTick = (): void => {
  sweepExpiredWindows().catch((err: unknown) => {
    console.error("[approvals] window sweep failed", describeError(err));
  });
};

export function startAutoApproveSweeper(): void {
  setTimeout(sweepWindowsTick, 10_000);
  setInterval(sweepWindowsTick, 30_000).unref();
}
