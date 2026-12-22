import { randomBytes } from "node:crypto";
/**
 * Approval modes (PRDs/MCP gateway approval modes): a per-token dial for how
 * gated calls are handled right now. `policy` (no active row) is the normal
 * behaviour; `read-only`, `auto` and `yolo` loosen it for a limited time.
 *
 * Modes are a transform on the policy matcher's result (applyMode), never a
 * second engine. The deterministic floor no mode lifts: gateway:* ops, calls
 * forced into a hold (approval-gated management), and the requirement that
 * every loosening is approved with a passkey and expires on its own.
 * Every call a mode waves through is a row in approval_requests (decision_via
 * `mode:<name>` / `auto:model`) plus an audit event.
 */

import { and, count, desc, eq, gte, isNull, lt, sql } from "drizzle-orm";
import {
  APPROVAL_MODE_TTL_SECONDS,
  type ApprovalModeName,
  type LooseApprovalMode,
  parseModeTtl,
} from "shared";

import { ignoreError } from "../async-utils.js";
import { db } from "../db/client.js";
import { approvalModes, approvalRequests } from "../db/schema.js";
import { describeError } from "../log.js";
import { recordAudit, sendSecurityAlert } from "../security.js";
import { isNonEmpty } from "../strings.js";
import { type GateInput, requestValues } from "./policy-store.js";
import type { GateDecision } from "./policy.js";

/** Modes this gateway build lets a token enter. */
export const ENABLED_MODES: readonly LooseApprovalMode[] = [
  "read-only",
  "auto",
  "yolo",
];

/** Rank used to tell tightening from loosening: higher = fewer human checks. */
const RANK: Record<ApprovalModeName, number> = {
  policy: 0,
  "read-only": 1,
  auto: 2,
  yolo: 3,
};

/** Whether moving to `to` needs a passkey approval (anything but back to policy). */
export function isLoosening(to: ApprovalModeName): to is LooseApprovalMode {
  return RANK[to] > RANK.policy;
}

export type ModeVerdict =
  | { action: "hold" }
  | { action: "pass"; via: string; reason: string }
  | { action: "judge" };

/**
 * What a mode does to one gated call. Pure: `decision` is the policy result
 * (already past the recipient check). Never called for gateway:* operations
 * or forced holds; applyModeToCall enforces that.
 */
export function applyMode(
  mode: LooseApprovalMode,
  call: { readOnly: boolean | undefined },
  decision: GateDecision,
): ModeVerdict {
  if (!decision.gated) return { action: "hold" };
  if (mode === "yolo")
    return {
      action: "pass",
      via: "mode:yolo",
      reason: "yolo: every gated call runs",
    };
  const pinned =
    decision.strength === "strong" ||
    decision.pinned === true ||
    decision.recipient !== undefined ||
    decision.outsideOwner === true;
  if (mode === "read-only") {
    // The hint is the upstream's own claim; only an explicit `true` counts
    // (unclassified tools stay on the policy), and a read under a strong or
    // pinned rule stays gated (reading is the harm: secrets, bank data).
    if (call.readOnly === true && !pinned)
      return {
        action: "pass",
        via: "mode:read-only",
        reason: "read-only: upstream-marked read",
      };
    return { action: "hold" };
  }
  // auto: strong, pinned, new-recipient and outside-owner calls are never judged.
  return pinned ? { action: "hold" } : { action: "judge" };
}

// ---- resolution ---------------------------------------------------------------------

export interface ActiveMode {
  id: string;
  mode: LooseApprovalMode;
  /** "" = every server. */
  serverSlug: string;
  expiresAt: Date;
}

const RESOLVE_CACHE_MS = 5_000;
const resolveCache = new Map<string, { at: number; rows: ActiveMode[] }>();

/** Drop cached resolutions so a set/revert applies to the next call. */
function forgetModes(userId: string, credentialId?: string): void {
  if (isNonEmpty(credentialId))
    resolveCache.delete(`${userId}:${credentialId}`);
  else
    for (const key of Array.from(resolveCache.keys()))
      if (key.startsWith(`${userId}:`)) resolveCache.delete(key);
}

async function activeRows(
  userId: string,
  credentialId: string,
): Promise<ActiveMode[]> {
  const key = `${userId}:${credentialId}`;
  const cached = resolveCache.get(key);
  if (cached && Date.now() - cached.at < RESOLVE_CACHE_MS) return cached.rows;
  const rows = await db
    .select({
      id: approvalModes.id,
      mode: approvalModes.mode,
      serverSlug: approvalModes.serverSlug,
      expiresAt: approvalModes.expiresAt,
    })
    .from(approvalModes)
    .where(
      and(
        eq(approvalModes.userId, userId),
        eq(approvalModes.credentialId, credentialId),
        isNull(approvalModes.endedAt),
      ),
    );
  const out = rows as ActiveMode[];
  resolveCache.set(key, { at: Date.now(), rows: out });
  return out;
}

/**
 * The mode in force for one token and server: the most specific row wins
 * (token+server over token), and an expired row counts as none, so expiry
 * never waits for the sweeper.
 */
export async function activeMode(
  userId: string,
  credentialId: string,
  slug: string,
  now = Date.now(),
): Promise<ActiveMode | null> {
  const live = (await activeRows(userId, credentialId)).filter(
    (r) => r.expiresAt.getTime() > now,
  );
  return (
    live.find((r) => r.serverSlug === slug) ??
    live.find((r) => r.serverSlug === "") ??
    null
  );
}

// ---- audit ----------------------------------------------------------------------------

/**
 * Record one call a mode waved through: an approval_requests row (already
 * done, no args kept beyond the redacted preview) naming the mode and why,
 * and an audit event. The call then runs on the normal ungated path.
 */
export async function recordModePass(
  call: GateInput,
  decision: GateDecision,
  via: string,
  reason: string,
  judge?: { model: string; reason: string },
  /** The batch this call was an item of, when it was. */
  autoBatchId?: string,
): Promise<void> {
  const id = `apr_${randomBytes(12).toString("base64url")}`;
  const now = new Date();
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
    rule: `${values.rule} (${reason})`.slice(0, 500),
    judgeReason: judge?.reason ?? null,
    judgeModel: judge?.model ?? null,
    autoBatchId: autoBatchId ?? null,
  });
  void recordAudit(
    {
      userId: call.userId,
      credential: call.credential,
      event: via.startsWith("auto:") ? "approval_auto" : "approval_mode_pass",
      operation: `${call.slug}:${call.operationId}`,
      approvalRequestId: id,
      via,
    },
    null,
  ).catch((err: unknown) => {
    console.error("[approvals] mode audit failed", describeError(err));
  });
}

// ---- set / end --------------------------------------------------------------------------

export interface ModeView {
  id: string;
  token: string;
  token_id: string;
  server: string | null;
  mode: LooseApprovalMode;
  created_at: string;
  expires_at: string;
  seconds_left: number;
  set_by: string;
  via: string;
}

const view = (row: typeof approvalModes.$inferSelect): ModeView => ({
  id: row.id,
  token: row.credentialLabel,
  token_id: row.credentialId,
  server: row.serverSlug || null,
  mode: row.mode as LooseApprovalMode,
  created_at: row.createdAt.toISOString(),
  expires_at: row.expiresAt.toISOString(),
  seconds_left: Math.max(
    0,
    Math.round((row.expiresAt.getTime() - Date.now()) / 1000),
  ),
  set_by: row.setBy,
  via: row.via,
});

/** TTL in seconds for a mode: the default, or the parsed value within the cap. */
export function resolveTtl(
  mode: LooseApprovalMode,
  ttl: string | undefined,
): number {
  const limits = APPROVAL_MODE_TTL_SECONDS[mode];
  if (ttl === undefined) return limits.default;
  const seconds = parseModeTtl(ttl);
  if (seconds === null || seconds < 60)
    throw new ModeError('ttl must look like "30m", "1h" or "7d" (at least 1m)');
  if (seconds > limits.max)
    throw new ModeError(
      `${mode} can last at most ${Math.round(limits.max / 3600)}h`,
    );
  return seconds;
}

export class ModeError extends Error {}

/** Turn a loosened mode on for a token (the caller has the passkey approval). */
export async function enableMode(p: {
  userId: string;
  credential: { id: string; label: string };
  mode: LooseApprovalMode;
  serverSlug: string;
  ttlSeconds: number;
  setBy: string;
  via: string;
  approvalRequestId: string | null;
}): Promise<ModeView> {
  const now = new Date();
  const row = await db.transaction(async (tx) => {
    await tx
      .update(approvalModes)
      .set({ endedAt: now, endedReason: "replaced" })
      .where(
        and(
          eq(approvalModes.userId, p.userId),
          eq(approvalModes.credentialId, p.credential.id),
          eq(approvalModes.serverSlug, p.serverSlug),
          isNull(approvalModes.endedAt),
        ),
      );
    const [inserted] = await tx
      .insert(approvalModes)
      .values({
        id: `apm_${randomBytes(12).toString("base64url")}`,
        userId: p.userId,
        credentialId: p.credential.id,
        credentialLabel: p.credential.label,
        serverSlug: p.serverSlug,
        mode: p.mode,
        createdAt: now,
        expiresAt: new Date(now.getTime() + p.ttlSeconds * 1000),
        setBy: p.setBy,
        via: p.via,
        approvalRequestId: p.approvalRequestId,
      })
      .returning();
    if (!inserted) throw new Error("mode insert returned nothing");
    return inserted;
  });
  forgetModes(p.userId, p.credential.id);
  void recordAudit(
    {
      userId: p.userId,
      credential: {
        kind: "pat",
        id: p.credential.id,
        label: p.credential.label,
      },
      event: "approval_mode_set",
      operation: `mode ${p.mode}${p.serverSlug ? ` on ${p.serverSlug}` : ""} for ${Math.round(p.ttlSeconds / 60)}m`,
      approvalRequestId: p.approvalRequestId,
      via: p.via,
    },
    null,
  ).catch((err: unknown) => {
    console.error("[approvals] mode audit failed", describeError(err));
  });
  void sendSecurityAlert(
    `🔓 **mcp-gateway mode on**: \`${row.mode}\` for ${clean(row.credentialLabel)}${
      row.serverSlug ? ` (server ${row.serverSlug})` : ""
    } until <t:${Math.floor(row.expiresAt.getTime() / 1000)}:t> (<t:${Math.floor(
      row.expiresAt.getTime() / 1000,
    )}:R>). Approved with a passkey; revert any time in the approvals app.`,
  );
  return view(row);
}

const clean = (value: string) => value.replace(/[`*_~|<>@\r\n]/g, " ");

/** Calls a mode waved through, by operation, while it was on. */
async function passedCalls(row: typeof approvalModes.$inferSelect) {
  const until = row.endedAt ?? new Date();
  const rows = await db
    .select({
      operationId: approvalRequests.operationId,
      n: count(),
    })
    .from(approvalRequests)
    .where(
      and(
        eq(approvalRequests.userId, row.userId),
        eq(approvalRequests.credentialId, row.credentialId),
        sql`(${approvalRequests.decisionVia} like 'mode:%' or ${approvalRequests.decisionVia} = 'auto:model')`,
        gte(approvalRequests.createdAt, row.createdAt),
        sql`${approvalRequests.createdAt} <= ${until}`,
      ),
    )
    .groupBy(approvalRequests.operationId)
    .orderBy(desc(count()));
  return rows;
}

async function announceEnd(
  row: typeof approvalModes.$inferSelect,
  reason: string,
): Promise<void> {
  const calls = await passedCalls(row);
  const total = calls.reduce((n, c) => n + c.n, 0);
  const top = calls
    .slice(0, 6)
    .map((c) => `${c.operationId} ×${c.n}`)
    .join(", ");
  await sendSecurityAlert(
    `🔒 **mcp-gateway mode off** (${reason}): \`${row.mode}\` for ${clean(row.credentialLabel)}. ` +
      `${total} call${total === 1 ? "" : "s"} waved through${top ? `: ${top}` : ""}.`,
  );
}

/** End active modes for a token (optionally one server). Returns how many ended. */
export async function endModes(p: {
  userId: string;
  credentialId: string;
  serverSlug?: string;
  reason: "reverted" | "circuit_breaker";
}): Promise<number> {
  const rows = await db
    .update(approvalModes)
    .set({ endedAt: new Date(), endedReason: p.reason })
    .where(
      and(
        eq(approvalModes.userId, p.userId),
        eq(approvalModes.credentialId, p.credentialId),
        ...(p.serverSlug !== undefined
          ? [eq(approvalModes.serverSlug, p.serverSlug)]
          : []),
        isNull(approvalModes.endedAt),
      ),
    )
    .returning();
  forgetModes(p.userId, p.credentialId);
  for (const row of rows) {
    void recordAudit(
      {
        userId: p.userId,
        credential: {
          kind: "pat",
          id: row.credentialId,
          label: row.credentialLabel,
        },
        event: "approval_mode_ended",
        operation: `mode ${row.mode} ${p.reason}`,
        via: "gateway",
      },
      null,
    ).catch(ignoreError);
    void announceEnd(row, p.reason).catch((err: unknown) => {
      console.error("[approvals] mode end alert failed", describeError(err));
    });
  }
  return rows.length;
}

/** End one mode row by id (the approvals app's revert button). */
export async function revertModeById(
  userId: string,
  id: string,
): Promise<boolean> {
  const [row] = await db
    .select()
    .from(approvalModes)
    .where(
      and(
        eq(approvalModes.id, id),
        eq(approvalModes.userId, userId),
        isNull(approvalModes.endedAt),
      ),
    )
    .limit(1);
  if (!row) return false;
  return (
    (await endModes({
      userId,
      credentialId: row.credentialId,
      serverSlug: row.serverSlug,
      reason: "reverted",
    })) > 0
  );
}

/** Modes currently on (not ended, not past expiry), newest first. */
export async function listActiveModes(userId: string): Promise<ModeView[]> {
  const rows = await db
    .select()
    .from(approvalModes)
    .where(
      and(
        eq(approvalModes.userId, userId),
        isNull(approvalModes.endedAt),
        sql`${approvalModes.expiresAt} > now()`,
      ),
    )
    .orderBy(desc(approvalModes.createdAt));
  return rows.map(view);
}

/** Mark expired modes ended and post how many calls each waved through. */
async function sweepExpiredModes(): Promise<void> {
  const rows = await db
    .update(approvalModes)
    .set({ endedAt: sql`${approvalModes.expiresAt}`, endedReason: "expired" })
    .where(
      and(
        isNull(approvalModes.endedAt),
        lt(approvalModes.expiresAt, new Date()),
      ),
    )
    .returning();
  for (const row of rows) {
    forgetModes(row.userId, row.credentialId);
    void announceEnd(row, "expired").catch((err: unknown) => {
      console.error("[approvals] mode expiry alert failed", describeError(err));
    });
  }
}

const sweepModesTick = (): void => {
  sweepExpiredModes().catch((err: unknown) => {
    console.error("[approvals] mode sweep failed", describeError(err));
  });
};

export function startModeSweeper(): void {
  setTimeout(sweepModesTick, 10_000);
  setInterval(sweepModesTick, 30_000).unref();
}
