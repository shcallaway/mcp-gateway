/**
 * Bulk approvals (PRDs/MCP gateway bulk approvals): an ordered set of calls
 * submitted together as one batch, approved (or partly approved) with one
 * passkey assertion bound to the exact selected items, then run in order
 * with stop-on-error.
 *
 * Storage: gated items in an enforced batch are ordinary approval_requests
 * rows (batch_id + 1-based batch_index), so the per-call audit trail, sealed
 * args and args-hash pinning are unchanged. Every other item (ungated items,
 * or all items in shadow/off mode) keeps its sealed args on the batch row
 * (items_ciphertext) and its run state in item_state.
 *
 * Untick semantics (v1, deliberately blunt): unticking a gated item skips it
 * and every later item, so the approved prefix always runs in order.
 */

import { createHash, randomBytes } from "node:crypto";

import { and, asc, eq, gt, inArray, isNull, sql } from "drizzle-orm";
import { MAX_BATCH_ITEMS } from "shared";

import { sleep } from "../async-utils.js";
import { config } from "../config.js";
import { open, seal } from "../crypto.js";
import { db } from "../db/client.js";
import { approvalBatches, approvalRequests } from "../db/schema.js";
import { safeJsonStringify, truncate } from "../json-safe.js";
import { describeError } from "../log.js";
import { type Credential, recordAudit } from "../security.js";
import {
  coveringWindow,
  recordWindowPass,
  windowEligible,
  windowVia,
} from "./auto-approve.js";
import {
  type BatchJudgeItem,
  autoJudgeBatch,
  credentialScope,
  type JudgeScope,
} from "./auto.js";
import { type CallResult, runApproved, runCall } from "./execute.js";
import { activeMode, applyMode, recordModePass } from "./modes.js";
import {
  type ApprovalMode,
  type GateInput,
  decideCall,
  loadPolicies,
  newRequestId,
  requestValues,
} from "./policy-store.js";
import type { GateDecision } from "./policy.js";
import { type RecipientLookup, recordRecipients } from "./recipients.js";
import { argsHash, canonicalJson, redactArgs } from "./redact.js";
import {
  expireStale,
  REQUEST_TTL_MS,
  type RequestRow,
  readResult,
  type StoredResult,
  viaOf,
  windowScope,
} from "./store.js";

// The cap lives in shared so the frontend contract's selection schemas use
// the same number: a batch the gateway accepts can always be approved.
export { MAX_BATCH_ITEMS };

export type BatchRow = typeof approvalBatches.$inferSelect;

/** Batch statuses that never change again. */
export const FINAL_BATCH = new Set([
  "done",
  "partial",
  "failed",
  "denied",
  "expired",
]);

/** One item as submitted, already validated against its schema. */
export interface BatchItemInput {
  slug: string;
  /** Operation id without the slug. */
  operationId: string;
  readOnly: boolean | undefined;
  input: unknown;
  context: unknown;
  note?: string;
  /** Built-in hold bypassing policy (approval-gated management); enforce mode only. */
  forced?: GateDecision;
  /** Secret-free approval-card preview replacing the generic redacted args. */
  preview?: unknown;
  /** Read-only lookup on this item's server (new_recipient rules with `lookup`). */
  lookup?: RecipientLookup;
}

/** Redacted, immutable per-item record stored on the batch (items_preview). */
export interface ItemPreview {
  /** 1-based run position. */
  index: number;
  /** Namespaced "<slug>:<operation>". */
  operation_id: string;
  slug: string;
  note: string | null;
  gated: boolean;
  /** approval_requests.id: enforced gated items only. */
  request_id: string | null;
  /** approval_requests.id of the shadow record (shadow mode, gated items). */
  shadow_id: string | null;
  rule: string;
  strength: "any" | "strong";
  read_only: boolean | null;
  args_hash: string;
  args_preview: unknown;
  /** new_recipient keyed hashes, recorded as known when the item succeeds. */
  recipient_keys?: string[];
  /** The AI reviewer's verdict on this item (approvals/auto.ts), when it reviewed the batch. */
  judge?: { verdict: "approve" | "escalate"; reason: string };
}

export type ItemStatus =
  | "pending"
  | "approved"
  | "executing"
  | "done"
  | "failed"
  | "skipped"
  | "denied"
  | "expired";

/** Run state of an item without a request row (item_state[index]). */
interface ItemState {
  status: ItemStatus;
  ranAt?: string;
  /** Sealed CallResult JSON. */
  result?: string;
  reason?: string;
}

interface SealedItem {
  index: number;
  input: unknown;
  context: unknown;
}

export class BatchError extends Error {
  constructor(
    readonly status: 400 | 403 | 404 | 409,
    message: string,
  ) {
    super(message);
  }
}

const sha256 = (value: unknown) =>
  createHash("sha256").update(canonicalJson(value)).digest("hex");

function itemsDigest(batchId: string, previews: ItemPreview[]): string {
  return sha256({
    batch_id: batchId,
    items: previews.map((p) => [p.index, p.operation_id, p.args_hash]),
  });
}

/**
 * What one passkey assertion on the batch page is bound to: the batch and
 * the selected request ids with their stored args hashes, in run order.
 */
export function selectionDigest(
  batchId: string,
  selected: Array<{ id: string; argsHash: string }>,
): string {
  return sha256({
    batch_id: batchId,
    selected: selected.map((r) => [r.id, r.argsHash]),
  });
}

/** Same binding for multi-select on the index page (no batch). */
export function multiDigest(
  selected: Array<{ id: string; argsHash: string }>,
): string {
  return sha256({
    multi: true,
    selected: selected.map((r) => [r.id, r.argsHash]),
  });
}

function audit(
  userId: string,
  credential: Credential & { via?: string },
  event: Parameters<typeof recordAudit>[0]["event"],
  operation: string | null,
  ref: string | null,
): void {
  void recordAudit(
    {
      userId,
      credential,
      event,
      operation,
      approvalRequestId: ref,
      via: credential.via ?? null,
    },
    null,
  ).catch((err) =>
    console.error("[approvals] audit failed", describeError(err)),
  );
}

const approver = (
  userId: string,
  method: string,
): Credential & { via: string } => ({
  kind: "session",
  id: userId,
  label: `approver (${method})`,
  via: viaOf(method),
});

const STRONGER = { any: 0, strong: 1 } as const;

// ---- creation ---------------------------------------------------------------------

export interface CreateBatchInput {
  userId: string;
  credential: Credential;
  clientLabel: string | null;
  title: string;
  items: BatchItemInput[];
  /** Effective approvals mode for this user ("off" = no policy evaluation). */
  mode: ApprovalMode;
}

/**
 * What the automatic paths did to a batch while it was created: the
 * decision_via of the first one that ran an item, and the AI reviewer's
 * verdict on every item it judged (approvals/auto.ts, autoJudgeBatch).
 */
interface AutoRun {
  via: string | null;
  verdicts: Map<
    number,
    { approve: boolean; reason: string; model: string | null }
  >;
}

/**
 * Items a loosened approval mode on the submitting token waves through
 * (modes.ts) become ungated items of this batch; each is audited as a done
 * approval_requests row first, so a failure here creates nothing. Items the
 * mode would send to the judge are not decided here: waveThroughJudge reviews
 * them together, because a batch runs all or nothing.
 */
async function waveThroughModes(
  p: CreateBatchInput,
  decisions: GateDecision[],
  batchId: string,
  run: AutoRun,
): Promise<void> {
  for (const [i, item] of p.items.entries()) {
    const decision = decisions[i] as GateDecision;
    if (!decision.gated || item.forced || item.slug === "gateway") continue;
    const active = await activeMode(p.userId, p.credential.id, item.slug);
    if (!active) continue;
    const verdict = applyMode(active.mode, item, decision);
    if (verdict.action !== "pass") continue;
    await recordModePass(
      {
        userId: p.userId,
        slug: item.slug,
        operationId: item.operationId,
        readOnly: item.readOnly,
        input: item.input,
        context: item.context,
        credential: p.credential,
        clientLabel: p.clientLabel,
      },
      decision,
      verdict.via,
      `${verdict.reason}; batch item ${i + 1}`,
      undefined,
      batchId,
    );
    run.via ??= verdict.via;
    decisions[i] = {
      ...decision,
      gated: false,
      rule: `${decision.rule} (${verdict.reason})`,
    };
  }
}

/**
 * An auto-approve window (auto-approve.ts) waves a batch through only when it
 * covers EVERY item that is still gated: one uncovered or strong item and the
 * whole batch stays held as usual. Covered items become ungated items of the
 * batch, each audited as a done approval_requests row first. Any failure
 * leaves the batch held.
 */
async function waveThroughWindow(
  p: CreateBatchInput,
  decisions: GateDecision[],
  batchId: string,
  run: AutoRun,
): Promise<void> {
  const gated = p.items
    .map((item, i) => ({ item, i, decision: decisions[i] as GateDecision }))
    .filter((x) => x.decision.gated);
  if (gated.length === 0) return;
  const covering = [];
  for (const { item, decision } of gated) {
    // `all` windows wave a batch here; an `ai` window's batches go through
    // the judge (waveThroughJudge).
    const window = await coveringWindow(p.userId, item, decision, ["all"]);
    if (!window) return;
    covering.push(window);
  }
  try {
    for (const [n, { item, i, decision }] of gated.entries())
      await recordWindowPass(
        {
          userId: p.userId,
          slug: item.slug,
          operationId: item.operationId,
          readOnly: item.readOnly,
          input: item.input,
          context: item.context,
          credential: p.credential,
          clientLabel: p.clientLabel,
        },
        decision,
        (covering[n] as { id: string }).id,
        `batch item ${i + 1}`,
        undefined,
        batchId,
      );
  } catch (err) {
    // Rows already written stay as an audit of what the batch would have run;
    // the batch itself is held, so nothing runs.
    console.error(
      "[approvals] auto-approve batch pass failed, holding the batch",
      describeError(err),
    );
    return;
  }
  run.via ??= windowVia((covering[0] as { id: string }).id);
  for (const { i, decision } of gated)
    decisions[i] = {
      ...decision,
      gated: false,
      rule: `${decision.rule} (auto-approve window)`,
    };
}

/**
 * AI review for a whole batch (his order 12/8: about 88% of gated calls
 * arrive as batches, which the judge never saw). Applies when an AI-review
 * window or the token's auto mode covers every still-gated item; then each
 * item goes to the judge with the batch around it, and the batch runs only if
 * every one is a clean approve. Otherwise nothing changes and the whole batch
 * stays held for him, carrying the verdicts so the card shows what was
 * flagged. The floor (strong, pinned, new-recipient, outside-owner, forced,
 * gateway:*) is never sent to the judge: one such item, or one item no
 * window or mode covers, and the batch goes straight to him. Any failure
 * holds the batch.
 */
async function waveThroughJudge(
  p: CreateBatchInput,
  decisions: GateDecision[],
  batchId: string,
  run: AutoRun,
): Promise<void> {
  if (config.APPROVAL_JUDGE_BATCHES !== "on") return;
  const gated = p.items
    .map((item, i) => ({ item, i, decision: decisions[i] as GateDecision }))
    .filter((x) => x.decision.gated);
  if (gated.length === 0) return;
  const judged: Array<BatchJudgeItem & { window?: { id: string } }> = [];
  try {
    for (const { item, i, decision } of gated) {
      const call: GateInput = {
        userId: p.userId,
        slug: item.slug,
        operationId: item.operationId,
        readOnly: item.readOnly,
        input: item.input,
        context: item.context,
        credential: p.credential,
        clientLabel: p.clientLabel,
        ...(item.forced ? { forced: item.forced } : {}),
      };
      const cover = await judgeCover(p, call, decision);
      if (!cover) return;
      judged.push({ index: i + 1, call, decision, ...cover });
    }
  } catch (err) {
    console.error(
      "[approvals] batch AI-review check failed, holding the batch",
      describeError(err),
    );
    return;
  }
  let outcome: Awaited<ReturnType<typeof autoJudgeBatch>>;
  try {
    outcome = await autoJudgeBatch(judged, {
      title: p.title,
      all: p.items.map((item) => ({
        operation: `${item.slug}:${item.operationId}`,
        note: item.note ?? null,
      })),
    });
  } catch (err) {
    console.error(
      "[approvals] batch judge failed, holding the batch",
      describeError(err),
    );
    return;
  }
  for (const v of outcome.verdicts)
    run.verdicts.set(v.index, {
      approve: v.approve,
      reason: v.reason,
      model: v.model,
    });
  if (!outcome.approved) return;
  try {
    for (const j of judged) {
      const v = outcome.verdicts.find((x) => x.index === j.index);
      const judge = { model: v?.model ?? "none", reason: v?.reason ?? "" };
      if (j.window)
        await recordWindowPass(
          j.call,
          j.decision,
          j.window.id,
          `AI review: ${judge.reason}; batch item ${j.index}`,
          judge,
          batchId,
        );
      else
        await recordModePass(
          j.call,
          j.decision,
          "auto:model",
          `auto: ${judge.reason}; batch item ${j.index}`,
          judge,
          batchId,
        );
    }
  } catch (err) {
    // Rows already written stay as an audit of what the batch would have run;
    // the batch itself is held, so nothing runs.
    console.error(
      "[approvals] AI-review batch pass failed, holding the batch",
      describeError(err),
    );
    return;
  }
  run.via ??= judged[0]?.window ? windowVia(judged[0].window.id) : "auto:model";
  for (const { index, decision } of judged)
    decisions[index - 1] = {
      ...decision,
      gated: false,
      rule: `${decision.rule} (AI review)`,
    };
}

/**
 * The judge scope that may review one gated item, or null (floor item, or
 * nothing covers it). Same order as gate(): an AI-review window first, then
 * the token's auto mode.
 */
async function judgeCover(
  p: CreateBatchInput,
  call: GateInput,
  decision: GateDecision,
): Promise<{ scope: JudgeScope; window?: { id: string } } | null> {
  if (!windowEligible(call, decision)) return null;
  const window = await coveringWindow(p.userId, call, decision, ["ai"]);
  if (window) return { scope: windowScope(window), window };
  const active = await activeMode(p.userId, p.credential.id, call.slug);
  if (active && applyMode(active.mode, call, decision).action === "judge")
    return { scope: credentialScope(call) };
  return null;
}

function finalBatchStatus(
  done: number,
  total: number,
): "done" | "partial" | "failed" {
  if (done === total) return "done";
  return done > 0 ? "partial" : "failed";
}

type LoadedPolicies = Awaited<ReturnType<typeof loadPolicies>>;

/** The gate decision for one batch item (forced, approvals off, or by policy). */
async function decideItem(
  p: CreateBatchInput,
  item: BatchItemInput,
  policies: LoadedPolicies,
): Promise<GateDecision> {
  if (item.forced) return item.forced;
  if (p.mode === "off")
    return { gated: false, rule: "approvals off", strength: "any" };
  const { decision } = await decideCall(
    {
      userId: p.userId,
      slug: item.slug,
      operationId: item.operationId,
      readOnly: item.readOnly,
      input: item.input,
      lookup: item.lookup,
    },
    policies.get(item.slug) ?? null,
  );
  return decision;
}

/**
 * Evaluate every item, then create the batch and one approval_requests row
 * per gated item in one transaction. Enforced batches with a gated item start
 * "pending"; everything else starts "running" (the caller kicks the runner).
 */
export async function createBatch(p: CreateBatchInput): Promise<BatchRow> {
  if (p.items.length < 1 || p.items.length > MAX_BATCH_ITEMS)
    throw new BatchError(400, `a batch has 1..${MAX_BATCH_ITEMS} items`);
  if (p.mode !== "enforce" && p.items.some((item) => item.forced?.gated))
    throw new BatchError(
      403,
      "approval-gated management needs enforced approvals and a passkey",
    );
  const policies = p.mode === "off" ? new Map() : await loadPolicies(p.userId);
  const decisions: GateDecision[] = [];
  for (const item of p.items)
    decisions.push(await decideItem(p, item, policies));
  const enforce = p.mode === "enforce";
  const id = `apb_${randomBytes(12).toString("base64url")}`;
  const run: AutoRun = { via: null, verdicts: new Map() };
  if (enforce) await waveThroughModes(p, decisions, id, run);
  if (enforce) await waveThroughWindow(p, decisions, id, run);
  if (enforce) await waveThroughJudge(p, decisions, id, run);
  const gatedCount = decisions.filter((d) => d.gated).length;
  const needsApproval = enforce && gatedCount > 0;
  const now = new Date();
  const expiresAt = new Date(now.getTime() + REQUEST_TTL_MS);
  const requests: Array<typeof approvalRequests.$inferInsert> = [];
  const previews: ItemPreview[] = [];
  const sealed: SealedItem[] = [];
  const state: Record<string, ItemState> = {};
  let strength: "any" | "strong" | null = null;
  p.items.forEach((item, i) => {
    const index = i + 1;
    const decision = decisions[i] as GateDecision;
    const namespaced = `${item.slug}:${item.operationId}`;
    let requestId: string | null = null;
    let shadowId: string | null = null;
    if (decision.gated) {
      const rowId = newRequestId();
      if (enforce) requestId = rowId;
      else shadowId = rowId;
      const flagged = run.verdicts.get(index);
      requests.push({
        ...requestValues(
          {
            userId: p.userId,
            slug: item.slug,
            operationId: item.operationId,
            readOnly: item.readOnly,
            input: item.input,
            context: item.context,
            credential: p.credential,
            clientLabel: p.clientLabel,
            ...(item.preview !== undefined ? { preview: item.preview } : {}),
          },
          decision,
          enforce,
          rowId,
          expiresAt,
          { id, index },
        ),
        // An item the AI reviewer flagged carries its reason, so the card
        // shows it (and the breaker counts it as an escalation).
        ...(flagged && !flagged.approve
          ? {
              judgeReason: flagged.reason.slice(0, 500),
              judgeModel: flagged.model ?? "none",
            }
          : {}),
      });
      if (!strength || STRONGER[decision.strength] > STRONGER[strength])
        strength = decision.strength;
    }
    if (!requestId) {
      sealed.push({
        index,
        input: item.input ?? {},
        context: item.context ?? null,
      });
      state[String(index)] = { status: needsApproval ? "pending" : "approved" };
    }
    previews.push({
      index,
      operation_id: namespaced,
      slug: item.slug,
      note: item.note ? truncate(item.note, 300) : null,
      gated: decision.gated,
      request_id: requestId,
      shadow_id: shadowId,
      rule: truncate(decision.rule, 500),
      strength: decision.strength,
      read_only: item.readOnly ?? null,
      args_hash: argsHash(namespaced, item.input, item.context),
      args_preview: item.preview ?? redactArgs(item.input ?? {}),
      ...(decision.recipientKeys
        ? { recipient_keys: decision.recipientKeys }
        : {}),
      ...(run.verdicts.has(index)
        ? {
            judge: {
              verdict: run.verdicts.get(index)?.approve
                ? ("approve" as const)
                : ("escalate" as const),
              reason: truncate(run.verdicts.get(index)?.reason ?? "", 400),
            },
          }
        : {}),
    });
  });
  const values: typeof approvalBatches.$inferInsert = {
    id,
    userId: p.userId,
    title: truncate(p.title, 120),
    credentialKind: p.credential.kind,
    credentialId: p.credential.id,
    credentialLabel: truncate(p.credential.label, 200),
    clientLabel: p.clientLabel ? truncate(p.clientLabel, 300) : null,
    mode: p.mode,
    status: needsApproval ? "pending" : "running",
    itemsDigest: itemsDigest(id, previews),
    itemsPreview: previews,
    itemsCiphertext: sealed.length > 0 ? seal(JSON.stringify(sealed)) : null,
    itemState: state,
    itemCount: previews.length,
    gatedCount,
    strength,
    onError: "stop",
    createdAt: now,
    expiresAt,
    startedAt: needsApproval ? null : now,
    // Ran on its own: an auto-approve window, a token mode or the AI reviewer
    // approved every gated item, so no human decided it.
    ...(enforce && !needsApproval && run.via
      ? {
          decidedAt: now,
          decisionMethod: run.via,
          decisionVia: run.via,
        }
      : {}),
  };
  const [batch] = await db.transaction(async (tx) => {
    const rows = await tx.insert(approvalBatches).values(values).returning();
    if (requests.length > 0) await tx.insert(approvalRequests).values(requests);
    return rows;
  });
  audit(
    p.userId,
    p.credential,
    "approval_batch_created",
    `batch: ${values.title} (${previews.length} items, ${gatedCount} gated)`,
    id,
  );
  for (const r of requests)
    audit(
      p.userId,
      p.credential,
      enforce ? "approval_requested" : "approval_shadow",
      `${r.operationId} [batch ${id} #${r.batchIndex}]`,
      r.id,
    );
  if (!batch) throw new Error("batch insert returned nothing");
  return batch;
}

// ---- reading ----------------------------------------------------------------------

export async function getBatch(
  userId: string,
  id: string,
): Promise<BatchRow | null> {
  const rows = await db
    .select()
    .from(approvalBatches)
    .where(and(eq(approvalBatches.id, id), eq(approvalBatches.userId, userId)))
    .limit(1);
  const row = rows[0];
  if (row && row.status === "pending" && row.expiresAt.getTime() < Date.now()) {
    await expireStale();
    return getBatch(userId, id);
  }
  return row ?? null;
}

async function batchById(id: string): Promise<BatchRow | null> {
  const rows = await db
    .select()
    .from(approvalBatches)
    .where(eq(approvalBatches.id, id))
    .limit(1);
  return rows[0] ?? null;
}

export async function batchRequests(batchId: string): Promise<RequestRow[]> {
  return db
    .select()
    .from(approvalRequests)
    .where(
      and(
        eq(approvalRequests.batchId, batchId),
        eq(approvalRequests.mode, "enforce"),
      ),
    )
    .orderBy(asc(approvalRequests.batchIndex));
}

export function previewsOf(batch: BatchRow): ItemPreview[] {
  return batch.itemsPreview as ItemPreview[];
}

function stateOf(batch: BatchRow): Record<string, ItemState> {
  return (batch.itemState ?? {}) as Record<string, ItemState>;
}

export interface BatchItemView {
  index: number;
  operation_id: string;
  note: string | null;
  gated: boolean;
  id: string | null;
  status: ItemStatus | "running";
  rule: string;
  strength: "any" | "strong";
  args_preview: unknown;
  ran_at: string | null;
  result: CallResult | null;
  judge: NonNullable<ItemPreview["judge"]> | null;
}

function readSealedResult(value: string | undefined): CallResult | null {
  if (!value) return null;
  try {
    return JSON.parse(open(value)) as CallResult;
  } catch {
    return null;
  }
}

/** Every item's live status (request rows + item_state), in run order. */
export async function batchItems(batch: BatchRow): Promise<BatchItemView[]> {
  const rows = new Map(
    (await batchRequests(batch.id)).map((r) => [r.id, r] as const),
  );
  const state = stateOf(batch);
  return previewsOf(batch).map((p) => {
    let status: ItemStatus;
    let ranAt: string | null = null;
    let result: CallResult | null = null;
    const row = p.request_id ? rows.get(p.request_id) : undefined;
    if (row) {
      status = row.status as ItemStatus;
      const stored: StoredResult | null = readResult(row);
      if (stored) {
        result = { isError: stored.isError, content: stored.content };
        ranAt = row.executedAt ? stored.executedAt : null;
      }
    } else {
      const s = state[String(p.index)] ?? { status: "pending" };
      status = s.status;
      ranAt = s.ranAt ?? null;
      result =
        readSealedResult(s.result) ??
        (s.reason
          ? { isError: true, content: [{ type: "text", text: s.reason }] }
          : null);
      if (status === "pending" && batch.status === "expired")
        status = "expired";
      if (status === "pending" && batch.status === "denied") status = "skipped";
    }
    return {
      index: p.index,
      operation_id: p.operation_id,
      note: p.note,
      gated: p.gated,
      id: p.request_id,
      status: status === "executing" ? "running" : status,
      rule: p.rule,
      strength: p.strength,
      args_preview: p.args_preview,
      ran_at: ranAt,
      result,
      judge: p.judge ?? null,
    };
  });
}

/** Pending batches for the index page. */
export async function listPendingBatches(userId: string): Promise<BatchRow[]> {
  await expireStale();
  return db
    .select()
    .from(approvalBatches)
    .where(
      and(
        eq(approvalBatches.userId, userId),
        eq(approvalBatches.status, "pending"),
      ),
    )
    .orderBy(asc(approvalBatches.createdAt));
}

// ---- deciding ---------------------------------------------------------------------

export interface Selection {
  batch: BatchRow;
  /** Selected rows, in run order. */
  selected: RequestRow[];
  /** First unticked gated index (everything from here on is skipped). */
  cutoff: number;
  digest: string;
  strong: boolean;
}

/**
 * Check a selection against the STORED batch: pending and unexpired, a
 * non-empty subset of its enforced gated items, nothing ticked after an
 * unticked item, and every row's args hash still matching the immutable item
 * list. The digest is computed from stored rows only, never client input.
 */
export async function checkSelection(
  userId: string,
  batchId: string,
  selectedIds: string[],
  lockedBatch?: BatchRow,
  rowsOverride?: RequestRow[],
): Promise<Selection> {
  const batch = lockedBatch ?? (await getBatch(userId, batchId));
  if (!batch || batch.userId !== userId)
    throw new BatchError(404, "batch not found");
  if (batch.status !== "pending" || batch.expiresAt.getTime() < Date.now())
    throw new BatchError(
      409,
      `batch is ${batch.status === "pending" ? "expired" : batch.status}`,
    );
  const previews = previewsOf(batch);
  if (itemsDigest(batch.id, previews) !== batch.itemsDigest)
    throw new BatchError(409, "batch failed its integrity check");
  const rows = rowsOverride ?? (await batchRequests(batch.id));
  const byId = new Map(rows.map((r) => [r.id, r] as const));
  const gated = previews.filter((p) => p.request_id);
  for (const p of gated) {
    const row = byId.get(p.request_id as string);
    if (!row || row.argsHash !== p.args_hash || row.batchIndex !== p.index)
      throw new BatchError(409, "batch failed its integrity check");
  }
  const unique = new Set(selectedIds);
  if (unique.size !== selectedIds.length || unique.size === 0)
    throw new BatchError(400, "select at least one item (each once)");
  for (const id of unique)
    if (!gated.some((p) => p.request_id === id))
      throw new BatchError(400, "selection includes an item not in this batch");
  const cutoff =
    gated.find((p) => !unique.has(p.request_id as string))?.index ??
    Number.POSITIVE_INFINITY;
  const selected = gated
    .filter((p) => unique.has(p.request_id as string))
    .map((p) => byId.get(p.request_id as string) as RequestRow);
  if (selected.some((r) => (r.batchIndex ?? 0) > cutoff))
    throw new BatchError(
      400,
      "items after an unticked item are skipped; untick them too",
    );
  return {
    batch,
    selected,
    cutoff,
    digest: selectionDigest(batch.id, selected),
    strong: selected.some((r) => r.strength === "strong"),
  };
}

const skipResult = (reason: string) =>
  seal(
    JSON.stringify({
      isError: true,
      content: [{ type: "text", text: reason }],
      executedAt: new Date().toISOString(),
    }),
  );

/**
 * Approve the selected items (in one transaction) and skip the rest from the
 * first unticked item on. Any row no longer pending aborts everything (409).
 * Returns the approved count; the caller starts the runner.
 */
export async function approveBatch(
  userId: string,
  batchId: string,
  selectedIds: string[],
  expectedDigest: string,
  method: string,
): Promise<{ approved: number; skipped: number }> {
  const result = await db.transaction(async (tx) => {
    const locked = await tx
      .select()
      .from(approvalBatches)
      .where(
        and(
          eq(approvalBatches.id, batchId),
          eq(approvalBatches.userId, userId),
        ),
      )
      .for("update");
    const lockedBatch = locked[0];
    if (!lockedBatch) throw new BatchError(404, "batch not found");
    const rows = await tx
      .select()
      .from(approvalRequests)
      .where(
        and(
          eq(approvalRequests.batchId, batchId),
          eq(approvalRequests.mode, "enforce"),
        ),
      )
      .orderBy(asc(approvalRequests.batchIndex));
    const sel = await checkSelection(
      userId,
      batchId,
      selectedIds,
      lockedBatch,
      rows,
    );
    // The verified assertion was bound to this digest; the locked state
    // must still produce it.
    if (sel.digest !== expectedDigest)
      throw new BatchError(409, "batch changed; reload and try again");
    const now = new Date();
    const approved = await tx
      .update(approvalRequests)
      .set({
        status: "approved",
        decidedAt: now,
        decidedBy: userId,
        decisionMethod: method,
        decisionVia: viaOf(method),
      })
      .where(
        and(
          inArray(
            approvalRequests.id,
            sel.selected.map((r) => r.id),
          ),
          eq(approvalRequests.batchId, batchId),
          eq(approvalRequests.status, "pending"),
        ),
      )
      .returning({ id: approvalRequests.id });
    if (approved.length !== sel.selected.length)
      throw new BatchError(
        409,
        "an item is no longer pending; nothing was approved",
      );
    const cutoffLabel = Number.isFinite(sel.cutoff)
      ? `not run: item ${sel.cutoff} was unticked`
      : "";
    const skipped = Number.isFinite(sel.cutoff)
      ? await tx
          .update(approvalRequests)
          .set({
            status: "skipped",
            decidedAt: now,
            decidedBy: userId,
            decisionMethod: method,
            decisionVia: viaOf(method),
            argsCiphertext: null,
            resultIsError: true,
            resultCiphertext: skipResult(cutoffLabel),
          })
          .where(
            and(
              eq(approvalRequests.batchId, batchId),
              eq(approvalRequests.status, "pending"),
            ),
          )
          .returning({ id: approvalRequests.id })
      : [];
    const state = stateOf(lockedBatch);
    const nextState: Record<string, ItemState> = {};
    let stateSkipped = 0;
    for (const [key, s] of Object.entries(state)) {
      if (s.status !== "pending") {
        nextState[key] = s;
      } else if (Number(key) < sel.cutoff) {
        nextState[key] = { status: "approved" };
      } else {
        nextState[key] = { status: "skipped", reason: cutoffLabel };
        stateSkipped++;
      }
    }
    await tx
      .update(approvalBatches)
      .set({
        status: "running",
        decidedAt: now,
        decidedBy: userId,
        decisionMethod: method,
        decisionVia: viaOf(method),
        startedAt: now,
        itemState: nextState,
      })
      .where(eq(approvalBatches.id, batchId));
    return {
      approved: approved.map((r) => r.id),
      skipped: skipped.length + stateSkipped,
      selected: sel.selected,
    };
  });
  const credential = approver(userId, method);
  for (const row of result.selected)
    audit(
      userId,
      credential,
      "approval_approved",
      `${row.operationId} [batch ${batchId} #${row.batchIndex}]`,
      row.id,
    );
  audit(
    userId,
    credential,
    "approval_batch_decided",
    `approved ${result.approved.length}, skipped ${result.skipped}`,
    batchId,
  );
  return { approved: result.approved.length, skipped: result.skipped };
}

/** Deny every pending item; ungated items are skipped. */
export async function denyBatch(
  userId: string,
  batchId: string,
  method: string,
): Promise<boolean> {
  const now = new Date();
  const denied = await db.transaction(async (tx) => {
    const updated = await tx
      .update(approvalBatches)
      .set({
        status: "denied",
        decidedAt: now,
        decidedBy: userId,
        decisionMethod: method,
        decisionVia: viaOf(method),
        finishedAt: now,
        itemsCiphertext: null,
      })
      .where(
        and(
          eq(approvalBatches.id, batchId),
          eq(approvalBatches.userId, userId),
          eq(approvalBatches.status, "pending"),
          gt(approvalBatches.expiresAt, now),
        ),
      )
      .returning({ id: approvalBatches.id });
    if (updated.length === 0) return null;
    return tx
      .update(approvalRequests)
      .set({
        status: "denied",
        decidedAt: now,
        decidedBy: userId,
        decisionMethod: method,
        decisionVia: viaOf(method),
        argsCiphertext: null,
      })
      .where(
        and(
          eq(approvalRequests.batchId, batchId),
          eq(approvalRequests.status, "pending"),
        ),
      )
      .returning();
  });
  if (!denied) return false;
  const credential = approver(userId, method);
  for (const row of denied)
    audit(
      userId,
      credential,
      "approval_denied",
      `${row.operationId} [batch ${batchId} #${row.batchIndex}]`,
      row.id,
    );
  audit(userId, credential, "approval_batch_decided", "denied all", batchId);
  return true;
}

// ---- running ----------------------------------------------------------------------

const active = new Set<string>();
/** How long to wait on an item another process is running before giving up. */
const EXECUTING_WAIT_MS = 3 * 60_000;
const INTERRUPTED =
  "interrupted by a gateway restart while running; it may or may not have taken effect. Check before retrying.";

function sealedItems(batch: BatchRow): Map<number, SealedItem> {
  if (!batch.itemsCiphertext) return new Map();
  try {
    const items = JSON.parse(open(batch.itemsCiphertext)) as SealedItem[];
    return new Map(items.map((i) => [i.index, i] as const));
  } catch {
    return new Map();
  }
}

async function itemStatus(
  batchId: string,
  p: ItemPreview,
): Promise<ItemStatus> {
  if (p.request_id) {
    const rows = await db
      .select({ status: approvalRequests.status })
      .from(approvalRequests)
      .where(eq(approvalRequests.id, p.request_id))
      .limit(1);
    return (rows[0]?.status ?? "failed") as ItemStatus;
  }
  const batch = await batchById(batchId);
  return (
    (batch ? stateOf(batch)[String(p.index)]?.status : "failed") ?? "failed"
  );
}

/** Conditionally replace item_state[index]; true when the swap happened. */
async function swapState(
  batchId: string,
  index: number,
  from: ItemStatus,
  to: ItemState,
): Promise<boolean> {
  const key = String(index);
  const rows = await db
    .update(approvalBatches)
    .set({
      itemState: sql`jsonb_set(${approvalBatches.itemState}, ARRAY[${key}]::text[], ${safeJsonStringify(to)}::jsonb)`,
    })
    .where(
      and(
        eq(approvalBatches.id, batchId),
        sql`${approvalBatches.itemState} -> ${key} ->> 'status' = ${from}`,
      ),
    )
    .returning({ id: approvalBatches.id });
  return rows.length > 0;
}

async function runStateItem(
  batch: BatchRow,
  p: ItemPreview,
  sealed: Map<number, SealedItem>,
): Promise<void> {
  // Atomic claim: whoever flips approved -> executing runs it, once.
  if (
    !(await swapState(batch.id, p.index, "approved", { status: "executing" }))
  )
    return;
  const args = sealed.get(p.index);
  let result: CallResult;
  if (
    !args ||
    argsHash(p.operation_id, args.input, args.context) !== p.args_hash
  ) {
    result = {
      isError: true,
      content: [
        {
          type: "text",
          text: "The stored arguments failed the integrity check; nothing was run.",
        },
      ],
    };
  } else {
    result = await runCall({
      userId: batch.userId,
      slug: p.slug,
      operationId: p.operation_id,
      input: args.input,
      context: args.context,
    });
  }
  await swapState(batch.id, p.index, "executing", {
    status: result.isError ? "failed" : "done",
    ranAt: new Date().toISOString(),
    result: seal(JSON.stringify(result)),
  });
  if (!result.isError && p.recipient_keys?.length)
    await recordRecipients(
      batch.userId,
      p.slug,
      p.recipient_keys,
      batch.mode === "enforce" ? "sent" : "shadow",
    );
  audit(
    batch.userId,
    {
      kind: batch.credentialKind as Credential["kind"],
      id: batch.credentialId,
      label: batch.credentialLabel,
    },
    "approval_executed",
    `${p.operation_id} [batch ${batch.id} #${p.index}]`,
    p.shadow_id ?? batch.id,
  );
}

/**
 * An item still "executing" here was claimed by another process (an old
 * instance during a deploy, or one that died). Wait for it; if it never
 * finishes, fail it as interrupted rather than risk running it twice.
 */
async function settleExecuting(
  batchId: string,
  p: ItemPreview,
): Promise<ItemStatus> {
  const deadline = Date.now() + EXECUTING_WAIT_MS;
  while (Date.now() < deadline) {
    await sleep(5_000);
    const status = await itemStatus(batchId, p);
    if (status !== "executing") return status;
  }
  if (p.request_id) {
    await db
      .update(approvalRequests)
      .set({
        status: "failed",
        argsCiphertext: null,
        resultIsError: true,
        resultCiphertext: skipResult(INTERRUPTED),
      })
      .where(
        and(
          eq(approvalRequests.id, p.request_id),
          eq(approvalRequests.status, "executing"),
        ),
      );
  } else {
    await swapState(batchId, p.index, "executing", {
      status: "failed",
      reason: INTERRUPTED,
    });
  }
  return itemStatus(batchId, p);
}

/** on_error "stop": skip every not-yet-run item after `index`. */
async function skipAfter(batch: BatchRow, index: number, reason: string) {
  await db
    .update(approvalRequests)
    .set({
      status: "skipped",
      argsCiphertext: null,
      resultIsError: true,
      resultCiphertext: skipResult(reason),
    })
    .where(
      and(
        eq(approvalRequests.batchId, batch.id),
        gt(approvalRequests.batchIndex, index),
        inArray(approvalRequests.status, ["approved", "pending"]),
      ),
    );
  for (const p of previewsOf(batch)) {
    if (p.index <= index || p.request_id) continue;
    for (const from of ["approved", "pending"] as const)
      await swapState(batch.id, p.index, from, { status: "skipped", reason });
  }
}

async function finishBatch(batchId: string): Promise<void> {
  const batch = await batchById(batchId);
  if (batch?.status !== "running") return;
  const items = await batchItems(batch);
  if (items.some((i) => i.status === "approved" || i.status === "running"))
    return;
  const done = items.filter((i) => i.status === "done").length;
  const status = finalBatchStatus(done, items.length);
  const updated = await db
    .update(approvalBatches)
    .set({ status, finishedAt: new Date(), itemsCiphertext: null })
    .where(
      and(
        eq(approvalBatches.id, batchId),
        eq(approvalBatches.status, "running"),
      ),
    )
    .returning({ id: approvalBatches.id });
  if (updated.length > 0)
    audit(
      batch.userId,
      {
        kind: batch.credentialKind as Credential["kind"],
        id: batch.credentialId,
        label: batch.credentialLabel,
      },
      "approval_batch_finished",
      `${status}: ${done}/${items.length} done`,
      batchId,
    );
}

async function runLoop(batchId: string): Promise<void> {
  const batch = await batchById(batchId);
  if (batch?.status !== "running") return;
  const sealed = sealedItems(batch);
  for (const p of previewsOf(batch)) {
    let status = await itemStatus(batchId, p);
    if (status === "executing") status = await settleExecuting(batchId, p);
    if (status === "approved") {
      if (p.request_id) await runApproved(p.request_id);
      else await runStateItem(batch, p, sealed);
      status = await itemStatus(batchId, p);
      if (status === "executing") status = await settleExecuting(batchId, p);
    }
    if (status === "failed" || status === "pending") {
      await skipAfter(
        batch,
        p.index,
        `not run: item ${p.index} (${p.operation_id}) failed`,
      );
      break;
    }
  }
  await finishBatch(batchId);
}

/** Run a "running" batch's remaining items in order (idempotent). */
export async function runBatch(batchId: string): Promise<void> {
  if (active.has(batchId)) return;
  active.add(batchId);
  try {
    await runLoop(batchId);
  } catch (err) {
    console.error(
      `[approvals] batch ${batchId} runner failed`,
      describeError(err),
    );
  } finally {
    active.delete(batchId);
  }
}

/** On boot: resume every batch left "running" by a previous process. */
export async function resumeBatches(): Promise<void> {
  const rows = await db
    .select({ id: approvalBatches.id })
    .from(approvalBatches)
    .where(eq(approvalBatches.status, "running"));
  for (const { id } of rows) {
    console.log(`[approvals] resuming batch ${id}`);
    void runBatch(id);
  }
}

// ---- index-page multi-select ---------------------------------------------------

export interface MultiSelection {
  rows: RequestRow[];
  digest: string;
  strong: boolean;
}

/**
 * Check a multi-select from the index page: every id must be one of the
 * user's own pending, unexpired, enforced requests that are NOT part of a
 * batch (batch items are decided on their batch page, to keep its order).
 */
export async function checkMulti(
  userId: string,
  ids: string[],
): Promise<MultiSelection> {
  const unique = [...new Set(ids)];
  if (
    unique.length === 0 ||
    unique.length !== ids.length ||
    unique.length > MAX_BATCH_ITEMS
  )
    throw new BatchError(
      400,
      `select 1..${MAX_BATCH_ITEMS} requests (each once)`,
    );
  await expireStale();
  const rows = await db
    .select()
    .from(approvalRequests)
    .where(
      and(
        eq(approvalRequests.userId, userId),
        inArray(approvalRequests.id, unique),
        eq(approvalRequests.status, "pending"),
        eq(approvalRequests.mode, "enforce"),
        isNull(approvalRequests.batchId),
      ),
    )
    .orderBy(asc(approvalRequests.createdAt), asc(approvalRequests.id));
  if (rows.length !== unique.length)
    throw new BatchError(
      409,
      "a selected request is no longer pending (or belongs to a batch); reload",
    );
  return {
    rows,
    digest: multiDigest(rows),
    strong: rows.some((r) => r.strength === "strong"),
  };
}

/** Approve all selected in one transaction (all or nothing), then run each. */
export async function approveMulti(
  userId: string,
  ids: string[],
  expectedDigest: string,
  method: string,
): Promise<RequestRow[]> {
  const rows = await db.transaction(async (tx) => {
    const now = new Date();
    const updated = await tx
      .update(approvalRequests)
      .set({
        status: "approved",
        decidedAt: now,
        decidedBy: userId,
        decisionMethod: method,
        decisionVia: viaOf(method),
      })
      .where(
        and(
          eq(approvalRequests.userId, userId),
          inArray(approvalRequests.id, ids),
          eq(approvalRequests.status, "pending"),
          eq(approvalRequests.mode, "enforce"),
          isNull(approvalRequests.batchId),
          gt(approvalRequests.expiresAt, now),
        ),
      )
      .returning();
    const sorted = updated.toSorted(
      (a, b) =>
        a.createdAt.getTime() - b.createdAt.getTime() || (a.id < b.id ? -1 : 1),
    );
    if (sorted.length !== ids.length || multiDigest(sorted) !== expectedDigest)
      throw new BatchError(
        409,
        "a selected request changed; nothing was approved",
      );
    return sorted;
  });
  const credential = approver(userId, method);
  for (const row of rows)
    audit(
      userId,
      credential,
      "approval_approved",
      `${row.operationId} [multi]`,
      row.id,
    );
  return rows;
}

/** Run multi-approved requests in created_at order, each independently. */
export async function runSequentially(rows: RequestRow[]): Promise<void> {
  for (const row of rows) {
    try {
      await runApproved(row.id);
    } catch (err) {
      console.error(`[approvals] run ${row.id} failed`, describeError(err));
    }
  }
}
