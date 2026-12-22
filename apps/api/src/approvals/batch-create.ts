/** Creating an approval batch: evaluate items and the automatic approval paths (split from batch.ts). */
import { randomBytes } from "node:crypto";

import { type ApprovalPolicy, MAX_BATCH_ITEMS } from "shared";

import { config } from "../config.js";
import { seal } from "../crypto.js";
import { db } from "../db/client.js";
import { approvalBatches, approvalRequests } from "../db/schema.js";
import { required } from "../guards.js";
import { truncate } from "../json-safe.js";
import { describeError } from "../log.js";
import { type Credential } from "../security.js";
import { isNonEmpty } from "../strings.js";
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
import type {
  BatchRow,
  BatchItemInput,
  ItemPreview,
  ItemState,
  SealedItem,
} from "./batch-core.js";
import { BatchError, itemsDigest, audit } from "./batch-core.js";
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
import { argsHash, redactArgs } from "./redact.js";
import { REQUEST_TTL_MS, windowScope } from "./store.js";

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
    const decision = required(decisions[i], "gate decision");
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
    .map((item, i) => ({
      item,
      i,
      decision: required(decisions[i], "gate decision"),
    }))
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
        required(covering[n], "covering window").id,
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
  run.via ??= windowVia(required(covering[0], "covering window").id);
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
    .map((item, i) => ({
      item,
      i,
      decision: required(decisions[i], "gate decision"),
    }))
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
  if (
    p.mode !== "enforce" &&
    p.items.some((item) => item.forced?.gated === true)
  )
    throw new BatchError(
      403,
      "approval-gated management needs enforced approvals and a passkey",
    );
  const policies: Map<string, ApprovalPolicy> =
    p.mode === "off"
      ? new Map<string, ApprovalPolicy>()
      : await loadPolicies(p.userId);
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
    const decision = required(decisions[i], "gate decision");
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
    if (!isNonEmpty(requestId)) {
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
      note: isNonEmpty(item.note) ? truncate(item.note, 300) : null,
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
              verdict:
                run.verdicts.get(index)?.approve === true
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
    clientLabel: isNonEmpty(p.clientLabel)
      ? truncate(p.clientLabel, 300)
      : null,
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
    ...(enforce && !needsApproval && isNonEmpty(run.via)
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
