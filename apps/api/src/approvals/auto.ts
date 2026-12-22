/**
 * The judge engine: send one gated call to the judge and turn its answer (or
 * any failure) into approve-or-escalate. Never denies. Breakers turn the
 * caller's scope off when the judge approves too much or escalates in a
 * burst, either of which looks like an agent doing something it shouldn't.
 *
 * Two callers share this one engine and differ only in their JudgeScope:
 * a token's auto approval mode (credentialScope, modes.ts) and an AI-review
 * auto-approve window (store.ts builds that scope from the window).
 */

import { type SQL, and, count, eq, gte, notLike, or, sql } from "drizzle-orm";

import { config } from "../config.js";
import { db } from "../db/client.js";
import { approvalRequests } from "../db/schema.js";
import { truncate } from "../json-safe.js";
import { describeError } from "../log.js";
import {
  type JudgeResult,
  approves,
  askJudge,
  buildJudgeInput,
} from "./judge.js";
import { promoteHoldReason } from "./main-check.js";
import { endModes } from "./modes.js";
import type { GateInput } from "./policy-store.js";
import type { GateDecision } from "./policy.js";
import { canonicalJson, redactArgs } from "./redact.js";

export type AutoOutcome =
  | { approve: true; reason: string; model: string }
  | { approve: false; reason: string; model: string | null };

/** What a judge run counts and turns off: its approvals, its escalations, its breaker. */
export interface JudgeScope {
  /** decision_via of the calls this scope's judge approved. */
  via: string;
  /** Narrows approval_requests to rows that belong to this scope. */
  rows: SQL | undefined;
  /** Calls the judge may approve per hour before the breaker trips. */
  maxPerHour: number;
  /** Turn the scope off (a breaker tripped). */
  trip: () => Promise<unknown>;
  /** Name used in the escalation reason. */
  label: string;
}

/** Auto approval mode: counts per token, the breaker ends the token's modes. */
export const credentialScope = (call: GateInput): JudgeScope => ({
  via: "auto:model",
  rows: and(
    eq(approvalRequests.userId, call.userId),
    eq(approvalRequests.credentialId, call.credential.id),
  ),
  maxPerHour: config.APPROVAL_JUDGE_MAX_PER_HOUR,
  trip: () =>
    endModes({
      userId: call.userId,
      credentialId: call.credential.id,
      reason: "circuit_breaker",
    }),
  label: "auto mode",
});

/** Escalations by the judge within the window that trip the breaker. */
const ESCALATION_BURST = 10;
const ESCALATION_WINDOW_MS = 10 * 60_000;

/**
 * The breakers, checked before any judge call. `n` is how many calls this
 * check lets through (1 for a single call, a batch's item count for a batch),
 * so a batch can't slip past the hourly cap by arriving as one request.
 * Returns the hold reason when a breaker tripped (the scope is already off).
 */
async function checkBreakers(scope: JudgeScope, n = 1): Promise<string | null> {
  const hourAgo = new Date(Date.now() - 3_600_000);
  const [approvedRow] = await db
    .select({ n: count() })
    .from(approvalRequests)
    .where(
      and(
        scope.rows,
        eq(approvalRequests.decisionVia, scope.via),
        gte(approvalRequests.createdAt, hourAgo),
      ),
    );
  const approvedLastHour = approvedRow?.n ?? 0;
  if (approvedLastHour + n > scope.maxPerHour) {
    await scope.trip();
    return n > 1
      ? `rate cap: ${approvedLastHour} auto-approvals in the last hour plus ${n} in this batch is over ${scope.maxPerHour}, ${scope.label} turned off`
      : `rate cap: ${scope.maxPerHour} auto-approvals in an hour, ${scope.label} turned off`;
  }
  // Escalation events, not rows: a held batch is one event however many of its
  // items were flagged (a 100-item post schedule is one card, not 100 signals).
  const [escalatedRow] = await db
    .select({
      n: sql`count(distinct coalesce(${approvalRequests.batchId}, ${approvalRequests.id}))`.mapWith(
        Number,
      ),
    })
    .from(approvalRequests)
    .where(
      and(
        scope.rows,
        sql`${approvalRequests.judgeModel} is not null`,
        or(
          sql`${approvalRequests.decisionVia} is null`,
          notLike(approvalRequests.decisionVia, "auto:%"),
        ),
        gte(
          approvalRequests.createdAt,
          new Date(Date.now() - ESCALATION_WINDOW_MS),
        ),
      ),
    );
  const escalated = escalatedRow?.n ?? 0;
  if (escalated >= ESCALATION_BURST) {
    await scope.trip();
    return `${ESCALATION_BURST} escalations in 10 minutes, ${scope.label} turned off`;
  }
  return null;
}

const escalate = (reason: string, model: string | null = null) =>
  ({ approve: false, reason, model }) as const;

export async function autoJudge(
  call: GateInput,
  decision: GateDecision,
  scope: JudgeScope = credentialScope(call),
): Promise<AutoOutcome> {
  if (
    typeof config.APPROVAL_JUDGE_API_KEY !== "string" ||
    config.APPROVAL_JUDGE_API_KEY === ""
  )
    return escalate("no judge key configured");

  const tripped = await checkBreakers(scope, 1);
  if (typeof tripped === "string" && tripped !== "") return escalate(tripped);

  // A promote's commit must be on main; the judge can't see the sha. Fail closed.
  const notOnMain = await promoteHoldReason(call);
  if (typeof notOnMain === "string" && notOnMain !== "")
    return escalate(notOnMain);

  const input = await buildJudgeInput({
    userId: call.userId,
    slug: call.slug,
    operation: `${call.slug}:${call.operationId}`,
    args: redactArgs(call.input),
    rule: decision.rule,
    strength: decision.strength,
    tokenLabel: call.credential.label,
    credentialId: call.credential.id,
  });
  return verdictOf(await askJudge(input));
}

/** The judge's answer as an outcome: only a clean, live, low-risk approve runs a call. */
function verdictOf(result: JudgeResult): AutoOutcome {
  if (!result.ok)
    return {
      approve: false,
      reason: `judge unavailable: ${result.error}`,
      model: null,
    };
  const { verdict, model } = result;
  if (!approves(verdict))
    return {
      approve: false,
      reason: `${verdict.risk} risk: ${verdict.reason}`,
      model,
    };
  if (config.APPROVAL_JUDGE_ACTION !== "live")
    return {
      approve: false,
      reason: `shadow, would approve: ${verdict.reason}`,
      model,
    };
  return { approve: true, reason: verdict.reason, model };
}

// ---- batches --------------------------------------------------------------------------

/** One gated item of a batch that a judge scope may approve. */
export interface BatchJudgeItem {
  /** 1-based position in the batch. */
  index: number;
  call: GateInput;
  decision: GateDecision;
  scope: JudgeScope;
}

export interface BatchItemVerdict {
  index: number;
  approve: boolean;
  reason: string;
  model: string | null;
}

export type BatchJudgeOutcome =
  /** Every gated item approved: the batch may run. */
  | { approved: true; verdicts: BatchItemVerdict[] }
  /** Held. `verdicts` is empty when no item was judged (`hold` says why). */
  | { approved: false; verdicts: BatchItemVerdict[]; hold: string | null };

/** A small bounded pool: results in input order, never more than `limit` at once. */
async function pool<T, R>(
  items: T[],
  limit: number,
  fn: (item: T) => Promise<R>,
): Promise<R[]> {
  const out: R[] = [];
  let next = 0;
  const worker = async () => {
    for (;;) {
      const i = next++;
      if (i >= items.length) return;
      out[i] = await fn(items[i] as T);
    }
  };
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, worker),
  );
  return out;
}

/**
 * Judge every gated item of a batch, all or nothing. The batch runs only if
 * every item is a clean approve; anything else (an escalation, a timeout, an
 * API error, the hourly cap, shadow mode, a missing key) holds the WHOLE
 * batch for the operator, because items run in dependency order and part of a
 * batch can't run. Each item is judged with the batch around it, so a
 * suspicious combination (read secrets, then send them out) is visible.
 * Breakers count per item: the hourly cap is checked for the whole batch
 * before any model call, and flagged items count as escalations afterwards.
 * Identical items (same operation and args) share one verdict.
 */
export async function autoJudgeBatch(
  items: BatchJudgeItem[],
  batch: {
    title: string;
    /** Every item of the batch in order (gated or not). */
    all: Array<{ operation: string; note: string | null }>;
  },
): Promise<BatchJudgeOutcome> {
  if (
    typeof config.APPROVAL_JUDGE_API_KEY !== "string" ||
    config.APPROVAL_JUDGE_API_KEY === ""
  )
    return { approved: false, verdicts: [], hold: "no judge key configured" };

  const scopes = new Map<string, { scope: JudgeScope; n: number }>();
  for (const { scope } of items) {
    const entry = scopes.get(scope.via) ?? { scope, n: 0 };
    entry.n++;
    scopes.set(scope.via, entry);
  }
  for (const { scope, n } of scopes.values()) {
    const tripped = await checkBreakers(scope, n);
    if (typeof tripped === "string" && tripped !== "")
      return { approved: false, verdicts: [], hold: tripped };
  }

  const verdicts = await judgeBatchItems(items, batch);
  return verdicts.every((v) => v.approve)
    ? { approved: true, verdicts }
    : { approved: false, verdicts, hold: null };
}

/**
 * Judge each item with the batch around it, concurrently (bounded) and with
 * identical items (same operation and args) sharing one verdict. No breakers
 * and no records: autoJudgeBatch adds those, the backtest replays through
 * this alone. Every failure is an escalation for that item.
 */
export async function judgeBatchItems(
  items: Array<
    Pick<BatchJudgeItem, "index" | "call" | "decision"> & {
      /** Replay: only decisions before this time count as history. */
      before?: Date;
    }
  >,
  batch: {
    title: string;
    all: Array<{ operation: string; note: string | null }>;
  },
  /** mainCheck: false in a replay, where the sha is masked and can't be checked. */
  opts: { mainCheck?: boolean } = {},
): Promise<BatchItemVerdict[]> {
  const operations: Record<string, number> = {};
  for (const o of batch.all)
    operations[o.operation] = (operations[o.operation] ?? 0) + 1;
  const around = (from: number, to: number) =>
    batch.all.slice(Math.max(0, from), Math.max(0, to)).map((o) => ({
      operation: o.operation,
      note:
        typeof o.note === "string" && o.note !== ""
          ? truncate(o.note, 120)
          : null,
    }));

  const deadline = Date.now() + config.APPROVAL_JUDGE_BATCH_TIMEOUT_MS;
  const cache = new Map<string, Promise<AutoOutcome>>();
  return pool(
    items,
    config.APPROVAL_JUDGE_BATCH_CONCURRENCY,
    async ({ index, call, decision, before }): Promise<BatchItemVerdict> => {
      const operation = `${call.slug}:${call.operationId}`;
      const args = redactArgs(call.input);
      const key = `${operation}\n${canonicalJson(args)}`;
      let outcome = cache.get(key);
      if (!outcome) {
        outcome = (async (): Promise<AutoOutcome> => {
          if (Date.now() > deadline)
            return {
              approve: false,
              reason: "judge unavailable: ran out of time on this batch",
              model: null,
            };
          try {
            // A promote's commit must be on main; the judge can't see the sha.
            if (opts.mainCheck !== false) {
              const notOnMain = await promoteHoldReason(call);
              if (typeof notOnMain === "string" && notOnMain !== "")
                return { approve: false, reason: notOnMain, model: null };
            }
            const input = await buildJudgeInput({
              userId: call.userId,
              slug: call.slug,
              operation,
              args,
              rule: decision.rule,
              strength: decision.strength,
              tokenLabel: call.credential.label,
              credentialId: call.credential.id,
              ...(before ? { before } : {}),
              batch: {
                title: truncate(batch.title, 120),
                size: batch.all.length,
                position: index,
                note:
                  typeof batch.all[index - 1]?.note === "string" &&
                  batch.all[index - 1]?.note !== ""
                    ? truncate(batch.all[index - 1]?.note ?? "", 200)
                    : null,
                operations,
                before: around(index - 1 - BATCH_NEIGHBOURS, index - 1),
                after: around(index, index + BATCH_NEIGHBOURS),
              },
            });
            let result = await askJudge(input);
            // One retry for a transient failure (a cut-off reply, a 5xx), while
            // the batch still has time. Still fail closed if it fails again.
            if (!result.ok && Date.now() < deadline - 10_000)
              result = await askJudge(input);
            return verdictOf(result);
          } catch (err) {
            // Fail closed: any error is an escalation.
            return {
              approve: false,
              reason: `judge unavailable: ${describeError(err)}`,
              model: null,
            };
          }
        })();
        cache.set(key, outcome);
      }
      const o = await outcome;
      return {
        index,
        approve: o.approve,
        reason: o.reason,
        model: o.model,
      };
    },
  );
}

/** Items shown on each side of the one being judged. */
const BATCH_NEIGHBOURS = 3;
