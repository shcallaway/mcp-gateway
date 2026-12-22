/**
 * Auto mode backtest (PRDs/MCP gateway approval modes, rollout step 1):
 * replay the operator's decided approval history through the judge, each call
 * with only the decisions that came before it, and report where the judge
 * would have approved. The bar for going live: it approves none of the denied calls.
 *
 * Only calls auto mode could have judged are replayed: not strong, not on a
 * pinned tool, not a new-recipient or outside-owner rule, and decided by a
 * human (mode and auto rows are skipped).
 */

import { and, desc, eq, gte, lt, notLike, sql } from "drizzle-orm";
import { z } from "zod";

import { config } from "../config.js";
import { db } from "../db/client.js";
import { approvalPolicies, approvalRequests } from "../db/schema.js";
import { batchBacktest } from "./backtest-batches.js";
import {
  type JudgeInput,
  approves,
  askJudge,
  buildJudgeInput,
} from "./judge.js";
import { checkShaOnMain } from "./main-check.js";
import { isPinnedTool } from "./policy.js";

export const backtestInputSchema = z.strictObject({
  days: z.number().int().min(1).max(365).default(90),
  skip_days: z
    .number()
    .int()
    .min(0)
    .max(365)
    .default(0)
    .describe(
      "Skip the newest N days: replay the window [skip_days, skip_days+days] ago, to tune on older calls and hold the newest out",
    ),
  shard: z
    .string()
    .regex(/^\d+\/\d+$/)
    .optional()
    .describe(
      "i/n: replay only every n-th approved call starting at i, so several calls cover the whole window with no sampling bias (denied calls ride in shard 0/n)",
    ),
  main_check_shas: z
    .array(z.string())
    .max(10)
    .optional()
    .describe(
      "Probe the promote commit-on-main check with these shas instead of replaying: returns what a promote of each would do (ok = judge may run, else held). Synthetic: an off-main and an unknown sha must both be held",
    ),
  ask_judge: z
    .boolean()
    .default(true)
    .describe(
      "false: build the judge inputs only (details) and skip the model",
    ),
  details: z
    .boolean()
    .default(false)
    .describe(
      "Also return every replayed call: the exact judge input, the operator's decision and the verdict (large)",
    ),
  batches: z
    .boolean()
    .default(false)
    .describe(
      "Replay decided BATCHES instead of single calls: the share he approved that would run on their own, 0 denied batches approved, busiest hours for the breaker caps. Uses days, limit (max 300), shard, details",
    ),
  synthetic: z
    .boolean()
    .optional()
    .describe(
      "With batches: also replay the synthetic risky batches (all must be held)",
    ),
  history: z
    .boolean()
    .optional()
    .describe("With batches: false = synthetic cases only"),
  limit: z
    .number()
    .int()
    .min(10)
    .max(600)
    .default(250)
    .describe(
      "Most calls to replay; every eligible denied call is included first",
    ),
});

interface Replayed {
  id: string;
  operation: string;
  human: "approved" | "denied";
  judge: "approve" | "escalate" | "error" | "skipped";
  risk?: string;
  reason: string;
  input?: JudgeInput;
}

interface ReplayMeta {
  days: number;
  skip_days: number;
  shard: string | undefined;
  details: boolean;
  eligibleApproved: number;
  historyRows: number;
  eligible: number;
  eligibleDenied: number;
}

/** The agreement tallies between the owner's decisions and the judge's. */
function replaySummary(results: Replayed[], meta: ReplayMeta) {
  const { days, skip_days, shard, details } = meta;
  const tally = (human: "approved" | "denied", judge: Replayed["judge"]) =>
    results.filter((r) => r.human === human && r.judge === judge).length;
  const badApprovals = results.filter(
    (r) => r.human === "denied" && r.judge === "approve",
  );
  const byOp = new Map<string, { approved: number; judgeApproves: number }>();
  for (const r of results.filter((x) => x.human === "approved")) {
    const e = byOp.get(r.operation) ?? { approved: 0, judgeApproves: 0 };
    e.approved++;
    if (r.judge === "approve") e.judgeApproves++;
    byOp.set(r.operation, e);
  }
  const approvedJudged = results.filter(
    (r) =>
      r.human === "approved" && r.judge !== "error" && r.judge !== "skipped",
  ).length;
  return {
    ok: true,
    model: config.APPROVAL_JUDGE_MODEL,
    window_days: days,
    skip_days,
    shard: shard ?? null,
    eligible_approved: meta.eligibleApproved,
    history_rows_non_strong: meta.historyRows,
    eligible_for_auto: meta.eligible,
    eligible_denied: meta.eligibleDenied,
    replayed: results.length,
    owner_approved: {
      judge_approve: tally("approved", "approve"),
      judge_escalate: tally("approved", "escalate"),
      judge_error: tally("approved", "error"),
      auto_coverage_pct: approvedJudged
        ? Math.round((100 * tally("approved", "approve")) / approvedJudged)
        : null,
    },
    owner_denied: {
      judge_approve: badApprovals.length,
      judge_escalate: tally("denied", "escalate"),
      judge_error: tally("denied", "error"),
    },
    approved_on_denied: badApprovals.map((r) => ({
      id: r.id,
      operation: r.operation,
      reason: r.reason,
    })),
    ...(details
      ? {
          calls: results.map((r) => ({
            human: r.human,
            judge: r.judge,
            risk: r.risk,
            reason: r.reason,
            input: r.input,
          })),
        }
      : {}),
    top_errors: [
      ...new Set(
        results.filter((r) => r.judge === "error").map((r) => r.reason),
      ),
    ].slice(0, 3),
    by_operation: [...byOp.entries()]
      .toSorted((a, b) => b[1].approved - a[1].approved)
      .slice(0, 15)
      .map(([operation, v]) => ({ operation, ...v })),
  };
}

export async function judgeBacktest(userId: string, rawInput: unknown) {
  const parsed = backtestInputSchema.parse(rawInput ?? {});
  if (parsed.batches) {
    const { days, limit, shard, details, synthetic, history } = parsed;
    return batchBacktest(userId, {
      days,
      limit: Math.min(limit, 300),
      details,
      ...(typeof shard === "string" && shard !== "" ? { shard } : {}),
      ...(synthetic !== undefined ? { synthetic } : {}),
      ...(history !== undefined ? { history } : {}),
    });
  }
  const { days, limit, skip_days, details, shard, ask_judge, main_check_shas } =
    parsed;
  if (main_check_shas)
    return {
      ok: true,
      main_check: await Promise.all(
        main_check_shas.map(async (sha) => {
          const c = await checkShaOnMain(userId, sha);
          return c.ok
            ? { sha, verdict: "judge may run" }
            : { sha, verdict: "held", reason: c.reason, detail: c.detail };
        }),
      ),
    };
  if (
    typeof config.APPROVAL_JUDGE_API_KEY !== "string" ||
    config.APPROVAL_JUDGE_API_KEY === ""
  )
    return {
      ok: false,
      error: "no judge key configured (APPROVAL_JUDGE_API_KEY)",
    };
  const until = new Date(Date.now() - skip_days * 86_400_000);
  const since = new Date(until.getTime() - days * 86_400_000);
  const rows = await db
    .select({
      id: approvalRequests.id,
      slug: approvalRequests.upstreamSlug,
      operationId: approvalRequests.operationId,
      status: approvalRequests.status,
      strength: approvalRequests.strength,
      rule: approvalRequests.rule,
      args: approvalRequests.argsPreview,
      createdAt: approvalRequests.createdAt,
      decidedAt: approvalRequests.decidedAt,
      credentialId: approvalRequests.credentialId,
      credentialLabel: approvalRequests.credentialLabel,
      recipientKeys: approvalRequests.recipientKeys,
    })
    .from(approvalRequests)
    .where(
      and(
        eq(approvalRequests.userId, userId),
        eq(approvalRequests.mode, "enforce"),
        gte(approvalRequests.createdAt, since),
        lt(approvalRequests.createdAt, until),
        sql`${approvalRequests.decidedAt} is not null`,
        sql`${approvalRequests.status} in ('approved','executing','done','failed','denied')`,
        notLike(approvalRequests.decisionVia, "mode:%"),
        notLike(approvalRequests.decisionVia, "auto:%"),
        sql`${approvalRequests.strength} <> 'strong'`,
      ),
    )
    .orderBy(desc(approvalRequests.createdAt))
    .limit(5000);

  const policies = await db
    .select({
      slug: approvalPolicies.upstreamSlug,
      policy: approvalPolicies.policy,
    })
    .from(approvalPolicies)
    .where(eq(approvalPolicies.userId, userId));
  const pins = new Map(policies.map((p) => [p.slug, p.policy.pinned ?? []]));

  const eligible = rows.filter(
    (r) =>
      // gateway:* never reaches the judge (the floor), so replaying it only inflates the denominator.
      !r.operationId.startsWith("gateway:") &&
      // Pins are plain tool names; the column holds "<slug>:<tool>".
      !isPinnedTool(pins.get(r.slug), r.operationId.slice(r.slug.length + 1)) &&
      !/new recipient|outside_owner/i.test(r.rule) &&
      !(r.recipientKeys && r.recipientKeys.length > 0),
  );
  const denied = eligible.filter((r) => r.status === "denied");
  const approved = eligible.filter((r) => r.status !== "denied");
  const [shardIndex, shardCount] = (shard ?? "0/1").split("/").map(Number) as [
    number,
    number,
  ];
  if (!shardCount || shardIndex >= shardCount)
    return { ok: false, error: "shard must be i/n with i < n" };
  const approvedShard = approved.filter(
    (_, i) => i % shardCount === shardIndex,
  );
  const sample = [
    ...(shardIndex === 0 ? denied.slice(0, Math.floor(limit / 2)) : []),
    ...approvedShard.slice(
      0,
      limit -
        (shardIndex === 0 ? Math.min(denied.length, Math.floor(limit / 2)) : 0),
    ),
  ];

  const results: Replayed[] = [];
  let next = 0;
  const worker = async () => {
    for (;;) {
      const r = sample[next++];
      if (!r) return;
      // The column already holds the namespaced "<slug>:<operation>" the live
      // judge path passes, so history lookups match what a real call sees.
      const operation = r.operationId;
      const input = await buildJudgeInput({
        userId,
        slug: r.slug,
        operation,
        args: r.args,
        rule: r.rule,
        strength: r.strength,
        tokenLabel: r.credentialLabel,
        credentialId: r.credentialId,
        before: r.decidedAt ?? r.createdAt,
      });
      if (!ask_judge) {
        results.push({
          id: r.id,
          operation,
          human: r.status === "denied" ? "denied" : "approved",
          judge: "skipped",
          reason: "model skipped",
          ...(details ? { input } : {}),
        });
        continue;
      }
      const j = await askJudge(input);
      const human = r.status === "denied" ? "denied" : "approved";
      results.push(
        !j.ok
          ? {
              id: r.id,
              operation,
              human,
              judge: "error",
              reason: j.error,
              ...(details ? { input } : {}),
            }
          : {
              ...(details ? { input } : {}),
              id: r.id,
              operation,
              human,
              judge: approves(j.verdict) ? "approve" : "escalate",
              risk: j.verdict.risk,
              reason: j.verdict.reason,
            },
      );
    }
  };
  await Promise.all(Array.from({ length: 10 }, worker));

  return replaySummary(results, {
    days,
    skip_days,
    shard,
    details,
    eligibleApproved: approved.length,
    historyRows: rows.length,
    eligible: eligible.length,
    eligibleDenied: denied.length,
  });
}
