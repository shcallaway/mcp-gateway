/**
 * gateway:list_approvals: recent approval history (requests and the batches
 * they belong to) as metadata only, plus per-rule counts, so an agent can see
 * which rules fire most and how they were decided. No arguments, previews or
 * results are returned.
 */

import { and, desc, eq, gte } from "drizzle-orm";
import type { CatalogOperation } from "shared";
import { z } from "zod";

import { db } from "../db/client.js";
import { approvalRequests } from "../db/schema.js";
import { expireStale } from "./store.js";

const listApprovalsInputSchema = z.strictObject({
  days: z
    .number()
    .int()
    .min(1)
    .max(90)
    .default(30)
    .describe("Look back this many days (default 30)"),
  limit: z
    .number()
    .int()
    .min(1)
    .max(2000)
    .default(200)
    .describe("Max individual requests returned, newest first (default 200)"),
  mode: z
    .enum(["enforce", "shadow", "all"])
    .default("all")
    .describe(
      "enforce = calls that waited for the operator; shadow = would-be-gated calls that ran",
    ),
  summary_only: z
    .boolean()
    .default(false)
    .describe("Return only the per-rule summary"),
});

export const listApprovalsOperation: CatalogOperation = {
  operation_id: "list_approvals",
  title: "List recent approval requests (metadata only)",
  description:
    "Recent gated calls: operation_id, server, rule, strength, mode, status, decision method, created/decided " +
    "times and batch id, newest first, plus a summary per server+rule with counts by outcome. No arguments, " +
    "previews or results. Use it to see which approval rules fire most and how they were decided.",
  read_only: true,
  destructive: false,
  input_schema: z.toJSONSchema(listApprovalsInputSchema),
};

/** Rule text without the per-call new_recipient outcome (which names recipients). */
function baseRule(rule: string): string {
  const dash = rule.indexOf(" — ");
  return dash >= 0 ? rule.slice(0, dash) : rule;
}

const median = (xs: number[]) => {
  if (xs.length === 0) return null;
  const sorted = xs.toSorted((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)] ?? null;
};

export async function listApprovals(userId: string, input: unknown) {
  const args = listApprovalsInputSchema.parse(input ?? {});
  await expireStale();
  const since = new Date(Date.now() - args.days * 86_400_000);
  const rows = await db
    .select({
      id: approvalRequests.id,
      operationId: approvalRequests.operationId,
      upstreamSlug: approvalRequests.upstreamSlug,
      rule: approvalRequests.rule,
      strength: approvalRequests.strength,
      mode: approvalRequests.mode,
      status: approvalRequests.status,
      decisionMethod: approvalRequests.decisionMethod,
      decisionVia: approvalRequests.decisionVia,
      credentialLabel: approvalRequests.credentialLabel,
      createdAt: approvalRequests.createdAt,
      decidedAt: approvalRequests.decidedAt,
      batchId: approvalRequests.batchId,
    })
    .from(approvalRequests)
    .where(
      and(
        eq(approvalRequests.userId, userId),
        gte(approvalRequests.createdAt, since),
        ...(args.mode === "all" ? [] : [eq(approvalRequests.mode, args.mode)]),
      ),
    )
    .orderBy(desc(approvalRequests.createdAt))
    .limit(20_000);
  const summary = new Map<
    string,
    {
      server: string;
      rule: string;
      operations: Set<string>;
      total: number;
      by_status: Record<string, number>;
      median_decision_seconds: number[];
    }
  >();
  for (const r of rows) {
    const rule = baseRule(r.rule);
    const key = `${r.upstreamSlug}\u0000${rule}`;
    let s = summary.get(key);
    if (!s) {
      s = {
        server: r.upstreamSlug,
        rule,
        operations: new Set(),
        total: 0,
        by_status: {},
        median_decision_seconds: [],
      };
      summary.set(key, s);
    }
    s.total++;
    s.operations.add(r.operationId);
    s.by_status[r.status] = (s.by_status[r.status] ?? 0) + 1;
    if (r.decidedAt)
      s.median_decision_seconds.push(
        Math.round((r.decidedAt.getTime() - r.createdAt.getTime()) / 1000),
      );
  }
  return {
    since: since.toISOString(),
    total: rows.length,
    summary: [...summary.values()]
      .toSorted((a, b) => b.total - a.total)
      .map((s) => ({
        server: s.server,
        rule: s.rule,
        total: s.total,
        by_status: s.by_status,
        operations: [...s.operations].slice(0, 20),
        median_decision_seconds: median(s.median_decision_seconds),
      })),
    ...(args.summary_only
      ? {}
      : {
          requests: rows.slice(0, args.limit).map((r) => ({
            id: r.id,
            operation_id: r.operationId,
            server: r.upstreamSlug,
            rule: baseRule(r.rule),
            strength: r.strength,
            mode: r.mode,
            status: r.status,
            requested_by: r.credentialLabel,
            created_at: r.createdAt.toISOString(),
            ...(r.decidedAt
              ? {
                  decided_at: r.decidedAt.toISOString(),
                  decision_method: r.decisionMethod,
                  decision_via: r.decisionVia,
                }
              : {}),
            ...(typeof r.batchId === "string" && r.batchId !== ""
              ? { batch_id: r.batchId }
              : {}),
          })),
        }),
  };
}
