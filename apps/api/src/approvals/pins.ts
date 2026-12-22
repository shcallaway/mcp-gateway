/**
 * "Always ask me" pins (PRDs/Approvals app): a pin is a tool no approval mode,
 * auto-approve window or judge may ever wave through (policy.ts `pinned`).
 * This module is the only writer of the `pinned` list outside a whole-policy
 * edit: it changes that one array under a row lock and leaves every other
 * policy field as it was stored.
 *
 * Pinning only tightens, so it needs no step-up. Unpinning loosens: the route
 * demands a fresh passkey step-up (purpose `pins`) before calling `setPin`.
 * A `strong` policy is pinned as a whole and is refused here.
 *
 * Deliberately NOT reachable from MCP: no gateway:* operation, token or
 * credential may read or change pins through this module. Only the Frontend
 * API v1 (his session or the approvals bearer) imports it;
 * scripts/check-auto-approve-guard.ts fails the build otherwise.
 */

import { and, eq } from "drizzle-orm";
import {
  type ApprovalPolicyInput,
  approvalPolicySchema,
  type PinsListV1,
  type PinsServerDetailV1,
} from "shared";

import { db } from "../db/client.js";
import { approvalPolicies, upstreams } from "../db/schema.js";
import { connFromRow } from "../mcp/conn.js";
import { getCatalog, peekCatalog } from "../mcp/upstream.js";
import { forgetPolicies, loadPolicies } from "./policy-store.js";
import { isPinnedTool, matchToolRule } from "./policy.js";

export class PinError extends Error {
  constructor(
    message: string,
    readonly status: 400 | 404 | 409,
    readonly code: string,
    readonly patterns: string[] = [],
  ) {
    super(message);
  }
}

type Rule = PinsListV1["servers"][number]["rules"][number];
type Tool = PinsServerDetailV1["tools"][number];

const CATALOG_TIMEOUT_MS = 6_000;
const DESCRIPTION_MAX = 200;

const isGlob = (entry: string) => entry.includes("*");

/** Servers whose policy can hold a call, or already carries pins. */
function relevant(policy: ApprovalPolicyInput): boolean {
  return (
    policy.strength === "strong" ||
    policy.default !== "none" ||
    Object.values(policy.tools ?? {}).some((rule) => rule !== "never") ||
    (policy.pinned ?? []).length > 0
  );
}

/** First sentence of an upstream description, as plain text. */
function plainDescription(text: string): string {
  const flat = text
    .replace(/```[\s\S]*?```/g, " ")
    .replace(/[`*_#>]/g, "")
    .replace(/\s+/g, " ")
    .trim();
  const sentence = /^.*?[.!?](?=\s|$)/.exec(flat)?.[0] ?? flat;
  return sentence.length > DESCRIPTION_MAX
    ? `${sentence.slice(0, DESCRIPTION_MAX - 1).trimEnd()}…`
    : sentence;
}

function rulesOf(
  pinned: readonly string[],
  names: readonly string[] | null,
): Rule[] {
  return pinned.map((pattern) => ({
    pattern,
    kind: isGlob(pattern) ? ("glob" as const) : ("exact" as const),
    matches: names
      ? names.filter((n) => isPinnedTool([pattern], n)).length
      : null,
  }));
}

/** Whether the policy holds a tool today, ignoring argument conditions. */
function heldBy(
  policy: ApprovalPolicyInput,
  tool: string,
  readOnly: boolean | undefined,
): Tool["held"] {
  const write = readOnly !== true;
  const match = matchToolRule(policy.tools ?? {}, tool);
  if (match) {
    const { rule } = match;
    if (rule === "never") return "never";
    if (rule === "always") return "always";
    if (rule === "writes") return write ? "always" : "never";
    return "sometimes";
  }
  if (policy.default === "all") return "always";
  if (policy.default === "writes") return write ? "always" : "never";
  return "never";
}

async function serverRows(userId: string) {
  const [rows, policies] = await Promise.all([
    db.select().from(upstreams).where(eq(upstreams.userId, userId)),
    loadPolicies(userId),
  ]);
  return rows
    .filter((row) => row.slug !== "gateway")
    .flatMap((row) => {
      const policy = policies.get(row.slug);
      return policy && relevant(policy) ? [{ row, policy }] : [];
    })
    .toSorted((a, b) => a.row.slug.localeCompare(b.row.slug));
}

function pinnedCount(
  names: readonly string[],
  pinned: readonly string[],
  strong: boolean,
): number {
  if (strong) return names.length;
  return names.filter((n) => isPinnedTool(pinned, n)).length;
}

function summaryOf(
  slug: string,
  policy: ApprovalPolicyInput,
  names: readonly string[] | null,
): PinsListV1["servers"][number] {
  const strong = policy.strength === "strong";
  const pinned = policy.pinned ?? [];
  return {
    slug,
    strong,
    rules: rulesOf(pinned, names),
    tool_count: names ? names.length : null,
    pinned_count: names ? pinnedCount(names, pinned, strong) : null,
  };
}

const namesOf = (upstreamId: string): string[] | null =>
  peekCatalog(upstreamId)?.operations.map((op) => op.operation_id) ?? null;

/** Every server that can hold a call, with its pin entries. Counts come from the catalog cache when it is warm. */
export async function listPins(userId: string): Promise<PinsListV1> {
  const servers = await serverRows(userId);
  return {
    servers: servers.map(({ row, policy }) =>
      summaryOf(row.slug, policy, namesOf(row.id)),
    ),
  };
}

function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error("timeout"));
    }, ms);
    promise.then(
      (v) => {
        clearTimeout(timer);
        resolve(v);
      },
      (e: unknown) => {
        clearTimeout(timer);
        reject(e instanceof Error ? e : new Error(String(e)));
      },
    );
  });
}

/** One server's tools with their pin state. */
export async function pinServer(
  userId: string,
  slug: string,
): Promise<PinsServerDetailV1> {
  const found = (await serverRows(userId)).find((s) => s.row.slug === slug);
  if (!found) throw new PinError("no such server", 404, "not_found");
  const { row, policy } = found;
  let catalog = peekCatalog(row.id);
  if (!catalog) {
    try {
      catalog = await withTimeout(
        getCatalog(connFromRow(row)),
        CATALOG_TIMEOUT_MS,
      );
    } catch {
      return {
        ...summaryOf(slug, policy, null),
        tools_status: "unavailable",
        tools: [],
      };
    }
  }
  const ops = catalog.operations;
  const strong = policy.strength === "strong";
  const pinned = policy.pinned;
  const tools: Tool[] = ops.map((op) => {
    const by = strong
      ? []
      : pinned
          .filter((entry) => isPinnedTool([entry], op.operation_id))
          .map((pattern) => ({
            pattern,
            kind: isGlob(pattern) ? ("glob" as const) : ("exact" as const),
          }));
    return {
      name: op.operation_id,
      title: op.title ?? null,
      description: plainDescription(op.description),
      read_only: op.read_only ?? null,
      held: heldBy(policy, op.operation_id, op.read_only),
      pinned: strong || by.length > 0,
      pinned_by: by,
    };
  });
  tools.sort((a, b) => a.name.localeCompare(b.name));
  return {
    ...summaryOf(
      slug,
      policy,
      ops.map((op) => op.operation_id),
    ),
    tools_status: catalog.queryFirst && ops.length === 0 ? "query_first" : "ok",
    tools,
  };
}

export interface SetPinInput {
  slug: string;
  tool: string;
  pinned: boolean;
  removePatterns?: string[] | undefined;
}

export interface SetPinResult {
  pinned: boolean;
  added: string[];
  removed: string[];
  rules: Rule[];
}

/**
 * Add or remove pins for one tool. Only the `pinned` array of the stored
 * policy changes: the row is locked, the stored JSON is copied with that one
 * key replaced, and the result must still pass the policy schema.
 */
export async function setPin(
  userId: string,
  input: SetPinInput,
): Promise<SetPinResult> {
  const result = await db.transaction(async (tx) => {
    const [row] = await tx
      .select()
      .from(approvalPolicies)
      .where(
        and(
          eq(approvalPolicies.userId, userId),
          eq(approvalPolicies.upstreamSlug, input.slug),
        ),
      )
      .for("update");
    if (!row) throw new PinError("no such server", 404, "not_found");
    const stored = row.policy;
    if (stored.strength === "strong")
      throw new PinError(
        "This server asks for every approval with a passkey, so all its tools are pinned as a whole.",
        409,
        "strong_server",
      );
    const current = stored.pinned ?? [];
    const exact = current.filter((e) => e === input.tool);
    const covering = current.filter(
      (e) => isGlob(e) && isPinnedTool([e], input.tool),
    );
    let next = current;
    const added: string[] = [];
    const removed: string[] = [];
    if (input.pinned) {
      if (exact.length === 0 && covering.length === 0) {
        next = [...current, input.tool];
        added.push(input.tool);
      }
    } else {
      const wanted = input.removePatterns ?? [];
      const stray = wanted.filter((p) => !covering.includes(p));
      if (stray.length > 0)
        throw new PinError(
          `${stray.join(", ")} does not cover ${input.tool}`,
          400,
          "bad_pattern",
        );
      const missing = covering.filter((p) => !wanted.includes(p));
      if (missing.length > 0)
        throw new PinError(
          `${input.tool} is pinned by ${missing.join(", ")}`,
          409,
          "covered_by_glob",
          missing,
        );
      const drop = new Set([...exact, ...covering]);
      next = current.filter((e) => !drop.has(e));
      removed.push(...drop);
    }
    if (added.length > 0 || removed.length > 0) {
      const policy = { ...stored, pinned: next };
      if (!approvalPolicySchema.safeParse(policy).success)
        throw new PinError(
          "That would exceed the pin limit for this server; remove a pin first.",
          400,
          "too_many_pins",
        );
      await tx
        .update(approvalPolicies)
        .set({ policy, updatedAt: new Date() })
        .where(eq(approvalPolicies.id, row.id));
    }
    return { next, added, removed };
  });
  forgetPolicies(userId);
  const upstream = (
    await db
      .select({ id: upstreams.id })
      .from(upstreams)
      .where(and(eq(upstreams.userId, userId), eq(upstreams.slug, input.slug)))
  )[0];
  return {
    pinned: isPinnedTool(result.next, input.tool),
    added: result.added,
    removed: result.removed,
    rules: rulesOf(result.next, upstream ? namesOf(upstream.id) : null),
  };
}

/** For the 409 reply: how many tools each glob covers in the cached catalog. */
export async function globReach(
  userId: string,
  slug: string,
  patterns: string[],
): Promise<Array<{ pattern: string; matches: number | null }>> {
  const upstream = (
    await db
      .select({ id: upstreams.id })
      .from(upstreams)
      .where(and(eq(upstreams.userId, userId), eq(upstreams.slug, slug)))
  )[0];
  const names = upstream ? namesOf(upstream.id) : null;
  return patterns.map((pattern) => ({
    pattern,
    matches: names
      ? names.filter((n) => isPinnedTool([pattern], n)).length
      : null,
  }));
}
