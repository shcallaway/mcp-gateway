/**
 * Pure policy matcher: decides whether one call needs approval.
 * Precedence: exact tool name > glob (most literal characters wins, ties
 * broken by pattern text) > server default. `writes` gates every tool whose
 * readOnlyHint isn't exactly true, so unlabeled tools count as writes.
 */

import {
  type ApprovalAnyCondition,
  type ApprovalCondition,
  type ApprovalLeafCondition,
  type ApprovalPolicyInput,
  type ApprovalRecipientSpec,
  type ApprovalToolRule,
  isSafeMatchPattern,
  MAX_MATCH_INPUT_LENGTH,
} from "shared";

export interface CallFacts {
  /** Operation id without the server prefix. */
  tool: string;
  /** Catalog readOnlyHint; undefined = unlabeled (treated as a write). */
  readOnly: boolean | undefined;
  input: unknown;
}

export interface GateDecision {
  gated: boolean;
  /** Human-readable rule that matched, e.g. `tools["delete_*"]: always`. */
  rule: string;
  strength: "any" | "strong";
  /**
   * Set when a new_recipient rule matched: the decision is provisional (gated)
   * until approvals/recipients.ts checks the known-recipients store. `spec`
   * null = the gateway's built-in keys for this tool.
   */
  recipient?: { spec: ApprovalRecipientSpec | null };
  /** Keyed hashes of the call's recipient values (after that check). */
  recipientKeys?: string[];
  /** The tool is on the policy's `pinned` list: no approval mode waves it through. */
  pinned?: boolean;
  /** The matched rule uses `outside_owner`: auto mode never judges it. */
  outsideOwner?: boolean;
}

function globToRegExp(glob: string): RegExp {
  const escaped = glob.replace(/[.+?^${}()|[\]\\/]/g, "\\$&");
  return new RegExp(`^${escaped.replace(/\*/g, ".*")}$`);
}

export function matchToolRule(
  tools: Record<string, ApprovalToolRule>,
  tool: string,
): { pattern: string; rule: ApprovalToolRule } | null {
  const exact = tools[tool];
  if (exact !== undefined) return { pattern: tool, rule: exact };
  let best: {
    pattern: string;
    rule: ApprovalToolRule;
    literal: number;
  } | null = null;
  for (const [pattern, rule] of Object.entries(tools)) {
    if (!pattern.includes("*")) continue;
    if (!globToRegExp(pattern).test(tool)) continue;
    const literal = pattern.replace(/\*/g, "").length;
    if (
      !best ||
      literal > best.literal ||
      (literal === best.literal && pattern < best.pattern)
    )
      best = { pattern, rule, literal };
  }
  return best ? { pattern: best.pattern, rule: best.rule } : null;
}

export function argValue(input: unknown, path: string): unknown {
  let cur: unknown = input;
  for (const key of path.split(".")) {
    if (cur === null || typeof cur !== "object") return undefined;
    cur = (cur as Record<string, unknown>)[key];
  }
  return cur;
}

/**
 * Whether a condition holds for this call's input. `all` holds when every
 * member does, `any` when at least one does; new_recipient/named leaves count
 * as holding here and are settled afterwards by the recipient check.
 */
export function conditionHolds(
  when: ApprovalCondition,
  input: unknown,
): boolean {
  if (typeof when === "object" && "all" in when)
    return when.all.every((member) => conditionHolds(member, input));
  if (typeof when === "object" && "any" in when)
    return when.any.some((leaf) => leafHolds(leaf, input));
  return leafHolds(when, input);
}

function leafHolds(
  when: ApprovalLeafCondition | ApprovalAnyCondition["any"][number],
  input: unknown,
): boolean {
  // Named and new_recipient conditions need per-server lookups, done after
  // this pure pass (approvals/recipients.ts); outside_owner has none yet.
  // Either way this pass fails closed.
  if (typeof when === "string") return true;
  if ("new_recipient" in when) return true;
  const value = argValue(input, when.arg);
  if (when.equals !== undefined) return value === when.equals;
  if (when.in !== undefined)
    return when.in.some((candidate) => candidate === value);
  // Missing or non-scalar values are never on the list, so they gate.
  if (when.not_in !== undefined)
    return !when.not_in.some((candidate) => candidate === value);
  if (when.matches !== undefined) {
    if (typeof value !== "string") return false;
    // Fail closed (gate) rather than run an unsafe pattern or a huge input
    // through the backtracking engine; stored policies predating the schema
    // check are screened here too.
    if (
      value.length > MAX_MATCH_INPUT_LENGTH ||
      !isSafeMatchPattern(when.matches)
    )
      return true;
    try {
      return new RegExp(when.matches).test(value);
    } catch {
      return true; // invalid pattern: fail closed
    }
  }
  return true;
}

/** new_recipient spec of a condition: object form, null = built-in keys, undefined = not new_recipient. */
function recipientSpecOf(
  when: ApprovalCondition,
): ApprovalRecipientSpec | null | undefined {
  if (when === "new_recipient") return null;
  if (typeof when !== "object") return undefined;
  if ("new_recipient" in when) return when.new_recipient;
  if ("all" in when) {
    // The schema allows at most one new_recipient leaf per `all`, and none
    // inside `any`.
    for (const leaf of when.all) {
      const spec = recipientSpecOf(leaf);
      if (spec !== undefined) return spec;
    }
  }
  return undefined;
}

/** Lists longer than this are shown as a count in rule labels. */
const LABEL_LIST_LIMIT = 5;

/**
 * JSON for a condition in a rule label, with long in/not_in lists replaced by
 * a count: labels are stored (truncated) on every request row and shown on
 * the approvals app, so a 400-entry allowlist must not crowd out the outcome.
 */
export function conditionLabel(when: ApprovalCondition): string {
  const compact = (
    c: ApprovalCondition | ApprovalAnyCondition["any"][number],
  ): unknown => {
    if (typeof c !== "object") return c;
    if ("all" in c) return { all: c.all.map(compact) };
    if ("any" in c) return { any: c.any.map(compact) };
    if (!("arg" in c)) return c;
    const out: Record<string, unknown> = { ...c };
    for (const key of ["in", "not_in"] as const) {
      const list = c[key];
      if (list && list.length > LABEL_LIST_LIMIT)
        out[key] = `<${list.length} values>`;
    }
    return out;
  };
  return JSON.stringify(compact(when));
}

const isWrite = (readOnly: boolean | undefined) => readOnly !== true;

/** Whether `tool` is on a policy's `pinned` list (exact name or glob). */
export function isPinnedTool(
  pinned: readonly string[] | undefined,
  tool: string,
): boolean {
  return (pinned ?? []).some(
    (entry) =>
      entry === tool || (entry.includes("*") && globToRegExp(entry).test(tool)),
  );
}

/** Whether a condition (or any member of a combinator) is `outside_owner`. */
function usesOutsideOwner(when: ApprovalCondition): boolean {
  if (when === "outside_owner") return true;
  if (typeof when !== "object") return false;
  if ("all" in when) return when.all.some((m) => usesOutsideOwner(m));
  if ("any" in when) return when.any.some((m) => m === "outside_owner");
  return false;
}

export function evaluatePolicy(
  policy: ApprovalPolicyInput | null | undefined,
  call: CallFacts,
): GateDecision {
  const decision = evaluateRule(policy, call);
  if (!policy) return decision;
  const match = matchToolRule(policy.tools ?? {}, call.tool);
  return {
    ...decision,
    ...(isPinnedTool(policy.pinned, call.tool) ? { pinned: true } : {}),
    ...(match &&
    typeof match.rule === "object" &&
    usesOutsideOwner(match.rule.when)
      ? { outsideOwner: true }
      : {}),
  };
}

function evaluateRule(
  policy: ApprovalPolicyInput | null | undefined,
  call: CallFacts,
): GateDecision {
  const strength = policy?.strength ?? "any";
  if (!policy) return { gated: false, rule: "no policy", strength };
  const match = matchToolRule(policy.tools ?? {}, call.tool);
  if (match) {
    const { pattern, rule } = match;
    const label = `tools["${pattern}"]: ${
      typeof rule === "string" ? rule : `when ${conditionLabel(rule.when)}`
    }`;
    if (rule === "never") return { gated: false, rule: label, strength };
    if (rule === "always") return { gated: true, rule: label, strength };
    if (rule === "writes")
      return { gated: isWrite(call.readOnly), rule: label, strength };
    const gated = conditionHolds(rule.when, call.input);
    // Only a call the other conditions already gate goes on to the recipient
    // check: in an `all`, a false leaf settles the decision as ungated.
    const recipient = gated ? recipientSpecOf(rule.when) : undefined;
    return {
      gated,
      rule: label,
      strength,
      ...(recipient !== undefined ? { recipient: { spec: recipient } } : {}),
    };
  }
  const label = `default: ${policy.default}`;
  if (policy.default === "all") return { gated: true, rule: label, strength };
  if (policy.default === "writes")
    return { gated: isWrite(call.readOnly), rule: label, strength };
  return { gated: false, rule: label, strength };
}
