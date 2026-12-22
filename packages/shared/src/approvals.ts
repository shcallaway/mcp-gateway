import { z } from "zod";

/**
 * Tool-approval policy for one server (PRDs/MCP gateway tool approvals).
 * Set at registration (`approval` on add_server/update_server) or on the
 * approvals page. Matching: exact tool name > glob (most literal characters
 * wins) > server default.
 */

const scalar = z.union([z.string(), z.number(), z.boolean()]);

/** Longest argument value a `matches` condition is evaluated against. */
export const MAX_MATCH_INPUT_LENGTH = 4096;

// A quantified group that itself contains a quantifier or an alternation —
// (a+)+, (\w*\s?)*, (a|ab)+, (x{1,9})+ — the shapes behind catastrophic
// backtracking in JavaScript's RegExp engine.
const NESTED_QUANTIFIER = /\((?:[^()\\]|\\.)*[+*}|](?:[^()\\]|\\.)*\)\s*[+*{]/;

/**
 * Whether `pattern` is acceptable for an approval `matches` condition: it must
 * compile, and may not use backreferences or nested/alternating quantified
 * groups (policies run on every gated call, so a pathological pattern plus a
 * crafted argument must not be able to stall the event loop).
 */
export function isSafeMatchPattern(pattern: string): boolean {
  if (pattern.length > 500) return false;
  try {
    RegExp(pattern);
  } catch {
    return false;
  }
  if (/\\[1-9]|\\k</.test(pattern)) return false;
  return !NESTED_QUANTIFIER.test(pattern);
}

/** Most values an `in` condition may list. */
export const MAX_IN_VALUES = 100;
/** Most values a `not_in` condition may list (allowlists run larger). */
export const MAX_NOT_IN_VALUES = 1000;
/** Most conditions one `all` combinator may hold. */
export const MAX_ALL_CONDITIONS = 10;
/** Most conditions one `any` combinator may hold. */
export const MAX_ANY_CONDITIONS = 10;

/**
 * Argument condition: gate only when the named argument matches. `not_in`
 * holds when the argument is missing or not one of the listed values, so an
 * allowlist fails closed (anything off the list gates).
 */
export const approvalArgConditionSchema = z
  .strictObject({
    arg: z.string().min(1).max(200),
    equals: scalar.optional(),
    matches: z
      .string()
      .max(500)
      .refine(isSafeMatchPattern, {
        error:
          "matches must be a valid regex without backreferences or nested quantifiers (e.g. (a+)+)",
      })
      .optional(),
    in: z.array(scalar).max(MAX_IN_VALUES).optional(),
    not_in: z
      .array(z.union([z.string().max(500), z.number(), z.boolean()]))
      .min(1)
      .max(MAX_NOT_IN_VALUES)
      .optional(),
  })
  .refine(
    (v) =>
      [
        v.equals !== undefined,
        v.matches !== undefined,
        v.in !== undefined,
        v.not_in !== undefined,
      ].filter(Boolean).length === 1,
    { error: "exactly one of equals, matches, in, not_in is required" },
  );

/**
 * Built-in named conditions. `new_recipient` checks the call's recipient
 * against the server's known-recipients store, using the gateway's built-in
 * recipient keys for that tool (calls on a tool without built-in keys always
 * gate). `outside_owner` has no lookup yet and fails closed: it gates every
 * call it's attached to.
 */
export const approvalNamedConditionSchema = z.enum([
  "new_recipient",
  "outside_owner",
]);

/** Dotted path into a call's arguments (or a lookup result), e.g. `thread_id`, `draft.to`. */
export const recipientKeyPathSchema = z
  .string()
  .min(1)
  .max(200)
  .regex(
    /^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$/,
    "key paths: dotted argument names (letters, digits, _ -)",
  );

/**
 * Optional read-only lookup that resolves the recipient when the call only
 * carries a handle (e.g. a draft id): `operation` on the same server is called
 * with `args` (target argument name -> path into the call's arguments) and
 * the keys are read from its JSON result. The operation must be marked
 * read-only in the server's catalog; any lookup failure gates the call.
 */
export const approvalRecipientLookupSchema = z.strictObject({
  operation: z
    .string()
    .min(1)
    .max(200)
    .regex(/^[A-Za-z0-9_.\-/]+$/, "operation: letters, digits, _ . - /"),
  args: z
    .record(
      z
        .string()
        .min(1)
        .max(100)
        .regex(
          /^[A-Za-z0-9_-]+$/,
          "lookup argument names: letters, digits, _ -",
        ),
      recipientKeyPathSchema,
    )
    .refine((v) => Object.keys(v).length >= 1 && Object.keys(v).length <= 10, {
      error: "lookup args needs 1..10 entries",
    }),
});

/**
 * `new_recipient` with explicit recipient keys: the arguments (or lookup
 * result fields) that identify who the call reaches. Every value found must
 * already be known for the server, else the call gates; a call with no value
 * at all gates too (fail closed). Array values count element by element
 * (to/cc/bcc), email addresses compare case-insensitively.
 */
export const approvalNewRecipientConditionSchema = z.strictObject({
  new_recipient: z.strictObject({
    keys: z.array(recipientKeyPathSchema).min(1).max(10),
    lookup: approvalRecipientLookupSchema.optional(),
  }),
});

/** One condition that isn't a combinator. */
export const approvalLeafConditionSchema = z.union([
  approvalNamedConditionSchema,
  approvalNewRecipientConditionSchema,
  approvalArgConditionSchema,
]);

const isRecipientCondition = (c: unknown) =>
  c === "new_recipient" ||
  (typeof c === "object" && c !== null && "new_recipient" in c);

/**
 * What an `any` member may be: an argument condition or `outside_owner`.
 * `new_recipient` is not allowed inside `any`: it is settled after the pure
 * pass by the known-recipients store, and a provisional "holds" there would
 * let a known recipient ungate a call that another member already gates.
 */
export const approvalAnyLeafSchema = z.union([
  z.literal("outside_owner"),
  approvalArgConditionSchema,
]);

/**
 * `any` combinator: holds when at least one listed condition holds, e.g.
 * `{"any":[{"arg":"a","matches":"."},{"arg":"b","not_in":["x"]}]}`. Members
 * are argument conditions (no nesting, no new_recipient). Use it inside `all`
 * for "gate when A and (B or C)".
 */
export const approvalAnyConditionSchema = z.strictObject({
  any: z.array(approvalAnyLeafSchema).min(1).max(MAX_ANY_CONDITIONS),
});

/**
 * `all` combinator: gate only when every listed condition holds. Members are
 * leaves or one level of `any` (all -> any -> leaves), with at most one
 * new_recipient among the leaves, e.g.
 * `{"all":[{"new_recipient":{"keys":["channel_id"]}},{"arg":"channel_id","not_in":[...]}]}`
 * asks for a first send to anything off the allowlist.
 */
export const approvalAllConditionSchema = z.strictObject({
  all: z
    .array(z.union([approvalLeafConditionSchema, approvalAnyConditionSchema]))
    .min(1)
    .max(MAX_ALL_CONDITIONS)
    .refine((v) => v.filter(isRecipientCondition).length <= 1, {
      error: "all may hold at most one new_recipient condition",
    }),
});

export const approvalConditionSchema = z.union([
  approvalLeafConditionSchema,
  approvalAnyConditionSchema,
  approvalAllConditionSchema,
]);

export const approvalToolRuleSchema = z.union([
  /** never: not gated; always: always gated; writes: gated unless readOnlyHint is true. */
  z.enum(["never", "always", "writes"]),
  z.strictObject({
    when: approvalConditionSchema,
  }),
]);

export const approvalDefaultSchema = z.enum(["none", "writes", "all"]);
export const approvalStrengthSchema = z.enum(["any", "strong"]);

export const approvalPolicySchema = z.strictObject({
  default: approvalDefaultSchema.default("none"),
  tools: z
    .record(
      z
        .string()
        .min(1)
        .max(200)
        .regex(
          /^[A-Za-z0-9_.*:\-/]+$/,
          "tool names/globs: letters, digits, _ . - / : *",
        ),
      approvalToolRuleSchema,
    )
    .default({}),
  /**
   * Web is always available. Existing no-webhook and no-discord flags both
   * opt out of delegated approvals. Retain legacy values for compatibility.
   */
  methods: z
    .array(z.string().min(1).max(40))
    .max(10)
    .default(["web", "discord"]),
  /** strong = passkey step-up on the web page is required to approve. */
  strength: approvalStrengthSchema.default("any"),
  /**
   * Tool names/globs no approval mode may wave through (PRDs/MCP gateway
   * approval modes, "Deterministic floor"): read-only keeps them gated and auto
   * never sends them to the judge. A `strong` policy is pinned as a whole.
   * Omitting the list on an update_server clears the pins, like any rule.
   */
  pinned: z
    .array(
      z
        .string()
        .min(1)
        .max(200)
        .regex(
          /^[A-Za-z0-9_.*:\-/]+$/,
          "tool names/globs: letters, digits, _ . - / : *",
        ),
    )
    .max(100)
    .default([]),
  /** Max "approve similar" window, e.g. "30m" (grants arrive in phase 2). */
  grant_ttl: z
    .string()
    .regex(/^\d+(s|m|h)$/, 'duration like "30m"')
    .optional(),
});

export type ApprovalPolicy = z.infer<typeof approvalPolicySchema>;
export type ApprovalPolicyInput = z.input<typeof approvalPolicySchema>;
export type ApprovalToolRule = z.infer<typeof approvalToolRuleSchema>;
export type ApprovalCondition = z.infer<typeof approvalConditionSchema>;
export type ApprovalLeafCondition = z.infer<typeof approvalLeafConditionSchema>;
export type ApprovalAnyCondition = z.infer<typeof approvalAnyConditionSchema>;
export type ApprovalRecipientSpec = z.infer<
  typeof approvalNewRecipientConditionSchema
>["new_recipient"];

/**
 * Most calls one execute_batch may hold. One approval should cover a whole
 * campaign (e.g. ~185 scheduled posts); items run sequentially in the
 * background, so size only affects run time. Every selection a frontend can
 * submit (batch options/decision, multi-select) shares this cap, so a batch
 * the gateway accepts can always be approved in one decision.
 */
export const MAX_BATCH_ITEMS = 200;

// ---- approval modes (PRDs/MCP gateway approval modes) ---------------------------

/**
 * How much the gateway trusts one token right now. `policy` is the normal
 * behaviour (no row); the others loosen it for a limited time.
 */
export const approvalModeSchema = z.enum([
  "policy",
  "read-only",
  "auto",
  "yolo",
]);
export type ApprovalModeName = z.infer<typeof approvalModeSchema>;

/** Modes that loosen the policy (an active row exists while one is on). */
export const looseApprovalModeSchema = z.enum(["read-only", "auto", "yolo"]);
export type LooseApprovalMode = z.infer<typeof looseApprovalModeSchema>;

/** Default and maximum lifetime per mode, in seconds. Expiry returns to `policy`. */
export const APPROVAL_MODE_TTL_SECONDS: Record<
  LooseApprovalMode,
  { default: number; max: number }
> = {
  "read-only": { default: 7 * 86_400, max: 7 * 86_400 },
  auto: { default: 86_400, max: 86_400 },
  yolo: { default: 3_600, max: 8 * 3_600 },
};

const TTL_UNIT_SECONDS: Record<string, number> = { m: 60, h: 3_600, d: 86_400 };

/** "30m", "1h", "7d" -> seconds, or null when malformed. */
export function parseModeTtl(ttl: string): number | null {
  const m = /^(\d{1,4})(m|h|d)$/.exec(ttl);
  if (!m) return null;
  const unit = TTL_UNIT_SECONDS[m[2] ?? ""];
  if (unit === undefined) return null;
  return Number(m[1]) * unit;
}
