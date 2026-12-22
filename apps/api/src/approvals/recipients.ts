import { createHash, createHmac } from "node:crypto";
/**
 * new_recipient approval rules: who a send reaches, and whether that
 * recipient is already known for the server.
 *
 * A rule names the arguments that identify the recipient (`keys`), or the
 * gateway falls back to built-in keys for well-known send tools. Optionally a
 * read-only `lookup` on the same server resolves a handle (a draft id) into
 * the fields that carry the recipient. Every recipient value found must
 * already be in `known_recipients` for the call to run unapproved; an unknown
 * value, no value at all, a failed lookup or a tool without keys all gate
 * (fail closed). Approved sends that succeed record their values; ungated
 * sends refresh last_seen.
 *
 * Only keyed hashes are stored: HMAC-SHA256 under a key derived from
 * ENCRYPTION_KEY over the normalized value, so the table never holds an
 * address or conversation id in the clear.
 */

import { and, eq, inArray, sql } from "drizzle-orm";
import type { ApprovalRecipientSpec } from "shared";

import { config } from "../config.js";
import { db } from "../db/client.js";
import { knownRecipients } from "../db/schema.js";
import { required } from "../guards.js";
import { describeError } from "../log.js";
import { argValue, type GateDecision } from "./policy.js";
import { looksSecret } from "./redact.js";

/**
 * Built-in recipient keys for known send tools, used by a bare
 * `"when": "new_recipient"`. Matched on the tool name plus the server slug.
 */
const BUILTIN_RECIPIENT_KEYS: Array<{
  slug: RegExp;
  tool: string;
  spec: ApprovalRecipientSpec;
}> = [
  // Superhuman Mail sends a draft by id only: resolve its recipients first.
  // Email recipients (not the thread) are the identity: forwards reuse the
  // source thread id, so a thread key would let a forward reach anyone.
  {
    slug: /^superhuman/,
    tool: "send_draft",
    spec: {
      keys: ["to", "cc", "bcc"],
      lookup: {
        operation: "get_draft",
        args: { draft_id: "draft_id", acting_email: "acting_email" },
      },
    },
  },
  { slug: /^linkedin/, tool: "messages_send", spec: { keys: ["thread_id"] } },
  {
    slug: /^linkedin/,
    tool: "invitations_send",
    spec: { keys: ["provider_user_id"] },
  },
  { slug: /^x$/, tool: "send_message", spec: { keys: ["conversation_id"] } },
  { slug: /^x-/, tool: "send_chat_message", spec: { keys: ["id"] } },
  { slug: /^x-/, tool: "send_chat_typing_indicator", spec: { keys: ["id"] } },
  { slug: /^whatsapp/, tool: "send_message", spec: { keys: ["chat_id"] } },
  {
    slug: /^slack/,
    tool: "slack_send_message",
    spec: { keys: ["channel_id"] },
  },
  {
    slug: /^slack/,
    tool: "slack_send_message_draft",
    spec: { keys: ["channel_id"] },
  },
];

export function builtinRecipientSpec(
  slug: string,
  tool: string,
): ApprovalRecipientSpec | null {
  return (
    BUILTIN_RECIPIENT_KEYS.find((b) => b.tool === tool && b.slug.test(slug))
      ?.spec ?? null
  );
}

/** Read-only call on the same server: resolves a lookup into its JSON result. */
export type RecipientLookup = (
  operation: string,
  args: Record<string, unknown>,
) => Promise<unknown>;

export interface RecipientValue {
  path: string;
  value: string;
}

const MAX_VALUE_LENGTH = 1000;
const MAX_VALUES = 100;

/** Normalized recipient value, or null when it can't serve as a key. */
function normalizeRecipient(raw: string): string | null {
  let v = raw.trim();
  const angle = /<([^<>\s]+@[^<>\s]+)>/.exec(v);
  if (typeof angle?.[1] === "string" && angle[1] !== "") v = angle[1];
  if (v.includes("@")) v = v.toLowerCase();
  if (!v || v.length > MAX_VALUE_LENGTH) return null;
  return v;
}

/**
 * Recipient values at `keys` in `source`. Arrays count element by element;
 * objects contribute their email/address/id. `invalid` = a value present but
 * unusable (wrong type, empty, too long): the call must gate.
 */
export function extractRecipients(
  source: unknown,
  keys: string[],
): { values: RecipientValue[]; invalid: boolean } {
  const values: RecipientValue[] = [];
  let invalid = false;
  const seen = new Set<string>();
  for (const path of keys) {
    const raw = argValue(source, path);
    if (raw === undefined || raw === null) continue;
    const list = Array.isArray(raw) ? raw : [raw];
    for (const item of list) {
      let text: string | null = null;
      if (typeof item === "string" || typeof item === "number")
        text = String(item);
      else if (item !== null && typeof item === "object") {
        const o = item as Record<string, unknown>;
        const pick = o.email ?? o.address ?? o.id;
        if (typeof pick === "string" || typeof pick === "number")
          text = String(pick);
      }
      const value = text === null ? null : normalizeRecipient(text);
      if (value === null) {
        invalid = true;
        continue;
      }
      if (seen.has(value)) continue;
      seen.add(value);
      values.push({ path, value });
      if (values.length > MAX_VALUES) invalid = true;
    }
  }
  return { values, invalid };
}

const hmacKey = createHash("sha256")
  .update(`known-recipients:v1:${config.ENCRYPTION_KEY}`)
  .digest();

export function recipientHash(value: string): string {
  return createHmac("sha256", hmacKey).update(value).digest("hex");
}

/** Short display form for an approval card (never a secret-looking value). */
function shownValue(value: string): string {
  if (looksSecret(value)) return "[masked]";
  return value.length > 80 ? `${value.slice(0, 80)}…` : value;
}

function display(v: RecipientValue): string {
  return `${v.path}=${shownValue(v.value)}`;
}

export function describeRecipients(values: RecipientValue[]): string {
  const head = values.slice(0, 5).map(display).join(", ");
  return values.length > 5 ? `${head} (+${values.length - 5} more)` : head;
}

async function knownHashes(
  userId: string,
  slug: string,
  hashes: string[],
): Promise<Set<string>> {
  if (hashes.length === 0) return new Set();
  const rows = await db
    .select({ keyHash: knownRecipients.keyHash })
    .from(knownRecipients)
    .where(
      and(
        eq(knownRecipients.userId, userId),
        eq(knownRecipients.upstreamSlug, slug),
        inArray(knownRecipients.keyHash, hashes),
      ),
    );
  return new Set(rows.map((r) => r.keyHash));
}

/** Where a new_recipient spec reads its values from, after any lookup. */
async function recipientSource(
  spec: ApprovalRecipientSpec,
  input: unknown,
  lookup: RecipientLookup | undefined,
): Promise<{ source: unknown } | { error: string }> {
  if (!spec.lookup) return { source: input };
  if (!lookup) return { error: "recipient lookup unavailable here" };
  const args: Record<string, unknown> = {};
  for (const [target, path] of Object.entries(spec.lookup.args)) {
    const value = argValue(input, path);
    if (value !== undefined && value !== null) args[target] = value;
  }
  if (Object.keys(args).length === 0)
    return { error: "the call has no argument to look its recipient up by" };
  try {
    return { source: await lookup(spec.lookup.operation, args) };
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    return {
      error: `recipient lookup ${spec.lookup.operation} failed: ${reason.slice(0, 160)}`,
    };
  }
}

export interface RecipientResolution {
  decision: GateDecision;
  /** Every recipient value found (for explain), known or not. */
  values: RecipientValue[];
  unknown: RecipientValue[];
}

/**
 * Finish a provisional new_recipient decision: ungated when every recipient
 * value is known for this server, else gated naming the new ones. Any
 * failure gates (fail closed).
 */
export async function resolveRecipients(
  userId: string,
  slug: string,
  call: { tool: string; input: unknown },
  decision: GateDecision,
  lookup?: RecipientLookup,
): Promise<RecipientResolution> {
  if (!decision.recipient) return { decision, values: [], unknown: [] };
  const gate = (why: string): RecipientResolution => ({
    decision: { ...decision, gated: true, rule: `${decision.rule} — ${why}` },
    values: [],
    unknown: [],
  });
  const spec = decision.recipient.spec ?? builtinRecipientSpec(slug, call.tool);
  if (!spec) return gate("no recipient keys for this tool, so every call asks");
  try {
    const found = await recipientSource(spec, call.input, lookup);
    if ("error" in found) return gate(found.error);
    const { values, invalid } = extractRecipients(found.source, spec.keys);
    if (invalid) return gate("recipient value can't be checked");
    if (values.length === 0)
      return gate(`no recipient in the call (${spec.keys.join(", ")})`);
    const hashes = values.map((v) => recipientHash(v.value));
    const known = await knownHashes(userId, slug, hashes);
    const unknown = values.filter(
      (_, i) => !known.has(required(hashes[i], "hash")),
    );
    if (unknown.length > 0)
      return {
        decision: {
          ...decision,
          gated: true,
          rule: `${decision.rule} — new recipient: ${describeRecipients(unknown)}`,
          recipientKeys: hashes,
        },
        values,
        unknown,
      };
    return {
      decision: {
        ...decision,
        gated: false,
        rule: `${decision.rule} — known recipient${values.length > 1 ? "s" : ""}`,
        recipientKeys: hashes,
      },
      values,
      unknown,
    };
  } catch (err) {
    const reference = crypto.randomUUID();
    console.error(
      `[approvals:${reference}] recipient check failed for ${slug}:${call.tool}`,
      describeError(err),
    );
    return gate(`recipient check failed (reference ${reference})`);
  }
}

/**
 * Record recipients a send reached: new rows keep `source` and first_seen;
 * existing rows refresh last_seen. Returns rows written; never throws.
 */
export async function recordRecipients(
  userId: string,
  slug: string,
  hashes: string[] | null | undefined,
  source: "approved" | "sent" | "shadow" | "history",
  at: Date = new Date(),
): Promise<number> {
  const unique = [...new Set(hashes ?? [])];
  if (unique.length === 0) return 0;
  try {
    const rows = await db
      .insert(knownRecipients)
      .values(
        unique.map((keyHash) => ({
          userId,
          upstreamSlug: slug,
          keyHash,
          source,
          firstSeenAt: at,
          lastSeenAt: at,
        })),
      )
      .onConflictDoUpdate({
        target: [
          knownRecipients.userId,
          knownRecipients.upstreamSlug,
          knownRecipients.keyHash,
        ],
        set: {
          lastSeenAt: sql`greatest(${knownRecipients.lastSeenAt}, excluded.last_seen_at)`,
        },
      })
      .returning({ keyHash: knownRecipients.keyHash });
    return rows.length;
  } catch (err) {
    console.error(
      `[approvals] recording known recipients for ${slug} failed`,
      describeError(err),
    );
    return 0;
  }
}

/** Keep a server's known recipients attached when its slug is renamed. */
export async function renameRecipientSlug(
  userId: string,
  from: string,
  to: string,
): Promise<void> {
  if (from === to) return;
  await db
    .update(knownRecipients)
    .set({ upstreamSlug: to })
    .where(
      and(
        eq(knownRecipients.userId, userId),
        eq(knownRecipients.upstreamSlug, from),
      ),
    );
}
