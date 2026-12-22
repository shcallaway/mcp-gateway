import { and, eq, sql } from "drizzle-orm";
/**
 * Backfill known_recipients from sends that already ran after an approval,
 * so conversations the operator has already approved don't ask once more. Runs
 * at boot; idempotent (existing rows only refresh last_seen).
 *
 * Source per row: the redacted args preview for argument keys, or the stored
 * (sealed) result for lookup-based keys. Masked or truncated preview values
 * are skipped, never guessed.
 */

import { db } from "../db/client.js";
import { approvalRequests, knownRecipients } from "../db/schema.js";
import { describeError } from "../log.js";
import { isNonEmpty } from "../strings.js";
import { loadPolicies } from "./policy-store.js";
import { evaluatePolicy } from "./policy.js";
import {
  builtinRecipientSpec,
  extractRecipients,
  recipientHash,
  recordRecipients,
} from "./recipients.js";
import { readResult } from "./store.js";

const UNUSABLE = /^\[masked\]$|^\[nested\]$|… \[\d+ more chars\]$/;

function resultJson(text: string | undefined): unknown {
  if (!isNonEmpty(text)) return undefined;
  const start = text.search(/[[{]/);
  if (start < 0) return undefined;
  try {
    return JSON.parse(text.slice(start));
  } catch {
    return undefined;
  }
}

async function seedKnownRecipientsFromHistory(): Promise<void> {
  const rows = await db
    .select()
    .from(approvalRequests)
    .where(
      and(
        eq(approvalRequests.mode, "enforce"),
        eq(approvalRequests.status, "done"),
        sql`${approvalRequests.resultIsError} is not true`,
      ),
    );
  const perSlug = new Map<string, { sends: number; keys: Set<string> }>();
  for (const row of rows) {
    const slug = row.upstreamSlug;
    if (slug === "gateway") continue;
    const tool = row.operationId.slice(slug.length + 1);
    const policy = (await loadPolicies(row.userId)).get(slug) ?? null;
    const decision = evaluatePolicy(policy, {
      tool,
      readOnly: row.readOnlyHint ?? undefined,
      input: row.argsPreview,
    });
    // The current rule's explicit keys, else the built-in keys for the tool
    // (also covers sends approved under an older, non-recipient rule).
    const spec = decision.recipient?.spec ?? builtinRecipientSpec(slug, tool);
    if (!spec) continue;
    const source = spec.lookup
      ? resultJson(readResult(row)?.content[0]?.text)
      : row.argsPreview;
    const { values } = extractRecipients(source, spec.keys);
    const usable = values.filter((v) => !UNUSABLE.test(v.value));
    if (usable.length === 0) continue;
    const hashes = usable.map((v) => recipientHash(v.value));
    await recordRecipients(
      row.userId,
      slug,
      hashes,
      "history",
      row.executedAt ?? row.createdAt,
    );
    const entry = perSlug.get(slug) ?? { sends: 0, keys: new Set<string>() };
    entry.sends += 1;
    for (const h of hashes) entry.keys.add(h);
    perSlug.set(slug, entry);
  }
  const summary = [...perSlug.entries()]
    .map(([slug, e]) => `${slug}=${e.keys.size} from ${e.sends} sends`)
    .join(", ");
  const [total] = await db
    .select({ n: sql<number>`count(*)::int` })
    .from(knownRecipients);
  console.log(
    `[known-recipients] history seed: ${summary || "nothing to seed"}; ${total?.n ?? 0} known recipient keys stored`,
  );
}

export function startKnownRecipientSeed(): void {
  setTimeout(() => {
    seedKnownRecipientsFromHistory().catch((err: unknown) => {
      console.error(
        "[known-recipients] history seed failed",
        describeError(err),
      );
    });
  }, 8_000);
}
