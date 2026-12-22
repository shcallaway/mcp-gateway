import { createHash, randomBytes, randomUUID } from "node:crypto";

import { and, eq, gt, isNull, lt, or } from "drizzle-orm";
import { z } from "zod";

import { db } from "../db/client.js";
import { account, approverKeys, user } from "../db/schema.js";
import { OIDC_PROVIDER_ID } from "../oidc.js";

export const APPROVER_PREFIX = "aprkey_";
export const MAX_APPROVER_TTL_HOURS = 90 * 24;
export const approverLabel = z
  .string()
  .regex(/^[a-z][a-z0-9_-]{0,39}$/)
  .refine(
    (label) => !["web", "passkey", "auto", "ai", "yolo", "pin"].includes(label),
  );
export const DEFAULT_APPROVER_TTL_HOURS = 30 * 24;
const hash = (key: string) => createHash("sha256").update(key).digest("hex");

export async function linkedApprovalsAccount(userId: string) {
  const rows = await db
    .select({ id: account.id })
    .from(account)
    .where(
      and(eq(account.userId, userId), eq(account.providerId, OIDC_PROVIDER_ID)),
    )
    .limit(2);
  return rows.length === 1 ? (rows[0]?.id ?? null) : null;
}

export async function verifyApproverKey(key: string) {
  if (!/^aprkey_[A-Za-z0-9_-]{43}$/.test(key)) return null;
  const verifier = hash(key);
  const [row] = await db
    .select({
      userId: user.id,
      email: user.email,
      label: approverKeys.label,
      lastUsedAt: approverKeys.lastUsedAt,
    })
    .from(approverKeys)
    .innerJoin(user, eq(user.id, approverKeys.userId))
    .innerJoin(
      account,
      and(
        eq(account.id, approverKeys.accountId),
        eq(account.userId, user.id),
        eq(account.providerId, OIDC_PROVIDER_ID),
      ),
    )
    .where(
      and(
        eq(approverKeys.verifier, verifier),
        gt(approverKeys.expiresAt, new Date()),
      ),
    )
    .limit(1);
  if (!row) return null;
  const cutoff = new Date(Date.now() - 60_000);
  if (!row.lastUsedAt || row.lastUsedAt < cutoff) {
    await db
      .update(approverKeys)
      .set({ lastUsedAt: new Date() })
      .where(
        and(
          eq(approverKeys.verifier, verifier),
          or(
            isNull(approverKeys.lastUsedAt),
            lt(approverKeys.lastUsedAt, cutoff),
          ),
        ),
      );
  }
  return row;
}

export function approverMayCall(method: string, relativePath: string): boolean {
  if (method === "GET" || method === "HEAD")
    return /^\/(?:requests(?:\/[^/]+)?|batches\/[^/]+)$/.test(relativePath);
  return (
    method === "POST" &&
    /^\/(?:decisions|(?:requests|batches)\/[^/]+\/decision)$/.test(relativePath)
  );
}

export async function mintApproverKey(
  userId: string,
  accountId: string,
  ttlHours: number,
  key: { label: string } | { id: string },
  executor: Pick<typeof db, "update" | "insert"> = db,
) {
  const token = APPROVER_PREFIX + randomBytes(32).toString("base64url");
  const expiresAt = new Date(Date.now() + ttlHours * 3_600_000);
  const values = { verifier: hash(token), expiresAt, lastUsedAt: null };
  const [row] =
    "id" in key
      ? await executor
          .update(approverKeys)
          .set(values)
          .where(
            and(
              eq(approverKeys.id, key.id),
              eq(approverKeys.userId, userId),
              eq(approverKeys.accountId, accountId),
            ),
          )
          .returning({ id: approverKeys.id })
      : await executor
          .insert(approverKeys)
          .values({
            ...values,
            id: randomUUID(),
            userId,
            accountId,
            label: key.label,
          })
          .returning({ id: approverKeys.id });
  return row
    ? { id: row.id, key: token, expires_at: expiresAt.toISOString() }
    : null;
}

export async function revokeApproverKey(
  userId: string,
  id: string,
): Promise<void> {
  await db
    .delete(approverKeys)
    .where(and(eq(approverKeys.userId, userId), eq(approverKeys.id, id)));
}
