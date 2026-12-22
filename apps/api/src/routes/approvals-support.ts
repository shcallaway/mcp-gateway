/** Helpers shared by the approvals routes (split from approvals.ts). */
import type { Error as ApprovalError } from "@shcallaway/approvals-protocol";
import type { AuthenticationResponseJSON } from "@simplewebauthn/server";
import { type Context } from "hono";

import { BatchError, getBatch } from "../approvals/batch-core.js";
import {
  type StepUpPurpose,
  verifyAssertion,
  verifyStepUp,
  isPresent,
} from "../approvals/webauthn.js";
import { ignoreError } from "../async-utils.js";
import { describeError } from "../log.js";
import { requestIp } from "../rate-limit.js";
import { recordAudit } from "../security.js";

export type Variables = {
  userId: string;
  userEmail: string;
  /** Request is on the versioned Frontend API (/approvals/api/v1/*). */
  v1: boolean;
  /** How the caller authenticated. */
  authKind: "session" | "bearer" | "approver";
  approverLabel?: string;
  /**
   * Name of the registered webhook frontend whose OAuth client the bearer was
   * issued to (Dispatch), else null. Such callers decide as `webhook:<name>`.
   */
  webhook: string | null;
  /** Page origin for WebAuthn ceremonies (picks the passkey RP id); null = any. */
  ceremonyOrigin: string | null;
};

export type Ctx = Context<{ Variables: Variables }>;

export async function json(c: Context): Promise<unknown> {
  try {
    return await c.req.json();
  } catch {
    return {};
  }
}

/** 409 for a request/batch someone already decided (first decision wins). */
export function alreadyDecided(c: Ctx, outcome: string) {
  return c.json(
    {
      error: "already_decided",
      outcome,
      message: `already ${outcome}`,
    } satisfies ApprovalError,
    409,
  );
}

/** Verify the body's step-up assertion; a Response when it fails. */
export async function requireStepUp(
  c: Ctx,
  purpose: StepUpPurpose,
  body: { assertion?: unknown },
): Promise<Response | null> {
  if (
    await verifyStepUp(
      c.get("userId"),
      purpose,
      body.assertion,
      c.get("ceremonyOrigin"),
    )
  )
    return null;
  return c.json(
    { error: "confirm with one of your registered passkeys first" },
    403,
  );
}

export function auditSession(
  c: Ctx,
  event: Parameters<typeof recordAudit>[0]["event"],
  operation: string | null = null,
): void {
  const userId = c.get("userId");
  const label =
    c.get("authKind") === "bearer"
      ? `${c.get("userEmail")} (approvals app)`
      : c.get("userEmail");
  void recordAudit(
    {
      userId,
      credential: { kind: "session", id: userId, label },
      event,
      operation,
    },
    {
      ip: requestIp(c.req.raw.headers),
      userAgent: c.req.header("user-agent") ?? null,
    },
  ).catch(ignoreError);
}

export async function verifyOrFalse(
  userId: string,
  key: string,
  assertion: unknown,
  what: string,
): Promise<boolean> {
  if (!isPresent(assertion)) return false;
  return verifyAssertion(
    userId,
    key,
    assertion as AuthenticationResponseJSON,
  ).catch((err: unknown) => {
    console.error(
      `[approvals] ${what} passkey assertion failed`,
      describeError(err),
    );
    return false;
  });
}

export const selectionOf = (body: {
  itemIds?: string[] | undefined;
  selected?: string[] | undefined;
}) => body.itemIds ?? body.selected;

/** BatchError -> JSON; on v1 a batch that's no longer pending is already_decided. */
export async function batchErrorResponse(
  c: Ctx,
  err: unknown,
  batchId?: string,
): Promise<Response> {
  if (!(err instanceof BatchError)) throw err;
  if (
    err.status === 409 &&
    typeof batchId === "string" &&
    batchId !== "" &&
    c.get("v1")
  ) {
    const batch = await getBatch(c.get("userId"), batchId);
    if (batch && batch.status !== "pending")
      return alreadyDecided(c, batch.status);
  }
  return c.json({ error: err.message }, err.status);
}
