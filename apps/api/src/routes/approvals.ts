/**
 * Web approvals on the API origin and the approvals Frontend API.
 *
 * - /approvals, /approvals/<id>, /approvals/batch/<id>: server-rendered pages
 *   behind the dashboard session (the configured OIDC provider); approve/deny with a
 *   passkey step-up for strong requests.
 * - /approvals/api/v1/*: the versioned JSON Frontend API every approvals
 *   frontend uses (PRDs/Approvals app; shapes in
 *   packages/shared/src/approvals-api.ts, JSON Schema at /approvals/api/v1/schema).
 *   Accepts the dashboard session OR `Authorization: Bearer <JWT>` from Sign
 *   in with the configured provider (approvals/bearer.ts); the bearer is accepted on this
 *   prefix only. /approvals/api/* (no version) are aliases kept for the page.
 */

import type {
  ApprovalList,
  BulkDecisionResult,
  DecisionResult,
  Error as ApprovalError,
} from "@shcallaway/approvals-protocol";
import type {
  AuthenticationResponseJSON,
  RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { type Context, Hono } from "hono";
import {
  approvalPolicySchema,
  approvalsApiV1JsonSchema,
  autoApproveCreateV1Schema,
  batchDecisionV1Schema,
  bulkDecisionV1Schema,
  bulkOptionsV1Schema,
  pinSetV1Schema,
  pushSubscribeV1Schema,
  pushTestV1Schema,
  pushUnsubscribeV1Schema,
  requestDecisionV1Schema,
  selectionV1Schema,
  stepUpOptionsV1Schema,
  upstreamSlugSchema,
} from "shared";
import { z } from "zod";

import {
  APPROVER_PREFIX,
  approverLabel,
  DEFAULT_APPROVER_TTL_HOURS,
  MAX_APPROVER_TTL_HOURS,
  approverMayCall,
  linkedApprovalsAccount,
  mintApproverKey,
  revokeApproverKey,
  verifyApproverKey,
} from "../approvals/approver-keys.js";
import {
  autoApproveState,
  createWindow,
  revokeWindow,
  WindowError,
} from "../approvals/auto-approve.js";
import {
  BatchError,
  getBatch,
  listPendingBatches,
  previewsOf,
} from "../approvals/batch-core.js";
import {
  approveMulti,
  checkMulti,
  runSequentially,
} from "../approvals/batch-multi.js";
import { runBatch } from "../approvals/batch-run.js";
import { approveBatch, checkSelection, denyBatch } from "../approvals/batch.js";
import { bearerToken, verifyApprovalsBearer } from "../approvals/bearer.js";
import {
  bulkChallengeKey,
  BulkError,
  decideBulk,
} from "../approvals/bulk-decide.js";
import { runApproved } from "../approvals/execute.js";
import {
  batchV1,
  listRecentBatches,
  requestV1,
} from "../approvals/frontend.js";
import { listActiveModes, revertModeById } from "../approvals/modes.js";
import { notifyDecided } from "../approvals/notifier.js";
import {
  callbackAddress,
  callbackUrl,
  deleteNotify,
  registerNotify,
} from "../approvals/notify-v02.js";
import {
  globReach,
  listPins,
  PinError,
  pinServer,
  setPin,
} from "../approvals/pins.js";
import {
  effectiveMode,
  getPolicy,
  loadPolicies,
  setPolicy,
} from "../approvals/policy-store.js";
import { decide, getRequest, listRequests, viaOf } from "../approvals/store.js";
import {
  assertionOptions,
  deletePasskey,
  isCeremonyOrigin,
  listPasskeys,
  passkeyRpId,
  registerPasskey,
  registrationOptions,
  rpId,
  type StepUpPurpose,
  stepUpOptions,
  verifyAssertion,
  verifyStepUp,
} from "../approvals/webauthn.js";
import {
  webhookAllowedBy,
  webhookClient,
  webhookMethod,
} from "../approvals/webhook-config.js";
import {
  deleteSubscription,
  isPushEndpoint,
  listPushDevices,
  pushEnabled,
  saveSubscription,
  sendPush,
  TEST_MESSAGE,
  vapidPublicKey,
} from "../approvals/webpush.js";
import { ignoreError } from "../async-utils.js";
import { auth } from "../auth.js";
import { config } from "../config.js";
import { describeError } from "../log.js";
import {
  FixedWindowRateLimiter,
  rateLimitedResponse,
  requestIp,
} from "../rate-limit.js";
import { recordAudit } from "../security.js";

type Variables = {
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

type Ctx = Context<{ Variables: Variables }>;

export const approvalsRoute = new Hono<{ Variables: Variables }>();

const apiOrigin = new URL(config.API_URL).origin;
const limiter = new FixedWindowRateLimiter();
const V1 = "/approvals/api/v1";

// Retired server-rendered pages: send old links (Discord cards, MCP replies)
// to the equivalent approvals-app route. Public on purpose: the redirect
// carries no data, and the app does its own sign-in.
const redirectToApprovals = (c: Ctx, path: string) =>
  config.APPROVALS_APP_URL
    ? c.redirect(`${config.APPROVALS_APP_URL.replace(/\/+$/, "")}${path}`, 302)
    : c.text("Approvals UI not configured", 404);
approvalsRoute.get("/", (c) => redirectToApprovals(c, "/"));
approvalsRoute.get("/batch/:id", (c) =>
  redirectToApprovals(c, `/b/${encodeURIComponent(c.req.param("id"))}`),
);
approvalsRoute.get("/:id{apr_[A-Za-z0-9_-]+}", (c) =>
  redirectToApprovals(c, `/r/${encodeURIComponent(c.req.param("id"))}`),
);

/**
 * What a webhook frontend's token may call: read requests and batches, and
 * post the two decision endpoints. Everything else (passkeys, step-up,
 * policies, multi-select) stays web-only, so a leaked webhook token can't
 * change the approval barrier itself.
 */
function webhookMayCall(method: string, path: string): boolean {
  if (method === "GET" || method === "HEAD")
    return new RegExp(`^${V1}/(requests|batches)(/[^/]+)?$`).test(path);
  return new RegExp(`^${V1}/(requests|batches)/[^/]+/decision$`).test(path);
}

const isJson = (c: Ctx) =>
  Boolean(
    c.req.header("content-type")?.toLowerCase().startsWith("application/json"),
  );

// Auth gate for everything else: the dashboard session everywhere, plus the
// approvals bearer on /approvals/api/v1/* only.
approvalsRoute.use("*", async (c, next) => {
  const limit = limiter.check(
    `approvals:${requestIp(c.req.raw.headers)}`,
    120,
    60_000,
  );
  if (!limit.allowed) {
    const { body, headers } = rateLimitedResponse(limit);
    return c.json(body, 429, headers);
  }
  const v1 = c.req.path === V1 || c.req.path.startsWith(`${V1}/`);
  c.set("v1", v1);
  const reading = c.req.method === "GET" || c.req.method === "HEAD";
  const authorization = c.req.header("authorization");
  const token = bearerToken(authorization);
  if (token?.startsWith(APPROVER_PREFIX)) {
    const principal = await verifyApproverKey(token);
    if (!principal) return c.json({ error: "unauthorized" }, 401);
    if (!v1 || !approverMayCall(c.req.method, c.req.path.slice(V1.length)))
      return c.json({ error: "forbidden" }, 403);
    if (!reading && !isJson(c))
      return c.json({ error: "content-type must be application/json" }, 415);
    c.set("userId", principal.userId);
    c.set("userEmail", principal.email);
    c.set("authKind", "approver");
    c.set("approverLabel", principal.label);
    c.set("webhook", null);
    c.set("ceremonyOrigin", null);
    c.header("cache-control", "no-store");
    return next();
  }
  // The contract itself is public (shapes only, no data).
  if (v1 && reading && c.req.path === `${V1}/schema`) return next();
  if (v1 && authorization !== undefined) {
    const principal = token ? await verifyApprovalsBearer(token) : null;
    if (!principal)
      return c.json(
        { error: "unauthorized", message: "invalid bearer token" },
        401,
        {
          "www-authenticate": 'Bearer error="invalid_token"',
        },
      );
    if (!reading && !isJson(c))
      return c.json({ error: "content-type must be application/json" }, 415);
    // A bearer caller (the approvals app's server side) names the page
    // origin its WebAuthn ceremony runs on; only allowlisted origins count.
    const origin = c.req.header("x-approvals-origin") ?? null;
    const hook = webhookClient(principal.clientId);
    if (hook && !webhookMayCall(c.req.method, c.req.path))
      return c.json(
        { error: "forbidden", message: "not available to webhook frontends" },
        403,
      );
    c.set("userId", principal.userId);
    c.set("userEmail", principal.email);
    c.set("authKind", "bearer");
    c.set("webhook", hook);
    c.set("ceremonyOrigin", isCeremonyOrigin(origin) ? origin : null);
    c.header("cache-control", "no-store");
    return next();
  }
  const session = await auth.api.getSession({ headers: c.req.raw.headers });
  if (!reading) {
    if (c.req.header("origin") !== apiOrigin)
      return c.json({ error: "forbidden origin" }, 403);
    if (c.req.method !== "DELETE" && !isJson(c))
      return c.json({ error: "content-type must be application/json" }, 415);
    if (!session) return c.json({ error: "unauthorized" }, 401);
  }
  if (!session) return c.json({ error: "unauthorized" }, 401);
  c.set("userId", session.user.id);
  c.set("userEmail", session.user.email);
  c.set("authKind", "session");
  c.set("webhook", null);
  c.set("ceremonyOrigin", apiOrigin);
  c.header("cache-control", "no-store");
  await next();
});

// ---- JSON API (/approvals/api/v1/*) -----------------------------------------------

async function json(c: Context): Promise<unknown> {
  try {
    return await c.req.json();
  } catch {
    return {};
  }
}

/** 409 for a request/batch someone already decided (first decision wins). */
function alreadyDecided(c: Ctx, outcome: string) {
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
async function requireStepUp(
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

function auditSession(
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

async function verifyOrFalse(
  userId: string,
  key: string,
  assertion: unknown,
  what: string,
): Promise<boolean> {
  if (!assertion) return false;
  return verifyAssertion(
    userId,
    key,
    assertion as AuthenticationResponseJSON,
  ).catch((err) => {
    console.error(
      `[approvals] ${what} passkey assertion failed`,
      describeError(err),
    );
    return false;
  });
}

const selectionOf = (body: {
  itemIds?: string[] | undefined;
  selected?: string[] | undefined;
}) => body.itemIds ?? body.selected;

/** BatchError -> JSON; on v1 a batch that's no longer pending is already_decided. */
async function batchErrorResponse(
  c: Ctx,
  err: unknown,
  batchId?: string,
): Promise<Response> {
  if (!(err instanceof BatchError)) throw err;
  if (err.status === 409 && batchId && c.get("v1")) {
    const batch = await getBatch(c.get("userId"), batchId);
    if (batch && batch.status !== "pending")
      return alreadyDecided(c, batch.status);
  }
  return c.json({ error: err.message }, err.status);
}

/** The decision/options/passkey/policy endpoints under /api/v1. */
function registerDecisionRoutes() {
  const prefix = "/api/v1";
  /** Challenge for a passkey step-up; {required:false} before any passkey exists. */
  approvalsRoute.post(`${prefix}/step-up/options`, async (c) => {
    const parsed = stepUpOptionsV1Schema.safeParse(await json(c));
    if (!parsed.success) return c.json({ error: "invalid purpose" }, 400);
    const options = await stepUpOptions(
      c.get("userId"),
      parsed.data.purpose,
      c.get("ceremonyOrigin"),
    );
    return c.json(options ? { required: true, options } : { required: false });
  });

  // Adding a passkey once one exists needs a step-up with an existing one, so a
  // stolen session can't enroll the attacker's authenticator.
  approvalsRoute.post(`${prefix}/passkeys/options`, async (c) => {
    const body = (await json(c)) as { assertion?: unknown };
    const denied = await requireStepUp(c, "passkey-add", body);
    if (denied) return denied;
    const options = await registrationOptions(
      c.get("userId"),
      c.get("userEmail"),
      c.get("ceremonyOrigin"),
    );
    if (!options)
      return c.json({ error: "no passkey RP id fits this page's origin" }, 400);
    return c.json(options);
  });

  approvalsRoute.post(`${prefix}/passkeys`, async (c) => {
    const userId = c.get("userId");
    const body = (await json(c)) as {
      response?: RegistrationResponseJSON;
      name?: string;
    };
    if (!body.response) return c.json({ error: "missing response" }, 400);
    try {
      const ok = await registerPasskey(
        userId,
        body.response,
        String(body.name ?? "Passkey"),
      );
      if (!ok) return c.json({ error: "passkey verification failed" }, 400);
    } catch (err) {
      console.error(
        "[approvals] passkey registration failed",
        describeError(err),
      );
      return c.json({ error: "passkey verification failed" }, 400);
    }
    auditSession(c, "passkey_registered");
    return c.json({ ok: true });
  });

  approvalsRoute.post(`${prefix}/passkeys/:id/delete`, async (c) => {
    const body = (await json(c)) as { assertion?: unknown };
    const denied = await requireStepUp(c, "passkey-delete", body);
    if (denied) return denied;
    await deletePasskey(c.get("userId"), c.req.param("id"));
    auditSession(c, "passkey_removed");
    return c.json({ ok: true });
  });

  approvalsRoute.post(`${prefix}/requests/:id/options`, async (c) => {
    const options = await assertionOptions(
      c.get("userId"),
      c.req.param("id"),
      c.get("ceremonyOrigin"),
    );
    if (!options) return c.json({ error: "no passkey registered" }, 400);
    return c.json(options);
  });

  approvalsRoute.post(`${prefix}/requests/:id/decision`, async (c) => {
    const userId = c.get("userId");
    const id = c.req.param("id");
    const parsed = requestDecisionV1Schema.safeParse(await json(c));
    if (!parsed.success) return c.json({ error: "invalid decision" }, 400);
    const row = await getRequest(userId, id);
    if (!row) return c.json({ error: "not found" }, 404);
    if (row.status !== "pending") return alreadyDecided(c, row.status);
    if (row.batchId)
      return c.json(
        { error: "this request is part of a batch; decide on the batch page" },
        409,
      );
    const hook = c.get("webhook");
    const label = c.get("approverLabel");
    let method = label ?? (hook ? webhookMethod(hook) : "web");
    if (label && row.strength === "strong")
      return c.json({ error: "passkey_required" }, 403);
    if (label && !webhookAllowedBy(await getPolicy(userId, row.upstreamSlug)))
      return c.json({ error: "method_not_allowed" }, 403);
    if (hook && parsed.data.decision === "approved") {
      // Webhook frontends never hold a passkey: strong requests are approved
      // on the web only, and a server's policy can switch webhooks off.
      if (row.strength === "strong")
        return c.json(
          {
            error: "passkey_required",
            message: "strong request: approve it in the approvals app",
          },
          403,
        );
      if (!webhookAllowedBy(await getPolicy(userId, row.upstreamSlug)))
        return c.json(
          {
            error: "method_not_allowed",
            message: "this server's policy doesn't allow approving from here",
          },
          403,
        );
    } else if (
      parsed.data.decision === "approved" &&
      row.strength === "strong"
    ) {
      if (!(await verifyOrFalse(userId, id, parsed.data.assertion, "request")))
        return c.json({ error: "passkey verification failed" }, 403);
      method = "web+passkey";
    }
    const decided = await decide(userId, id, parsed.data.decision, {
      userId,
      method,
    });
    if (!decided) {
      const now = await getRequest(userId, id);
      return alreadyDecided(c, now?.status ?? "decided");
    }
    notifyDecided({ id, status: decided.status, via: viaOf(method) });
    if (decided.status === "approved")
      void runApproved(id).catch((err) =>
        console.error("[approvals] run failed", describeError(err)),
      );
    return c.json({
      ok: true,
      status: decided.status,
    } satisfies DecisionResult);
  });

  // ---- batches (PRDs/MCP gateway bulk approvals) ----------------------------------

  /**
   * Passkey options bound to (batch id, selected ids + their STORED args
   * hashes): the challenge is filed under that digest, so a decision for any
   * other selection finds no challenge and fails.
   */
  approvalsRoute.post(`${prefix}/batches/:id/options`, async (c) => {
    const userId = c.get("userId");
    const id = c.req.param("id");
    const parsed = selectionV1Schema.safeParse(await json(c));
    const ids = parsed.success ? selectionOf(parsed.data) : undefined;
    if (!ids) return c.json({ error: "invalid selection" }, 400);
    try {
      const sel = await checkSelection(userId, id, ids);
      const options = await assertionOptions(
        userId,
        `batch:${sel.batch.id}:${sel.digest}`,
        c.get("ceremonyOrigin"),
      );
      if (!options) return c.json({ error: "no passkey registered" }, 400);
      return c.json(options);
    } catch (err) {
      return batchErrorResponse(c, err, id);
    }
  });

  approvalsRoute.post(`${prefix}/batches/:id/decision`, async (c) => {
    const userId = c.get("userId");
    const id = c.req.param("id");
    const parsed = batchDecisionV1Schema.safeParse(await json(c));
    if (!parsed.success) return c.json({ error: "invalid decision" }, 400);
    const ids = selectionOf(parsed.data) ?? [];
    const hook = c.get("webhook");
    const label = c.get("approverLabel");
    const via = label ?? (hook ? webhookMethod(hook) : "web");
    if (label) {
      const batch = await getBatch(userId, id);
      if (!batch) return c.json({ error: "not found" }, 404);
      if (batch.status !== "pending") return alreadyDecided(c, batch.status);
      if (batch.strength === "strong")
        return c.json({ error: "passkey_required" }, 403);
      const policies = await loadPolicies(userId);
      if (
        !previewsOf(batch)
          .filter((p) => p.gated)
          .every((p) => webhookAllowedBy(policies.get(p.slug) ?? null))
      )
        return c.json({ error: "method_not_allowed" }, 403);
    }
    try {
      if (parsed.data.decision === "denied") {
        const ok = await denyBatch(userId, id, via);
        if (!ok) {
          const batch = await getBatch(userId, id);
          if (!batch) return c.json({ error: "not found" }, 404);
          return alreadyDecided(c, batch.status);
        }
        notifyDecided({ id, status: "denied", via });
        return c.json({ ok: true, status: "denied" } satisfies DecisionResult);
      }
      const sel = await checkSelection(userId, id, ids);
      if (label && sel.strong)
        return c.json({ error: "passkey_required" }, 403);
      if (hook) {
        // Webhook frontends approve a whole non-strong batch or nothing: no
        // partial selections (the gateway skips everything after an unticked
        // item), no strong items, and every server's policy must allow it.
        if (sel.strong || sel.batch.strength === "strong")
          return c.json(
            {
              error: "passkey_required",
              message: "strong batch: approve it in the approvals app",
            },
            403,
          );
        if (Number.isFinite(sel.cutoff))
          return c.json(
            {
              error: "whole_batch_only",
              message: "webhook frontends approve every item of a batch",
            },
            400,
          );
        const policies = await loadPolicies(userId);
        const allowed = previewsOf(sel.batch)
          .filter((p) => p.gated)
          .every((p) => webhookAllowedBy(policies.get(p.slug) ?? null));
        if (!allowed || parsed.data.assertion)
          return c.json(
            {
              error: "method_not_allowed",
              message: "a server's policy doesn't allow approving from here",
            },
            403,
          );
      }
      let method = via;
      if (!hook && !label && (sel.strong || parsed.data.assertion)) {
        const ok = await verifyOrFalse(
          userId,
          `batch:${id}:${sel.digest}`,
          parsed.data.assertion,
          "batch",
        );
        if (!ok) return c.json({ error: "passkey verification failed" }, 403);
        method = "web+passkey";
      }
      const result = await approveBatch(userId, id, ids, sel.digest, method);
      void runBatch(id);
      notifyDecided({ id, status: "approved", via: viaOf(method) });
      return c.json({
        ok: true,
        status: "running",
        ...result,
      } satisfies DecisionResult);
    } catch (err) {
      return batchErrorResponse(c, err, id);
    }
  });

  // ---- multi-select (several single requests at once) -----------------------------

  approvalsRoute.post(`${prefix}/multi/options`, async (c) => {
    const userId = c.get("userId");
    const parsed = selectionV1Schema.safeParse(await json(c));
    const ids = parsed.success ? selectionOf(parsed.data) : undefined;
    if (!ids) return c.json({ error: "invalid selection" }, 400);
    try {
      const sel = await checkMulti(userId, ids);
      const options = await assertionOptions(
        userId,
        `multi:${sel.digest}`,
        c.get("ceremonyOrigin"),
      );
      if (!options) return c.json({ error: "no passkey registered" }, 400);
      return c.json(options);
    } catch (err) {
      return batchErrorResponse(c, err);
    }
  });

  approvalsRoute.post(`${prefix}/multi/decision`, async (c) => {
    const userId = c.get("userId");
    const parsed = batchDecisionV1Schema.safeParse(await json(c));
    const selected = parsed.success ? selectionOf(parsed.data) : undefined;
    if (!parsed.success || !selected?.length)
      return c.json({ error: "invalid decision" }, 400);
    try {
      const sel = await checkMulti(userId, selected);
      if (parsed.data.decision === "denied") {
        let denied = 0;
        for (const row of sel.rows)
          if (
            await decide(userId, row.id, "denied", { userId, method: "web" })
          ) {
            denied++;
            notifyDecided({ id: row.id, status: "denied", via: "web" });
          }
        return c.json({ ok: true, status: "denied", denied });
      }
      let method = "web";
      if (sel.strong || parsed.data.assertion) {
        const ok = await verifyOrFalse(
          userId,
          `multi:${sel.digest}`,
          parsed.data.assertion,
          "multi",
        );
        if (!ok) return c.json({ error: "passkey verification failed" }, 403);
        method = "web+passkey";
      }
      const rows = await approveMulti(userId, selected, sel.digest, method);
      for (const row of rows)
        notifyDecided({ id: row.id, status: "approved", via: "web" });
      void runSequentially(rows);
      return c.json({ ok: true, status: "approved", approved: rows.length });
    } catch (err) {
      return batchErrorResponse(c, err);
    }
  });

  // ---- select-all bulk decision (requests and batches, one passkey step) ---------

  approvalsRoute.post(`${prefix}/decisions/options`, async (c) => {
    const parsed = bulkOptionsV1Schema.safeParse(await json(c));
    if (!parsed.success) return c.json({ error: "invalid selection" }, 400);
    try {
      const key = await bulkChallengeKey(
        c.get("userId"),
        parsed.data.decision,
        parsed.data.items,
      );
      const options = await assertionOptions(
        c.get("userId"),
        key,
        c.get("ceremonyOrigin"),
      );
      if (!options) return c.json({ error: "no passkey registered" }, 400);
      return c.json(options);
    } catch (err) {
      if (err instanceof BulkError)
        return c.json({ error: err.message }, err.status);
      throw err;
    }
  });

  approvalsRoute.post(`${prefix}/decisions`, async (c) => {
    const userId = c.get("userId");
    const parsed = bulkDecisionV1Schema.safeParse(await json(c));
    if (!parsed.success) return c.json({ error: "invalid decision" }, 400);
    try {
      const { results } = await decideBulk(
        userId,
        parsed.data.decision,
        parsed.data.items,
        parsed.data.assertion,
        (key, assertion) => verifyOrFalse(userId, key, assertion, "bulk"),
        c.get("approverLabel"),
      );
      const count = (o: string) =>
        results.filter((r) => r.outcome === o).length;
      return c.json({
        ok: true,
        decision: parsed.data.decision,
        decided: count("decided"),
        already_decided: count("already_decided"),
        expired: count("expired"),
        failed: count("failed"),
        results,
      } satisfies BulkDecisionResult);
    } catch (err) {
      if (err instanceof BulkError)
        return c.json({ error: err.message }, err.status);
      throw err;
    }
  });

  approvalsRoute.post(`${prefix}/policies/:slug`, async (c) => {
    const userId = c.get("userId");
    const slug = c.req.param("slug");
    if (slug !== "gateway" && !upstreamSlugSchema.safeParse(slug).success)
      return c.json({ error: "invalid slug" }, 400);
    const body = (await json(c)) as { policy?: unknown; assertion?: unknown };
    const parsed =
      body.policy === null ? null : approvalPolicySchema.safeParse(body.policy);
    if (parsed && !parsed.success)
      return c.json({ error: z.prettifyError(parsed.error) }, 400);
    // Policies are the approval barrier itself: with a passkey registered, every
    // change (weakening, removal) needs a step-up, not just the session.
    const denied = await requireStepUp(c, "policy", body);
    if (denied) return denied;
    await setPolicy(userId, slug, parsed ? parsed.data : null);
    auditSession(
      c,
      parsed ? "approval_policy_set" : "approval_policy_removed",
      slug,
    );
    return c.json({ ok: true });
  });
}

registerDecisionRoutes();

// Credential and notification management is session-only (including the
// dashboard origin check above), never delegated to either kind of bearer.
const approverTtl = z
  .number()
  .int()
  .min(1)
  .max(MAX_APPROVER_TTL_HOURS)
  .default(DEFAULT_APPROVER_TTL_HOURS);
const keyOptions = z.object({
  ttl_hours: approverTtl,
  assertion: z.unknown().optional(),
});
const issueOptions = keyOptions.extend({ label: approverLabel });

approvalsRoute.post("/api/v1/approver-keys", async (c) => {
  if (c.get("authKind") !== "session")
    return c.json({ error: "forbidden" }, 403);
  const parsed = issueOptions.safeParse(await json(c));
  if (!parsed.success) return c.json({ error: "invalid key options" }, 400);
  const denied = await requireStepUp(c, "approver-keys", parsed.data);
  if (denied) return denied;
  const userId = c.get("userId");
  const accountId = await linkedApprovalsAccount(userId);
  if (!accountId) return c.json({ error: "linked account required" }, 403);
  const result = await mintApproverKey(
    userId,
    accountId,
    parsed.data.ttl_hours,
    { label: parsed.data.label },
  );
  return c.json(result, 201);
});

approvalsRoute.post("/api/v1/approver-keys/:id/rotate", async (c) => {
  if (c.get("authKind") !== "session")
    return c.json({ error: "forbidden" }, 403);
  const parsed = keyOptions.safeParse(await json(c));
  if (!parsed.success) return c.json({ error: "invalid key options" }, 400);
  const denied = await requireStepUp(c, "approver-keys", parsed.data);
  if (denied) return denied;
  const userId = c.get("userId");
  const accountId = await linkedApprovalsAccount(userId);
  if (!accountId) return c.json({ error: "linked account required" }, 403);
  const result = await mintApproverKey(
    userId,
    accountId,
    parsed.data.ttl_hours,
    { id: c.req.param("id") },
  );
  return result ? c.json(result, 200) : c.json({ error: "not found" }, 404);
});

approvalsRoute.delete("/api/v1/approver-keys/:id", async (c) => {
  if (c.get("authKind") !== "session")
    return c.json({ error: "forbidden" }, 403);
  await revokeApproverKey(c.get("userId"), c.req.param("id"));
  return c.body(null, 204);
});

approvalsRoute.post("/api/v1/subscriptions", async (c) => {
  if (c.get("authKind") !== "session")
    return c.json({ error: "forbidden" }, 403);
  const parsed = z
    .object({ url: z.string().max(2048) })
    .strict()
    .safeParse(await json(c));
  const url = parsed.success ? callbackUrl(parsed.data.url) : null;
  if (
    !url ||
    !parsed.success ||
    !(await callbackAddress(url).catch(() => null))
  )
    return c.json({ error: "callback_not_allowed" }, 400);
  const userId = c.get("userId");
  const accountId = await linkedApprovalsAccount(userId);
  if (!accountId) return c.json({ error: "linked account required" }, 403);
  const result = await registerNotify(userId, accountId, parsed.data.url);
  return result
    ? c.json(result, 201)
    : c.json({ error: "subscription_limit" }, 409);
});

approvalsRoute.delete("/api/v1/subscriptions/:id", async (c) => {
  if (c.get("authKind") !== "session")
    return c.json({ error: "forbidden" }, 403);
  await deleteNotify(c.get("userId"), c.req.param("id"));
  return c.body(null, 204);
});

// ---- v1 reads -----------------------------------------------------------------------

/** The contract as JSON Schema (public: shapes only). */
approvalsRoute.get("/api/v1/schema", (c) =>
  c.json(approvalsApiV1JsonSchema(), 200, {
    "cache-control": "public, max-age=300",
  }),
);

const listQuerySchema = z.object({
  status: z.enum(["pending", "recent"]).default("pending"),
  limit: z.coerce.number().int().min(1).max(200).default(100),
});

approvalsRoute.get("/api/v1/requests", async (c) => {
  const userId = c.get("userId");
  const parsed = listQuerySchema.safeParse({
    status: c.req.query("status") || undefined,
    limit: c.req.query("limit") || undefined,
  });
  if (!parsed.success) return c.json({ error: "invalid query" }, 400);
  const { status, limit } = parsed.data;
  const policies = await loadPolicies(userId);
  if (status === "pending") {
    const [requests, batches] = await Promise.all([
      listRequests(userId, 500),
      listPendingBatches(userId),
    ]);
    return c.json({
      status,
      requests: requests
        .filter((r) => r.status === "pending" && !r.batchId)
        .slice(0, limit)
        .map((r) => requestV1(r, policies)),
      batches: await Promise.all(batches.map((b) => batchV1(b, policies))),
    } satisfies ApprovalList);
  }
  const [requests, batches] = await Promise.all([
    listRequests(userId, limit),
    listRecentBatches(userId, Math.min(limit, 50)),
  ]);
  return c.json({
    status,
    requests: requests.map((r) => requestV1(r, policies)),
    batches: await Promise.all(batches.map((b) => batchV1(b, policies))),
  } satisfies ApprovalList);
});

approvalsRoute.get("/api/v1/requests/:id", async (c) => {
  const userId = c.get("userId");
  const row = await getRequest(userId, c.req.param("id"));
  if (!row) return c.json({ error: "not found" }, 404);
  return c.json(requestV1(row, await loadPolicies(userId)));
});

approvalsRoute.get("/api/v1/batches/:id", async (c) => {
  const userId = c.get("userId");
  const batch = await getBatch(userId, c.req.param("id"));
  if (!batch) return c.json({ error: "not found" }, 404);
  return c.json(await batchV1(batch, await loadPolicies(userId)));
});

approvalsRoute.get("/api/v1/passkeys", async (c) => {
  const userId = c.get("userId");
  const passkeys = await listPasskeys(userId);
  return c.json({
    mode: await effectiveMode(userId),
    configured_mode: config.APPROVALS_MODE,
    rp_id: rpId,
    passkeys: passkeys.map((p) => ({
      id: p.id,
      name: p.name,
      rp_id: passkeyRpId(p),
      created_at: p.createdAt.toISOString(),
      last_used_at: p.lastUsedAt ? p.lastUsedAt.toISOString() : null,
    })),
  });
});

// Approval modes (approvals/modes.ts): what's on right now, and a one-tap
// revert. Turning a mode ON is only ever a passkey-approved
// gateway:set_approval_mode request; tightening needs no approval.
approvalsRoute.get("/api/v1/modes", async (c) =>
  c.json({ modes: await listActiveModes(c.get("userId")) }),
);

approvalsRoute.post("/api/v1/modes/:id/revert", async (c) => {
  const userId = c.get("userId");
  const reverted = await revertModeById(userId, c.req.param("id"));
  return reverted
    ? c.json({ ok: true, modes: await listActiveModes(userId) })
    : c.json({ error: "not found or already ended" }, 404);
});

// ---- Web Push (approvals/webpush.ts) ------------------------------------------------
// The approvals app registers each browser or PWA here. Webhook frontends can't call
// these (webhookMayCall), and endpoints are limited to browser push services.

approvalsRoute.get("/api/v1/push/vapid-key", (c) =>
  c.json({ enabled: pushEnabled(), public_key: vapidPublicKey() }),
);

approvalsRoute.get("/api/v1/push/subscriptions", async (c) =>
  c.json(await listPushDevices(c.get("userId"))),
);

approvalsRoute.post("/api/v1/push/subscriptions", async (c) => {
  if (!pushEnabled()) return c.json({ error: "push is not configured" }, 503);
  const parsed = pushSubscribeV1Schema.safeParse(await json(c));
  if (!parsed.success) return c.json({ error: "invalid subscription" }, 400);
  if (!isPushEndpoint(parsed.data.endpoint))
    return c.json({ error: "unsupported push endpoint" }, 400);
  const subscriptions = await saveSubscription({
    userId: c.get("userId"),
    endpoint: parsed.data.endpoint,
    keys: parsed.data.keys,
    origin: c.get("ceremonyOrigin"),
    label: parsed.data.label,
  });
  return c.json({ ok: true, subscriptions });
});

approvalsRoute.post("/api/v1/push/subscriptions/delete", async (c) => {
  const parsed = pushUnsubscribeV1Schema.safeParse(await json(c));
  if (!parsed.success) return c.json({ error: "invalid subscription" }, 400);
  const subscriptions = await deleteSubscription(
    c.get("userId"),
    parsed.data.endpoint,
  );
  return c.json({ ok: true, subscriptions });
});

approvalsRoute.post("/api/v1/push/test", async (c) => {
  if (!pushEnabled()) return c.json({ error: "push is not configured" }, 503);
  const parsed = pushTestV1Schema.safeParse(await json(c));
  if (!parsed.success) return c.json({ error: "invalid request" }, 400);
  const outcome = await sendPush(
    c.get("userId"),
    TEST_MESSAGE,
    parsed.data.endpoint,
  );
  return c.json({ ok: true, ...outcome });
});

// ---- Auto-approve windows (approvals/auto-approve.ts) -------------------------------
// Session or approvals bearer only: never MCP, never a webhook frontend
// (webhookMayCall allows requests and batches alone). Turning one on needs a
// fresh passkey step-up; turning it off is one tap.

approvalsRoute.get("/api/v1/auto-approve", async (c) =>
  c.json(await autoApproveState(c.get("userId"))),
);

approvalsRoute.post("/api/v1/auto-approve", async (c) => {
  const userId = c.get("userId");
  if (c.get("webhook"))
    return c.json(
      { error: "forbidden", message: "not available to webhook frontends" },
      403,
    );
  const parsed = autoApproveCreateV1Schema.safeParse(await json(c));
  if (!parsed.success)
    return c.json({ error: z.prettifyError(parsed.error) }, 400);
  // Unlike policy edits, a window never opens without a passkey on file: the
  // step-up helper treats "no passkey yet" as nothing to prove.
  if ((await listPasskeys(userId)).length === 0)
    return c.json(
      { error: "register a passkey before using auto-approve" },
      403,
    );
  const denied = await requireStepUp(c, "auto-approve", parsed.data);
  if (denied) return denied;
  try {
    await createWindow({
      userId,
      kind: parsed.data.kind,
      servers: parsed.data.servers,
      durationSeconds: parsed.data.duration_seconds,
      reason: parsed.data.reason,
      via: c.get("authKind") === "bearer" ? "approvals-app" : "web",
      actor: {
        id: userId,
        label:
          c.get("authKind") === "bearer"
            ? `${c.get("userEmail")} (approvals app)`
            : c.get("userEmail"),
      },
    });
    return c.json(await autoApproveState(userId));
  } catch (err) {
    if (err instanceof WindowError)
      return c.json({ error: err.message }, err.status);
    throw err;
  }
});

approvalsRoute.post("/api/v1/auto-approve/:id/revoke", async (c) => {
  if (c.get("webhook"))
    return c.json(
      { error: "forbidden", message: "not available to webhook frontends" },
      403,
    );
  const calls = await revokeWindow(c.get("userId"), c.req.param("id"));
  return calls === null
    ? c.json({ error: "not found or already ended" }, 404)
    : c.json({ ok: true, calls });
});

// ---- "Always ask me" pins (approvals/pins.ts) -------------------------------------
// Session or approvals bearer only: never MCP, never a webhook frontend.
// Pinning tightens and needs no step-up; unpinning loosens and needs a fresh
// passkey step-up (purpose `pins`). Only the `pinned` list is written.

function pinForbidden(c: Ctx): Response | null {
  return c.get("webhook")
    ? c.json(
        { error: "forbidden", message: "not available to webhook frontends" },
        403,
      )
    : null;
}

approvalsRoute.get("/api/v1/pins", async (c) => {
  const denied = pinForbidden(c);
  if (denied) return denied;
  return c.json(await listPins(c.get("userId")));
});

approvalsRoute.get("/api/v1/pins/:slug", async (c) => {
  const denied = pinForbidden(c);
  if (denied) return denied;
  try {
    return c.json(await pinServer(c.get("userId"), c.req.param("slug")));
  } catch (err) {
    if (err instanceof PinError)
      return c.json({ error: err.code, message: err.message }, err.status);
    throw err;
  }
});

approvalsRoute.post("/api/v1/pins", async (c) => {
  const forbidden = pinForbidden(c);
  if (forbidden) return forbidden;
  const userId = c.get("userId");
  const parsed = pinSetV1Schema.safeParse(await json(c));
  if (!parsed.success)
    return c.json({ error: z.prettifyError(parsed.error) }, 400);
  const { server, tool, pinned, remove_patterns } = parsed.data;
  if (!upstreamSlugSchema.safeParse(server).success)
    return c.json({ error: "invalid slug" }, 400);
  // Unpinning loosens the barrier: the session alone is not enough.
  if (!pinned) {
    const denied = await requireStepUp(c, "pins", parsed.data);
    if (denied) return denied;
  }
  try {
    const result = await setPin(userId, {
      slug: server,
      tool,
      pinned,
      removePatterns: remove_patterns,
    });
    for (const entry of result.added)
      auditSession(c, "pin_set", `${server}:${entry}`);
    for (const entry of result.removed)
      auditSession(c, "pin_cleared", `${server}:${entry}`);
    return c.json({
      ok: true,
      server,
      tool,
      pinned: result.pinned,
      added: result.added,
      removed: result.removed,
      rules: result.rules,
    });
  } catch (err) {
    if (err instanceof PinError) {
      if (err.code === "covered_by_glob")
        return c.json(
          {
            error: err.code,
            message: err.message,
            patterns: await globReach(userId, server, err.patterns),
          },
          409,
        );
      return c.json({ error: err.code, message: err.message }, err.status);
    }
    throw err;
  }
});

approvalsRoute.get("/api/v1/policies", async (c) => {
  const policies = await loadPolicies(c.get("userId"));
  return c.json({
    policies: [...policies.entries()]
      .toSorted(([a], [b]) => a.localeCompare(b))
      .map(([slug, policy]) => ({ slug, policy })),
  });
});
