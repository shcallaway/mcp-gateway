import type {
  BulkDecisionResult,
  DecisionResult,
} from "@shcallaway/approvals-protocol";
import type { RegistrationResponseJSON } from "@simplewebauthn/server";
import type { Hono } from "hono";
import {
  approvalPolicySchema,
  batchDecisionV1Schema,
  bulkDecisionV1Schema,
  bulkOptionsV1Schema,
  requestDecisionV1Schema,
  selectionV1Schema,
  stepUpOptionsV1Schema,
  upstreamSlugSchema,
} from "shared";
import { z } from "zod";

import { getBatch, previewsOf } from "../approvals/batch-core.js";
import {
  approveMulti,
  checkMulti,
  runSequentially,
} from "../approvals/batch-multi.js";
import { runBatch } from "../approvals/batch-run.js";
import { approveBatch, checkSelection, denyBatch } from "../approvals/batch.js";
import {
  bulkChallengeKey,
  BulkError,
  decideBulk,
} from "../approvals/bulk-decide.js";
import { runApproved } from "../approvals/execute.js";
import { notifyDecided } from "../approvals/notifier.js";
import {
  getPolicy,
  loadPolicies,
  setPolicy,
} from "../approvals/policy-store.js";
import { decide, getRequest, viaOf } from "../approvals/store.js";
import {
  assertionOptions,
  deletePasskey,
  registerPasskey,
  registrationOptions,
  stepUpOptions,
  isPresent,
} from "../approvals/webauthn.js";
import {
  webhookAllowedBy,
  webhookMethod,
} from "../approvals/webhook-config.js";
import { describeError } from "../log.js";
import {
  type Variables,
  json,
  alreadyDecided,
  requireStepUp,
  auditSession,
  verifyOrFalse,
  selectionOf,
  batchErrorResponse,
} from "./approvals-support.js";

/** The decision/options/passkey/policy endpoints under /api/v1. */
const prefix = "/api/v1";

type App = Hono<{ Variables: Variables }>;

function registerPasskeyAndRequestRoutes(app: App): void {
  /** Challenge for a passkey step-up; {required:false} before any passkey exists. */
  app.post(`${prefix}/step-up/options`, async (c) => {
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
  app.post(`${prefix}/passkeys/options`, async (c) => {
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

  app.post(`${prefix}/passkeys`, async (c) => {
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
        body.name ?? "Passkey",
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

  app.post(`${prefix}/passkeys/:id/delete`, async (c) => {
    const body = (await json(c)) as { assertion?: unknown };
    const denied = await requireStepUp(c, "passkey-delete", body);
    if (denied) return denied;
    await deletePasskey(c.get("userId"), c.req.param("id"));
    auditSession(c, "passkey_removed");
    return c.json({ ok: true });
  });

  app.post(`${prefix}/requests/:id/options`, async (c) => {
    const options = await assertionOptions(
      c.get("userId"),
      c.req.param("id"),
      c.get("ceremonyOrigin"),
    );
    if (!options) return c.json({ error: "no passkey registered" }, 400);
    return c.json(options);
  });

  app.post(`${prefix}/requests/:id/decision`, async (c) => {
    const userId = c.get("userId");
    const id = c.req.param("id");
    const parsed = requestDecisionV1Schema.safeParse(await json(c));
    if (!parsed.success) return c.json({ error: "invalid decision" }, 400);
    const row = await getRequest(userId, id);
    if (!row) return c.json({ error: "not found" }, 404);
    if (row.status !== "pending") return alreadyDecided(c, row.status);
    if (typeof row.batchId === "string" && row.batchId !== "")
      return c.json(
        { error: "this request is part of a batch; decide on the batch page" },
        409,
      );
    const hook = c.get("webhook");
    const label = c.get("approverLabel");
    let method =
      label ??
      (typeof hook === "string" && hook !== "" ? webhookMethod(hook) : "web");
    if (typeof label === "string" && label !== "" && row.strength === "strong")
      return c.json({ error: "passkey_required" }, 403);
    if (
      typeof label === "string" &&
      label !== "" &&
      !webhookAllowedBy(await getPolicy(userId, row.upstreamSlug))
    )
      return c.json({ error: "method_not_allowed" }, 403);
    if (
      typeof hook === "string" &&
      hook !== "" &&
      parsed.data.decision === "approved"
    ) {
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
      void runApproved(id).catch((err: unknown) => {
        console.error("[approvals] run failed", describeError(err));
      });
    return c.json({
      ok: true,
      status: decided.status,
    } satisfies DecisionResult);
  });
}

function registerBatchRoutes(app: App): void {
  // ---- batches (PRDs/MCP gateway bulk approvals) ----------------------------------

  /**
   * Passkey options bound to (batch id, selected ids + their STORED args
   * hashes): the challenge is filed under that digest, so a decision for any
   * other selection finds no challenge and fails.
   */
  app.post(`${prefix}/batches/:id/options`, async (c) => {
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

  app.post(`${prefix}/batches/:id/decision`, async (c) => {
    const userId = c.get("userId");
    const id = c.req.param("id");
    const parsed = batchDecisionV1Schema.safeParse(await json(c));
    if (!parsed.success) return c.json({ error: "invalid decision" }, 400);
    const ids = selectionOf(parsed.data) ?? [];
    const hook = c.get("webhook");
    const label = c.get("approverLabel");
    const via =
      label ??
      (typeof hook === "string" && hook !== "" ? webhookMethod(hook) : "web");
    if (typeof label === "string" && label !== "") {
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
      if (typeof label === "string" && label !== "" && sel.strong)
        return c.json({ error: "passkey_required" }, 403);
      if (typeof hook === "string" && hook !== "") {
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
        if (!allowed || isPresent(parsed.data.assertion))
          return c.json(
            {
              error: "method_not_allowed",
              message: "a server's policy doesn't allow approving from here",
            },
            403,
          );
      }
      let method = via;
      if (
        (typeof hook !== "string" || hook === "") &&
        (typeof label !== "string" || label === "") &&
        (sel.strong || isPresent(parsed.data.assertion))
      ) {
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
}

function registerMultiRoutes(app: App): void {
  // ---- multi-select (several single requests at once) -----------------------------

  app.post(`${prefix}/multi/options`, async (c) => {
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

  app.post(`${prefix}/multi/decision`, async (c) => {
    const userId = c.get("userId");
    const parsed = batchDecisionV1Schema.safeParse(await json(c));
    const selected = parsed.success ? selectionOf(parsed.data) : undefined;
    if (
      !parsed.success ||
      typeof selected?.length !== "number" ||
      selected.length === 0
    )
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
      if (sel.strong || isPresent(parsed.data.assertion)) {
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
}

function registerBulkRoutes(app: App): void {
  // ---- select-all bulk decision (requests and batches, one passkey step) ---------

  app.post(`${prefix}/decisions/options`, async (c) => {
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

  app.post(`${prefix}/decisions`, async (c) => {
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

  app.post(`${prefix}/policies/:slug`, async (c) => {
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

export function registerDecisionRoutes(app: App): void {
  registerPasskeyAndRequestRoutes(app);
  registerBatchRoutes(app);
  registerMultiRoutes(app);
  registerBulkRoutes(app);
}
