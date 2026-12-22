import type { AuthenticationResponseJSON } from "@simplewebauthn/server";
import { and, desc, eq } from "drizzle-orm";
import { Hono } from "hono";
import { z } from "zod";

import {
  approverLabel,
  DEFAULT_APPROVER_TTL_HOURS,
  linkedApprovalsAccount,
  mintApproverKey,
} from "../approvals/approver-keys.js";
import {
  allowedNotifyUrls,
  callbackAddress,
  callbackUrl,
  insertNotify,
  rotateNotify,
} from "../approvals/notify-v02.js";
import { assertionOptions, verifyAssertion } from "../approvals/webauthn.js";
import { config } from "../config.js";
import { db } from "../db/client.js";
import { approvalNotifySubscriptions, approverKeys } from "../db/schema.js";

// Mounted behind the dashboard's session + mutation Origin gate. No MCP or
// approvals bearer is accepted here. Use a separate challenge namespace and
// verify against the exact dashboard origin, not the approvals app allowlist.
export const approverClientsRoute = new Hono<{
  Variables: { userId: string; userEmail: string; accountId: string };
}>();

approverClientsRoute.use("*", async (c, next) => {
  c.header("cache-control", "no-store");
  const accountId = await linkedApprovalsAccount(c.get("userId"));
  if (typeof accountId !== "string" || accountId === "")
    return c.json({ error: "Linked owner account required." }, 403);
  c.set("accountId", accountId);
  return next();
});

approverClientsRoute.get("/", async (c) => {
  const userId = c.get("userId");
  const accountId = c.get("accountId");
  const [keys, subscriptions] = await Promise.all([
    db
      .select({
        id: approverKeys.id,
        label: approverKeys.label,
        createdAt: approverKeys.createdAt,
        expiresAt: approverKeys.expiresAt,
        lastUsedAt: approverKeys.lastUsedAt,
      })
      .from(approverKeys)
      .where(
        and(
          eq(approverKeys.userId, userId),
          eq(approverKeys.accountId, accountId),
        ),
      )
      .orderBy(desc(approverKeys.createdAt)),
    db
      .select({
        id: approvalNotifySubscriptions.id,
        label: approvalNotifySubscriptions.label,
        url: approvalNotifySubscriptions.url,
        createdAt: approvalNotifySubscriptions.createdAt,
        lastUsedAt: approvalNotifySubscriptions.lastUsedAt,
      })
      .from(approvalNotifySubscriptions)
      .where(
        and(
          eq(approvalNotifySubscriptions.userId, userId),
          eq(approvalNotifySubscriptions.accountId, accountId),
        ),
      )
      .orderBy(desc(approvalNotifySubscriptions.createdAt)),
  ]);
  return c.json({ keys, subscriptions, urls: allowedNotifyUrls() });
});

const challenge = (origin: string) => `dashboard:approver-clients:${origin}`;

approverClientsRoute.post("/options", async (c) => {
  const origin = c.req.header("origin");
  if (
    typeof origin !== "string" ||
    origin === "" ||
    !config.appOrigins.includes(origin)
  )
    return c.json({ error: "Forbidden origin." }, 403);
  const options = await assertionOptions(
    c.get("userId"),
    challenge(origin),
    origin,
  );
  return options
    ? c.json({ options })
    : c.json(
        {
          error:
            "No passkey works on this dashboard. Register a passkey for the shared domain in Approvals first.",
        },
        403,
      );
});

const id = z.uuid();
const action = z.discriminatedUnion("action", [
  z
    .object({
      action: z.literal("connect"),
      label: approverLabel,
      url: z.string().max(2048),
    })
    .strict(),
  z
    .object({
      action: z.enum([
        "rotate-key",
        "revoke-key",
        "rotate-subscription",
        "revoke-subscription",
      ]),
      id,
    })
    .strict(),
]);
const change = z
  .object({
    operation: action,
    assertion: z
      .object({ id: z.string(), response: z.object({}).loose() })
      .loose(),
  })
  .strict();

approverClientsRoute.post("/change", async (c) => {
  const origin = c.req.header("origin");
  if (
    typeof origin !== "string" ||
    origin === "" ||
    !config.appOrigins.includes(origin)
  )
    return c.json({ error: "Forbidden origin." }, 403);
  const parsed = change.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success)
    return c.json(
      {
        error:
          "Invalid client change. Use a label starting with a lowercase letter and up to 40 letters, digits, underscores or hyphens.",
      },
      400,
    );
  const userId = c.get("userId");
  const accountId = c.get("accountId");
  const { operation, assertion } = parsed.data;
  if (
    !(await verifyAssertion(
      userId,
      challenge(origin),
      assertion as unknown as AuthenticationResponseJSON,
      origin,
    ).catch(() => false))
  )
    return c.json({ error: "Confirm with a registered passkey first." }, 403);

  switch (operation.action) {
    case "connect": {
      const url = callbackUrl(operation.url);
      if (
        !url ||
        !(
          typeof (await callbackAddress(url).catch(() => null)) === "string" &&
          (await callbackAddress(url).catch(() => null)) !== ""
        )
      )
        return c.json(
          { error: "This notification URL is not available." },
          400,
        );
      const credentials = await db.transaction(async (tx) => {
        const subscription = await insertNotify(
          tx,
          userId,
          accountId,
          operation.url,
          operation.label,
        );
        if (!subscription) return null;
        const key = await mintApproverKey(
          userId,
          accountId,
          DEFAULT_APPROVER_TTL_HOURS,
          { label: operation.label },
          tx,
        );
        if (!key) throw new Error("Client key was not created");
        return {
          key: key.key,
          subscription_id: subscription.id,
          signing_secret: subscription.signing_secret,
        };
      });
      return credentials
        ? c.json(credentials, 201)
        : c.json(
            {
              error: "This account already has ten notification subscriptions.",
            },
            409,
          );
    }
    case "rotate-key": {
      const result = await mintApproverKey(
        userId,
        accountId,
        DEFAULT_APPROVER_TTL_HOURS,
        { id: operation.id },
      );
      return result
        ? c.json({ key: result.key })
        : c.json({ error: "Key not found." }, 404);
    }
    case "rotate-subscription": {
      const result = await rotateNotify(userId, accountId, operation.id);
      return result
        ? c.json({ signing_secret: result.signing_secret })
        : c.json({ error: "Subscription not found." }, 404);
    }
    case "revoke-key": {
      await db
        .delete(approverKeys)
        .where(
          and(
            eq(approverKeys.id, operation.id),
            eq(approverKeys.userId, userId),
            eq(approverKeys.accountId, accountId),
          ),
        );
      return c.json({ ok: true });
    }
    case "revoke-subscription": {
      await db
        .delete(approvalNotifySubscriptions)
        .where(
          and(
            eq(approvalNotifySubscriptions.id, operation.id),
            eq(approvalNotifySubscriptions.userId, userId),
            eq(approvalNotifySubscriptions.accountId, accountId),
          ),
        );
      return c.json({ ok: true });
    }
    default:
      return c.json({ error: "Unknown client change." }, 400);
  }
});
