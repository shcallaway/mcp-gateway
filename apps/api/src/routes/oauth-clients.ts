import { randomUUID } from "node:crypto";

import { verifyOAuthQueryParams } from "@better-auth/oauth-provider";
import { and, eq, inArray } from "drizzle-orm";
import { type Context, Hono } from "hono";
import { oauthClientPolicySchema } from "shared";

import { config } from "../config.js";
import { db } from "../db/client.js";
import { oauthClient, oauthClientPolicies, upstreams } from "../db/schema.js";

type Env = { Variables: { userId: string } };

/**
 * The client a pending consent request is actually for: the client_id of the
 * authorization request oauth-provider signed (HMAC with BETTER_AUTH_SECRET) and
 * sent to the consent page, never an unsigned query param (an attacker-crafted
 * URL could otherwise show one client's name and policy while the request
 * authorizes another). Null unless the signature is valid and unexpired.
 */
async function consentClientId(oauthQuery: string): Promise<string | null> {
  if (!oauthQuery || oauthQuery.length > 8192) return null;
  try {
    if (!(await verifyOAuthQueryParams(oauthQuery, config.BETTER_AUTH_SECRET)))
      return null;
  } catch {
    return null;
  }
  const params = new URLSearchParams(oauthQuery);
  const exp = Number(params.get("exp"));
  if (!Number.isFinite(exp) || exp * 1000 <= Date.now()) return null;
  return params.get("client_id");
}

type Ctx = Context<Env>;

/**
 * Display info for the client behind a consent request, so the consent page can
 * name who's asking, plus the per-client policy chosen on that page.
 */
async function clientView(c: Ctx, clientId: string) {
  const rows = await db
    .select({
      name: oauthClient.name,
      icon: oauthClient.icon,
      redirectUris: oauthClient.redirectUris,
    })
    .from(oauthClient)
    .where(eq(oauthClient.clientId, clientId))
    .limit(1);
  const row = rows[0];
  if (!row) return c.json({ error: "not found" }, 404);
  const [policyRows, upstreamRows] = await Promise.all([
    db
      .select()
      .from(oauthClientPolicies)
      .where(
        and(
          eq(oauthClientPolicies.userId, c.get("userId")),
          eq(oauthClientPolicies.clientId, clientId),
        ),
      )
      .limit(1),
    db
      .select({ slug: upstreams.slug, name: upstreams.name })
      .from(upstreams)
      .where(
        and(eq(upstreams.userId, c.get("userId")), eq(upstreams.enabled, true)),
      ),
  ]);
  const policy = policyRows[0];
  const redirectHosts = row.redirectUris.map((value) => {
    try {
      return new URL(value).host;
    } catch {
      return "invalid redirect";
    }
  });
  return c.json({
    clientId,
    name: row.name,
    icon: row.icon,
    redirectHosts,
    upstreams: upstreamRows,
    policy: {
      upstreamSlugs:
        policy?.allowedUpstreamSlugs === null || !policy
          ? null
          : policy.allowedUpstreamSlugs.split(",").filter(Boolean),
      readOnly: policy?.readOnly ?? false,
    },
  });
}

async function savePolicy(c: Ctx, clientId: string) {
  const parsed = oauthClientPolicySchema.safeParse(
    await c.req.json().catch(() => null),
  );
  if (!parsed.success) return c.json({ error: "invalid policy" }, 400);
  const client = await db
    .select({ clientId: oauthClient.clientId })
    .from(oauthClient)
    .where(eq(oauthClient.clientId, clientId))
    .limit(1);
  if (!client[0]) return c.json({ error: "not found" }, 404);
  const slugs = parsed.data.upstreamSlugs;
  if (slugs && slugs.length > 0) {
    const owned = await db
      .select({ slug: upstreams.slug })
      .from(upstreams)
      .where(
        and(
          eq(upstreams.userId, c.get("userId")),
          inArray(upstreams.slug, slugs),
        ),
      );
    if (new Set(owned.map((row) => row.slug)).size !== slugs.length) {
      return c.json({ error: "unknown upstream slug" }, 400);
    }
  }
  await db
    .insert(oauthClientPolicies)
    .values({
      id: randomUUID(),
      userId: c.get("userId"),
      clientId,
      allowedUpstreamSlugs: slugs === null ? null : slugs.join(","),
      readOnly: parsed.data.readOnly,
    })
    .onConflictDoUpdate({
      target: [oauthClientPolicies.userId, oauthClientPolicies.clientId],
      set: {
        allowedUpstreamSlugs: slugs === null ? null : slugs.join(","),
        readOnly: parsed.data.readOnly,
        updatedAt: new Date(),
      },
    });
  return c.json({ ok: true });
}

// The consent page passes its signed authorization request as ?oauth_query=.
export const oauthClientsRoute = new Hono<Env>()
  .get("/consent", async (c) => {
    const clientId = await consentClientId(c.req.query("oauth_query") ?? "");
    if (typeof clientId !== "string" || clientId === "")
      return c.json({ error: "consent request not found" }, 404);
    return clientView(c, clientId);
  })
  .put("/consent/policy", async (c) => {
    const clientId = await consentClientId(c.req.query("oauth_query") ?? "");
    if (typeof clientId !== "string" || clientId === "")
      return c.json({ error: "consent request not found" }, 404);
    return savePolicy(c, clientId);
  });
