import { randomBytes } from "node:crypto";

import { auth as oauthFlow } from "@modelcontextprotocol/sdk/client/auth.js";
import { eq } from "drizzle-orm";
import { Hono } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import {
  oauthCompleteSchema,
  upstreamCreateSchema,
  upstreamUpdateSchema,
  type UpstreamOperationsResult,
} from "shared";

import { auth } from "../auth.js";
import { config } from "../config.js";
import { open } from "../crypto.js";
import { db } from "../db/client.js";
import { upstreams } from "../db/schema.js";
import { describeError } from "../log.js";
import { connFromRow } from "../mcp/conn.js";
import { DbOAuthProvider } from "../mcp/oauth.js";
import { getCatalog } from "../mcp/upstream.js";
import { networkAwareFetch } from "../network-dial.js";
import { networkOfRow } from "../network-hosts.js";
import { requestIp } from "../rate-limit.js";
import { recordAudit } from "../security.js";
import {
  completeLoopbackOauth,
  startOauth,
  testUpstream,
} from "../upstreams-connect.js";
import {
  UpstreamServiceError,
  createUpstream,
  deleteUpstream,
  getOwnedUpstream,
  listUpstreams,
  markReconnected,
  toView,
  updateUpstream,
  hashOauthBrowserNonce,
  oauthBrowserNonceMatches,
  oauthStateIsFresh,
} from "../upstreams-service.js";

type Env = { Variables: { userId: string; userEmail: string } };

function errJson(
  err: unknown,
): [{ error: string }, 400 | 403 | 404 | 409 | 502] {
  if (err instanceof UpstreamServiceError)
    return [{ error: err.message }, err.status];
  throw err;
}

export const upstreamsRoute = new Hono<Env>()
  .get("/", async (c) => {
    const rows = await listUpstreams(c.get("userId"));
    return c.json(rows.map(toView));
  })
  .post("/", async (c) => {
    const parsed = upstreamCreateSchema.safeParse(
      await c.req.json().catch(() => ({})),
    );
    if (!parsed.success)
      return c.json(
        { error: parsed.error.issues[0]?.message ?? "invalid input" },
        400,
      );
    try {
      const row = await createUpstream(c.get("userId"), parsed.data);
      return c.json(toView(row), 201);
    } catch (err) {
      return c.json(...errJson(err));
    }
  })
  .patch("/:id", async (c) => {
    const existing = await getOwnedUpstream(c.get("userId"), c.req.param("id"));
    if (!existing) return c.json({ error: "not found" }, 404);
    const parsed = upstreamUpdateSchema.safeParse(
      await c.req.json().catch(() => ({})),
    );
    if (!parsed.success)
      return c.json(
        { error: parsed.error.issues[0]?.message ?? "invalid input" },
        400,
      );
    try {
      const updated = await updateUpstream(existing, parsed.data);
      return c.json(toView(updated));
    } catch (err) {
      return c.json(...errJson(err));
    }
  })
  .delete("/:id", async (c) => {
    const existing = await getOwnedUpstream(c.get("userId"), c.req.param("id"));
    if (!existing) return c.json({ error: "not found" }, 404);
    await deleteUpstream(existing);
    return c.json({ ok: true });
  })
  .post("/:id/test", async (c) => {
    const existing = await getOwnedUpstream(c.get("userId"), c.req.param("id"));
    if (!existing) return c.json({ error: "not found" }, 404);
    return c.json(await testUpstream(existing));
  })
  .get("/:id/operations", async (c) => {
    const existing = await getOwnedUpstream(c.get("userId"), c.req.param("id"));
    if (!existing) return c.json({ error: "not found" }, 404);
    if (
      existing.authType === "oauth" &&
      existing.oauthTokensCiphertext === null
    ) {
      return c.json(
        { error: "not connected yet — click Connect to authorize" },
        409,
      );
    }
    try {
      const catalog = await getCatalog(connFromRow(existing));
      const result: UpstreamOperationsResult = {
        mode: catalog.mode,
        operations: catalog.operations,
        ...(typeof catalog.instructions === "string" &&
        catalog.instructions !== ""
          ? { instructions: catalog.instructions }
          : {}),
      };
      return c.json(result);
    } catch (err) {
      const reference = crypto.randomUUID();
      console.error(
        `[upstream:${reference}] catalog failed`,
        describeError(err),
      );
      return c.json({ error: `upstream request failed (${reference})` }, 502);
    }
  })
  .post("/:id/oauth/start", async (c) => {
    const existing = await getOwnedUpstream(c.get("userId"), c.req.param("id"));
    if (!existing) return c.json({ error: "not found" }, 404);
    try {
      return c.json(await startOauth(existing));
    } catch (err) {
      return c.json(...errJson(err));
    }
  })
  // Loopback-mode Connect: the owner pastes the address the provider sent the
  // browser to. Dashboard session only (no PAT/MCP path). Never log the body.
  .post("/:id/oauth/complete", async (c) => {
    const existing = await getOwnedUpstream(c.get("userId"), c.req.param("id"));
    if (!existing) return c.json({ error: "not found" }, 404);
    const parsed = oauthCompleteSchema.safeParse(
      await c.req.json().catch(() => ({})),
    );
    if (!parsed.success)
      return c.json({ error: "paste the full address of the page" }, 400);
    try {
      await completeLoopbackOauth(existing, parsed.data.callback_url);
    } catch (err) {
      return c.json(...errJson(err));
    }
    void recordAudit(
      {
        userId: c.get("userId"),
        credential: {
          kind: "session",
          id: c.get("userId"),
          label: c.get("userEmail"),
        },
        event: "oauth_loopback_connected",
        operation: existing.slug,
      },
      {
        ip: requestIp(c.req.raw.headers),
        userAgent: c.req.header("user-agent") ?? null,
      },
    ).catch((err: unknown) => {
      console.error("[audit] insert failed", describeError(err));
    });
    return c.json({ connected: true });
  });

const OAUTH_BROWSER_COOKIE = "upstream_oauth_nonce";

export const oauthCallbackRoute = new Hono()
  .get("/start", async (c) => {
    const state = c.req.query("state") ?? "";
    const rows = await db
      .select()
      .from(upstreams)
      .where(eq(upstreams.oauthState, state))
      .limit(1);
    const row = rows[0];
    if (
      !row ||
      !oauthStateIsFresh(row.oauthStateCreatedAt) ||
      typeof row.oauthAuthorizationUrlCiphertext !== "string" ||
      row.oauthAuthorizationUrlCiphertext === ""
    ) {
      return c.json({ error: "unknown or expired OAuth flow" }, 400);
    }
    const session = await auth.api.getSession({ headers: c.req.raw.headers });
    if (!session || session.user.id !== row.userId) {
      return c.json(
        { error: "sign in as the user who started this flow" },
        403,
      );
    }
    const nonce = randomBytes(32).toString("base64url");
    await db
      .update(upstreams)
      .set({ oauthBrowserNonceHash: hashOauthBrowserNonce(nonce) })
      .where(eq(upstreams.id, row.id));
    setCookie(c, OAUTH_BROWSER_COOKIE, nonce, {
      httpOnly: true,
      sameSite: "Lax",
      secure: config.deployed,
      path: "/oauth",
      maxAge: 10 * 60,
    });
    return c.redirect(open(row.oauthAuthorizationUrlCiphertext));
  })
  .get("/callback", async (c) => {
    const state = c.req.query("state") ?? "";
    const code = c.req.query("code") ?? "";
    const providerError = c.req.query("error");
    let failedSlug: string | null = null;
    const fail = (reason: string) =>
      c.redirect(
        `${config.APP_URL}/?oauth=error&reason=${encodeURIComponent(reason)}` +
          (typeof failedSlug === "string" && failedSlug !== ""
            ? `&upstream=${encodeURIComponent(failedSlug)}`
            : ""),
      );

    if (!state) return fail("missing state");
    const rows = await db
      .select()
      .from(upstreams)
      .where(eq(upstreams.oauthState, state))
      .limit(1);
    const row = rows[0];
    if (!row || !oauthStateIsFresh(row.oauthStateCreatedAt))
      return fail("unknown_or_expired_state");
    const session = await auth.api.getSession({ headers: c.req.raw.headers });
    if (!session || session.user.id !== row.userId)
      return fail("session_mismatch");
    // Only the owner learns which server the flow was for.
    failedSlug = row.slug;
    const browserNonce = getCookie(c, OAUTH_BROWSER_COOKIE) ?? "";
    if (
      typeof row.oauthBrowserNonceHash !== "string" ||
      row.oauthBrowserNonceHash === "" ||
      !oauthBrowserNonceMatches(browserNonce, row.oauthBrowserNonceHash)
    ) {
      return fail("browser_mismatch");
    }
    deleteCookie(c, OAUTH_BROWSER_COOKIE, { path: "/oauth" });
    // One-time use.
    await db
      .update(upstreams)
      .set({
        oauthState: null,
        oauthStateCreatedAt: null,
        oauthBrowserNonceHash: null,
        oauthAuthorizationUrlCiphertext: null,
      })
      .where(eq(upstreams.id, row.id));

    if (typeof providerError === "string" && providerError !== "")
      return fail("provider_denied");
    if (!code) return fail("missing_code");
    if (typeof row.url !== "string" || row.url === "")
      return fail("missing_upstream_url");

    try {
      const provider = new DbOAuthProvider({ ...row, oauthState: state }, true);
      const result = await oauthFlow(provider, {
        serverUrl: row.url,
        authorizationCode: code,
        fetchFn: networkAwareFetch(networkOfRow(row), row.userId),
      });
      if (result !== "AUTHORIZED") return fail("token_exchange_incomplete");
      await markReconnected(row.id);
      return c.redirect(
        `${config.APP_URL}/?oauth=connected&upstream=${encodeURIComponent(row.slug)}`,
      );
    } catch (err) {
      console.error(
        `[oauth] callback exchange failed for upstream ${row.slug}:`,
        describeError(err),
      );
      return fail("token_exchange_failed");
    }
  });
