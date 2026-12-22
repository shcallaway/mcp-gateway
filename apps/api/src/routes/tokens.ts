import { randomUUID } from "node:crypto";

import { and, eq, inArray, isNull } from "drizzle-orm";
import { type Context, Hono } from "hono";
import {
  defaultTokenDays,
  tokenCreateSchema,
  tokenUpdateSchema,
  type GatewayTokenCreated,
  type GatewayTokenView,
  TOKEN_SCOPES,
  type TokenScope,
} from "shared";

import { db } from "../db/client.js";
import { gatewayTokens, upstreams } from "../db/schema.js";
import { describeError } from "../log.js";
import { generateToken } from "../pat.js";
import { requestIp } from "../rate-limit.js";
import {
  type AuditEvent,
  recordAudit,
  sendSecurityAlert,
} from "../security.js";

type Env = { Variables: { userId: string; userEmail: string } };

/** Audit + alert a token lifecycle change made from the dashboard. */
function tokenLifecycle(
  c: Context<Env>,
  event: AuditEvent,
  row: typeof gatewayTokens.$inferSelect,
  summary: string,
): void {
  const origin = {
    ip: requestIp(c.req.raw.headers),
    userAgent: c.req.header("user-agent") ?? null,
  };
  void recordAudit(
    {
      userId: c.get("userId"),
      credential: {
        kind: "session",
        id: c.get("userId"),
        label: c.get("userEmail"),
      },
      event,
      operation: `${row.name} (${row.tokenPrefix})`,
    },
    origin,
  ).catch((err: unknown) => {
    console.error("[audit] insert failed", describeError(err));
  });
  void sendSecurityAlert(
    `🔑 **mcp-gateway**: ${summary} · from \`${origin.ip.replace(/[`\r\n]/g, " ").slice(0, 60)}\``,
  );
}

function scopeSummary(row: typeof gatewayTokens.$inferSelect): string {
  return [
    row.scopes.replaceAll(",", "+"),
    row.allowedUpstreamSlugs === null
      ? "all servers"
      : `${row.allowedUpstreamSlugs.split(",").filter(Boolean).length} servers`,
    row.readOnly ? "read-only" : null,
    typeof row.allowedCidrs === "string" && row.allowedCidrs !== ""
      ? `IP-locked to ${row.allowedCidrs}`
      : null,
    row.expiresAt
      ? `expires ${row.expiresAt.toISOString().slice(0, 10)}`
      : null,
  ]
    .filter(Boolean)
    .join(", ");
}

function toView(row: typeof gatewayTokens.$inferSelect): GatewayTokenView {
  return {
    id: row.id,
    name: row.name,
    prefix: row.tokenPrefix,
    scopes: row.scopes
      .split(",")
      .filter((s): s is TokenScope =>
        (TOKEN_SCOPES as readonly string[]).includes(s),
      ),
    allowedUpstreamSlugs:
      row.allowedUpstreamSlugs === null
        ? null
        : row.allowedUpstreamSlugs.split(",").filter(Boolean),
    readOnly: row.readOnly,
    allowedCidrs:
      row.allowedCidrs === null
        ? null
        : row.allowedCidrs.split(",").filter(Boolean),
    expiresAt: row.expiresAt?.toISOString() ?? null,
    createdAt: row.createdAt.toISOString(),
    lastUsedAt: row.lastUsedAt?.toISOString() ?? null,
  };
}

export const tokensRoute = new Hono<Env>()
  .get("/", async (c) => {
    const rows = await db
      .select()
      .from(gatewayTokens)
      .where(
        and(
          eq(gatewayTokens.userId, c.get("userId")),
          isNull(gatewayTokens.revokedAt),
        ),
      );
    rows.sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime());
    return c.json(rows.map(toView));
  })
  .post("/", async (c) => {
    const parsed = tokenCreateSchema.safeParse(
      await c.req.json().catch(() => ({})),
    );
    if (!parsed.success)
      return c.json(
        { error: parsed.error.issues[0]?.message ?? "invalid input" },
        400,
      );
    const { token, hash, prefix } = generateToken();
    const requestedSlugs = parsed.data.upstreamSlugs;
    if (requestedSlugs !== undefined && requestedSlugs.length > 0) {
      const owned = await db
        .select({ slug: upstreams.slug })
        .from(upstreams)
        .where(
          and(
            eq(upstreams.userId, c.get("userId")),
            inArray(upstreams.slug, requestedSlugs),
          ),
        );
      if (
        new Set(owned.map((row) => row.slug)).size !== requestedSlugs.length
      ) {
        return c.json({ error: "unknown upstream slug" }, 400);
      }
    }
    const days =
      parsed.data.expiresInDays ?? defaultTokenDays(parsed.data.manage);
    const expiresAt = new Date(Date.now() + days * 86_400_000);
    const inserted = await db
      .insert(gatewayTokens)
      .values({
        id: randomUUID(),
        userId: c.get("userId"),
        name: parsed.data.name,
        tokenHash: hash,
        tokenPrefix: prefix,
        scopes: [
          ...(parsed.data.execute ? ["execute"] : []),
          ...(parsed.data.manage ? ["manage"] : []),
          ...(parsed.data.manageGated ? ["manage_gated"] : []),
          ...(parsed.data.agent ? ["agent"] : []),
        ].join(","),
        allowedUpstreamSlugs:
          requestedSlugs === undefined ? null : requestedSlugs.join(","),
        readOnly: parsed.data.readOnly,
        allowedCidrs: parsed.data.allowedCidrs?.join(",") ?? null,
        expiresAt,
      })
      .returning();
    const [insertedRow] = inserted;
    if (!insertedRow) throw new Error("token insert returned no row");
    tokenLifecycle(
      c,
      "token_created",
      insertedRow,
      `token **${insertedRow.name.replace(/[`*_~|<>@\r\n]/g, " ").slice(0, 80)}** (${insertedRow.tokenPrefix}) created: ${scopeSummary(insertedRow)}`,
    );
    const created: GatewayTokenCreated = { ...toView(insertedRow), token };
    return c.json(created, 201);
  })
  .delete("/:id", async (c) => {
    const updated = await db
      .update(gatewayTokens)
      .set({ revokedAt: new Date() })
      .where(
        and(
          eq(gatewayTokens.id, c.req.param("id")),
          eq(gatewayTokens.userId, c.get("userId")),
          isNull(gatewayTokens.revokedAt),
        ),
      )
      .returning();
    const [revokedRow] = updated;
    if (!revokedRow) return c.json({ error: "not found" }, 404);
    tokenLifecycle(
      c,
      "token_revoked",
      revokedRow,
      `token **${revokedRow.name.replace(/[`*_~|<>@\r\n]/g, " ").slice(0, 80)}** (${revokedRow.tokenPrefix}) revoked`,
    );
    return c.json({ ok: true });
  })
  .patch("/:id", async (c) => {
    const parsed = tokenUpdateSchema.safeParse(
      await c.req.json().catch(() => ({})),
    );
    if (!parsed.success)
      return c.json(
        { error: parsed.error.issues[0]?.message ?? "invalid input" },
        400,
      );
    const set: Partial<typeof gatewayTokens.$inferInsert> = {};
    if (parsed.data.allowedCidrs !== undefined)
      set.allowedCidrs = parsed.data.allowedCidrs?.join(",") ?? null;
    if (parsed.data.manageGated !== undefined) {
      const current = await db
        .select({ scopes: gatewayTokens.scopes })
        .from(gatewayTokens)
        .where(
          and(
            eq(gatewayTokens.id, c.req.param("id")),
            eq(gatewayTokens.userId, c.get("userId")),
            isNull(gatewayTokens.revokedAt),
          ),
        )
        .limit(1);
      const row = current[0];
      if (!row) return c.json({ error: "not found" }, 404);
      const scopes = row.scopes
        .split(",")
        .filter((scope) => scope !== "" && scope !== "manage_gated");
      if (parsed.data.manageGated) {
        // gateway:* ops ride the /mcp connection, which needs "execute".
        if (!scopes.includes("execute")) scopes.unshift("execute");
        scopes.push("manage_gated");
      }
      set.scopes = scopes.join(",");
    }
    const updated = await db
      .update(gatewayTokens)
      .set(set)
      .where(
        and(
          eq(gatewayTokens.id, c.req.param("id")),
          eq(gatewayTokens.userId, c.get("userId")),
          isNull(gatewayTokens.revokedAt),
        ),
      )
      .returning();
    const [row] = updated;
    if (!row) return c.json({ error: "not found" }, 404);
    tokenLifecycle(
      c,
      "token_updated",
      row,
      `token **${row.name.replace(/[`*_~|<>@\r\n]/g, " ").slice(0, 80)}** (${row.tokenPrefix}) ${[
        parsed.data.allowedCidrs !== undefined
          ? `IP lock ${typeof row.allowedCidrs === "string" && row.allowedCidrs !== "" ? `set to ${row.allowedCidrs}` : "removed"}`
          : null,
        parsed.data.manageGated !== undefined
          ? `approval-gated management ${parsed.data.manageGated ? "granted" : "removed"}`
          : null,
      ]
        .filter(Boolean)
        .join(", ")}`,
    );
    return c.json(toView(row));
  });
