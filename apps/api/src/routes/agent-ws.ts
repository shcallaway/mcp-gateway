import { upgradeWebSocket, websocket } from "@hono/bun";
/**
 * /agent/ws: the WebSocket endpoint local agents (apps/agent) connect to.
 * Auth is a gateway access token with the "agent" scope, sent as a Bearer
 * header on the upgrade request. Protocol: packages/shared/src/agent-protocol.ts.
 */
import { type Context, Hono } from "hono";
import type { WSContext } from "hono/ws";
import { agentMessageSchema, type AgentHello, type GatewayReady } from "shared";

import { parseJson } from "../guards.js";
import { describeError } from "../log.js";
import {
  AgentConnection,
  claimSlug,
  isAgentOnline,
  releaseConnection,
  releaseSlug,
} from "../mcp/agents.js";
import { probeUpstreamSoon } from "../mcp/health-monitor.js";
import { recordHealth, resetHealth } from "../mcp/health.js";
import { resolveToken } from "../mcp/token-auth.js";
import { invalidateCatalog } from "../mcp/upstream.js";
import {
  FixedWindowRateLimiter,
  rateLimitedResponse,
  requestIp,
} from "../rate-limit.js";
import {
  noteCredentialNetwork,
  passesIpLock,
  recordAudit,
} from "../security.js";
import {
  getOwnedUpstreamBySlug,
  upsertAgentUpstream,
} from "../upstreams-service.js";

/** Bun.serve's websocket handler — index.ts must pass this alongside app.fetch. */
export { websocket };

const HELLO_TIMEOUT_MS = 10_000;

/** Pre-auth limit: every attempt costs a token lookup before anything else. */
const connectLimiter = new FixedWindowRateLimiter();
const CONNECTS_PER_IP_PER_MINUTE = 30;

type Variables = { userId: string; allowedUpstreamSlugs: string[] | null };

function sendJson(ws: WSContext, frame: unknown): void {
  ws.send(JSON.stringify(frame));
}

/**
 * Accept the hello's servers. Order matters: token scope, then the in-memory
 * claim (another live agent may own the slug), and only then the DB upsert,
 * so a rejected announcement never mutates the slug's persisted metadata.
 */
async function handleHello(
  userId: string,
  conn: AgentConnection,
  hello: AgentHello,
  allowedUpstreamSlugs: string[] | null,
  upsert: typeof upsertAgentUpstream = upsertAgentUpstream,
): Promise<GatewayReady> {
  const accepted: string[] = [];
  const rejected: Array<{ slug: string; reason: string }> = [];
  const allowed =
    allowedUpstreamSlugs === null ? null : new Set(allowedUpstreamSlugs);
  const seen = new Set<string>();
  for (const server of hello.servers) {
    if (seen.has(server.slug)) {
      rejected.push({ slug: server.slug, reason: "duplicate slug in hello" });
      continue;
    }
    seen.add(server.slug);
    // A server-restricted token may only provide the servers it names (an
    // empty list provides none).
    if (allowed && !allowed.has(server.slug)) {
      rejected.push({
        slug: server.slug,
        reason: "this token is not allowed to provide this server",
      });
      continue;
    }
    const claimed = claimSlug(conn, server.slug);
    if (!claimed.ok) {
      rejected.push({ slug: server.slug, reason: claimed.reason });
      continue;
    }
    const upserted = await upsert(userId, server).catch(
      (err: unknown): { ok: false; reason: string } => {
        console.error(
          `[agent] upsert failed for ${server.slug}:`,
          describeError(err),
        );
        return { ok: false, reason: "could not register the server" };
      },
    );
    if (!upserted.ok) {
      releaseSlug(conn, server.slug);
      rejected.push({ slug: server.slug, reason: upserted.reason });
      continue;
    }
    accepted.push(server.slug);
    // Stale catalog and health may predate this agent session.
    const row = await getOwnedUpstreamBySlug(userId, server.slug);
    if (row) {
      invalidateCatalog(row.id);
      await resetHealth(row.id);
      probeUpstreamSoon(row.id);
    }
  }
  return { type: "ready", accepted, rejected };
}

/** Persist "offline" for servers no other connection took over. */
async function recordOffline(userId: string, slugs: string[]): Promise<void> {
  for (const slug of slugs) {
    if (isAgentOnline(userId, slug)) continue;
    try {
      const row = await getOwnedUpstreamBySlug(userId, slug);
      if (row) {
        await recordHealth(row.id, {
          status: "offline",
          reason: "the local agent that provides it is not connected",
        });
      }
    } catch (err) {
      console.error(
        `[agent] failed to record ${slug} offline:`,
        describeError(err),
      );
    }
  }
}

export const agentWsRoute = new Hono<{ Variables: Variables }>()
  .use("/ws", async (c, next) => {
    const limit = connectLimiter.check(
      `agent-ws:${requestIp(c.req.raw.headers)}`,
      CONNECTS_PER_IP_PER_MINUTE,
      60_000,
    );
    if (!limit.allowed) {
      const { body, headers } = rateLimitedResponse(limit);
      return c.json(body, 429, headers);
    }
    const identity = await resolveToken(c.req.header("authorization"));
    if (!identity) return c.json({ error: "unauthorized" }, 401);
    const origin = {
      ip: requestIp(c.req.raw.headers),
      userAgent: c.req.header("user-agent") ?? null,
    };
    const credential = {
      kind: "pat" as const,
      id: identity.tokenId,
      label: identity.label,
    };
    if (
      !passesIpLock(identity.userId, credential, identity.allowedCidrs, origin)
    ) {
      return c.json({ error: "unauthorized" }, 401);
    }
    if (!identity.scopes.includes("agent")) {
      return c.json(
        {
          error:
            'this token lacks the "agent" scope — create an agent-enabled token in the dashboard',
        },
        403,
      );
    }
    c.set("userId", identity.userId);
    c.set("allowedUpstreamSlugs", identity.allowedUpstreamSlugs);
    void recordAudit(
      {
        userId: identity.userId,
        credential,
        event: "agent_connect",
        operation: null,
      },
      origin,
    ).catch((err: unknown) => {
      console.error("[audit] insert failed", describeError(err));
    });
    void noteCredentialNetwork(credential, origin, "agent connect").catch(
      (err: unknown) => {
        console.error("[audit] network check failed", describeError(err));
      },
    );
    return next();
  })
  .get(
    "/ws",
    upgradeWebSocket((c: Context<{ Variables: Variables }>) => {
      const userId = c.get("userId");
      const allowedUpstreamSlugs = c.get("allowedUpstreamSlugs");
      let conn: AgentConnection | null = null;
      let helloTimer: ReturnType<typeof setTimeout> | null = null;

      const handleMessage = async (
        evt: MessageEvent,
        ws: WSContext,
      ): Promise<void> => {
        const parsed = agentMessageSchema.safeParse(
          (() => {
            try {
              return typeof evt.data === "string" ? parseJson(evt.data) : null;
            } catch {
              return null;
            }
          })(),
        );
        if (!parsed.success) {
          sendJson(ws, { type: "error", message: "malformed frame" });
          return;
        }
        const msg = parsed.data;

        if (msg.type === "hello") {
          if (conn) {
            sendJson(ws, { type: "error", message: "duplicate hello" });
            ws.close(1002, "duplicate hello");
            return;
          }
          if (helloTimer) clearTimeout(helloTimer);
          conn = new AgentConnection(userId, msg.agent.name, {
            send: (data) => {
              ws.send(data);
            },
            close: (code, reason) => {
              ws.close(code, reason);
            },
          });
          const ready = await handleHello(
            userId,
            conn,
            msg,
            allowedUpstreamSlugs,
          );
          sendJson(ws, ready);
          console.log(
            `[agent] "${msg.agent.name}" connected for user ${userId}: ` +
              `${ready.accepted.length} server(s) online [${ready.accepted.join(", ")}]` +
              (ready.rejected.length > 0
                ? `, rejected [${ready.rejected.map((r) => r.slug).join(", ")}]`
                : ""),
          );
          if (ready.accepted.length === 0) {
            ws.close(1008, "no servers accepted");
          }
          return;
        }

        if (!conn) {
          sendJson(ws, { type: "error", message: "hello required first" });
          ws.close(1002, "hello required");
          return;
        }
        if (msg.type === "ping") {
          sendJson(ws, { type: "pong" });
        } else if (msg.type === "rpc_result") {
          conn.resolveRpc(msg.id, msg.result);
        } else {
          conn.rejectRpc(msg.id, msg.message);
        }
      };

      return {
        onOpen(_evt, ws) {
          helloTimer = setTimeout(() => {
            sendJson(ws, {
              type: "error",
              message: "no hello received within 10s",
            });
            ws.close(1002, "hello timeout");
          }, HELLO_TIMEOUT_MS);
        },
        onMessage(evt, ws) {
          handleMessage(evt, ws).catch((err: unknown) => {
            console.error("[agent] message handler failed", describeError(err));
          });
        },
        onClose() {
          if (helloTimer) clearTimeout(helloTimer);
          if (conn) {
            releaseConnection(conn);
            void recordOffline(userId, conn.slugs);
            console.log(
              `[agent] "${conn.agentName}" disconnected for user ${userId} [${conn.slugs.join(", ")}]`,
            );
            conn = null;
          }
        },
        onError(evt) {
          console.error(`[agent] socket error for user ${userId}:`, evt);
        },
      };
    }),
  );
