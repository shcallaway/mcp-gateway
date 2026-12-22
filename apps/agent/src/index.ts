/**
 * mcp-gateway local agent: provides local stdio MCP servers (e.g. 1Password)
 * to a remote mcp-gateway over a single outbound WebSocket.
 *
 *   bun apps/agent/src/index.ts [--config ~/.mcp-gateway-agent.json]
 *
 * Protocol: packages/shared/src/agent-protocol.ts. The gateway drives all
 * RPCs; this process only answers, pings, and reconnects.
 */

import { parseArgs } from "node:util";

import {
  gatewayMessageSchema,
  type AgentHello,
  type AgentMessage,
  type GatewayRpc,
} from "shared";

import { defaultConfigPath, loadConfig, type AgentConfig } from "./config.js";
import { ServerPool } from "./servers.js";

const PING_INTERVAL_MS = 30_000;
const RECONNECT_MIN_MS = 1_000;
const RECONNECT_MAX_MS = 30_000;

function log(message: string): void {
  console.log(`[agent] ${message}`);
}

function send(ws: WebSocket, frame: AgentMessage): void {
  ws.send(JSON.stringify(frame));
}

async function handleRpc(
  ws: WebSocket,
  pool: ServerPool,
  rpc: GatewayRpc,
): Promise<void> {
  try {
    const result =
      rpc.method === "list_tools"
        ? await pool.listTools(rpc.slug)
        : await pool.callTool(
            rpc.slug,
            rpc.params?.name ?? "",
            rpc.params?.args,
          );
    send(ws, { type: "rpc_result", id: rpc.id, result });
  } catch (err) {
    send(ws, {
      type: "rpc_error",
      id: rpc.id,
      message: err instanceof Error ? err.message : String(err),
    });
  }
}

function parseFrame(data: unknown): unknown {
  try {
    const frame: unknown = JSON.parse(String(data));
    return frame;
  } catch {
    return null;
  }
}

function connect(config: AgentConfig, pool: ServerPool, attempt = 0): void {
  log(`connecting to ${config.wsUrl} (attempt ${attempt + 1})`);
  // Bun extension: per-request headers on the WS upgrade.
  const ws = new WebSocket(config.wsUrl, {
    headers: { Authorization: `Bearer ${config.token}` },
  });

  let pingTimer: ReturnType<typeof setInterval> | null = null;
  let sawReady = false;
  let lastHeardAt = 0;

  ws.addEventListener("open", () => {
    const hello: AgentHello = {
      type: "hello",
      agent: { name: config.agentName, version: "1.0.0" },
      servers: pool.configs.map((s) => ({
        slug: s.slug,
        name: s.name ?? s.slug,
        ...(typeof s.description === "string" && s.description !== ""
          ? { description: s.description }
          : {}),
      })),
    };
    send(ws, hello);
    lastHeardAt = Date.now();
    pingTimer = setInterval(() => {
      // A gateway killed without closing TCP leaves this socket half-open:
      // sends buffer silently and we'd believe we're connected indefinitely.
      // Any inbound frame counts as life; pongs guarantee one per interval.
      if (Date.now() - lastHeardAt > PING_INTERVAL_MS * 2.5) {
        log(
          "no response from gateway for 2 ping intervals — dropping half-open connection",
        );
        ws.close();
        return;
      }
      send(ws, { type: "ping" });
    }, PING_INTERVAL_MS);
  });

  ws.addEventListener("message", (evt) => {
    const parsed = gatewayMessageSchema.safeParse(parseFrame(evt.data));
    if (!parsed.success) {
      log(`ignoring malformed frame from gateway`);
      return;
    }
    lastHeardAt = Date.now();
    const msg = parsed.data;
    if (msg.type === "ready") {
      // Healthy session — future reconnects start fast again. A fully-rejected
      // hello doesn't count, or we'd hot-loop against a gateway that closes us.
      sawReady = msg.accepted.length > 0;
      log(`gateway accepted [${msg.accepted.join(", ") || "none"}]`);
      for (const r of msg.rejected)
        log(`gateway rejected "${r.slug}": ${r.reason}`);
    } else if (msg.type === "rpc") {
      void handleRpc(ws, pool, msg);
    } else if (msg.type === "error") {
      log(`gateway error: ${msg.message}`);
    }
    // pong: nothing to do
  });

  ws.addEventListener("close", (evt) => {
    if (pingTimer) clearInterval(pingTimer);
    const delay = Math.min(RECONNECT_MIN_MS * 2 ** attempt, RECONNECT_MAX_MS);
    log(
      `disconnected (${evt.code}${evt.reason ? ` ${evt.reason}` : ""}) — retrying in ${Math.round(delay / 1000)}s`,
    );
    setTimeout(() => {
      connect(config, pool, sawReady ? 0 : attempt + 1);
    }, delay);
  });

  ws.addEventListener("error", () => {
    // close fires next and handles the retry; nothing useful in the event.
  });
}

const { values } = parseArgs({
  options: {
    config: { type: "string", short: "c" },
  },
});

const configPath = values.config ?? defaultConfigPath();
const config = await loadConfig(configPath);
const pool = new ServerPool(config.servers);

log(
  `starting: ${config.servers.length} server(s) [${pool.slugs.join(", ")}] from ${configPath}`,
);
await pool.warmUp();
connect(config, pool);

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, () => {
    log(`${signal} — shutting down`);
    void pool.closeAll().finally(() => process.exit(0));
  });
}
