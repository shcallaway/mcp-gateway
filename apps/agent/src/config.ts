/**
 * Agent config: a JSON file describing which gateway to connect to and which
 * local stdio MCP servers to provide. Default location ~/.mcp-gateway-agent.json,
 * overridable with --config. The token can live in the file or in the
 * MCP_GATEWAY_TOKEN env var; "${VAR}" values anywhere expand from the environment.
 *
 * Example:
 * {
 *   "gateway_url": "https://api.mcp-gateway.example.com",
 *   "token": "${MCP_GATEWAY_TOKEN}",
 *   "servers": {
 *     "1password": {
 *       "name": "1Password",
 *       "description": "Secrets and environments from the local 1Password app",
 *       "command": "1password-mcp"
 *     }
 *   }
 * }
 */

import { homedir, hostname } from "node:os";
import { join } from "node:path";

import { upstreamSlugSchema } from "shared";
import { z } from "zod";

const serverSchema = z.strictObject({
  name: z.string().min(1).max(80).optional(),
  description: z.string().max(200).optional(),
  command: z.string().min(1),
  args: z.array(z.string()).optional(),
  env: z.record(z.string(), z.string()).optional(),
  cwd: z.string().optional(),
});

const configSchema = z.strictObject({
  /** Gateway base URL (https://…) or explicit WebSocket URL (wss://…/agent/ws). */
  gateway_url: z.string().min(1),
  /** Agent-scoped access token; defaults to $MCP_GATEWAY_TOKEN. */
  token: z.string().optional(),
  /** Shown in gateway logs and slug-conflict errors. Defaults to the hostname. */
  agent_name: z.string().min(1).max(80).optional(),
  servers: z.record(upstreamSlugSchema, serverSchema),
});

export interface ServerConfig extends z.infer<typeof serverSchema> {
  slug: string;
}

export interface AgentConfig {
  wsUrl: string;
  token: string;
  agentName: string;
  servers: ServerConfig[];
}

/** Expand "${VAR}" references from the process environment. */
function expandEnv(value: string): string {
  return value.replace(/\$\{([A-Z0-9_]+)\}/gi, (_m, name: string) => {
    const v = process.env[name];
    if (v === undefined)
      throw new Error(
        `config references \${${name}} but it is not set in the environment`,
      );
    return v;
  });
}

function expandDeep<T>(value: T): T {
  if (typeof value === "string") return expandEnv(value) as T;
  if (Array.isArray(value)) return value.map(expandDeep) as T;
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => [k, expandDeep(v)]),
    ) as T;
  }
  return value;
}

/** Gateway base URL → the /agent/ws WebSocket URL. */
function toWsUrl(gatewayUrl: string): string {
  const url = new URL(gatewayUrl);
  if (url.protocol === "http:") url.protocol = "ws:";
  if (url.protocol === "https:") url.protocol = "wss:";
  if (url.protocol !== "ws:" && url.protocol !== "wss:") {
    throw new Error(
      `gateway_url must be http(s):// or ws(s)://, got "${gatewayUrl}"`,
    );
  }
  const host = url.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  const loopback =
    host === "localhost" ||
    host === "::1" ||
    /^127(?:\.\d{1,3}){3}$/.test(host);
  if (url.protocol === "ws:" && !loopback) {
    throw new Error("gateway_url must use TLS (https:// or wss://)");
  }
  if (url.pathname === "/" || url.pathname === "") url.pathname = "/agent/ws";
  return url.toString();
}

export function defaultConfigPath(): string {
  return join(homedir(), ".mcp-gateway-agent.json");
}

export async function loadConfig(path: string): Promise<AgentConfig> {
  const file = Bun.file(path);
  if (!(await file.exists())) {
    throw new Error(
      `config file not found: ${path} (see apps/agent/README or docs/local-agent.md)`,
    );
  }
  const raw = configSchema.parse(expandDeep(await file.json()));
  const token = raw.token ?? process.env.MCP_GATEWAY_TOKEN;
  if (typeof token !== "string" || token === "") {
    throw new Error(
      'no token: set "token" in the config or the MCP_GATEWAY_TOKEN env var',
    );
  }
  const servers = Object.entries(raw.servers).map(([slug, server]) => ({
    slug,
    ...server,
    name: server.name ?? slug,
  }));
  if (servers.length === 0) throw new Error("config declares no servers");
  return {
    wsUrl: toWsUrl(raw.gateway_url),
    token,
    agentName: raw.agent_name ?? hostname(),
    servers,
  };
}
