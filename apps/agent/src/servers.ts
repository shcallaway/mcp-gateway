/**
 * Manages the local stdio MCP servers the agent provides: lazy spawn on first
 * use, cached connected clients, respawn on the next call after a crash.
 */

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import {
  getDefaultEnvironment,
  StdioClientTransport,
} from "@modelcontextprotocol/sdk/client/stdio.js";

import type { ServerConfig } from "./config.js";

// Slightly under the gateway's 120s rpc timeout so the server's own error
// (e.g. a declined approval prompt) wins the race and reaches the caller.
const CALL_TOOL_TIMEOUT_MS = 110_000;

class ServerHandle {
  private client: Client | null = null;
  private connecting: Promise<Client> | null = null;

  constructor(readonly config: ServerConfig) {}

  private async connect(): Promise<Client> {
    const transport = new StdioClientTransport({
      command: this.config.command,
      args: this.config.args ?? [],
      env: { ...getDefaultEnvironment(), ...this.config.env },
      ...(typeof this.config.cwd === "string" && this.config.cwd !== ""
        ? { cwd: this.config.cwd }
        : {}),
      stderr: "inherit",
    });
    const client = new Client({ name: "mcp-gateway-agent", version: "1.0.0" });
    await client.connect(transport);
    this.client = client;
    return client;
  }

  private ensureClient(): Promise<Client> {
    // The SDK clears `transport` when the process dies (or was never
    // approved); respawn on the next call.
    if (this.client?.transport) return Promise.resolve(this.client);
    this.client = null;
    this.connecting ??= this.connect().finally(() => {
      this.connecting = null;
    });
    return this.connecting;
  }

  async listTools(): Promise<unknown[]> {
    const client = await this.ensureClient();
    return (await client.listTools()).tools;
  }

  async callTool(
    name: string,
    args: Record<string, unknown> | undefined,
  ): Promise<unknown> {
    const client = await this.ensureClient();
    return client.callTool({ name, arguments: args ?? {} }, undefined, {
      timeout: CALL_TOOL_TIMEOUT_MS,
    });
  }

  async close(): Promise<void> {
    await this.client?.close().catch(() => {
      // Best-effort: the process may already be gone.
    });
    this.client = null;
  }
}

export class ServerPool {
  private readonly handles = new Map<string, ServerHandle>();

  constructor(servers: ServerConfig[]) {
    for (const server of servers)
      this.handles.set(server.slug, new ServerHandle(server));
  }

  get slugs(): string[] {
    return [...this.handles.keys()];
  }

  get configs(): ServerConfig[] {
    return [...this.handles.values()].map((h) => h.config);
  }

  private handle(slug: string): ServerHandle {
    const handle = this.handles.get(slug);
    if (!handle) throw new Error(`unknown server "${slug}"`);
    return handle;
  }

  listTools(slug: string): Promise<unknown[]> {
    return this.handle(slug).listTools();
  }

  callTool(
    slug: string,
    name: string,
    args: Record<string, unknown> | undefined,
  ): Promise<unknown> {
    return this.handle(slug).callTool(name, args);
  }

  /** Spawn every configured server once so config errors surface at startup. */
  async warmUp(): Promise<void> {
    await Promise.all(
      [...this.handles.entries()].map(async ([slug, handle]) => {
        try {
          const tools = await handle.listTools();
          console.log(`[agent] "${slug}" up (${tools.length} tools)`);
        } catch (err) {
          console.error(
            `[agent] "${slug}" failed to start (will retry on use): ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      }),
    );
  }

  async closeAll(): Promise<void> {
    await Promise.all([...this.handles.values()].map((h) => h.close()));
  }
}
