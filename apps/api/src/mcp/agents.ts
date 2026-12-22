/**
 * In-memory registry of connected local agents (apps/agent) and the RPC
 * bridge the gateway uses to reach the stdio servers they provide.
 *
 * Presence is process-local: an agent upstream is "online" iff its agent's
 * WebSocket is currently open on this instance. The deployment runs a single
 * API instance, which this relies on.
 */

import { randomUUID } from "node:crypto";

import type { GatewayRpc } from "shared";

import {
  AgentOfflineError,
  AgentRpcError,
  UpstreamTimeoutError,
} from "./errors.js";

/** The subset of the WS context the registry needs (send frames, drop the peer). */
export interface AgentSocket {
  send(data: string): void;
  close(code?: number, reason?: string): void;
}

interface PendingRpc {
  method: GatewayRpc["method"];
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

export class AgentConnection {
  /** Slugs this connection successfully registered (set after hello). */
  slugs: string[] = [];
  readonly pending = new Map<string, PendingRpc>();

  constructor(
    readonly userId: string,
    readonly agentName: string,
    readonly socket: AgentSocket,
  ) {}

  resolveRpc(id: string, result: unknown): void {
    const entry = this.pending.get(id);
    if (!entry) return;
    this.pending.delete(id);
    clearTimeout(entry.timer);
    entry.resolve(result);
  }

  rejectRpc(id: string, message: string): void {
    const entry = this.pending.get(id);
    if (!entry) return;
    this.pending.delete(id);
    clearTimeout(entry.timer);
    entry.reject(new AgentRpcError(message, entry.method));
  }

  /** Fail everything in flight (socket closed). */
  rejectAll(reason: string): void {
    for (const [id, entry] of this.pending) {
      clearTimeout(entry.timer);
      entry.reject(new AgentOfflineError(reason));
      this.pending.delete(id);
    }
  }
}

// userId → slug → the connection providing that server.
const registry = new Map<string, Map<string, AgentConnection>>();

export function isAgentOnline(userId: string, slug: string): boolean {
  return registry.get(userId)?.has(slug) ?? false;
}

/**
 * Claim `slug` for this connection. Fails if another live connection already
 * provides it (two agents with overlapping configs — the first one wins).
 */
export function claimSlug(
  conn: AgentConnection,
  slug: string,
): { ok: true } | { ok: false; reason: string } {
  let userSlugs = registry.get(conn.userId);
  if (!userSlugs) {
    userSlugs = new Map();
    registry.set(conn.userId, userSlugs);
  }
  const holder = userSlugs.get(slug);
  if (holder && holder !== conn) {
    return {
      ok: false,
      reason: `already provided by connected agent "${holder.agentName}"`,
    };
  }
  userSlugs.set(slug, conn);
  conn.slugs.push(slug);
  return { ok: true };
}

/** Undo one claimSlug (e.g. the slug's DB row turned out not to be an agent's). */
export function releaseSlug(conn: AgentConnection, slug: string): void {
  const userSlugs = registry.get(conn.userId);
  if (userSlugs?.get(slug) === conn) userSlugs.delete(slug);
  if (userSlugs?.size === 0) registry.delete(conn.userId);
  conn.slugs = conn.slugs.filter((s) => s !== slug);
}

export function releaseConnection(conn: AgentConnection): void {
  const userSlugs = registry.get(conn.userId);
  if (userSlugs) {
    for (const slug of conn.slugs) {
      if (userSlugs.get(slug) === conn) userSlugs.delete(slug);
    }
    if (userSlugs.size === 0) registry.delete(conn.userId);
  }
  conn.rejectAll("agent disconnected mid-call");
}

const LIST_TOOLS_TIMEOUT_MS = 30_000;
// Generous: local servers may block on a human approval prompt (e.g. 1Password).
const CALL_TOOL_TIMEOUT_MS = 120_000;

/** Send one RPC to the agent providing (userId, slug) and await its reply. */
export function agentRpc(
  userId: string,
  slug: string,
  method: GatewayRpc["method"],
  params?: GatewayRpc["params"],
): Promise<unknown> {
  const conn = registry.get(userId)?.get(slug);
  if (!conn) {
    return Promise.reject(
      new AgentOfflineError(
        `local server "${slug}" is offline — its agent is not connected. Start the agent on the host machine.`,
      ),
    );
  }
  const id = randomUUID();
  const timeoutMs =
    method === "call_tool" ? CALL_TOOL_TIMEOUT_MS : LIST_TOOLS_TIMEOUT_MS;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      conn.pending.delete(id);
      reject(
        new UpstreamTimeoutError(
          `local server "${slug}" timed out after ${timeoutMs / 1000}s` +
            (method === "call_tool"
              ? " (an approval prompt may be waiting on the host machine)"
              : ""),
          timeoutMs,
          method === "call_tool",
        ),
      );
    }, timeoutMs);
    conn.pending.set(id, { method, resolve, reject, timer });
    const frame: GatewayRpc = {
      type: "rpc",
      id,
      slug,
      method,
      ...(params ? { params } : {}),
    };
    try {
      conn.socket.send(JSON.stringify(frame));
    } catch (err) {
      conn.pending.delete(id);
      clearTimeout(timer);
      reject(err instanceof Error ? err : new Error(String(err)));
    }
  });
}
