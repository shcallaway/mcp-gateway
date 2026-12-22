/**
 * Wire protocol between a local agent (apps/agent) and the gateway's
 * /agent/ws WebSocket endpoint. All frames are JSON text messages.
 *
 * Lifecycle: the agent connects with an agent-scoped access token, sends
 * `hello` announcing the local servers it provides, and the gateway replies
 * `ready` with the accepted/rejected split. After that the gateway drives:
 * each `rpc` frame asks the agent to run list_tools or call_tool against one
 * of its local servers, answered by exactly one `rpc_result` or `rpc_error`
 * with the same id. The agent sends `ping` periodically to keep intermediary
 * proxies from idling the connection out; the gateway answers `pong`.
 */

import { z } from "zod";

import { upstreamSlugSchema } from "./slug.js";

/** One local server the agent offers, mirrored into an `upstreams` row (transport 'agent'). */
export const agentServerAnnouncementSchema = z.strictObject({
  slug: upstreamSlugSchema,
  name: z.string().min(1).max(80),
  description: z.string().max(200).optional(),
});
export type AgentServerAnnouncement = z.infer<
  typeof agentServerAnnouncementSchema
>;

// ---- agent → gateway -----------------------------------------------------------

export const agentHelloSchema = z.strictObject({
  type: z.literal("hello"),
  agent: z.strictObject({
    name: z.string().min(1).max(80),
    version: z.string().max(40),
  }),
  servers: z.array(agentServerAnnouncementSchema).min(1).max(50),
});
export type AgentHello = z.infer<typeof agentHelloSchema>;

export const agentRpcResultSchema = z.strictObject({
  type: z.literal("rpc_result"),
  id: z.string(),
  result: z.unknown(),
});
export type AgentRpcResult = z.infer<typeof agentRpcResultSchema>;

export const agentRpcErrorSchema = z.strictObject({
  type: z.literal("rpc_error"),
  id: z.string(),
  message: z.string(),
});
export type AgentRpcError = z.infer<typeof agentRpcErrorSchema>;

export const agentPingSchema = z.strictObject({ type: z.literal("ping") });

export const agentMessageSchema = z.discriminatedUnion("type", [
  agentHelloSchema,
  agentRpcResultSchema,
  agentRpcErrorSchema,
  agentPingSchema,
]);
export type AgentMessage = z.infer<typeof agentMessageSchema>;

// ---- gateway → agent -----------------------------------------------------------

export const gatewayReadySchema = z.strictObject({
  type: z.literal("ready"),
  accepted: z.array(z.string()),
  rejected: z.array(z.strictObject({ slug: z.string(), reason: z.string() })),
});
export type GatewayReady = z.infer<typeof gatewayReadySchema>;

/** What the gateway asks of a local server. Params shape depends on method. */
export const gatewayRpcSchema = z.strictObject({
  type: z.literal("rpc"),
  id: z.string(),
  slug: z.string(),
  method: z.enum(["list_tools", "call_tool"]),
  /** For call_tool: { name, args }. Absent for list_tools. */
  params: z
    .strictObject({
      name: z.string(),
      args: z.record(z.string(), z.unknown()).optional(),
    })
    .optional(),
});
export type GatewayRpc = z.infer<typeof gatewayRpcSchema>;

export const gatewayPongSchema = z.strictObject({ type: z.literal("pong") });

/** Fatal condition reported before the gateway closes the socket. */
export const gatewayErrorSchema = z.strictObject({
  type: z.literal("error"),
  message: z.string(),
});

export const gatewayMessageSchema = z.discriminatedUnion("type", [
  gatewayReadySchema,
  gatewayRpcSchema,
  gatewayPongSchema,
  gatewayErrorSchema,
]);
export type GatewayMessage = z.infer<typeof gatewayMessageSchema>;
