import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

import {
  batchResultOperation,
  executeBatchOperation,
} from "../approvals/batch-mcp.js";
import { approvalResultOperation } from "../approvals/hold.js";
import { listApprovalsOperation } from "../approvals/list.js";
import { VERSION } from "../version.js";
import {
  type GatewayContext,
  gatedGatewayOpsCatalog,
  explainApprovalOperation,
  softenResult,
  type ToolResult,
  type GatewayState,
} from "./gateway-core.js";
import { registerExecuteTool } from "./gateway-execute.js";
import { gatewayOpsCatalog } from "./gateway-ops.js";
import { registerSearchTool } from "./gateway-search.js";
import {
  buildInstructions,
  describeServerList,
  statusOperation,
} from "./gateway-status.js";
import {
  executeOnUpstream,
  getCatalog,
  searchUpstream,
  type UpstreamConn,
} from "./upstream.js";

/** The gateway:* configuration operations this credential may see. */
function manageOperations(ctx: GatewayContext) {
  if (ctx.canManage) return gatewayOpsCatalog;
  return ctx.canManageGated ? gatedGatewayOpsCatalog : [];
}

export function createGatewayServer(
  allUpstreams: UpstreamConn[],
  ctx: GatewayContext,
  dependencies = { getCatalog, searchUpstream, executeOnUpstream },
): McpServer {
  const {
    getCatalog: catalogFor,
    searchUpstream: searchFor,
    executeOnUpstream: executeFor,
  } = dependencies;
  const upstreams = allUpstreams.filter((up) => up.enabled !== false);
  const server = new McpServer(
    { name: "mcp-gateway", version: VERSION },
    {
      instructions: buildInstructions(upstreams, {
        manageGated: ctx.canManageGated === true && !ctx.canManage,
      }),
    },
  );
  if (ctx.softErrors) {
    // Wrap every tool handler so failures come back without isError.
    const register = server.registerTool.bind(server);
    server.registerTool = ((
      name: string,
      config: unknown,
      callback: (...args: unknown[]) => Promise<ToolResult>,
    ) =>
      register(
        name,
        config as never,
        (async (...args: unknown[]) =>
          softenResult(await callback(...args), true)) as never,
      )) as unknown as typeof server.registerTool;
  }
  const state: GatewayState = {
    ctx,
    allUpstreams,
    upstreams,
    catalogFor,
    searchFor,
    executeFor,
    slugs: [...upstreams.map((u) => u.slug), "gateway"].join(", "),
    describedServers: describeServerList(upstreams),
    // Built-in gateway:* operations this credential may see: status for
    // everyone, configuration ops with the "manage" scope.
    gatewayOps: [
      statusOperation,
      approvalResultOperation,
      executeBatchOperation,
      batchResultOperation,
      explainApprovalOperation,
      listApprovalsOperation,
      ...manageOperations(ctx),
    ],
    /** Changes from this token are held for approval whatever the policies say. */
    manageGated: !ctx.canManage && ctx.canManageGated === true,
  };
  registerSearchTool(server, state);
  registerExecuteTool(server, state);
  return server;
}
