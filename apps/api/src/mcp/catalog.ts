/**
 * Pure helpers for upstream dialect detection, catalog normalization, execute
 * envelope construction, and operation namespacing. No I/O; the network
 * plumbing lives in upstream.ts.
 */

import type { CatalogOperation } from "shared";

/**
 * Which argument shape a gateway-dialect upstream's `execute` tool expects.
 * "name" is the { name, arguments } dialect (qualified-name: name is the
 * copy-paste id from a search hit); the others are the { <id>, input } dialects.
 */
export type ExecArgStyle = "operation_id" | "operationId" | "name";

export interface UpstreamCatalog {
  mode: "gateway" | "tools";
  operations: CatalogOperation[];
  execArgStyle: ExecArgStyle;
  /**
   * The server's own MCP initialize `instructions`, when it publishes them.
   * Vendor-authored usage guidance — cached with the catalog, never persisted,
   * so it can't go stale relative to the live server.
   */
  instructions?: string;
  /**
   * A gateway-dialect upstream whose `search({})` returns no catalog — it only
   * yields operations for a non-empty query (e.g. a query-first server). Such upstreams can't
   * be crawled/cached; the aggregate search forwards the caller's query live.
   */
  queryFirst: boolean;
}

export interface ToolResult {
  isError?: boolean;
  content?: Array<{ type: string; text?: string }>;
}

export interface UpstreamTool {
  name: string;
  description?: string;
  inputSchema?: unknown;
  annotations?: {
    title?: string;
    readOnlyHint?: boolean;
    destructiveHint?: boolean;
  };
  title?: string;
}

export function firstText(result: ToolResult): string {
  const text = result.content?.find((c) => c.type === "text")?.text;
  if (text === undefined) throw new Error("upstream returned no text content");
  return text;
}

/**
 * Accept the known catalog dialects: spotify (operationId/inputSchema),
 * instagram (operation_id/input_schema), and qualified-name hits whose executable
 * identity is the copy-paste `name` (e.g. "workspace/logs.query", "<conn>/<tool>").
 * When `preferName`, the `name` field is the id so it round-trips back through
 * the { name, arguments } execute dialect.
 */
function normalizeOperation(
  raw: Record<string, unknown>,
  preferName: boolean,
): CatalogOperation | null {
  const id = preferName
    ? (raw.name ?? raw.operation_id ?? raw.operationId)
    : (raw.operation_id ?? raw.operationId ?? raw.name);
  if (typeof id !== "string") return null;
  const op: CatalogOperation = {
    operation_id: id,
    description: typeof raw.description === "string" ? raw.description : "",
  };
  if (typeof raw.title === "string") op.title = raw.title;
  if (typeof raw.read_only === "boolean") op.read_only = raw.read_only;
  if (typeof raw.destructive === "boolean") op.destructive = raw.destructive;
  const schema = raw.input_schema ?? raw.inputSchema;
  if (schema !== undefined) op.input_schema = schema;
  return op;
}

/** Plain MCP server: every tool is an operation. */
function toolToOperation(tool: UpstreamTool): CatalogOperation {
  const op: CatalogOperation = {
    operation_id: tool.name,
    description: tool.description ?? "",
  };
  const title = tool.title ?? tool.annotations?.title;
  if (typeof title === "string" && title !== "") op.title = title;
  if (typeof tool.annotations?.readOnlyHint === "boolean")
    op.read_only = tool.annotations.readOnlyHint;
  if (typeof tool.annotations?.destructiveHint === "boolean")
    op.destructive = tool.annotations.destructiveHint;
  if (tool.inputSchema !== undefined) op.input_schema = tool.inputSchema;
  return op;
}

/**
 * Detect the gateway dialect from a tools/list: present only when the server
 * exposes BOTH `search` and `execute`, and its `search` can be called with no
 * arguments (the catalog probe is `search({})`). A plain MCP server that merely
 * names two tools `search` and `execute` but requires arguments (Cloudflare's
 * Code Mode tools both require `code`) is not the dialect: it falls through to
 * tools mode. So does a server whose `execute` declares properties but no
 * operation selector (Executor's `execute({ code })`). Returns the execute
 * tool (whose schema decides the arg style), or undefined for a plain MCP
 * server.
 */
export function findExecuteTool(
  tools: UpstreamTool[],
): UpstreamTool | undefined {
  const searchTool = tools.find((t) => t.name === "search");
  const execTool = tools.find((t) => t.name === "execute");
  if (!searchTool || !execTool) return undefined;
  const required = (
    searchTool.inputSchema as { required?: unknown } | undefined
  )?.required;
  if (Array.isArray(required) && required.length > 0) return undefined;
  // The dialect's `execute` runs an operation named by a search hit, so its
  // schema declares an operation selector. An `execute` that declares
  // properties but none of the selectors runs something else (Executor's
  // code-mode `execute({ code })` next to an optional-query `search` whose hits
  // are `{items}` of tool paths). Treating it as the dialect crawls a catalog
  // that parses to nothing and calls with an envelope it rejects. Such a server
  // is plain MCP: its tool list is the catalog.
  const execProps = (
    execTool.inputSchema as { properties?: Record<string, unknown> } | undefined
  )?.properties;
  if (
    execProps &&
    Object.keys(execProps).length > 0 &&
    !EXECUTE_SELECTOR_KEYS.some((key) => key in execProps)
  )
    return undefined;
  return execTool;
}

/** Argument names by which a dialect `execute` tool selects its operation. */
const EXECUTE_SELECTOR_KEYS: readonly string[] = [
  "name",
  "operationId",
  "operation_id",
];

/** Tools-mode fallback: a plain MCP server's tool list IS its catalog. */
export function buildToolsCatalog(
  tools: UpstreamTool[],
  instructions?: string,
): UpstreamCatalog {
  return {
    mode: "tools",
    operations: tools.map(toolToOperation),
    execArgStyle: "operation_id",
    queryFirst: false,
    ...(typeof instructions === "string" && instructions !== ""
      ? { instructions }
      : {}),
  };
}

/** Which execute arg-shape the upstream's `execute` tool declares. */
export function detectExecArgStyle(execTool: UpstreamTool): ExecArgStyle {
  const props =
    (
      execTool.inputSchema as
        | { properties?: Record<string, unknown> }
        | undefined
    )?.properties ?? {};
  // Prefer the { name, arguments } dialect when offered — it is the current
  // contract on qualified-name servers (operationId/input there is deprecated).
  if ("name" in props) return "name";
  if ("operationId" in props) return "operationId";
  return "operation_id";
}

/** One parsed page of a gateway-dialect `search` result. */
export interface SearchPage {
  operations: CatalogOperation[];
  /** Raw hits on the page (before normalization drops unusable entries). */
  rawCount: number;
  /** The upstream's total hit count, when it reports one. */
  total?: number;
  /** Opaque continuation token, when the upstream pages by cursor. */
  nextCursor?: string;
}

/**
 * Parse a gateway-dialect `search` result page. Payloads vary:
 * {operations: [...]} (spotify/instagram), a bare array (warp), or a query-first server’s
 * {connectors, tools, operations} — merge `operations` and `tools`.
 */
export function parseSearchPage(
  searchRes: ToolResult,
  preferName: boolean,
): SearchPage {
  const parsed = JSON.parse(firstText(searchRes)) as unknown;
  const rawOps = Array.isArray(parsed)
    ? (parsed as Array<Record<string, unknown>>)
    : [
        ...((parsed as { operations?: Array<Record<string, unknown>> } | null)
          ?.operations ?? []),
        ...((parsed as { tools?: Array<Record<string, unknown>> } | null)
          ?.tools ?? []),
      ];
  const meta = (Array.isArray(parsed) ? {} : (parsed ?? {})) as Record<
    string,
    unknown
  >;
  const cursor = meta.next_cursor ?? meta.nextCursor;
  return {
    operations: rawOps
      .map((r) => normalizeOperation(r, preferName))
      .filter((op): op is CatalogOperation => op !== null),
    rawCount: rawOps.length,
    ...(typeof meta.total === "number" ? { total: meta.total } : {}),
    ...(typeof cursor === "string" && cursor !== ""
      ? { nextCursor: cursor }
      : {}),
  };
}

export function parseSearchOperations(
  searchRes: ToolResult,
  preferName: boolean,
): CatalogOperation[] {
  return parseSearchPage(searchRes, preferName).operations;
}

/**
 * How to enumerate a gateway-dialect upstream's whole catalog through its
 * `search` tool, derived from the tool's own declared input schema (never a
 * hand-kept list): `offset` and `cursor` paging, and the largest `limit` it
 * advertises. A server's default page is small (e.g. 10), so a single
 * `search({})` is only the first page of the catalog.
 */
export interface SearchPaging {
  /** The upstream accepts an `offset` argument. */
  offset: boolean;
  /** The upstream accepts a `cursor` argument. */
  cursor: boolean;
  /** Largest page size the schema declares (`limit.maximum`), if any. */
  pageSize?: number;
}

export function detectSearchPaging(searchTool: UpstreamTool): SearchPaging {
  const props =
    (
      searchTool.inputSchema as
        | { properties?: Record<string, unknown> }
        | undefined
    )?.properties ?? {};
  const limit = props.limit as { maximum?: unknown } | undefined;
  return {
    offset: "offset" in props,
    cursor: "cursor" in props,
    ...(typeof limit?.maximum === "number" && limit.maximum > 0
      ? { pageSize: limit.maximum }
      : {}),
  };
}

/**
 * Envelope keys of every execute dialect. Per-call context must never supply
 * them: the gateway validates and approval-gates `input`, so an argument
 * container (or alternate operation selector) arriving via context would
 * reach the upstream unchecked.
 */
const RESERVED_ENVELOPE_KEYS: ReadonlySet<string> = new Set([
  "name",
  "arguments",
  "input",
  "operationId",
  "operation_id",
]);

/** Context keys that collide with the execute envelope (see RESERVED_ENVELOPE_KEYS). */
export function reservedContextKeys(
  context: Record<string, unknown> | undefined,
): string[] {
  if (!context) return [];
  return Object.keys(context).filter((key) => RESERVED_ENVELOPE_KEYS.has(key));
}

/**
 * Build the arguments for a gateway-dialect upstream's `execute` tool:
 * { name, arguments } or { operationId|operation_id, input } per the detected
 * style, with per-call context merged as ENVELOPE siblings (how query-first
 * meta-upstreams like a query-first server receive routing context such as projectId).
 * Reserved envelope keys are dropped from context, so it can never supply the
 * argument container or an alternate selector.
 */
export function buildExecuteEnvelope(
  execArgStyle: ExecArgStyle,
  operationId: string,
  input: Record<string, unknown> | undefined,
  context?: Record<string, unknown>,
): Record<string, unknown> {
  const envelope: Record<string, unknown> =
    execArgStyle === "name"
      ? {
          name: operationId,
          ...(input !== undefined ? { arguments: input } : {}),
        }
      : {
          [execArgStyle]: operationId,
          ...(input !== undefined ? { input } : {}),
        };
  const siblings: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(context ?? {}))
    if (!RESERVED_ENVELOPE_KEYS.has(key)) siblings[key] = value;
  return { ...siblings, ...envelope };
}

// ---- operation namespacing -------------------------------------------------

/** Namespace an upstream operation under its server slug: "<slug>:<operation>". */
export function namespaceOperationId(
  slug: string,
  operationId: string,
): string {
  return `${slug}:${operationId}`;
}

/**
 * Split a namespaced operation ID at the FIRST colon — upstream operation IDs
 * may themselves contain colons and must round-trip intact. Null when the ID
 * isn't namespaced at all.
 */
export function splitNamespacedId(
  id: string,
): { slug: string; operationId: string } | null {
  const sep = id.indexOf(":");
  if (sep === -1) return null;
  return { slug: id.slice(0, sep), operationId: id.slice(sep + 1) };
}
