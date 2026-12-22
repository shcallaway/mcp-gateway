import {
  UnauthorizedError,
  type OAuthClientProvider,
} from "@modelcontextprotocol/sdk/client/auth.js";
/**
 * MCP client to an upstream, plus a per-upstream catalog cache.
 *
 * Two transports:
 *  - "http": remote Streamable HTTP server at `url`; auth is a static bearer
 *    token or an MCP-spec OAuth provider. Connections are opened per call.
 *  - "agent": local stdio server relayed over a connected local agent's
 *    WebSocket (see mcp/agents.ts); no URL or credentials on the gateway.
 *
 * Two upstream dialects are supported, auto-detected from tools/list:
 *  - "gateway": the server exposes search/execute tools fronting an operation
 *    catalog (spotify-mcp-server, instagram-mcp-server)
 *  - "tools": any plain MCP server — every tool becomes a catalog operation
 *    and execute routes straight to callTool (e.g. X's official server)
 */
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import {
  StreamableHTTPClientTransport,
  StreamableHTTPError,
} from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { FetchLike } from "@modelcontextprotocol/sdk/shared/transport.js";
import type { CatalogOperation, UpstreamHealth, UpstreamNetwork } from "shared";

import { ignoreError, sleep } from "../async-utils.js";
import { prop, isObject } from "../guards.js";
import { fetchForNetwork } from "../network-dial.js";
import { isNonEmpty } from "../strings.js";
import { observeCall } from "../telemetry.js";
import { VERSION } from "../version.js";
import { agentRpc } from "./agents.js";
import {
  type AuthChallenge,
  diagnoseAuthFailures,
} from "./auth-diagnostics.js";
import {
  buildExecuteEnvelope,
  buildToolsCatalog,
  detectExecArgStyle,
  detectSearchPaging,
  findExecuteTool,
  firstText,
  parseSearchOperations,
  parseSearchPage,
  type SearchPaging,
  type ToolResult,
  type UpstreamCatalog,
  isUpstreamTool,
} from "./catalog.js";
import {
  CONNECT_THROTTLE_RETRIES,
  catalogDials,
  connectRetryDelayMs,
  dialThrottle,
  isThrottled,
  jittered,
} from "./dial-control.js";
import {
  UpstreamAuthError,
  UpstreamSearchError,
  UpstreamTimeoutError,
} from "./errors.js";
import {
  catalogOutcome,
  classifyError,
  isCallRejection,
} from "./health-core.js";
import { noteCallSuccess, noteHealth, noteToolResult } from "./health.js";
import {
  isKnownModern,
  markModern,
  openModernSession,
  requiresModernEra,
} from "./modern-client.js";
import { serializeOAuthRefresh } from "./oauth-refresh.js";
import { envelopeFault } from "./tool-health.js";

export type { UpstreamCatalog } from "./catalog.js";

export interface UpstreamConn {
  id: string;
  enabled?: boolean | undefined;
  slug: string;
  name: string;
  /** User-provided summary of what the server does, for agent context. */
  description?: string | undefined;
  /** Operator/agent-curated usage notes, surfaced in search results and on failed calls. */
  notes?: string | undefined;
  transport: "http" | "agent";
  /** Owner; locates the providing agent connection for agent upstreams. */
  userId: string;
  /** MCP endpoint — present iff transport is "http". */
  url?: string | undefined;
  /** Which network the gateway dials this server through (default public). */
  network?: UpstreamNetwork | undefined;
  authToken?: string | undefined;
  authProvider?: OAuthClientProvider | undefined;
  /** "oauth" | "bearer" | "none" (agent upstreams: "none"). */
  authType?: string | undefined;
  /** For oauth upstreams: tokens are stored. A call without them can't succeed. */
  oauthConnected?: boolean | undefined;
  /** For oauth upstreams: 'gateway' or 'loopback' redirect (paste-back). */
  oauthRedirectMode?: string | undefined;
  /** Last-known effective health when the descriptor was built. */
  health?: UpstreamHealth | undefined;
}

/** The slice of the MCP client both transports provide to fetchCatalog/execute. */
interface UpstreamClient {
  listTools(): Promise<{ tools: unknown[] }>;
  callTool(req: {
    name: string;
    arguments?: Record<string, unknown>;
  }): Promise<unknown>;
  /** Initialize instructions; absent for agent-relayed servers (the relay has no initialize result). */
  getInstructions?(): string | undefined;
}

function isToolResult(value: unknown): value is ToolResult {
  return isObject(value) && Array.isArray(value.content);
}

/** Call a tool on the upstream; a reply without a content list is a protocol fault. */
async function callToolResult(
  client: UpstreamClient,
  req: { name: string; arguments?: Record<string, unknown> },
): Promise<ToolResult> {
  const result = await client.callTool(req);
  if (!isToolResult(result))
    throw new Error(`upstream returned a malformed result for ${req.name}`);
  return result;
}

/** Per-call timeout for HTTP upstream tool calls (SDK default is 60s). */
const HTTP_CALL_TOOL_TIMEOUT_MS = 110_000;

/**
 * Run `fn` against a fresh session with the upstream. A 429 while the session
 * is being established (initialize / initialized) means the request was
 * refused before any tool ran, so it is retried a couple of times with jitter;
 * a 429 after `fn` started is the caller's to handle.
 */
async function withClient<T>(
  up: UpstreamConn,
  fn: (client: UpstreamClient) => Promise<T>,
): Promise<T> {
  if (up.transport === "agent") return withAgentClient(up, fn);
  for (let attempt = 1; ; attempt++) {
    const dial = { started: false };
    try {
      const result = await withHttpClient(up, (client) => {
        dial.started = true;
        return fn(client);
      });
      dialThrottle.noteOk();
      return result;
    } catch (err) {
      if (dial.started || !isThrottled(err)) throw err;
      const pause = dialThrottle.noteThrottled();
      console.warn(
        `[upstream] ${up.slug} answered 429 while connecting; background dials paused ${Math.round(pause / 1000)}s`,
      );
      if (attempt > CONNECT_THROTTLE_RETRIES) throw err;
      await sleep(connectRetryDelayMs(attempt));
    }
  }
}

async function withAgentClient<T>(
  up: UpstreamConn,
  fn: (client: UpstreamClient) => Promise<T>,
): Promise<T> {
  // Relayed through the providing agent's WebSocket; no connection to manage.
  return fn({
    listTools: async () => {
      const tools = await agentRpc(up.userId, up.slug, "list_tools");
      if (!Array.isArray(tools))
        throw new TypeError("agent returned a malformed tool list");
      return { tools };
    },
    callTool: (req) =>
      agentRpc(up.userId, up.slug, "call_tool", {
        name: req.name,
        args: req.arguments,
      }),
  });
}

/** A connected upstream session plus how to end it. */
interface HttpSession {
  client: UpstreamClient;
  close(): Promise<void>;
}

/** Transport options for the upstream's credential: OAuth provider, bearer token, or none. */
function transportAuth(
  authProvider: OAuthClientProvider | undefined,
  authToken: string | undefined,
) {
  if (authProvider) return { authProvider };
  if (isNonEmpty(authToken))
    return {
      requestInit: { headers: { Authorization: `Bearer ${authToken}` } },
    };
  return {};
}

/** Open a 2025-era session with the v1 client (the default for every upstream). */
async function openLegacySession(
  up: UpstreamConn,
  url: string,
  fetch: FetchLike,
): Promise<HttpSession> {
  const client = new Client({ name: "mcp-gateway", version: VERSION });
  const transport = new StreamableHTTPClientTransport(new URL(url), {
    fetch,
    ...transportAuth(up.authProvider, up.authToken),
  });
  try {
    await client.connect(transport);
  } catch (err) {
    await client.close().catch(ignoreError);
    throw err;
  }
  return {
    // The MCP SDK's default request timeout is 60s. AI-backed upstream tools
    // (e.g. Superhuman's query_email_and_calendar) routinely take longer, so
    // calls died at 60s with -32001. Allow up to 110s (under Bun's 120s
    // idleTimeout on the inbound request) and extend on progress notifications.
    client: {
      listTools: () => client.listTools(),
      callTool: (req) =>
        client.callTool(req, undefined, {
          timeout: HTTP_CALL_TOOL_TIMEOUT_MS,
          resetTimeoutOnProgress: true,
          maxTotalTimeout: HTTP_CALL_TOOL_TIMEOUT_MS,
        }),
      getInstructions: () => client.getInstructions(),
    },
    close: () => client.close(),
  };
}

/** Open a session with the dual-era client, for upstreams on the 2026-07-28 revision. */
async function openModernHttpSession(
  up: UpstreamConn,
  url: string,
  fetch: FetchLike,
): Promise<HttpSession> {
  const session = await openModernSession({
    url,
    fetch,
    authProvider: up.authProvider,
    authToken: up.authProvider ? undefined : up.authToken,
  });
  return {
    client: {
      listTools: () => session.listTools(),
      callTool: (req) => session.callTool(req, HTTP_CALL_TOOL_TIMEOUT_MS),
      getInstructions: () => session.getInstructions(),
    },
    close: () => session.close(),
  };
}

async function withHttpClient<T>(
  up: UpstreamConn,
  fn: (client: UpstreamClient) => Promise<T>,
): Promise<T> {
  if (!isNonEmpty(up.url)) throw new Error(`upstream "${up.slug}" has no URL`);
  const url = up.url;
  const baseFetch = fetchForNetwork(up.network ?? "public", up.userId, up.slug);
  const diagnostics = diagnoseAuthFailures(
    up.slug,
    up.authProvider ? serializeOAuthRefresh(up, baseFetch) : baseFetch,
  );
  const key = `${up.id}|${url}`;
  let session: HttpSession | undefined;
  try {
    try {
      session = isKnownModern(key)
        ? await openModernHttpSession(up, url, diagnostics.fetch)
        : await openLegacySession(up, url, diagnostics.fetch);
    } catch (err) {
      // A server that only speaks the 2026-07-28 revision rejects the legacy
      // handshake before any request ran; retry once with the dual-era client.
      if (isKnownModern(key) || !requiresModernEra(err)) throw err;
      markModern(key);
      console.warn(
        `[upstream] ${up.slug} requires MCP protocol revision 2026-07-28; using the modern-era client`,
      );
      session = await openModernHttpSession(up, url, diagnostics.fetch);
    }
    return await fn(session.client);
  } catch (err) {
    const authFailure = await authFailureOf(up, err, diagnostics.last());
    if (authFailure) throw authFailure;
    throw err;
  } finally {
    await session?.close().catch(ignoreError);
  }
}

/** An error code that is safe to show (e.g. "invalid_token"). */
function safeCode(code: string | null | undefined): string {
  return isNonEmpty(code) && /^[a-z_]{1,40}$/.test(code) ? ` ${code}` : "";
}

/**
 * Turn an auth failure from an OAuth upstream into a typed error that names
 * the cause. The MCP SDK answers a 401/403 with a refresh and then, failing
 * that, an interactive authorization flow the gateway never starts mid-call;
 * what surfaces is an UnauthorizedError (or "401 after successful
 * authentication") that says nothing about why. The recorded challenge says
 * what the upstream asked for, and whether a refresh token was ever stored
 * says whether the gateway could have renewed it.
 */
async function authFailureOf(
  up: UpstreamConn,
  err: unknown,
  challenge: AuthChallenge | undefined,
): Promise<UpstreamAuthError | undefined> {
  const httpStatus = err instanceof StreamableHTTPError ? err.code : undefined;
  const isAuthFailure =
    err instanceof UnauthorizedError ||
    httpStatus === 401 ||
    httpStatus === 403;
  if (!isAuthFailure) return undefined;
  if (!up.authProvider) {
    // A static credential: nothing to refresh or request.
    return err instanceof UnauthorizedError
      ? new UpstreamAuthError(
          `upstream "${up.slug}" requires (re)authorization — use Connect in the dashboard`,
          { cause: err },
        )
      : undefined;
  }
  const status = challenge?.status ?? httpStatus;
  if (challenge?.error === "insufficient_scope") {
    const scope = isNonEmpty(challenge.scope) ? ` "${challenge.scope}"` : "";
    return new UpstreamAuthError(
      `upstream "${up.slug}" requires a scope its authorization lacks${scope}`,
      {
        cause: err,
        kind: "insufficient_scope",
        reason: `the upstream refused this call: it requires scope${scope || " that the gateway's authorization does not include"} (HTTP ${status}). Reconnect it to grant the scope; other operations are unaffected`,
      },
    );
  }
  if (!challenge) {
    // Rejected during discovery/refresh rather than by a call: the generic
    // message (classifyError) is all there is to say.
    return err instanceof UnauthorizedError
      ? new UpstreamAuthError(
          `upstream "${up.slug}" requires (re)authorization — use Connect in the dashboard`,
          { cause: err },
        )
      : undefined;
  }
  const hadRefreshToken = Boolean(
    (await Promise.resolve(up.authProvider.tokens()))?.refresh_token,
  );
  const code = safeCode(challenge.error);
  const reason = hadRefreshToken
    ? `the upstream kept rejecting the access token${code} (HTTP ${status}) even after a refresh — reconnect it`
    : `the upstream rejected the access token${code} (HTTP ${status}) and the gateway holds no refresh token to renew it — reconnect it`;
  return new UpstreamAuthError(
    `upstream "${up.slug}" rejected its credentials: ${reason}`,
    { cause: err, kind: "reauthorize", reason },
  );
}

/** Safety stop for a runaway or non-terminating `search` pager. */
const MAX_CATALOG_PAGES = 500;

/**
 * List a gateway-dialect upstream's whole catalog by paging its `search` tool
 * (`search({})` alone only yields the first page, e.g. 10 of several hundred
 * query-first operations). Paging follows the upstream's own declared `offset` /
 * `cursor` arguments and its reported `total`; an upstream whose search takes
 * neither is a single-page catalog, as before. Errors if the pager cannot
 * finish, rather than serving a silently truncated catalog.
 */
async function crawlSearchCatalog(
  client: UpstreamClient,
  paging: SearchPaging,
  preferName: boolean,
): Promise<CatalogOperation[]> {
  const operations = new Map<string, CatalogOperation>();
  let rawSeen = 0;
  let cursor: string | undefined;
  for (let page = 0; page < MAX_CATALOG_PAGES; page++) {
    const args: Record<string, unknown> = {};
    if (paging.pageSize !== undefined) args.limit = paging.pageSize;
    if (cursor !== undefined) args.cursor = cursor;
    else if (rawSeen > 0 && paging.offset) args.offset = rawSeen;
    const res = await callToolResult(client, {
      name: "search",
      arguments: args,
    });
    if (res.isError === true)
      throw new UpstreamSearchError(
        `upstream search failed: ${firstText(res)}`,
        true,
      );
    const parsed = parseSearchPage(res, preferName);
    const before = operations.size;
    for (const op of parsed.operations) operations.set(op.operation_id, op);
    rawSeen += parsed.rawCount;
    // Stop when the upstream says it is done, or a page added nothing new
    // (an empty page, or a server that ignores our paging arguments).
    const cursorPaged = paging.cursor && parsed.nextCursor !== undefined;
    const offsetPaged =
      paging.offset &&
      parsed.rawCount > 0 &&
      (parsed.total === undefined || rawSeen < parsed.total);
    if ((!cursorPaged && !offsetPaged) || operations.size === before)
      return [...operations.values()];
    cursor = cursorPaged ? parsed.nextCursor : undefined;
  }
  throw new UpstreamSearchError(
    `upstream search did not finish paging its catalog within ${MAX_CATALOG_PAGES} pages`,
    true,
  );
}

/** Fetch the upstream's catalog, auto-detecting its dialect. */
async function fetchCatalog(up: UpstreamConn): Promise<UpstreamCatalog> {
  return withClient(up, async (client) => {
    const tools = (await client.listTools()).tools.filter(isUpstreamTool);
    const execTool = findExecuteTool(tools);
    const instructions = client.getInstructions?.();

    if (!execTool) {
      // Plain MCP server — the tool list IS the catalog.
      return buildToolsCatalog(tools, instructions);
    }

    const execArgStyle = detectExecArgStyle(execTool);
    const searchTool = tools.find((t) => t.name === "search");
    const operations = await crawlSearchCatalog(
      client,
      searchTool
        ? detectSearchPaging(searchTool)
        : { offset: false, cursor: false },
      execArgStyle === "name",
    );
    // No catalog from an empty query → a query-first server (e.g. a query-first server): its
    // operations surface only per-query, so the aggregate search forwards live.
    return {
      mode: "gateway" as const,
      operations,
      execArgStyle,
      queryFirst: operations.length === 0,
      ...(isNonEmpty(instructions) ? { instructions } : {}),
    };
  });
}

/**
 * Run a live query against a query-first gateway-dialect upstream's `search`
 * and return its matched operations. Used by the aggregate gateway search to
 * enumerate upstreams (like a query-first server) that don't yield a catalog for `search({})`.
 */
export async function searchUpstream(
  up: UpstreamConn,
  query: string,
  limit?: number,
  context?: Record<string, unknown>,
): Promise<CatalogOperation[]> {
  const { execArgStyle } = await getCatalog(up);
  return trackUpstreamCall(up, () =>
    withClient(up, async (client) => {
      // Per-call context (e.g. a query-first server’s projectId / namespace) is merged into the
      // upstream's own search call; the structural query/limit always win.
      const args: Record<string, unknown> = { ...context, query };
      if (limit !== undefined) args.limit = limit;
      const res = await callToolResult(client, {
        name: "search",
        arguments: args,
      });
      if (res.isError === true)
        throw new UpstreamSearchError(
          `upstream search failed: ${firstText(res)}`,
        );
      return parseSearchOperations(res, execArgStyle === "name");
    }),
  );
}

// ---- health --------------------------------------------------------------------

/** Record a failed upstream interaction's health (fire-and-forget). */
function noteFailure(up: UpstreamConn, err: unknown): void {
  // A tool call blocked on a human approval prompt says nothing about health.
  if (err instanceof UpstreamTimeoutError && err.mayAwaitApproval) return;
  noteHealth(up.id, classifyError(err));
}

/** Run an upstream call, recording its health either way. */
async function trackUpstreamCall<T>(
  up: UpstreamConn,
  call: () => Promise<T>,
  operation?: string,
): Promise<T> {
  try {
    const result = await (isNonEmpty(operation)
      ? observeCall(
          up.slug,
          operation,
          call,
          (r) => Boolean(prop(r, "isError")) || envelopeFault(r),
        )
      : call());
    if (isNonEmpty(operation)) {
      const isError = Boolean(prop(result, "isError")) || envelopeFault(result);
      // Health is written after the tool result, which may clear a sticky
      // auth failure that this success disproves.
      void noteToolResult(up.id, operation, isError).then(() => {
        if (!isError) noteCallSuccess(up.id);
      });
    }
    return result;
  } catch (err) {
    if (isCallRejection(err)) {
      if (isNonEmpty(operation)) void noteToolResult(up.id, operation, true);
    } else {
      const outcome = classifyError(err);
      if (isNonEmpty(operation) && outcome.status === "needs_auth") {
        // Credentials rejected on a real call: sticky, so it outlives catalog
        // fetches and other operations that still succeed.
        void noteToolResult(
          up.id,
          operation,
          true,
          outcome.reason ?? undefined,
        ).then(() => {
          noteFailure(up, err);
        });
      } else {
        noteFailure(up, err);
      }
    }
    throw err;
  }
}

// ---- catalog cache -------------------------------------------------------------

/** A catalog younger than this is served as is. */
const CATALOG_TTL_MS = 5 * 60_000;
/**
 * Past the TTL a catalog is still served (and refreshed in the background, one
 * fetch at a time per upstream) until it is this old. Tool lists change rarely,
 * and answering a search from memory beats redialing ~70 upstreams at once.
 */
const CATALOG_MAX_STALE_MS = 60 * 60_000;
const cache = new Map<string, { at: number; catalog: UpstreamCatalog }>();
/** How long a failed fetch is remembered — keeps a dead upstream from re-hanging every aggregate search. */
const FAILURE_TTL_MS = 60_000;
/** A 429 says "slow down", not "dead": wait about as long as the shared dial pause. */
const THROTTLED_FAILURE_TTL_MS = 30_000;
const failureCache = new Map<
  string,
  { at: number; ttlMs: number; error: Error }
>();
/** One catalog fetch per upstream at a time, however many searches ask. */
const inflight = new Map<string, Promise<UpstreamCatalog>>();

function recentFailure(upstreamId: string): Error | undefined {
  const failed = failureCache.get(upstreamId);
  return failed && Date.now() - failed.at < failed.ttlMs
    ? failed.error
    : undefined;
}

/**
 * Fetch (or join the fetch of) an upstream's catalog. Dials go through the
 * shared semaphore, and background refreshes also honour the shared 429 pause,
 * so a burst of expired catalogs becomes a paced trickle.
 */
function refreshCatalog(
  up: UpstreamConn,
  /** Nobody is waiting on this fetch: hold it back while the shared 429 pause runs. */
  background: boolean,
): Promise<UpstreamCatalog> {
  const existing = inflight.get(up.id);
  if (existing) return existing;
  const pending = (async () => {
    try {
      const catalog = await catalogDials.run(async () => {
        if (background) await dialThrottle.wait();
        return fetchCatalog(up);
      });
      cache.set(up.id, { at: Date.now(), catalog });
      failureCache.delete(up.id);
      noteHealth(up.id, catalogOutcome(catalog));
      return catalog;
    } catch (err) {
      const error = err instanceof Error ? err : new Error(String(err));
      const throttled = isThrottled(err);
      // A refused dial says nothing about the upstream's health.
      if (!throttled) noteFailure(up, err);
      failureCache.set(up.id, {
        at: Date.now(),
        ttlMs: throttled ? jittered(THROTTLED_FAILURE_TTL_MS) : FAILURE_TTL_MS,
        error,
      });
      throw error;
    } finally {
      inflight.delete(up.id);
    }
  })();
  inflight.set(up.id, pending);
  return pending;
}

/**
 * The upstream's catalog. Fresh entries are returned as is; a stale one is
 * returned immediately while one background refresh runs. `force` refetches and
 * waits, so health probes and explicit tests see the upstream as it is now.
 */
export async function getCatalog(
  up: UpstreamConn,
  force = false,
): Promise<UpstreamCatalog> {
  const hit = cache.get(up.id);
  const age = hit ? Date.now() - hit.at : Number.POSITIVE_INFINITY;
  if (!force && hit && age < CATALOG_TTL_MS) return hit.catalog;
  if (!force && hit && age < CATALOG_MAX_STALE_MS) {
    if (!recentFailure(up.id)) refreshCatalog(up, true).catch(ignoreError);
    return hit.catalog;
  }
  if (!force) {
    const failed = recentFailure(up.id);
    if (failed) throw failed;
  }
  return refreshCatalog(up, false);
}

export function invalidateCatalog(upstreamId: string): void {
  cache.delete(upstreamId);
  failureCache.delete(upstreamId);
}

/** The cached catalog without triggering a fetch; null when not loaded this run. */
export function peekCatalog(upstreamId: string): UpstreamCatalog | null {
  return cache.get(upstreamId)?.catalog ?? null;
}

/**
 * Last-known operation count for an upstream from the catalog cache, without
 * triggering a fetch. Null when the catalog hasn't been fetched this run. Used
 * to show a truthful "N operations" / "0 operations" hint on the dashboard
 * cheaply — a real probe stays behind the explicit Test action.
 */
export function peekCatalogSize(upstreamId: string): number | null {
  return cache.get(upstreamId)?.catalog.operations.length ?? null;
}

/**
 * Whether the cached catalog is query-first (search-only, no crawlable catalog);
 * null when not fetched this run. Lets the dashboard show "query-first" instead
 * of an alarming "0 operations" for servers like a query-first server.
 */
export function peekCatalogQueryFirst(upstreamId: string): boolean | null {
  return cache.get(upstreamId)?.catalog.queryFirst ?? null;
}

// ---- execute -------------------------------------------------------------------

export async function executeOnUpstream(
  up: UpstreamConn,
  operationId: string,
  input: Record<string, unknown> | undefined,
  context?: Record<string, unknown>,
): Promise<ToolResult> {
  if (up.enabled === false) throw new Error("Upstream is disabled");
  const { mode, execArgStyle } = await getCatalog(up);
  if (mode === "tools") {
    // Plain MCP server: there is no execute envelope, so per-call context has no
    // structural place to go — put per-call fields in `input` instead. Context
    // is intentionally ignored here rather than smuggled into tool arguments.
    return trackUpstreamCall(
      up,
      () =>
        withClient(up, (client) =>
          callToolResult(client, {
            name: operationId,
            arguments: input ?? {},
          }),
        ),
      operationId,
    );
  }
  // Per-call context is merged onto the execute ENVELOPE (a sibling of the
  // operation's own arguments) — this is how query-first meta-upstreams like
  // query-first servers receive routing context such as projectId over one shared
  // connection. Structural envelope keys always win over context.
  const args = buildExecuteEnvelope(execArgStyle, operationId, input, context);
  return trackUpstreamCall(
    up,
    () =>
      withClient(up, (client) =>
        callToolResult(client, {
          name: "execute",
          arguments: args,
        }),
      ),
    operationId,
  );
}
