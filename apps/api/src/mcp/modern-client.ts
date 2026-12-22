import {
  Client,
  ProtocolError,
  SdkError,
  SdkErrorCode,
  SdkHttpError,
  StreamableHTTPClientTransport,
  UnauthorizedError as ModernUnauthorizedError,
  type OAuthClientProvider,
} from "@modelcontextprotocol/client";
/**
 * MCP client for upstreams that speak the 2026-07-28 protocol era.
 *
 * The 2026-07-28 revision replaces the `initialize` handshake with stateless,
 * per-request `_meta` envelopes. A server that only supports it answers the
 * 2025-era handshake (what `@modelcontextprotocol/sdk` v1 sends) with a
 * JSON-RPC -32022 "Unsupported protocol version" error whose `supported`
 * list names the modern revision. `@modelcontextprotocol/client` v2 speaks
 * both eras: in `auto` mode it probes `server/discover`, adopts the modern
 * era on definitive evidence, and otherwise falls back to the plain legacy
 * handshake — so one path serves every server.
 *
 * Legacy upstreams stay on the v1 client (which the OAuth and health code is
 * written against); an upstream is moved to this path only after it rejects
 * the legacy handshake with -32022 naming a modern revision, and then stays
 * here for the life of the process. Errors are translated back to the v1
 * classes health classification already understands, so nothing downstream
 * needs to know which client dialed.
 */
import { UnauthorizedError } from "@modelcontextprotocol/sdk/client/auth.js";
import { StreamableHTTPError } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { FetchLike } from "@modelcontextprotocol/sdk/shared/transport.js";
import { ErrorCode, McpError } from "@modelcontextprotocol/sdk/types.js";

import { ignoreError } from "../async-utils.js";
import { prop } from "../guards.js";
import { isNonEmpty } from "../strings.js";
import { VERSION } from "../version.js";

/** First revision of the modern era; revision ids are ISO dates, so they sort as strings. */
const FIRST_MODERN_REVISION = "2026-07-28";

/** JSON-RPC code a server uses to reject a protocol revision it does not support. */
const UNSUPPORTED_PROTOCOL_VERSION = -32022;

/**
 * Whether `err` is a server saying "I only speak the modern era": the
 * unsupported-version rejection of the legacy handshake, listing a revision at
 * or after 2026-07-28 as supported. The error reaches us either as an
 * `McpError` (code -32022) or as an HTTP-400 transport error carrying the
 * JSON-RPC body, depending on how the server framed it.
 */
export function requiresModernEra(err: unknown): boolean {
  const rawMessage = prop(err, "message");
  const message = typeof rawMessage === "string" ? rawMessage : "";
  const isUnsupportedVersion =
    prop(err, "code") === UNSUPPORTED_PROTOCOL_VERSION ||
    message.includes(String(UNSUPPORTED_PROTOCOL_VERSION)) ||
    /unsupported protocol version/i.test(message);
  if (!isUnsupportedVersion) return false;
  const revisions = message.match(/\b\d{4}-\d{2}-\d{2}\b/g) ?? [];
  return revisions.some((r) => r >= FIRST_MODERN_REVISION);
}

/** Per-process memory of upstreams (id + URL) that need the modern client. */
const modernUpstreams = new Set<string>();

export function isKnownModern(key: string): boolean {
  return modernUpstreams.has(key);
}

export function markModern(key: string): void {
  modernUpstreams.add(key);
}

/** Map a v2 client error onto the v1 class the gateway's classifiers expect. */
function toLegacyError(err: unknown): unknown {
  if (err instanceof ModernUnauthorizedError) {
    return new UnauthorizedError(err.message);
  }
  if (err instanceof SdkHttpError) {
    const status = err.status;
    if (typeof status === "number") {
      return Object.assign(new StreamableHTTPError(status, err.message), {
        cause: err,
      });
    }
  }
  if (err instanceof SdkError) {
    if (err.code === SdkErrorCode.RequestTimeout) {
      return new McpError(ErrorCode.RequestTimeout, err.message);
    }
    if (err.code === SdkErrorCode.ConnectionClosed) {
      return new McpError(ErrorCode.ConnectionClosed, err.message);
    }
  }
  if (err instanceof ProtocolError) {
    return new McpError(err.code, err.message, err.data);
  }
  return err;
}

async function translated<T>(run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (err) {
    throw toLegacyError(err);
  }
}

export interface ModernSession {
  listTools(): Promise<{ tools: unknown[] }>;
  callTool(
    req: { name: string; arguments?: Record<string, unknown> },
    timeoutMs: number,
  ): Promise<unknown>;
  getInstructions(): string | undefined;
  close(): Promise<void>;
}

/** Transport options for the upstream's credential: OAuth provider, bearer token, or none. */
function transportAuth(
  authProvider: OAuthClientProvider | null | undefined,
  authToken: string | undefined,
) {
  if (authProvider !== null && authProvider !== undefined)
    return { authProvider };
  if (isNonEmpty(authToken))
    return {
      requestInit: { headers: { Authorization: `Bearer ${authToken}` } },
    };
  return {};
}

/** Connect to `url` with the dual-era client; the caller owns `close()`. */
export async function openModernSession(opts: {
  url: string;
  fetch: FetchLike;
  authProvider?: OAuthClientProvider | undefined;
  authToken?: string | undefined;
}): Promise<ModernSession> {
  const client = new Client(
    { name: "mcp-gateway", version: VERSION },
    { versionNegotiation: { mode: "auto" } },
  );
  const transport = new StreamableHTTPClientTransport(new URL(opts.url), {
    fetch: opts.fetch,
    ...transportAuth(opts.authProvider, opts.authToken),
  });
  try {
    await translated(() => client.connect(transport));
  } catch (err) {
    await client.close().catch(ignoreError);
    throw err;
  }
  return {
    listTools: () => translated(() => client.listTools()),
    callTool: (req, timeoutMs) =>
      translated(() =>
        client.callTool(req, {
          timeout: timeoutMs,
          resetTimeoutOnProgress: true,
          maxTotalTimeout: timeoutMs,
        }),
      ),
    getInstructions: () => client.getInstructions(),
    close: () => client.close(),
  };
}
