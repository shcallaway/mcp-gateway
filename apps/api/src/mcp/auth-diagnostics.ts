/**
 * Diagnostics for upstream auth rejections.
 *
 * When an OAuth upstream answers a tool call with 401/403 the MCP SDK reacts by
 * starting an authorization flow, which fails deep inside the SDK with a
 * message that says nothing about what the upstream actually asked for. This
 * wraps the transport's fetch, remembers the last rejection (status plus the
 * parsed WWW-Authenticate challenge) and logs one line per rejection: which
 * upstream, which JSON-RPC method/tool, the status, the challenge and a short
 * sanitized body excerpt. It never logs request headers, request bodies other
 * than the method/tool name, or anything that looks like a token.
 */

import type { FetchLike } from "@modelcontextprotocol/sdk/shared/transport.js";

/** A parsed `WWW-Authenticate: Bearer ...` challenge (RFC 6750 / RFC 9728). */
export interface AuthChallenge {
  status: number;
  /** Origin + path of the request that was rejected (no query string). */
  endpoint: string;
  /** JSON-RPC method, plus the tool name for tools/call. */
  request: string | null;
  /** `error` auth-param, e.g. "invalid_token" or "insufficient_scope". */
  error: string | null;
  errorDescription: string | null;
  /** `scope` auth-param: the scopes the upstream wants. */
  scope: string | null;
  /** Whether the upstream sent a WWW-Authenticate header at all. */
  hasChallenge: boolean;
}

export interface AuthDiagnostics {
  fetch: FetchLike;
  /** The most recent 401/403 the upstream sent for an MCP request, if any. */
  last(): AuthChallenge | undefined;
}

const MAX_BODY_CHARS = 400;
const MAX_FIELD_CHARS = 300;

/** Pull the named auth-params out of a WWW-Authenticate header value. */
function parseChallengeParams(header: string | null): {
  error: string | null;
  errorDescription: string | null;
  scope: string | null;
} {
  const get = (name: string): string | null => {
    if (typeof header !== "string" || header === "") return null;
    const m = new RegExp(`${name}\\s*=\\s*(?:"([^"]*)"|([^\\s,]+))`, "i").exec(
      header,
    );
    return m ? (m[1] ?? m[2] ?? null) : null;
  };
  return {
    error: get("error"),
    errorDescription: get("error_description"),
    scope: get("scope"),
  };
}

/** Strip control characters and anything shaped like a credential. */
export function scrub(text: string, max = MAX_FIELD_CHARS): string {
  return (
    text
      .replace(/\p{Cc}+/gu, " ")
      // JWT-shaped (three dot-separated base64url parts) and long opaque runs.
      // Slashes and dots are excluded from the opaque pattern so URLs survive.
      .replace(
        /[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{6,}/g,
        "[redacted]",
      )
      .replace(/[A-Za-z0-9_~+=-]{32,}/g, "[redacted]")
      .trim()
      .slice(0, max)
  );
}

/** "tools/call:hibp_get_breached_domain" from a JSON-RPC request body. */
function describeRequest(init: RequestInit | undefined): string | null {
  const body = init?.body;
  if (typeof body !== "string" || body.length > 2_000_000) return null;
  if (!body.startsWith("{") && !body.startsWith("[")) return null;
  try {
    const parsed = JSON.parse(body) as unknown;
    const msg: unknown = Array.isArray(parsed)
      ? (parsed[0] as unknown)
      : parsed;
    const method = (msg as { method?: unknown } | null | undefined)?.method;
    if (typeof method !== "string") return null;
    const name = (msg as { params?: { name?: unknown } } | null | undefined)
      ?.params?.name;
    return typeof name === "string"
      ? `${method}:${scrub(name, 80)}`
      : scrub(method, 80);
  } catch {
    return null;
  }
}

function endpointOf(input: string | URL | Request): string {
  try {
    const url = new URL(input instanceof Request ? input.url : String(input));
    return `${url.origin}${url.pathname}`;
  } catch {
    return "unknown";
  }
}

/**
 * Wrap `base` so every 401/403 is logged and remembered. Token-endpoint and
 * discovery requests are logged too (they carry no "request" label): a refresh
 * rejected by the provider is exactly the kind of thing this has to show.
 */
export function diagnoseAuthFailures(
  slug: string,
  base: FetchLike,
): AuthDiagnostics {
  let last: AuthChallenge | undefined;
  const wrapped: FetchLike = async (input, init) => {
    const response = await base(input, init);
    if (response.status !== 401 && response.status !== 403) return response;
    const header = response.headers.get("www-authenticate");
    const params = parseChallengeParams(header);
    const challenge: AuthChallenge = {
      status: response.status,
      endpoint: endpointOf(input),
      request: describeRequest(init),
      error:
        typeof params.error === "string" && params.error !== ""
          ? scrub(params.error, 60)
          : null,
      errorDescription:
        typeof params.errorDescription === "string" &&
        params.errorDescription !== ""
          ? scrub(params.errorDescription)
          : null,
      scope:
        typeof params.scope === "string" && params.scope !== ""
          ? scrub(params.scope)
          : null,
      hasChallenge: header !== null,
    };
    // Only MCP requests (they carry a JSON-RPC body) describe the upstream's
    // verdict on the call; token/discovery rejections stay log-only.
    if (typeof challenge.request === "string" && challenge.request !== "")
      last = challenge;
    let excerpt = "";
    try {
      excerpt = scrub(await response.clone().text(), MAX_BODY_CHARS);
    } catch {
      // Body unreadable; the status and challenge are the useful part.
    }
    console.warn(
      `[upstream-auth] ${slug} ${challenge.request ?? "request"} ` +
        `-> HTTP ${challenge.status} at ${challenge.endpoint}` +
        ` www-authenticate=${header === null ? "none" : JSON.stringify(scrub(header, 500))}` +
        ` body=${JSON.stringify(excerpt)}`,
    );
    return response;
  };
  return { fetch: wrapped, last: () => last };
}
