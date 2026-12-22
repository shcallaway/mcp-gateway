import {
  OAuthTokensSchema,
  type OAuthTokens,
} from "@modelcontextprotocol/sdk/shared/auth.js";
/**
 * Serialized OAuth refresh for upstream MCP servers.
 *
 * Many authorization servers rotate refresh tokens on every use and treat a
 * second use of an already-rotated token as theft: they answer invalid_grant
 * and revoke the whole grant (Exa's auth.exa.ai does this, with 1-hour access
 * tokens; X rotates too). The gateway builds a fresh DbOAuthProvider from a DB
 * row snapshot for every call, search crawl and health probe, so when an
 * access token expired, several of them could each send the same refresh
 * token. The first rotated it, the next one got invalid_grant, the SDK cleared
 * the stored tokens, and the upstream dropped to needs_auth until someone
 * reconnected it by hand.
 *
 * The MCP SDK sends its token requests through the transport's fetch, so this
 * wraps that fetch for OAuth upstreams. A refresh_token grant runs under a
 * per-upstream lock (in-process, plus a Postgres advisory lock for overlapping
 * deploys), re-reads the stored tokens, and:
 * - if another caller already rotated them, answers with the stored tokens
 *   without contacting the provider (never presents a used refresh token);
 * - otherwise performs the refresh and persists the result before releasing
 *   the lock, so the next waiter sees the new refresh token.
 */
import type { FetchLike } from "@modelcontextprotocol/sdk/shared/transport.js";
import { eq } from "drizzle-orm";

import { ignoreError } from "../async-utils.js";
import { open, seal } from "../crypto.js";
import { db, pool } from "../db/client.js";
import { upstreams } from "../db/schema.js";
import { parseJson } from "../guards.js";
import { isNonEmpty } from "../strings.js";

const inProcess = new Map<string, Promise<unknown>>();

/** Run `fn` while holding the refresh lock for one upstream. */
async function withRefreshLock<T>(
  upstreamId: string,
  fn: () => Promise<T>,
): Promise<T> {
  const previous = inProcess.get(upstreamId) ?? Promise.resolve();
  const run = previous.catch(ignoreError).then(async () => {
    const client = await pool.connect();
    const key = `oauth-refresh:${upstreamId}`;
    try {
      await client.query("select pg_advisory_lock(hashtext($1))", [key]);
      try {
        return await fn();
      } finally {
        await client
          .query("select pg_advisory_unlock(hashtext($1))", [key])
          .catch(ignoreError);
      }
    } finally {
      client.release();
    }
  });
  inProcess.set(upstreamId, run);
  try {
    return await run;
  } finally {
    if (inProcess.get(upstreamId) === run) inProcess.delete(upstreamId);
  }
}

function refreshTokenOf(init: RequestInit | undefined): string | undefined {
  const body = init?.body;
  let params: URLSearchParams | undefined;
  if (body instanceof URLSearchParams) params = body;
  else if (typeof body === "string") params = new URLSearchParams(body);
  if (params?.get("grant_type") !== "refresh_token") return undefined;
  return params.get("refresh_token") ?? undefined;
}

async function storedTokens(
  upstreamId: string,
): Promise<OAuthTokens | undefined> {
  const [row] = await db
    .select({ sealed: upstreams.oauthTokensCiphertext })
    .from(upstreams)
    .where(eq(upstreams.id, upstreamId))
    .limit(1);
  if (typeof row?.sealed !== "string" || row.sealed === "") return undefined;
  const parsed = OAuthTokensSchema.safeParse(parseJson(open(row.sealed)));
  return parsed.success ? parsed.data : undefined;
}

function jsonResponse(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
    },
  });
}

/**
 * Wrap an upstream's fetch so OAuth refresh-token grants are serialized and
 * never replay a rotated refresh token. Other requests pass straight through.
 */
export function serializeOAuthRefresh(
  upstream: { id: string; slug: string },
  base: FetchLike,
): FetchLike {
  return async (input, init) => {
    const presented = refreshTokenOf(init);
    if (presented === undefined || init?.method?.toUpperCase() !== "POST") {
      return base(input, init);
    }
    return withRefreshLock(upstream.id, async () => {
      const current = await storedTokens(upstream.id);
      if (
        typeof current?.refresh_token === "string" &&
        current.refresh_token !== "" &&
        current.refresh_token !== presented
      ) {
        // Someone else already rotated it; hand back what they stored.
        console.log(
          `[oauth-refresh] ${upstream.slug}: refresh already done by a concurrent caller, reusing stored tokens`,
        );
        const { issuer: _issuer, ...tokens } = current as OAuthTokens & {
          issuer?: unknown;
        };
        return jsonResponse(tokens);
      }
      const response = await base(input, init);
      if (!response.ok) {
        console.warn(
          `[oauth-refresh] ${upstream.slug}: refresh rejected (HTTP ${response.status})`,
        );
        return response;
      }
      const text = await response.text();
      let fresh: OAuthTokens | undefined;
      try {
        // Not JSON (or not a token response): let the SDK raise its own parse error.
        fresh = OAuthTokensSchema.parse(parseJson(text));
      } catch {
        fresh = undefined;
      }
      if (
        typeof fresh?.access_token === "string" &&
        fresh.access_token !== ""
      ) {
        const merged = {
          ...current,
          ...fresh,
          refresh_token: fresh.refresh_token ?? presented,
        };
        await db
          .update(upstreams)
          .set({ oauthTokensCiphertext: seal(JSON.stringify(merged)) })
          .where(eq(upstreams.id, upstream.id));
        console.log(
          `[oauth-refresh] ${upstream.slug}: refreshed (expires_in=${fresh.expires_in ?? "?"}, refresh token ${isNonEmpty(fresh.refresh_token) ? "rotated" : "kept"})`,
        );
      }
      return new Response(text, {
        status: response.status,
        statusText: response.statusText,
        headers: response.headers,
      });
    });
  };
}

/** The refresh token the gateway holds for an upstream right now. */
export async function currentRefreshToken(
  upstreamId: string,
): Promise<string | undefined> {
  return (await storedTokens(upstreamId))?.refresh_token;
}
