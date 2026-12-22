/** Testing an upstream and the OAuth connect flow (split from upstreams-service.ts). */
import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";

import { auth as oauthFlow } from "@modelcontextprotocol/sdk/client/auth.js";
import type { FetchLike } from "@modelcontextprotocol/sdk/shared/transport.js";
import { and, eq } from "drizzle-orm";
import type { OauthStartResult, UpstreamTestResult } from "shared";

import { config } from "./config.js";
import { seal } from "./crypto.js";
import { db } from "./db/client.js";
import { upstreams } from "./db/schema.js";
import { describeError } from "./log.js";
import { connFromRow, healthOfRow } from "./mcp/conn.js";
import {
  catalogOutcome,
  classifyError,
  describeHealth,
  fixFor,
} from "./mcp/health-core.js";
import { DASHBOARD_ATTENTION_URL, recordHealth } from "./mcp/health.js";
import { connectScope } from "./mcp/oauth-scope.js";
import {
  DbOAuthProvider,
  type LoopbackHost,
  loopbackPortOf,
  redirectModeOf,
} from "./mcp/oauth.js";
import { getCatalog } from "./mcp/upstream.js";
import { networkAwareFetch } from "./network-dial.js";
import { networkOfRow } from "./network-hosts.js";
import {
  type UpstreamRow,
  oauthStateIsFresh,
  UpstreamServiceError,
  firstRow,
  getOwnedUpstream,
  markReconnected,
} from "./upstreams-service.js";

export async function testUpstream(
  existing: UpstreamRow,
): Promise<UpstreamTestResult> {
  const healthNow = async () => {
    const fresh = await getOwnedUpstream(existing.userId, existing.id);
    return healthOfRow(fresh ?? existing);
  };
  if (
    existing.authType === "oauth" &&
    existing.oauthTokensCiphertext === null
  ) {
    const { status, reason } = healthOfRow(existing);
    await recordHealth(existing.id, { status, reason });
    return {
      ok: false,
      error: "not connected yet — run the OAuth connect flow first",
      health: await healthNow(),
    };
  }
  try {
    const catalog = await getCatalog(connFromRow(existing), true);
    await recordHealth(existing.id, catalogOutcome(catalog));
    return {
      ok: true,
      operations: catalog.operations.length,
      mode: catalog.mode,
      queryFirst: catalog.queryFirst,
      health: await healthNow(),
    };
  } catch (err) {
    const reference = randomUUID();
    console.error(`[upstream:${reference}] test failed`, describeError(err));
    const outcome = classifyError(err);
    await recordHealth(existing.id, outcome);
    return {
      ok: false,
      error: `${describeHealth(existing.slug, existing.name, {
        ...outcome,
        fix: fixFor(outcome.status, existing, DASHBOARD_ATTENTION_URL),
      })} (reference ${reference})`,
      health: await healthNow(),
    };
  }
}

/**
 * Wrap a fetch to notice a dynamic client registration rejected for its
 * redirect URI (invalid_redirect_uri, or invalid_client_metadata about
 * redirect_uris). The SDK maps unknown OAuth error codes to a generic
 * ServerError and drops the code, so read it off the response here.
 */
function watchRedirectRejection(base: FetchLike): {
  fetchFn: FetchLike;
  rejected: () => boolean;
} {
  let rejected = false;
  const fetchFn: FetchLike = async (url, init) => {
    const response = await base(url, init);
    const isRegistration =
      init?.method === "POST" &&
      typeof init.body === "string" &&
      init.body.includes('"redirect_uris"');
    if (isRegistration && !response.ok) {
      try {
        const body = (await response.clone().json()) as {
          error?: unknown;
          error_description?: unknown;
        };
        const description =
          typeof body.error_description === "string"
            ? body.error_description
            : "";
        if (
          body.error === "invalid_redirect_uri" ||
          (body.error === "invalid_client_metadata" &&
            /redirect/i.test(description))
        ) {
          rejected = true;
        }
      } catch {
        // Not a JSON OAuth error; leave it to the SDK.
      }
    }
    return response;
  };
  return { fetchFn, rejected: () => rejected };
}

/**
 * Wrap a fetch to remember which OAuth step it reached (and the last failing
 * HTTP status), so a failed Connect can say where it stopped instead of a
 * generic "discovery failed".
 */
function watchOauthSteps(base: FetchLike): {
  fetchFn: FetchLike;
  step: () => string;
  failedStatus: () => number | undefined;
} {
  let step = "server probe";
  let failedStatus: number | undefined;
  const fetchFn: FetchLike = async (url, init) => {
    const href = typeof url === "string" ? url : url.toString();
    const body = typeof init?.body === "string" ? init.body : "";
    const isPost = init?.method === "POST";
    if (href.includes("/.well-known/oauth-protected-resource"))
      step = "protected-resource metadata discovery";
    else if (
      href.includes("/.well-known/oauth-authorization-server") ||
      href.includes("/.well-known/openid-configuration")
    )
      step = "authorization-server metadata discovery";
    else if (isPost && body.includes('"redirect_uris"'))
      step = "dynamic client registration";
    else if (isPost && body.includes("grant_type=")) step = "token request";
    const response = await base(url, init);
    failedStatus = response.ok ? undefined : response.status;
    return response;
  };
  return { fetchFn, step: () => step, failedStatus: () => failedStatus };
}

/** The step an OAuth start failed at, refined by known SDK error messages. */
function failedOauthStep(err: unknown, watched: string): string {
  const message = err instanceof Error ? err.message : String(err);
  if (/does not support dynamic client registration/i.test(message))
    return "client registration (the provider has no registration endpoint, no client ID metadata document support, and no pre-configured client)";
  if (/clientMetadataUrl/i.test(message))
    return "client registration (client ID metadata document)";
  if (/Incompatible auth server/i.test(message))
    return "authorization-server compatibility check";
  return watched;
}

type StartAttempt =
  | { kind: "done"; result: OauthStartResult }
  | { kind: "redirect_rejected"; redirectUrl: string };

async function attemptOauthStart(
  row: UpstreamRow,
  state: string,
  loopbackHost?: LoopbackHost,
): Promise<StartAttempt> {
  const url = row.url ?? "";
  const provider = new DbOAuthProvider(row, true, loopbackHost);
  const steps = watchOauthSteps(
    networkAwareFetch(networkOfRow(row), row.userId),
  );
  const watch = watchRedirectRejection(steps.fetchFn);
  try {
    const scope = await connectScope(url, watch.fetchFn);
    if (typeof scope === "string" && scope !== "") {
      console.info(
        `[upstream-oauth] ${row.slug}: requesting scope ${JSON.stringify(scope)} (adds offline_access so the provider issues a refresh token)`,
      );
    }
    const result = await oauthFlow(provider, {
      serverUrl: url,
      fetchFn: watch.fetchFn,
      ...(typeof scope === "string" && scope !== "" ? { scope } : {}),
    });
    if (result === "AUTHORIZED") {
      await db
        .update(upstreams)
        .set({ oauthState: null, oauthStateCreatedAt: null })
        .where(eq(upstreams.id, row.id));
      await markReconnected(row.id);
      return { kind: "done", result: { connected: true } };
    }
  } catch (err) {
    if (watch.rejected())
      return { kind: "redirect_rejected", redirectUrl: provider.redirectUrl };
    throw new OauthStepError(
      failedOauthStep(err, steps.step()),
      steps.failedStatus(),
      err,
    );
  }
  if (!provider.authorizationUrl) {
    throw new UpstreamServiceError(
      "provider did not produce an authorization URL",
      502,
    );
  }
  const authorizationUrl = provider.authorizationUrl;
  // Google only issues refresh tokens when the authorize request opts into
  // offline access; without one the connection dies when the access token
  // expires (~1h) and can never refresh.
  if (authorizationUrl.hostname === "accounts.google.com") {
    authorizationUrl.searchParams.set("access_type", "offline");
    authorizationUrl.searchParams.set("prompt", "consent");
  }
  await db
    .update(upstreams)
    .set({ oauthAuthorizationUrlCiphertext: seal(authorizationUrl.toString()) })
    .where(eq(upstreams.id, row.id));
  return {
    kind: "done",
    result: {
      url: `${config.API_URL}/oauth/start?state=${encodeURIComponent(state)}`,
      redirectMode: redirectModeOf(row),
    },
  };
}

class OauthStepError extends Error {
  constructor(
    readonly step: string,
    readonly status: number | undefined,
    readonly inner: unknown,
  ) {
    super(`OAuth start failed at ${step}`);
  }
}

export async function startOauth(
  existing: UpstreamRow,
): Promise<OauthStartResult> {
  if (
    existing.authType !== "oauth" ||
    typeof existing.url !== "string" ||
    existing.url === ""
  ) {
    throw new UpstreamServiceError("not an oauth upstream", 400);
  }
  // Fresh state per attempt.
  const state = randomBytes(24).toString("hex");
  const createdAt = new Date();
  let row = firstRow(
    await db
      .update(upstreams)
      .set({
        oauthState: state,
        oauthStateCreatedAt: createdAt,
        oauthBrowserNonceHash: null,
        oauthAuthorizationUrlCiphertext: null,
      })
      .where(eq(upstreams.id, existing.id))
      .returning(),
  );

  let loopbackHost: LoopbackHost | undefined;
  try {
    // At most: gateway callback → 127.0.0.1 → localhost.
    for (let attempt = 0; attempt < 3; attempt++) {
      const outcome = await attemptOauthStart(row, state, loopbackHost);
      if (outcome.kind === "done") return outcome.result;
      let next: LoopbackHost | null = null;
      if (redirectModeOf(row) === "gateway") next = "127.0.0.1";
      else if (!outcome.redirectUrl.includes("://localhost:"))
        next = "localhost";
      if (!next) break;
      console.info(
        `[upstream-oauth] ${row.slug}: registration rejected its redirect; retrying with a loopback redirect (${next})`,
      );
      // The failed registration left nothing usable; register afresh.
      row = firstRow(
        await db
          .update(upstreams)
          .set({
            oauthRedirectMode: "loopback",
            oauthClientInfoCiphertext: null,
          })
          .where(eq(upstreams.id, row.id))
          .returning(),
      );
      loopbackHost = next;
    }
    throw new UpstreamServiceError(
      "the provider's client registration rejected both the gateway callback and loopback redirects",
      502,
    );
  } catch (err) {
    if (err instanceof UpstreamServiceError) throw err;
    const reference = randomUUID();
    const step = err instanceof OauthStepError ? err.step : "setup";
    const status =
      err instanceof OauthStepError &&
      typeof err.status === "number" &&
      err.status !== 0
        ? ` (HTTP ${err.status})`
        : "";
    console.error(
      `[upstream-oauth:${reference}] start failed at ${step}${status}`,
      describeError(err instanceof OauthStepError ? err.inner : err),
    );
    throw new UpstreamServiceError(
      `OAuth connect failed at ${step}${status} (reference ${reference})`,
      502,
    );
  }
}

function sameSecret(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

/** Printable, bounded copy of provider-supplied error text (shown, never logged). */
function cleanProviderText(value: string, max: number): string {
  return Array.from(value, (ch) => {
    const code = ch.charCodeAt(0);
    return code < 0x20 || code === 0x7f ? " " : ch;
  })
    .join("")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, max);
}

const notACallback = (port: number) =>
  "That isn't the sign-in address. After approving, copy the full address of the page that couldn't load " +
  `(it starts with http://127.0.0.1:${port}/callback) and paste it here.`;

/**
 * Finish a loopback-mode Connect: the owner pasted the address the provider
 * redirected to (http://127.0.0.1:<port>/callback?code=…&state=…). Same
 * guarantees as the web callback: state must match the pending flow and be
 * fresh, it's single use, and the code only works with the PKCE verifier
 * that never left the gateway. Never logs the URL, code or tokens.
 */
export async function completeLoopbackOauth(
  existing: UpstreamRow,
  callbackUrl: string,
): Promise<void> {
  if (
    existing.authType !== "oauth" ||
    typeof existing.url !== "string" ||
    existing.url === ""
  ) {
    throw new UpstreamServiceError("not an oauth upstream", 400);
  }
  if (redirectModeOf(existing) !== "loopback") {
    throw new UpstreamServiceError(
      "this server signs in through the gateway's own callback — click Connect instead",
      409,
    );
  }
  let raw = callbackUrl.trim();
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) raw = `http://${raw}`;
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new UpstreamServiceError(notACallback(loopbackPortOf(existing)), 400);
  }
  if (
    parsed.protocol !== "http:" ||
    !["127.0.0.1", "localhost"].includes(parsed.hostname) ||
    parsed.port !== String(loopbackPortOf(existing)) ||
    parsed.pathname !== "/callback"
  ) {
    throw new UpstreamServiceError(notACallback(loopbackPortOf(existing)), 400);
  }
  const state = parsed.searchParams.get("state") ?? "";
  if (
    typeof existing.oauthState !== "string" ||
    existing.oauthState === "" ||
    typeof existing.oauthAuthorizationUrlCiphertext !== "string" ||
    existing.oauthAuthorizationUrlCiphertext === "" ||
    !oauthStateIsFresh(existing.oauthStateCreatedAt)
  ) {
    throw new UpstreamServiceError(
      "this sign-in expired (10 minutes) or was already finished — click Start over",
      409,
    );
  }
  if (!state || !sameSecret(state, existing.oauthState)) {
    throw new UpstreamServiceError(
      "this address is from a different or older sign-in attempt — paste the one from your latest approval, or click Start over",
      400,
    );
  }
  // Single use: claim the flow before exchanging. `existing` keeps the PKCE
  // verifier in memory for the exchange below.
  const claimed = await db
    .update(upstreams)
    .set({
      oauthState: null,
      oauthStateCreatedAt: null,
      oauthBrowserNonceHash: null,
      oauthAuthorizationUrlCiphertext: null,
      oauthCodeVerifierCiphertext: null,
    })
    .where(and(eq(upstreams.id, existing.id), eq(upstreams.oauthState, state)))
    .returning({ id: upstreams.id });
  if (claimed.length === 0) {
    throw new UpstreamServiceError(
      "this sign-in was already finished — click Start over to connect again",
      409,
    );
  }
  const providerError = parsed.searchParams.get("error");
  if (typeof providerError === "string" && providerError !== "") {
    const code = /^[A-Za-z0-9_.-]{1,60}$/.test(providerError)
      ? providerError
      : "error";
    const description = cleanProviderText(
      parsed.searchParams.get("error_description") ?? "",
      200,
    );
    throw new UpstreamServiceError(
      `the provider didn't grant access (${code}${description ? `: ${description}` : ""}) — click Start over to try again`,
      400,
    );
  }
  const code = parsed.searchParams.get("code");
  if (typeof code !== "string" || code === "") {
    throw new UpstreamServiceError(
      "the address has no sign-in code — copy the whole address, then click Start over and try again",
      400,
    );
  }
  try {
    const provider = new DbOAuthProvider(
      { ...existing, oauthState: state },
      true,
    );
    const result = await oauthFlow(provider, {
      serverUrl: existing.url,
      authorizationCode: code,
      fetchFn: networkAwareFetch(networkOfRow(existing), existing.userId),
    });
    if (result !== "AUTHORIZED") throw new Error("token exchange incomplete");
  } catch (err) {
    const reference = randomUUID();
    console.error(
      `[oauth:${reference}] loopback exchange failed for upstream ${existing.slug}:`,
      describeError(err),
    );
    throw new UpstreamServiceError(
      `the provider rejected the sign-in code (reference ${reference}) — click Start over and try again`,
      502,
    );
  }
  console.info(`[oauth] ${existing.slug}: connected (loopback)`);
  await markReconnected(existing.id);
}
