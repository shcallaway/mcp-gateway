import {
  UnauthorizedError,
  type OAuthClientProvider,
  type OAuthDiscoveryState,
} from "@modelcontextprotocol/sdk/client/auth.js";
/**
 * Postgres-backed OAuthClientProvider for upstream MCP servers that use the
 * MCP-spec authorization flow (OAuth 2.1 + PKCE). Client registration order:
 * pre-configured client → dynamic client registration (RFC 7591) → Client ID
 * Metadata Document (the client_id is a gateway URL serving our metadata, MCP
 * spec 2025-11-25). All persisted state is sealed
 * with ENCRYPTION_KEY. One provider instance wraps one upstreams row.
 */
import {
  OAuthClientInformationFullSchema,
  OAuthClientInformationSchema,
  OAuthTokensSchema,
  type AuthorizationServerMetadata,
  type OAuthClientInformationFull,
  type OAuthClientInformationMixed,
  type OAuthClientMetadata,
  type OAuthTokens,
} from "@modelcontextprotocol/sdk/shared/auth.js";
import { eq } from "drizzle-orm";

import { config } from "../config.js";
import { open, seal } from "../crypto.js";
import { db } from "../db/client.js";
import { upstreams } from "../db/schema.js";
import { parseJson, prop } from "../guards.js";
import { isNonEmpty } from "../strings.js";
import { scrub } from "./auth-diagnostics.js";
import { noteHealth } from "./health.js";
import { currentRefreshToken } from "./oauth-refresh.js";

type UpstreamRow = typeof upstreams.$inferSelect;

export type LoopbackHost = "127.0.0.1" | "localhost";

export function loopbackPortOf(
  row: Pick<UpstreamRow, "oauthLoopbackPort">,
): number {
  return row.oauthLoopbackPort ?? config.OAUTH_LOOPBACK_PORT;
}

function loopbackRedirectUrl(
  host: LoopbackHost,
  port: number = config.OAUTH_LOOPBACK_PORT,
): string {
  return `http://${host}:${port}/callback`;
}

export function redirectModeOf(row: Pick<UpstreamRow, "oauthRedirectMode">) {
  return row.oauthRedirectMode === "loopback" ? "loopback" : "gateway";
}

/** Path of the gateway's Client ID Metadata Document (served by app.ts). */
export const CLIENT_METADATA_PATH = "/oauth/client-metadata.json";

/**
 * The gateway's CIMD client_id: an HTTPS URL on the gateway's own host.
 * Undefined when API_URL isn't HTTPS (local dev), because authorization
 * servers can't fetch it and the MCP SDK rejects non-HTTPS client ids.
 */
function clientMetadataDocumentUrl(): string | undefined {
  if (!config.API_URL.startsWith("https://")) return undefined;
  return `${config.API_URL}${CLIENT_METADATA_PATH}`;
}

/** The public metadata document behind clientMetadataDocumentUrl(). */
export function clientMetadataDocument(): Record<string, unknown> | undefined {
  const clientId = clientMetadataDocumentUrl();
  if (!isNonEmpty(clientId)) return undefined;
  return {
    client_id: clientId,
    client_name: "mcp-gateway",
    client_uri: config.API_URL,
    redirect_uris: [`${config.API_URL}/oauth/callback`],
    grant_types: ["authorization_code", "refresh_token"],
    response_types: ["code"],
    token_endpoint_auth_method: "none",
  };
}

/** True when `info` is a CIMD client id minted by some gateway (any API_URL). */
function isMetadataDocumentClient(
  info: OAuthClientInformationMixed | undefined,
): boolean {
  return (
    typeof info?.client_id === "string" &&
    info.client_id.startsWith("https://") &&
    info.client_id.endsWith(CLIENT_METADATA_PATH)
  );
}

function openJson(sealed: string | null): unknown {
  if (!isNonEmpty(sealed)) return undefined;
  return parseJson(open(sealed));
}

function parseClientInformation(
  raw: unknown,
): OAuthClientInformationMixed | undefined {
  const full = OAuthClientInformationFullSchema.safeParse(raw);
  if (full.success) return full.data;
  const base = OAuthClientInformationSchema.safeParse(raw);
  return base.success ? base.data : undefined;
}

/**
 * False when a stored client registration lists redirect_uris that don't
 * include `redirectUrl` (registered under an older gateway URL). Clients with
 * no recorded redirect_uris (pre-registered/static) are kept.
 */
function clientMatchesRedirect(
  info: OAuthClientInformationMixed | undefined,
  redirectUrl: string,
): boolean {
  if (!info) return true;
  // A CIMD client id carries no redirect_uris here; it is valid only while it
  // is still the URL this gateway serves.
  if (isMetadataDocumentClient(info))
    return info.client_id === clientMetadataDocumentUrl();
  const uris = prop(info, "redirect_uris");
  if (!Array.isArray(uris) || uris.length === 0) return true;
  return uris.includes(redirectUrl);
}

export class DbOAuthProvider implements OAuthClientProvider {
  /** Set when the flow needs a user consent step; the start endpoint returns it. */
  authorizationUrl: URL | undefined;

  /** Authorization-server metadata from this flow's discovery (in memory only). */
  private discoveredMetadata: AuthorizationServerMetadata | undefined;

  /**
   * @param allowFlowInitiation Only the explicit start/callback endpoints may
   * begin an authorization-code flow. Runtime upstream calls must not — the
   * SDK auto-starts a flow on 401, and letting it write a fresh PKCE verifier
   * would clobber a pending Connect flow's verifier (state would match but the
   * exchange would fail with "Invalid PKCE code_verifier").
   */
  constructor(
    private row: UpstreamRow,
    private readonly allowFlowInitiation = false,
    /** Force a loopback host while registering (startOauth's localhost retry). */
    private readonly loopbackHost?: LoopbackHost,
  ) {
    this.syncClientMetadataUrl();
  }

  get redirectUrl(): string {
    if (redirectModeOf(this.row) === "loopback") {
      return loopbackRedirectUrl(
        this.loopbackHost ?? this.registeredLoopbackHost(),
        loopbackPortOf(this.row),
      );
    }
    // Outside /api so it skips the session gate — the provider redirect is
    // authenticated by the state param, not cookies.
    return `${config.API_URL}/oauth/callback`;
  }

  /**
   * The loopback host the stored client was registered with: localhost only
   * when its redirect_uris say so (the provider rejected 127.0.0.1), otherwise
   * the RFC 8252 default 127.0.0.1.
   */
  private registeredLoopbackHost(): LoopbackHost {
    const uris = prop(
      openJson(this.row.oauthClientInfoCiphertext),
      "redirect_uris",
    );
    return Array.isArray(uris) &&
      uris.includes(loopbackRedirectUrl("localhost", loopbackPortOf(this.row)))
      ? "localhost"
      : "127.0.0.1";
  }

  get clientMetadata(): OAuthClientMetadata {
    return {
      client_name: "mcp-gateway",
      redirect_uris: [this.redirectUrl],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    };
  }

  /**
   * Offered to the SDK as a URL-based client id (CIMD). The SDK uses it only
   * when the authorization server advertises
   * client_id_metadata_document_supported, and would prefer it over DCR, so
   * hide it whenever the server has a registration endpoint: DCR first, CIMD
   * as the fallback. The document lists only the gateway callback, so
   * loopback mode never uses it.
   */
  clientMetadataUrl?: string;

  /** Recompute `clientMetadataUrl`; call whenever the row or discovery state changes. */
  private syncClientMetadataUrl(): void {
    if (
      redirectModeOf(this.row) !== "gateway" ||
      (typeof this.discoveredMetadata?.registration_endpoint === "string" &&
        this.discoveredMetadata.registration_endpoint !== "")
    ) {
      delete this.clientMetadataUrl;
      return;
    }
    const url = clientMetadataDocumentUrl();
    if (url === undefined) delete this.clientMetadataUrl;
    else this.clientMetadataUrl = url;
  }

  saveDiscoveryState(state: OAuthDiscoveryState): void {
    this.discoveredMetadata = state.authorizationServerMetadata;
    this.syncClientMetadataUrl();
  }

  state(): string {
    // The SDK only asks for a state once it has decided to start an
    // authorization-code flow: after a 401 it could not fix by refreshing.
    // A runtime provider must not start one, and this is the typed signal the
    // caller turns into "needs re-authorization" (not a generic failure).
    if (!this.allowFlowInitiation)
      throw new UnauthorizedError(
        "upstream requires interactive authorization",
      );
    if (!isNonEmpty(this.row.oauthState))
      throw new Error("no pending authorization flow for this upstream");
    return this.row.oauthState;
  }

  clientInformation(): OAuthClientInformationMixed | undefined {
    const info = parseClientInformation(
      openJson(this.row.oauthClientInfoCiphertext),
    );
    // A dynamically registered client is bound to the redirect URI it was
    // registered with. If the gateway's API_URL has changed since (e.g. the
    // domain migration), reusing it makes the provider reject the authorize
    // request with invalid_redirect. Treat it as absent so the SDK registers
    // a fresh client with the current redirect URI.
    // Only during an explicit Connect: runtime refreshes must keep using the
    // client their refresh token was issued to.
    if (
      this.allowFlowInitiation &&
      !clientMatchesRedirect(info, this.redirectUrl)
    )
      return undefined;
    return info;
  }

  async saveClientInformation(info: OAuthClientInformationFull): Promise<void> {
    await this.persist({
      oauthClientInfoCiphertext: seal(JSON.stringify(info)),
    });
  }

  tokens(): OAuthTokens | undefined {
    // An explicit Connect/Reconnect always goes to consent. Offering the
    // stored tokens would make the SDK try a refresh first, and a refresh
    // rejected with anything but invalid_grant/invalid_client (e.g. Railway's
    // invalid_target) aborts the flow before the user can re-authorize. The
    // stored tokens stay in place until the new consent replaces them.
    if (this.allowFlowInitiation) return undefined;
    const parsed = OAuthTokensSchema.safeParse(
      openJson(this.row.oauthTokensCiphertext),
    );
    return parsed.success ? parsed.data : undefined;
  }

  async saveTokens(tokens: OAuthTokens): Promise<void> {
    // Providers may omit the refresh token on refresh responses; keep the old one.
    const prior = this.tokens();
    const merged = {
      ...tokens,
      refresh_token: tokens.refresh_token ?? prior?.refresh_token,
    };
    if (this.allowFlowInitiation) {
      // A grant without a refresh token dies with its access token: say so
      // at connect time, not hours later as an unexplained failure.
      console.info(
        `[oauth] ${this.row.slug}: tokens issued (expires_in=${tokens.expires_in ?? "?"}, refresh token ${isNonEmpty(merged.refresh_token) ? "yes" : "NO — this connection will need a reconnect when the access token expires"}, scope=${JSON.stringify(scrub(tokens.scope ?? ""))})`,
      );
    }
    // A runtime provider is built from a row snapshot. If the stored grant
    // moved on since (another caller refreshed and rotated it), writing this
    // older set back would resurrect a spent refresh token, so keep the newer
    // one and only update this instance's view.
    if (!this.allowFlowInitiation && (await this.storedGrantMovedOn(merged))) {
      this.row = {
        ...this.row,
        oauthTokensCiphertext: seal(JSON.stringify(merged)),
      };
      this.syncClientMetadataUrl();
      return;
    }
    await this.persist({ oauthTokensCiphertext: seal(JSON.stringify(merged)) });
  }

  redirectToAuthorization(authorizationUrl: URL): void {
    if (!this.allowFlowInitiation) {
      throw new UnauthorizedError(
        "upstream requires interactive authorization",
      );
    }
    // Server-side: capture instead of redirecting; the caller sends it to the browser.
    this.authorizationUrl = authorizationUrl;
  }

  async saveCodeVerifier(codeVerifier: string): Promise<void> {
    if (!this.allowFlowInitiation) {
      throw new UnauthorizedError(
        "upstream requires interactive authorization",
      );
    }
    await this.persist({ oauthCodeVerifierCiphertext: seal(codeVerifier) });
  }

  codeVerifier(): string {
    if (!isNonEmpty(this.row.oauthCodeVerifierCiphertext)) {
      throw new Error(
        "no PKCE verifier stored — restart the authorization flow",
      );
    }
    return open(this.row.oauthCodeVerifierCiphertext);
  }

  async invalidateCredentials(
    scope: "all" | "client" | "tokens" | "verifier" | "discovery",
  ): Promise<void> {
    const patch: Partial<UpstreamRow> = {};
    if (scope === "all" || scope === "tokens")
      patch.oauthTokensCiphertext = null;
    // The SDK calls this after invalid_grant on a refresh. If the stored grant
    // is no longer the one this (stale) instance presented, a concurrent caller
    // already rotated it and it is still good: don't throw it away.
    if (
      scope === "tokens" &&
      !this.allowFlowInitiation &&
      (await this.storedGrantMovedOn(this.tokens()))
    ) {
      console.warn(
        `[oauth] ${this.row.slug}: refresh rejected for a stale grant; the stored grant is newer, keeping it`,
      );
      return;
    }
    if (patch.oauthTokensCiphertext === null && !this.allowFlowInitiation) {
      console.warn(
        `[oauth] ${this.row.slug}: provider rejected the stored grant (${scope}); clearing tokens, needs reconnect`,
      );
    }
    if (scope === "all" || scope === "client")
      patch.oauthClientInfoCiphertext = null;
    if (scope === "all" || scope === "verifier")
      patch.oauthCodeVerifierCiphertext = null;
    if (Object.keys(patch).length > 0) await this.persist(patch);
    // Stored tokens were rejected (e.g. refresh failed with invalid_grant).
    // Not during an explicit Connect flow — that one is about to replace them.
    if (patch.oauthTokensCiphertext === null && !this.allowFlowInitiation) {
      noteHealth(this.row.id, {
        status: "needs_auth",
        reason: "authorization expired or was revoked by the provider",
      });
    }
  }

  /**
   * True when the DB holds a different refresh token than `tokens` (a newer
   * grant saved by another caller). False when nothing is stored or it matches.
   */
  private async storedGrantMovedOn(
    tokens: OAuthTokens | undefined,
  ): Promise<boolean> {
    const stored = await currentRefreshToken(this.row.id);
    return (
      stored !== undefined &&
      tokens?.refresh_token !== undefined &&
      stored !== tokens.refresh_token
    );
  }

  private async persist(patch: Partial<UpstreamRow>): Promise<void> {
    await db.update(upstreams).set(patch).where(eq(upstreams.id, this.row.id));
    this.row = { ...this.row, ...patch };
    this.syncClientMetadataUrl();
  }
}

/** Seal manually-entered client credentials in the same shape DCR would produce. */
export function sealManualClientInfo(
  clientId: string,
  clientSecret?: string,
): string {
  const info: OAuthClientInformationMixed = isNonEmpty(clientSecret)
    ? { client_id: clientId, client_secret: clientSecret }
    : { client_id: clientId };
  return seal(JSON.stringify(info));
}
