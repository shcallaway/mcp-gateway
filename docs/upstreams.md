# Upstreams and MCP clients

In **Upstreams → Add server**, choose a slug and enter the server's Streamable
HTTP MCP URL. Choose **None** for an unauthenticated public server, **Bearer**
for a vendor token, or **OAuth** to sign in through the provider. Prefer an
upstream token with only the permissions you need.

## Try DeepWiki

Add `https://mcp.deepwiki.com/mcp` with slug `deepwiki`, **Public** network,
and **None** authentication. The server check reported 3 operations in the
local walkthrough. Create a one-day gateway token scoped only to `deepwiki`.
Leave the gateway token's read-only filter off for this example: DeepWiki does
not mark the example operation read-only in its catalog. Revoke it afterward.

Connect an MCP client to `http://localhost:3001/mcp` using that token. Call:

```json
{"query":"read_wiki_structure","server":"deepwiki"}
```

The `search` result includes `deepwiki:read_wiki_structure`. Call `execute`:

```json
{"operation_id":"deepwiki:read_wiki_structure","input":{"repoName":"modelcontextprotocol/typescript-sdk"}}
```

The result contains the public TypeScript SDK wiki's section tree.

## Approval policies

No upstream receives a default policy by slug. Set a policy when creating a
server or edit it in the approvals UI. For example, this policy asks for a
passkey before executing writes:

See [the example policy file](approval-policy.example.json). It is not loaded at startup.

Set `APPROVALS_MODE=enforce` only after enrolling a reviewer and passkey.
Existing stored policies are not changed by upgrading.

### Loopback OAuth (paste-back) for providers that reject the gateway callback

Some providers offer dynamic client registration but only accept **loopback** redirect URIs (plus an allowlist of big vendors), so registering `${API_URL}/oauth/callback` fails with `invalid_redirect_uri` — e.g. DocSend (`https://docsend.com/mcp`) and Vercel's hosted MCP. For those the gateway uses the native-app flow from RFC 8252 §7.3:

1. **Connect** tries the gateway callback first. If registration rejects it (`invalid_redirect_uri`, or `invalid_client_metadata` about `redirect_uris`), the server switches to **loopback mode** (`upstreams.oauth_redirect_mode = 'loopback'`) and registers `http://127.0.0.1:<OAUTH_LOOPBACK_PORT>/callback` instead (default port `47819`), retrying once with `localhost` if `127.0.0.1` is rejected too. No per-vendor code; the mode can also be toggled by hand on the server's Edit form (or `update_server` with `oauthRedirectMode`).
2. The consent page opens in a new tab. After approving, the provider redirects to the loopback address — nothing listens there, so the page fails to load. That's expected.
3. Copy the failed page's full address and paste it into **Finish sign-in** on the server card. The dashboard posts it to `POST /api/upstreams/:id/oauth/complete {callback_url}` (dashboard session only — no PAT or MCP path), which checks host/port/path, that `state` matches the pending flow and is under 10 minutes old, claims the flow (single use), then exchanges the code with the PKCE verifier that never left the gateway. Vendor `error=` responses are shown as-is. An `oauth_loopback_connected` audit event records the slug (never the code).

After that it behaves like any OAuth upstream: sealed tokens, automatic refresh (refresh needs no redirect), and `needs_auth` health when the vendor revokes — its fix text says to reconnect and paste again. A process listening on the loopback port of the signing-in device could see the code, but can't redeem it without the verifier. The callback URL, code and tokens are never logged.

## Connecting clients

The `/mcp` endpoint takes two kinds of credentials, interchangeably:

- **Personal access token** (`mcpgw_…`, created on the dashboard's Access tokens page) as a bearer header — for clients that support custom headers:

  ```bash
  claude mcp add --transport http mcp-gateway https://api.gateway.mcp.example.com/mcp \
    --header "Authorization: Bearer mcpgw_…"
  ```

  Tokens always expire (at most 90 days; 7 days with the manage scope; approval-gated `manage_gated` tokens may live the full 90) and can optionally be **IP-locked** to the client's static egress IPs/CIDRs, so a leaked copy is useless elsewhere. Every call is written to an audit log, and a credential showing up on a new network triggers a security alert (`SECURITY_ALERT_WEBHOOK_URL`, a Discord webhook).

- **MCP-spec OAuth** — for claude.ai / Claude app **custom connectors** and any other client that does OAuth discovery. The API is its own authorization server (`@better-auth/oauth-provider` + `jwt`): RFC 9728 protected-resource metadata at `/.well-known/oauth-protected-resource`, dynamic client registration, PKCE, refresh tokens. Access tokens are 1-hour JWTs bound to `<API_URL>/mcp` (RFC 8707); the 1.6 `/auth/mcp/*` endpoint paths still work as aliases. In Claude's **Add custom connector** dialog:

  - **Name**: anything (e.g. `mcp-gateway`)
  - **URL**: `https://api.gateway.mcp.example.com/mcp`
  - **Requires sign-in**: on; leave **Client ID / Client secret** blank (registration is dynamic)

  Connecting opens the dashboard sign-in (with your configured OIDC provider), then a consent page. Every authorization passes through consent — the API forces `prompt=consent`, since with open dynamic registration a silent grant would let any registered client mint codes off a live dashboard session.

  OAuth-connected clients are **execute-only**: they search and execute across the upstreams selected on the consent page but never see the `gateway:*` management operations (only the read-only `gateway:status`). Consent can additionally make a client read-only. Existing grants retain full execute access until narrowed. Managing the gateway over MCP still requires a PAT created with the manage scope.
