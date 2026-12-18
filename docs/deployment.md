# Deployment

## Quick start

Requires Docker with Compose v2, OpenSSL, and an OpenID Connect (OIDC) provider
you control. Configure a **confidential** OIDC client with authorization-code
flow, PKCE (S256), and the scopes `openid profile email`. The provider must
return `sub`, `email` and `email_verified: true` in a signed ID token. Restrict
access at the provider to the accounts you want on this instance.

Register this **exact** redirect URI for the local client:

```text
http://localhost:3001/auth/oauth2/callback/oidc
```

The last segment is the configured provider ID, not the issuer. Use the exact issuer from
its discovery document (including any path or trailing slash). For a local
provider, use a URL reachable by both the browser and the API container; the
API container's `localhost` is **not** your host. A remote HTTPS test tenant
works without special networking.

Save the following to a gitignored `.env` in the repository root. Substitute
your provider's settings and generate distinct values with `openssl rand -base64 32` for each of the two secrets. Keep the encryption key with your data
backup: replacing it will make stored credentials unreadable.

```dotenv
OIDC_ISSUER=https://identity.example.com/realms/gateway
OIDC_CLIENT_ID=gateway
OIDC_CLIENT_SECRET=
OIDC_ALLOWED_EMAILS=operator@example.test
# Optional dashboard button text.
OIDC_LABEL=Continue with SSO
BETTER_AUTH_SECRET=
ENCRYPTION_KEY=
```

```sh
docker compose up --build --wait
```

Open <http://localhost:5173> and sign in. Continue with [adding an upstream](upstreams.md).

`docker compose down` stops the stack without deleting data. This loopback-only
stack runs in development mode; do not expose it as-is.

## Configuration

The API schema in [`apps/api/src/config.ts`](../apps/api/src/config.ts) lists all
options; start from [`apps/api/.env.example`](../apps/api/.env.example) for native
Bun runs. Compose reads the root `.env` and passes only local quick-start
settings; configure the API service directly for other deployments.

| Setting | Purpose |
| --- | --- |
| `OIDC_PROVIDER_ID` | Callback suffix and stored provider/account namespace; `oidc` by default. Keep the original value on upgrades (`sherwood` for the legacy integration). |
| `OIDC_ALLOWED_EMAILS`, `OIDC_ACCESS` | Comma-separated verified primary emails. Empty denies all. Use `OIDC_ACCESS=issuer` only when the issuer itself restricts who may use this client. |
| `TRUST_FORWARDED_FOR` | Default off outside Railway. Enable only behind a trusted proxy that strips or appends the actual peer to `X-Forwarded-For`, and prevent direct access to the API. |
| `DATABASE_URL` | PostgreSQL connection string. In production, use a dedicated role and a protected database. |
| `BETTER_AUTH_SECRET`, `ENCRYPTION_KEY` | A session signing secret and a separate 32-byte base64 key for upstream credentials. |
| `API_URL`, `APP_URL`, `COOKIE_DOMAIN` | Canonical API and dashboard origins and optional shared parent-domain cookie setting. Use HTTPS and same-site hosts in production. |
| `EXTRA_APP_ORIGINS`, `EXTRA_API_ORIGINS` | Comma-separated additional trusted dashboard and API origins. |
| `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | Dashboard provider. All three required together; without them dashboard sign-in is disabled. Register the callback above under your canonical API URL. Do not point an existing instance at a different identity namespace without an account migration. |
| `OIDC_LABEL`, `OIDC_TOKEN_AUTH_METHOD` | Button text (default `Continue with SSO`) and token endpoint auth (`basic` or `post`). |
| `EMAIL_TRANSPORT`, `RESEND_API_KEY`, `EMAIL_FROM` | Health alert delivery. The production boot guard requires Resend; development can use console transport. |
| `TAILNET_PERSONAL_HOST_SUFFIXES`, `TS_SERVE_AUTHKEY` | Optional personal-tailnet MagicDNS suffix allowlist and node auth. An empty allowlist blocks personal-tailnet upstream hosts. Configure the organization tailnet in Settings. |
| `TS_TAILNET_SUFFIX`, `TAILNET_ADMIN_EMAILS` | Optional additional verified tailnet origins and tailnet settings administrator allowlist. |
| `APPROVALS_MODE`, `APPROVALS_APP_URL` | Policy mode (`shadow` by default) and optional external reviewer UI. Connect a reviewer before switching on enforced approvals. |
| `APPROVALS_JWT_ISSUER`, `APPROVALS_JWT_JWKS_URL`, `APPROVALS_JWT_AUDIENCE` | Optional approvals Frontend API JWT verification. Issuer falls back to `OIDC_ISSUER`, JWKS URL must be set to enable bearer verification, audience defaults to the API's `/approvals` resource. Provision the frontend with a separate client in the same identity namespace. |
| `APPROVAL_NOTIFY_URLS`, `APPROVALS_WEBHOOKS`, `VAPID_*`, `WEBAUTHN_*`, `APPROVAL_JUDGE_*` | Optional integrations: signed notifications, Web Push, passkeys, and model-assisted approvals. See the API config schema for details. |
| `OTEL_EXPORTER_OTLP_ENDPOINT`, `MCPKIT_OTEL_PROPAGATE_HOSTS` | Optional telemetry collector and comma-separated header propagation allowlist. |
| `API_URL`, `EXTRA_CONNECT_ORIGINS`, `APPROVALS_URL` (web host) | Dashboard runtime settings. The dashboard host limits CSP to your API origins and serves browser-visible settings through `/config.js`. Default API origin is `http://localhost:3001`. |
| `DISCORD_APPROVALS_RECEIVER_URL`, `DISCORD_APPROVALS_SETUP_URL` (web host) | Optional HTTPS URLs for the Discord approver shortcut. Use the exact receiver URL and the operator setup page. These values are browser-visible: do not put credentials in either URL. |

## Build from source

Requires Bun 1.4.5. No package registry token is needed.

```sh
bun install --frozen-lockfile
bun run typecheck
bun run lint
bun run --cwd apps/api guard
bun run --cwd apps/web build
```

For an existing installation, back up PostgreSQL before migrating. Run `bun
run --cwd apps/api migrate` with the target database configured explicitly;
do not use the development Compose stack against production. The application
ships two images (`Dockerfile` and `Dockerfile.web`). For the standalone static
dashboard use `scripts/assemble-web-bundle.sh` with an existing web build.
The optional Vercel workflow deploys a generic prebuilt artifact on `main` if
`VERCEL_ORG_ID` and `VERCEL_PROJECT_ID` are configured and `VERCEL_TOKEN` is set.
Configure the dashboard runtime variables on the Vercel project or the standalone
web service, not in the GitHub Actions build. Both the API and web service can
build from `main` after CI; use `Dockerfile.web` for the latter.
