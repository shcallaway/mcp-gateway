# MCP Gateway

MCP Gateway is a self-hosted dashboard and single MCP endpoint for people who use multiple MCP servers.

[![CI](https://github.com/shcallaway/mcp-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/shcallaway/mcp-gateway/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

![The gateway dashboard showing a connected DeepWiki server and its operation count](docs/dashboard.png)

[Run it locally with Docker Compose](docs/deployment.md#quick-start).

## Quick start

Configure a confidential OpenID Connect client and fill in the [local environment](docs/deployment.md#quick-start). No GitHub Packages token is needed to build from a checkout.

```sh
docker compose up --build --wait
```

Open <http://localhost:5173> and sign in. `GET http://localhost:3001/health` checks that the API is up.

## Usage

1. In **Upstreams**, add a [public MCP server](docs/upstreams.md).
2. In **Tokens**, create a token scoped to that server, then connect a client to `http://localhost:3001/mcp`. Call `search` to find an operation and `execute` with its ID and input. [Public upstream walkthrough](docs/upstreams.md#try-deepwiki).
3. If a client should manage connections, use [approval-gated management](docs/gateway-operations.md) rather than giving it full management access.

## How it works

The gateway discovers tools from upstream servers and exposes them as searchable operations. PostgreSQL stores connections, encrypted upstream credentials, and any configured approval policies. HTTP upstreams can run on the public internet or a configured tailnet. A separate [agent](docs/local-agent.md) connects local stdio servers over WebSocket.

## Limitations

- Dashboard sign-in needs an OIDC provider; there are no built-in accounts or public demo.
- Approvals default to shadow mode. Configure and enforce policies before counting on them to stop writes. Upstream read-only hints are not a substitute for upstream permissions.
- The Compose quick start is for loopback development, not internet-facing deployment.

## Configuration

See [deployment and environment variables](docs/deployment.md) and the [security policy](SECURITY.md).

## Development

```sh
bun install --frozen-lockfile
bun run typecheck && bun run lint && bun run --cwd apps/web build
```

PRs welcome; open an issue first for large changes.

## Status

Actively maintained.

---

Built by [Sherwood Callaway](https://sherwoodcallaway.com). [MIT licensed](LICENSE).
