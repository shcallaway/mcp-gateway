# mcp-gateway local agent

A small Bun daemon that provides **local stdio MCP servers** (e.g. 1Password's, which only exists inside its desktop app) to a remote mcp-gateway. It spawns the servers as child processes and opens one *outbound* WebSocket to the gateway's `/agent/ws`; announced servers become regular gateway upstreams whose `search`/`execute` traffic relays over the socket. No inbound ports, no tunnels.

Full docs — setup, config reference, launchd install, 1Password walkthrough, failure semantics: [docs/local-agent.md](../../docs/local-agent.md).

## Quick start

1. In the dashboard, create an access token with **Allow local agent connections** checked (`agent` scope).
2. Copy [`config.example.json`](config.example.json) to `~/.mcp-gateway-agent.json` and fill in your gateway URL, token, and servers. Any string value may reference an env var as `${VAR}`.
3. Run:

```bash
bun apps/agent/src/index.ts                    # uses ~/.mcp-gateway-agent.json
bun apps/agent/src/index.ts --config <path>    # or an explicit config
```

Startup logs show each server spawning and `gateway accepted [<slugs>]` once registered. For always-on use, install it as a launchd LaunchAgent — template and commands in [docs/local-agent.md](../../docs/local-agent.md#running-persistently-launchd-macos).

## Layout

- `src/index.ts` — CLI entry: WebSocket loop, reconnect/backoff, ping liveness, RPC dispatch
- `src/servers.ts` — stdio server pool: lazy spawn, cached MCP clients, respawn after crash
- `src/config.ts` — config schema, `${VAR}` expansion, gateway URL → wss URL
- Wire protocol shared with the gateway: `packages/shared/src/agent-protocol.ts`
