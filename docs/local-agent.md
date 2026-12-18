# Local agent: exposing local MCP servers through the gateway

Some MCP servers only exist on your machine — they're stdio programs, often tied to a desktop app. The canonical example is [1Password's MCP server](https://www.1password.dev/environments/mcp-server): it runs inside the 1Password desktop app, speaks stdio only, and authorizes through GUI prompts. No URL, no token, nothing a cloud gateway can dial.

The **local agent** (`apps/agent`) bridges that gap. It's a small daemon you run on the machine that has the servers: it spawns them as stdio children and opens a single *outbound* WebSocket to the gateway. The gateway registers each announced server as an upstream (`transport: "agent"`) and relays `search`/`execute` traffic down the socket. No inbound ports, no tunnels — if the laptop can reach the gateway, its servers are available to every MCP client connected through the gateway.

```
MCP client ──HTTP──▶ gateway /mcp ──▶ agent registry ──WS──▶ apps/agent ──stdio──▶ 1password-mcp
                                                        (outbound from your machine)
```

## Setup

1. **Create an agent token**: dashboard → Access tokens → check *Allow local agent connections*. The token needs the `agent` scope; execute-only tokens are refused at the WebSocket.

2. **Write a config** at `~/.mcp-gateway-agent.json` (starter: [apps/agent/config.example.json](../apps/agent/config.example.json)):

```json
{
  "gateway_url": "https://api.gateway.mcp.example.com",
  "token": "${MCP_GATEWAY_TOKEN}",
  "servers": {
    "1password": {
      "name": "1Password",
      "description": "Secrets, vault items, and environments from the local 1Password app",
      "command": "1password-mcp"
    }
  }
}
```

   - `token` may be inline or an `${ENV_VAR}` reference (any string value in the config can be).
   - Each key under `servers` becomes the upstream's slug — operations appear as `<slug>:<operation>`.
   - Servers take `command` plus optional `args`, `env`, `cwd`, `name`, `description`.
   - Optional `agent_name` labels this machine in gateway logs (defaults to the hostname).

3. **Run it**:

```bash
bun apps/agent/src/index.ts                 # uses ~/.mcp-gateway-agent.json
bun apps/agent/src/index.ts --config path   # or an explicit config
```

The agent spawns each server once at startup to surface config errors, then connects. `search` on the gateway now shows the server's operations; the dashboard shows it as **local · online**.

## Running persistently (launchd, macOS)

Running from a terminal dies with the terminal. For always-on use, install a LaunchAgent so it starts at login and relaunches on crash. Save as `~/Library/LaunchAgents/com.<you>.mcp-gateway-agent.plist`, adjusting the three absolute paths:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.you.mcp-gateway-agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/Users/you/.bun/bin/bun</string>
    <string>/Users/you/Code/mcp-gateway/apps/agent/src/index.ts</string>
  </array>
  <key>WorkingDirectory</key>
  <string>/Users/you/Code/mcp-gateway</string>
  <key>EnvironmentVariables</key>
  <dict>
    <!-- launchd's default PATH lacks /usr/local/bin, where 1password-mcp lives. -->
    <key>PATH</key>
    <string>/usr/local/bin:/opt/homebrew/bin:/Users/you/.bun/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>/Users/you/Library/Logs/mcp-gateway-agent.log</string>
  <key>StandardErrorPath</key>
  <string>/Users/you/Library/Logs/mcp-gateway-agent.log</string>
</dict>
</plist>
```

Manage it with:

```bash
launchctl bootstrap gui/$UID ~/Library/LaunchAgents/com.you.mcp-gateway-agent.plist   # install + start
launchctl kickstart -k gui/$UID/com.you.mcp-gateway-agent   # restart (after config or code changes)
launchctl print gui/$UID/com.you.mcp-gateway-agent          # status
launchctl bootout gui/$UID/com.you.mcp-gateway-agent        # uninstall
tail -f ~/Library/Logs/mcp-gateway-agent.log                # logs
```

Notes:

- The `PATH` override matters: launchd's default lacks `/usr/local/bin` (where `1password-mcp` lives) and your Bun/homebrew dirs, so server commands that work in your terminal can fail under launchd without it.
- On first install macOS shows an "App Background Activity" notification attributed to *Jarred Sumner* — that's Bun's code signature, expected. The item appears under System Settings → General → Login Items & Extensions.
- Updating the agent = `git pull` + `kickstart -k` (the plist runs the checkout directly; there's no build step).

## 1Password specifics

- In the 1Password app: Settings → Labs → enable *local MCP server*, and Settings → Developer → *Integrate with MCP clients*. The `1password-mcp` command lands in `/usr/local/bin`.
- **Scope: Environments only.** The Labs MCP server manages 1Password *Environments* (env-var bundles and mounted .env files) — it cannot read vault items or passwords. Asking an agent for login credentials through this upstream will fail; say so in the server's `description` so agents don't try (vault reads need the `op` CLI or a future server, see Future work).
- Start with `1password:authenticate` (returns your `account_id`), then e.g. `1password:list_environments` with that `accountId`.
- Access is gated by a **1Password authorization prompt on the agent's machine**, and it's broader than a per-call approval: 1Password asks for *full CLI access to the account*, and the grant **expires after 10 minutes of inactivity or when 1Password locks** (observed 2026-08; the "1Password Access Requested" dialog attributes the request to the terminal ancestry, e.g. iTerm2). So the prompt recurs whenever the integration is used after a quiet period — someone must be at the Mac to click Authorize. While a grant is live, every execute token on the account can read what that 1Password account can.
- The gateway waits up to 120s for a call (the agent gives the server 110s), which leaves time to click Authorize; if nobody is at the machine, the call fails with a message saying an approval may be pending.
- Don't try to keep the authorization alive with background pings — the recurring prompt *is* the security gate; defeating it turns a 10-minute exposure window into a permanent one.
- Installing the agent as a launchd LaunchAgent triggers a one-time macOS "App Background Activity" notification attributed to *Jarred Sumner* — that's Bun's code signature, expected.

## Behavior and semantics

- **Presence**: an agent upstream is online iff its agent's WebSocket is currently open. Offline upstreams stay listed (and their catalog stays cached for up to 5 minutes); `execute` fails fast with an "agent not connected" error.
- **Lifecycle**: rows are created/updated from the agent's `hello` announcement. Deleting one in the dashboard while the agent is connected brings it back on the agent's next reconnect — remove the server from the agent config instead.
- **Conflicts**: a slug already used by a remote (http) upstream is rejected; so is a slug already provided by another connected agent (first agent wins).
- **Crashes**: if a local server process dies, the agent respawns it on the next call. If the WebSocket drops, the agent reconnects with exponential backoff (1s → 30s) and pings every 30s to keep proxies from idling the connection.
- **Editing**: agent upstreams have no URL or credentials, and name/description/slug mirror the agent config — the dashboard only offers enable/disable, test, and remove.
- **Security**: the socket is outbound-only, requires TLS except on loopback, and is authenticated by an `agent`-scoped token. Limit execute tokens to the local server's slug and make them read-only where its catalog annotations permit. For 1Password, its own per-Environment approval prompts remain the final gate. Revoking the agent token kicks the agent on its next connection attempt.
- **Single instance**: presence lives in API-process memory; the deployment runs one API instance, which this relies on.

## Future work

Captured 2026-08-12 after the first production 1Password run; not yet scheduled.

- **Approval-pending UX.** A call blocked on a 1Password authorization prompt is indistinguishable from a slow call until the 110s/120s timeout fires. `1password-mcp` gives us no signal to do better; revisit if 1Password exposes authorization state (e.g. an error code or a status tool) — then the agent could return a distinct "waiting on human approval" error immediately.
- **Vault item access.** The first real request through this upstream ("get my imgflip credentials", 2026-08-12) wanted a vault item, which the Labs server can't serve — the session fell back to the local `op` CLI. A small read-only stdio MCP server wrapping `op item list/get` could run as a second agent server (slug `op`), making vault reads work through the gateway. Weigh carefully: it would expose password reads to every execute token during any active `op` authorization window — do this only after token→server scoping lands.
