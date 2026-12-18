# Egress relay

Some vendor MCP servers answer 403 to datacenter
addresses, including the gateway's Railway egress, but work from a home
connection. This relay runs on a residential node on the personal tailnet and
fetches allowlisted hosts on the gateway's behalf. It is generic: any such
server is one more host in the allowlist plus one `network: personal` upstream,
not a new service.

```
gateway --(personal tailnet, WireGuard)--> node:443 /egress/<host>/<path>
        --> relay on 127.0.0.1:8789 --> https://<host>/<path>  (from the node's own IP)
```

- Only hosts in `EGRESS_ALLOWED_HOSTS` (exact names) are fetched; anything else is 403.
- Binds to loopback. Reachability is `tailscale serve` plus the tailnet policy
  (grant `tag:mcp` to the node on `tcp:443`; nothing new is opened).
- Streams request and response bodies, so Streamable HTTP and SSE both work.
- Never logs paths or bodies.

## Install (macOS, launchd)

1. Copy `relay.ts` to the node (e.g. `~/egress-relay/relay.ts`); needs Bun only, no dependencies.
2. LaunchAgent `~/Library/LaunchAgents/com.example.egress-relay.plist`: `ProgramArguments`
   `bun /path/to/egress-relay/relay.ts`, `EnvironmentVariables` `EGRESS_ALLOWED_HOSTS=mcp.vendor.example`
   (optional `PORT`, default 8789; `EGRESS_MOUNT`, default `/egress`), `RunAtLoad` and `KeepAlive` true,
   logs to `~/Library/Logs/egress-relay.log`.
3. Add the path next to the node's other `serve` handlers (keep existing ones):
   `tailscale serve --bg --set-path=/egress http://127.0.0.1:8789`
4. Register the upstream: `network: personal`,
   `url: https://<node>.<tailnet>.ts.net/egress/mcp.vendor.example`, same auth as the vendor server.

Check: `curl https://<node>.<tailnet>.ts.net/egress/health` from a tailnet device lists the hosts.
