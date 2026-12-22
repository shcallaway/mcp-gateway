import { app } from "./app.js";
import { startAutoApproveSweeper } from "./approvals/auto-approve.js";
import { resumeBatches } from "./approvals/batch-run.js";
import { startModeSweeper } from "./approvals/modes.js";
import { startApprovalNotify } from "./approvals/notify-v02.js";
import { startKnownRecipientSeed } from "./approvals/recipients-seed.js";
import { setClientIp } from "./client-ip.js";
import { config } from "./config.js";
import { describeError } from "./log.js";
import { startHealthMonitor } from "./mcp/health-monitor.js";
import { websocket } from "./routes/agent-ws.js";
import { startAuditPruner } from "./security.js";
import { initTailnetServe } from "./tailnet-serve.js";
import { initTailnet } from "./tailnet.js";
import { startUpstreamGauges } from "./telemetry.js";

// Rejoin the tailnet when stored settings say so; never blocks serving.
initTailnet();
// Per-upstream health gauges (no-op unless OTLP export is configured).
startUpstreamGauges();
// Periodically re-check every connection and email owners about breakage.
startHealthMonitor();
// Drop audit rows past retention.
startAuditPruner();
// Finish approved batches a previous process was running (per-item claims
// keep anything from running twice).
setTimeout(() => {
  resumeBatches().catch((err: unknown) => {
    console.error("[approvals] batch resume failed", describeError(err));
  });
}, 5_000);

// End expired approval modes and post what each waved through.
startModeSweeper();
// End expired auto-approve windows and send the one "ended" push for each.
startAutoApproveSweeper();
startApprovalNotify();

// Backfill known recipients (new_recipient rules) from approved sends.
startKnownRecipientSeed();

Bun.serve({
  port: config.PORT,
  ...(config.LISTEN_HOST === undefined ? {} : { hostname: config.LISTEN_HOST }),
  idleTimeout: 120,
  maxRequestBodySize: 1024 * 1024,
  fetch(req, server) {
    const peer = server.requestIP(req)?.address;
    const tailnetProxy =
      Boolean(process.env.TS_SERVE_AUTHKEY?.trim()) &&
      (peer === "127.0.0.1" || peer === "::1" || peer === "::ffff:127.0.0.1");
    setClientIp(req, peer, config.trustForwardedFor || tailnetProxy);
    return app.fetch(req, server);
  },
  // Local agent connections (/agent/ws) are upgraded by hono's Bun adapter.
  websocket,
});

// Inbound-only tailnet (TS_SERVE_AUTHKEY): publishes this port via
// `tailscale serve`. Separate from the outbound tailnet above; no-op if unset.
initTailnetServe(config.PORT);

console.log(
  `[mcp-gateway api] listening on :${config.PORT} (${config.API_URL})`,
);
