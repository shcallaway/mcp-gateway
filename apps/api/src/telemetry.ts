/**
 * Gateway-specific metrics, on top of the generic request/tool/vendor
 * telemetry the preload (vendor/mcp-kit-telemetry.mjs) provides. Every
 * instrument is a no-op until the preload registers a meter provider, which
 * only happens when OTEL_EXPORTER_OTLP_ENDPOINT is set.
 *
 *  - gateway.calls / gateway.call.duration {server, operation, outcome}:
 *    every upstream tool call, success or not. Only gateway.calls adds caller.
 *  - gateway.upstream.up {server}: 1 when the stored health is ok.
 *  - gateway.upstream.state {server, state}: the stored health state (ok,
 *    needs_auth, degraded, offline, ...), always 1 for the current state.
 *  - gateway.approvals {outcome}: approval requests, decisions and expiries.
 *
 * Arguments, results and recipients are never recorded: operation names only.
 */

import { AsyncLocalStorage } from "node:async_hooks";

import { context, metrics, SpanStatusCode, trace } from "@opentelemetry/api";
import { eq } from "drizzle-orm";

import { db } from "./db/client.js";
import { upstreams } from "./db/schema.js";
import { describeError } from "./log.js";
import { UpstreamAuthError, UpstreamTimeoutError } from "./mcp/errors.js";
import { isCallRejection } from "./mcp/health-core.js";

export type CallOutcome =
  | "ok"
  | "error"
  | "timeout"
  | "approval_pending"
  | "needs_auth"
  | "rejected";

type Caller = "hermes" | "claude" | "codex" | "other";
const callerScope = new AsyncLocalStorage<Caller>();

function callerOf(name: string | undefined): Caller {
  if (name === "hermes" || name === "hermes agent") return "hermes";
  if (name === "claude" || name === "claude desktop") return "claude";
  return name === "codex" ? "codex" : "other";
}

/** Attribution only, never authorization. No arbitrary names enter the label. */
export function withCaller<T>(client: string | null, call: () => T): T {
  const name = client?.trim().toLowerCase();
  const caller = callerOf(name);
  return callerScope.run(caller, call);
}

const SECONDS = [0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120];
const meter = metrics.getMeter("mcp-gateway");
const calls = meter.createCounter("gateway.calls", {
  description: "Upstream tool calls by server, operation and outcome",
});
const duration = meter.createHistogram("gateway.call.duration", {
  unit: "s",
  description: "Upstream tool call duration",
  advice: { explicitBucketBoundaries: SECONDS },
});
const approvals = meter.createCounter("gateway.approvals", {
  description: "Approval requests, decisions and expiries",
});

/** How a thrown upstream error reads as a call outcome (not as connection health). */
export function failureOutcome(err: unknown): CallOutcome {
  if (err instanceof UpstreamTimeoutError)
    return err.mayAwaitApproval ? "approval_pending" : "timeout";
  if (err instanceof UpstreamAuthError)
    return err.kind === "reauthorize" ? "needs_auth" : "rejected";
  return isCallRejection(err) ? "rejected" : "error";
}

/**
 * Run one upstream tool call inside a span and count it. `isFailure` says
 * whether a returned result is a tool-level error.
 */
export async function observeCall<T>(
  server: string,
  operation: string,
  call: () => Promise<T>,
  isFailure: (result: T) => boolean,
): Promise<T> {
  const started = performance.now();
  const span = trace
    .getTracer("mcp-gateway")
    .startSpan(`gateway.call ${server}`, {
      attributes: { "gateway.server": server, "gateway.operation": operation },
    });
  let outcome: CallOutcome = "ok";
  try {
    const result = await context.with(
      trace.setSpan(context.active(), span),
      call,
    );
    if (isFailure(result)) outcome = "error";
    return result;
  } catch (err) {
    outcome = failureOutcome(err);
    span.recordException(err instanceof Error ? err : String(err));
    throw err;
  } finally {
    span.setAttribute("gateway.outcome", outcome);
    if (outcome !== "ok") span.setStatus({ code: SpanStatusCode.ERROR });
    span.end();
    const attrs = { server, operation, outcome };
    calls.add(1, { ...attrs, caller: callerScope.getStore() ?? "other" });
    duration.record((performance.now() - started) / 1000, attrs);
  }
}

export function recordApproval(
  outcome: "requested" | "shadow" | "approved" | "denied" | "expired",
  count = 1,
): void {
  approvals.add(count, { outcome });
}

/**
 * Per-upstream health gauges, read from the stored health once per metric
 * export (the monitor sweep, every call and every probe already keep it
 * current), so they cost one small query a minute and survive restarts.
 */
export function startUpstreamGauges(): void {
  const up = meter.createObservableGauge("gateway.upstream.up", {
    description: "1 when the upstream's stored health is ok",
  });
  const state = meter.createObservableGauge("gateway.upstream.state", {
    description: "Stored health state of each enabled upstream (value 1)",
  });
  const failures = meter.createObservableGauge("gateway.upstream.failures", {
    description: "Consecutive failed health checks",
  });
  meter.addBatchObservableCallback(
    async (result) => {
      try {
        const rows = await db
          .select({
            slug: upstreams.slug,
            status: upstreams.healthStatus,
            failures: upstreams.healthFailures,
          })
          .from(upstreams)
          .where(eq(upstreams.enabled, true));
        for (const row of rows) {
          result.observe(up, row.status === "ok" ? 1 : 0, { server: row.slug });
          result.observe(state, 1, { server: row.slug, state: row.status });
          result.observe(failures, row.failures, { server: row.slug });
        }
      } catch (err) {
        console.error(
          "[telemetry] upstream gauges failed:",
          describeError(err),
        );
      }
    },
    [up, state, failures],
  );
}
