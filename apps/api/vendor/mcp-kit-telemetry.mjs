// GENERATED from @shcallaway/mcp-kit v0.9.0 (src/telemetry). Vendored; loads only public dependencies.
// Requires: @opentelemetry/api@^1.9.1 @opentelemetry/api-logs@^0.223.2 @opentelemetry/context-async-hooks@^2.12.1 @opentelemetry/core@^2.12.1 @opentelemetry/exporter-logs-otlp-proto@^0.223.2 @opentelemetry/exporter-metrics-otlp-proto@^0.223.2 @opentelemetry/exporter-trace-otlp-proto@^0.223.2 @opentelemetry/resources@^2.12.1 @opentelemetry/sdk-logs@^0.223.2 @opentelemetry/sdk-metrics@^2.12.1 @opentelemetry/sdk-trace-base@^2.12.1
// Use: bun --preload ./mcp-kit-telemetry.mjs ...  |  node --import ./mcp-kit-telemetry.mjs ...

// src/telemetry/index.ts
import {
  context as context2,
  DiagConsoleLogger,
  DiagLogLevel,
  diag,
  metrics as metrics2,
  propagation as propagation2,
  trace as trace2
} from "@opentelemetry/api";

// src/telemetry/instrument.ts
import http from "node:http";
import https from "node:https";
import { syncBuiltinESMExports } from "node:module";
import { inspect } from "node:util";
import {
  context,
  propagation,
  ROOT_CONTEXT,
  SpanKind,
  SpanStatusCode,
  trace
} from "@opentelemetry/api";
import {
  logs,
  SeverityNumber
} from "@opentelemetry/api-logs";

// src/telemetry/metrics.ts
import {
  metrics
} from "@opentelemetry/api";
var METER = "@shcallaway/mcp-kit";
var SECONDS = [
  5e-3,
  0.01,
  0.025,
  0.05,
  0.1,
  0.25,
  0.5,
  1,
  2.5,
  5,
  10,
  30,
  60
];
var lastSuccess = /* @__PURE__ */ new Map();
var cached;
var cachedProvider;
function instruments() {
  const provider = metrics.getMeterProvider();
  if (cached && cachedProvider === provider) return cached;
  const meter = metrics.getMeter(METER);
  const jobLastSuccess = meter.createObservableGauge(
    "job.last_success_timestamp",
    {
      unit: "s",
      description: "Unix time of the last successful run of a background job (sync worker, cron)"
    }
  );
  jobLastSuccess.addCallback((result) => {
    for (const [job, at] of lastSuccess) result.observe(at, { job });
  });
  cached = {
    toolCalls: meter.createCounter("mcp.tool.calls", {
      description: "MCP tool calls by tool and outcome"
    }),
    toolDuration: meter.createHistogram("mcp.tool.duration", {
      unit: "s",
      description: "MCP tool call duration",
      advice: { explicitBucketBoundaries: SECONDS }
    }),
    httpServerDuration: meter.createHistogram("http.server.request.duration", {
      unit: "s",
      description: "Inbound HTTP request duration",
      advice: { explicitBucketBoundaries: SECONDS }
    }),
    vendorDuration: meter.createHistogram("vendor.http.duration", {
      unit: "s",
      description: "Outbound call to an upstream vendor: time to response headers",
      advice: { explicitBucketBoundaries: SECONDS }
    }),
    vendorErrors: meter.createCounter("vendor.http.errors", {
      description: "Outbound calls that failed or returned 4xx/5xx (a 401 streak means an expired credential)"
    }),
    authRejections: meter.createCounter("auth.rejections", {
      description: "Rejected authentication attempts by reason"
    }),
    jobRuns: meter.createCounter("job.runs", {
      description: "Background job runs by outcome"
    }),
    jobLastSuccess
  };
  cachedProvider = provider;
  return cached;
}
function recordToolCall(tool, outcome, seconds2) {
  const attrs = { "mcp.tool.name": tool, outcome };
  const i = instruments();
  i.toolCalls.add(1, attrs);
  i.toolDuration.record(seconds2, attrs);
}
function recordHttpServer(method, route, status, seconds2) {
  instruments().httpServerDuration.record(seconds2, {
    "http.request.method": method,
    "http.route": route,
    "http.response.status_code": status
  });
}
function recordVendorCall(host, method, status, seconds2) {
  const i = instruments();
  const attrs = {
    "server.address": host,
    "http.request.method": method,
    ...status === void 0 ? { "error.type": "network" } : { "http.response.status_code": status }
  };
  i.vendorDuration.record(seconds2, attrs);
  if (status === void 0 || status >= 400) i.vendorErrors.add(1, attrs);
}
function ensureInstruments() {
  instruments();
}

// src/telemetry/redact.ts
var MAX_BODY = 8192;
var SECRET_PATTERNS = [
  /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  /\bBasic\s+[A-Za-z0-9+/=]{8,}/gi,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g,
  /\bsk-[A-Za-z0-9_-]{16,}/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}/g,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\btskey-[A-Za-z0-9-]{8,}/g,
  /\bglpat-[A-Za-z0-9_-]{16,}/g,
  /\b(?:rk|pk|sk)_(?:live|test)_[A-Za-z0-9]{16,}/g,
  /\b[a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:[^\s/@]+@/gi
];
var KEYED_SECRET = /(["']?(?:[\w.-]*(?:token|secret|password|passwd|authorization|cookie|api[_-]?key|apikey|private[_-]?key|credential)[\w.-]*)["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&}\]]+)/gi;
var SECRET_KEY = /token|secret|password|passwd|authorization|cookie|api[_-]?key|apikey|private[_-]?key|credential|bearer|session/i;
function redactString(input) {
  let out = input.length > MAX_BODY ? `${input.slice(0, MAX_BODY)}\u2026` : input;
  for (const pattern of SECRET_PATTERNS)
    out = out.replace(pattern, "[redacted]");
  return out.replace(KEYED_SECRET, "$1[redacted]");
}
function isSecretKey(key) {
  return SECRET_KEY.test(key);
}
function redactAttribute(key, value) {
  if (value === void 0 || value === null) return void 0;
  if (isSecretKey(key)) return "[redacted]";
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (typeof value === "string") return redactString(value);
  try {
    return redactString(JSON.stringify(value));
  } catch {
    return void 0;
  }
}
var METADATA_KEYS = /* @__PURE__ */ new Set([
  "level",
  "event",
  "status",
  "code",
  "duration_ms",
  "durationMs",
  "count",
  "tool",
  "job",
  "host",
  "method",
  "outcome",
  "attempt",
  "retries",
  "service",
  "component"
]);
function metadataOnly(key, value) {
  if (!METADATA_KEYS.has(key))
    return typeof value === "number" || typeof value === "boolean" ? value : void 0;
  if (typeof value === "string")
    return value.length > 80 ? void 0 : redactString(value);
  return typeof value === "number" || typeof value === "boolean" ? value : void 0;
}
var ID_SEGMENT = /^(?:\d{3,}|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{16,}|[A-Za-z0-9_-]{24,})$/i;
function routeOf(rawUrl) {
  const path = rawUrl.split("?")[0]?.split("#")[0] ?? "/";
  const base = path.startsWith("http") ? new URL(path).pathname : path;
  const segments = base.split("/").filter(Boolean).slice(0, 4);
  return `/${segments.map((s) => ID_SEGMENT.test(s) ? ":id" : s.length > 40 ? ":id" : s).join("/")}`;
}

// src/telemetry/instrument.ts
var TRACER = "@shcallaway/mcp-kit";
var SKIP_PATHS = /* @__PURE__ */ new Set([
  "/health",
  "/healthz",
  "/ready",
  "/readyz",
  "/livez",
  "/favicon.ico"
]);
var PATCHED = /* @__PURE__ */ Symbol.for("shcallaway.mcp-kit.telemetry.patched");
function tracer() {
  return trace.getTracer(TRACER);
}
function seconds(start2) {
  return (performance.now() - start2) / 1e3;
}
function once(target, key) {
  const holder = target;
  const marks = holder[PATCHED] ?? /* @__PURE__ */ new Set();
  holder[PATCHED] = marks;
  if (marks.has(key)) return false;
  marks.add(key);
  return true;
}
var SEVERITY = {
  debug: SeverityNumber.DEBUG,
  info: SeverityNumber.INFO,
  warn: SeverityNumber.WARN,
  error: SeverityNumber.ERROR
};
function parseLine(args) {
  const body = args.map((arg) => typeof arg === "string" ? arg : inspect(arg, { depth: 3 })).join(" ");
  const first = args[0];
  if (args.length !== 1 || typeof first !== "string" || !first.startsWith("{"))
    return { body, attributes: {} };
  try {
    const { level, message, event, msg, ...rest } = JSON.parse(first);
    return {
      body: String(message ?? msg ?? event ?? body),
      level: typeof level === "string" ? level : void 0,
      event: event === void 0 ? void 0 : String(event),
      attributes: rest
    };
  } catch {
    return { body, attributes: {} };
  }
}
function mirrorConsole(logger, mode) {
  if (mode === "off" || !once(console, "console")) return;
  const otelLogger = logs.getLogger(logger);
  const methods = {
    log: "info",
    debug: "debug",
    info: "info",
    warn: "warn",
    error: "error"
  };
  for (const [method, fallback] of Object.entries(methods)) {
    const original = console[method].bind(console);
    console[method] = (...args) => {
      original(...args);
      try {
        const parsed = parseLine(args);
        const severity = parsed.level && parsed.level in SEVERITY ? parsed.level : fallback;
        const attributes = {};
        for (const [key, value] of Object.entries(parsed.attributes)) {
          const safe = mode === "metadata" ? metadataOnly(key, value) : redactAttribute(key, value);
          if (safe !== void 0) attributes[key] = safe;
        }
        if (parsed.event) attributes.event = parsed.event;
        const body = mode === "metadata" ? parsed.event ?? "log" : redactString(parsed.body);
        otelLogger.emit({
          body,
          attributes,
          severityNumber: SEVERITY[severity],
          severityText: severity.toUpperCase()
        });
      } catch {
      }
    };
  }
}
var headerGetter = {
  get: (carrier, key) => carrier.get(key) ?? void 0,
  keys: (carrier) => [...carrier.keys()]
};
function pathOf(url) {
  try {
    return url.startsWith("/") ? url.split("?")[0] ?? "/" : new URL(url).pathname;
  } catch {
    return "/";
  }
}
function beginServerCall(method, rawUrl, headers) {
  const path = pathOf(rawUrl);
  if (SKIP_PATHS.has(path)) return void 0;
  const route = routeOf(path);
  const start2 = performance.now();
  const parent = propagation.extract(context.active(), headers, headerGetter);
  const span = tracer().startSpan(
    `${method} ${route}`,
    {
      kind: SpanKind.SERVER,
      attributes: {
        "http.request.method": method,
        "http.route": route,
        "url.path": route
      }
    },
    parent
  );
  return {
    ctx: trace.setSpan(parent, span),
    end(status, error) {
      span.setAttribute("http.response.status_code", status);
      if (error) {
        span.recordException(error instanceof Error ? error : String(error));
        span.setStatus({ code: SpanStatusCode.ERROR });
      } else if (status >= 500) span.setStatus({ code: SpanStatusCode.ERROR });
      span.end();
      recordHttpServer(method, route, status, seconds(start2));
    }
  };
}
function wrapFetchHandler(handler) {
  const wrapped = function(req, ...rest) {
    let call;
    try {
      call = beginServerCall(req.method, req.url, req.headers);
    } catch {
    }
    if (!call) return handler.call(this, req, ...rest);
    const active = call;
    try {
      const out = context.with(
        active.ctx,
        () => handler.call(this, req, ...rest)
      );
      if (out && typeof out.then === "function") {
        return out.then(
          (res) => {
            active.end(res?.status ?? 101);
            return res;
          },
          (error) => {
            active.end(500, error);
            throw error;
          }
        );
      }
      active.end(out?.status ?? 101);
      return out;
    } catch (error) {
      active.end(500, error);
      throw error;
    }
  };
  return wrapped;
}
function patchBunServe() {
  const bun = globalThis.Bun;
  if (!bun?.serve || !once(bun, "serve")) return;
  const original = bun.serve.bind(bun);
  bun.serve = (options) => {
    if (options && typeof options === "object") {
      const next = { ...options };
      if (typeof options.fetch === "function")
        next.fetch = wrapFetchHandler(options.fetch);
      return original(next);
    }
    return original(options);
  };
}
function patchNodeHttpServer() {
  const proto = http.Server.prototype;
  if (!once(proto, "emit")) return;
  const original = proto.emit;
  proto.emit = function(event, ...args) {
    if (event !== "request") return original.call(this, event, ...args);
    const [req, res] = args;
    let call;
    try {
      const headers = new Headers();
      for (const [key, value] of Object.entries(req.headers)) {
        if (typeof value === "string") headers.set(key, value);
      }
      call = beginServerCall(req.method ?? "GET", req.url ?? "/", headers);
    } catch {
    }
    if (!call) return original.call(this, event, ...args);
    const active = call;
    let ended = false;
    const finish = (aborted) => {
      if (ended) return;
      ended = true;
      active.end(aborted && !res.writableFinished ? 499 : res.statusCode);
    };
    res.once("finish", () => finish(false));
    res.once("close", () => finish(true));
    return context.with(active.ctx, () => original.call(this, event, ...args));
  };
}
var PROPAGATE_SUFFIXES = (process.env.MCPKIT_OTEL_PROPAGATE_HOSTS ?? ".railway.internal,.ts.net").split(",").map((s) => s.trim()).filter(Boolean);
function propagates(host) {
  return PROPAGATE_SUFFIXES.some(
    (suffix) => host === suffix.replace(/^\./, "") || host.endsWith(suffix)
  );
}
function patchFetch(ignoredHosts) {
  const original = globalThis.fetch;
  if (typeof original !== "function" || !once(globalThis, "fetch")) return;
  const wrapped = async function(input, init) {
    let host;
    let method;
    try {
      const url = new URL(input instanceof Request ? input.url : String(input));
      host = url.hostname;
      method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
    } catch {
      return original.call(this, input, init);
    }
    if (ignoredHosts.includes(host)) return original.call(this, input, init);
    const start2 = performance.now();
    const span = tracer().startSpan(`${method} ${host}`, {
      kind: SpanKind.CLIENT,
      attributes: { "http.request.method": method, "server.address": host }
    });
    const ctx = trace.setSpan(context.active(), span);
    let nextInput = input;
    let nextInit = init;
    if (propagates(host)) {
      const headers = new Headers(
        init?.headers ?? (input instanceof Request ? input.headers : void 0)
      );
      propagation.inject(ctx, headers, {
        set: (carrier, key, value) => carrier.set(key, value)
      });
      if (init || !(input instanceof Request)) nextInit = { ...init, headers };
      else nextInput = new Request(input, { headers });
    }
    try {
      const res = await context.with(
        ctx,
        () => original.call(this, nextInput, nextInit)
      );
      span.setAttribute("http.response.status_code", res.status);
      if (res.status >= 500) span.setStatus({ code: SpanStatusCode.ERROR });
      recordVendorCall(host, method, res.status, seconds(start2));
      return res;
    } catch (error) {
      span.recordException(error instanceof Error ? error : String(error));
      span.setStatus({ code: SpanStatusCode.ERROR });
      recordVendorCall(host, method, void 0, seconds(start2));
      throw error;
    } finally {
      span.end();
    }
  };
  globalThis.fetch = Object.assign(wrapped, original);
}
function hostFromArgs(args) {
  const [first, second] = args;
  try {
    if (typeof first === "string") return new URL(first).hostname;
    if (first instanceof URL) return first.hostname;
    const opts = first ?? second;
    return (opts?.hostname ?? opts?.host)?.replace(/:\d+$/, "");
  } catch {
    return void 0;
  }
}
function patchNodeHttpClient(ignoredHosts) {
  for (const mod of [http, https]) {
    for (const name of ["request", "get"]) {
      const original = mod[name];
      if (!once(mod, name)) continue;
      mod[name] = function(...args) {
        const req = original.apply(this, args);
        const host = hostFromArgs(args);
        if (!host || ignoredHosts.includes(host)) return req;
        const start2 = performance.now();
        let done = false;
        req.once("response", (res) => {
          if (done) return;
          done = true;
          recordVendorCall(
            host,
            req.method ?? "GET",
            res.statusCode ?? 0,
            seconds(start2)
          );
        });
        req.once("error", () => {
          if (done) return;
          done = true;
          recordVendorCall(
            host,
            req.method ?? "GET",
            void 0,
            seconds(start2)
          );
        });
        return req;
      };
    }
  }
  syncBuiltinESMExports();
}
var TOOLS_CALL_PROBE = { method: "tools/call", params: { name: "probe" } };
function isToolsCall(schemaOrMethod) {
  if (schemaOrMethod === "tools/call") return true;
  const schema = schemaOrMethod;
  if (typeof schema?.safeParse !== "function") return false;
  try {
    return schema.safeParse(TOOLS_CALL_PROBE).success === true;
  } catch {
    return false;
  }
}
function toolLabel(request) {
  const r = request;
  const raw = r?.params?.name ?? r?.name;
  return typeof raw === "string" && raw ? raw.replace(/[^\w.-]/g, "_").slice(0, 64) : "unknown";
}
function wrapToolHandler(handler) {
  return async function(...args) {
    const name = toolLabel(args[0]);
    const start2 = performance.now();
    const span = tracer().startSpan(`tools/call ${name}`, {
      kind: SpanKind.INTERNAL,
      attributes: { "mcp.method.name": "tools/call", "gen_ai.tool.name": name }
    });
    let outcome = "ok";
    try {
      const result = await context.with(
        trace.setSpan(context.active(), span),
        () => handler.apply(this, args)
      );
      if (result?.isError) {
        outcome = "error";
        span.setStatus({ code: SpanStatusCode.ERROR });
      }
      return result;
    } catch (error) {
      outcome = "exception";
      span.recordException(error instanceof Error ? error : String(error));
      span.setStatus({ code: SpanStatusCode.ERROR });
      throw error;
    } finally {
      span.setAttribute("mcp.tool.outcome", outcome);
      span.end();
      recordToolCall(name, outcome, seconds(start2));
    }
  };
}
async function patchMcpSdk() {
  const patched = [];
  for (const spec of [
    "@modelcontextprotocol/sdk/server/index.js",
    "@modelcontextprotocol/server"
  ]) {
    try {
      const mod = await import(spec);
      const proto = mod.Server?.prototype;
      if (!proto?.setRequestHandler || !once(proto, "setRequestHandler"))
        continue;
      const original = proto.setRequestHandler;
      proto.setRequestHandler = function(...args) {
        const last = args.length - 1;
        if (typeof args[last] === "function" && isToolsCall(args[0]))
          args[last] = wrapToolHandler(args[last]);
        return original.apply(this, args);
      };
      patched.push(spec);
    } catch {
    }
  }
  return patched;
}
function registerRuntimeMetrics(meter) {
  let lagMax = 0;
  let expected = performance.now() + 250;
  const timer = setInterval(() => {
    const now = performance.now();
    lagMax = Math.max(lagMax, now - expected);
    expected = now + 250;
  }, 250);
  timer.unref?.();
  meter.createObservableGauge("process.memory.usage", {
    unit: "By",
    description: "Resident set size"
  }).addCallback((r) => r.observe(process.memoryUsage().rss));
  meter.createObservableGauge("process.runtime.heap.used", {
    unit: "By",
    description: "JS heap in use"
  }).addCallback((r) => r.observe(process.memoryUsage().heapUsed));
  meter.createObservableGauge("process.uptime", {
    unit: "s",
    description: "Process uptime"
  }).addCallback((r) => r.observe(process.uptime()));
  meter.createObservableCounter("process.cpu.time", {
    unit: "s",
    description: "CPU time by mode"
  }).addCallback((r) => {
    const usage = process.cpuUsage();
    r.observe(usage.user / 1e6, { "cpu.mode": "user" });
    r.observe(usage.system / 1e6, { "cpu.mode": "system" });
  });
  meter.createObservableGauge("process.event_loop.lag", {
    unit: "s",
    description: "Worst event-loop delay since the last export"
  }).addCallback((r) => {
    r.observe(lagMax / 1e3);
    lagMax = 0;
  });
  return () => clearInterval(timer);
}

// src/telemetry/resource.ts
import { basename } from "node:path";
function isTelemetryEnabled(env = process.env) {
  if (env.OTEL_SDK_DISABLED === "true") return false;
  return Boolean(
    env.OTEL_EXPORTER_OTLP_ENDPOINT || env.OTEL_EXPORTER_OTLP_LOGS_ENDPOINT || env.OTEL_EXPORTER_OTLP_METRICS_ENDPOINT || env.OTEL_EXPORTER_OTLP_TRACES_ENDPOINT
  );
}
function signalEnabled(signal, env = process.env) {
  if (!isTelemetryEnabled(env)) return false;
  if (env[`OTEL_${signal.toUpperCase()}_EXPORTER`] === "none") return false;
  return Boolean(
    env.OTEL_EXPORTER_OTLP_ENDPOINT || env[`OTEL_EXPORTER_OTLP_${signal.toUpperCase()}_ENDPOINT`]
  );
}
function exporterHosts(env = process.env) {
  const urls = [
    env.OTEL_EXPORTER_OTLP_ENDPOINT,
    env.OTEL_EXPORTER_OTLP_LOGS_ENDPOINT,
    env.OTEL_EXPORTER_OTLP_METRICS_ENDPOINT,
    env.OTEL_EXPORTER_OTLP_TRACES_ENDPOINT
  ];
  const hosts = [];
  for (const url of urls) {
    if (!url) continue;
    try {
      hosts.push(new URL(url).hostname);
    } catch {
    }
  }
  return hosts;
}
function runtimeName() {
  return globalThis.Bun ? "bun" : "nodejs";
}
function resourceAttributes(env = process.env, fallbackName) {
  const project = env.RAILWAY_PROJECT_NAME;
  const service = env.RAILWAY_SERVICE_NAME;
  const main = !service || service === "api" || service === project;
  const name = project ? main ? project : `${project}-${service}` : fallbackName ?? basename(process.cwd()) ?? "unknown_service";
  const environment = env.RAILWAY_ENVIRONMENT_NAME ?? env.NODE_ENV ?? "development";
  const attrs = {
    "service.name": name,
    "service.namespace": env.MCPKIT_OTEL_NAMESPACE ?? "personal",
    "deployment.environment": environment,
    "deployment.environment.name": environment,
    "process.runtime.name": runtimeName(),
    "process.runtime.version": globalThis.Bun?.version ?? process.versions.node
  };
  const sha = env.RAILWAY_GIT_COMMIT_SHA ?? env.GIT_SHA ?? env.SOURCE_COMMIT;
  if (sha) attrs["service.version"] = sha;
  const instance = env.RAILWAY_REPLICA_ID ?? env.RAILWAY_DEPLOYMENT_ID;
  if (instance) attrs["service.instance.id"] = instance;
  if (env.RAILWAY_DEPLOYMENT_ID)
    attrs["railway.deployment.id"] = env.RAILWAY_DEPLOYMENT_ID;
  if (env.RAILWAY_PROJECT_ID)
    attrs["railway.project.id"] = env.RAILWAY_PROJECT_ID;
  if (env.RAILWAY_SERVICE_ID)
    attrs["railway.service.id"] = env.RAILWAY_SERVICE_ID;
  if (service) attrs["railway.service.name"] = service;
  return attrs;
}

// src/telemetry/index.ts
var started;
var shutdown;
function logModeFromEnv() {
  const raw = process.env.MCPKIT_OTEL_LOG_MODE;
  return raw === "metadata" || raw === "off" || raw === "full" ? raw : "full";
}
async function shutdownTelemetry() {
  await shutdown?.();
}
function initTelemetry(options = {}) {
  started ??= start(options);
  return started.then((s) => s !== void 0);
}
async function start(options) {
  if (!isTelemetryEnabled()) return void 0;
  if (process.env.OTEL_LOG_LEVEL === "debug")
    diag.setLogger(new DiagConsoleLogger(), DiagLogLevel.DEBUG);
  const [
    { resourceFromAttributes, detectResources, envDetector },
    core,
    ctxHooks
  ] = await Promise.all([
    import("@opentelemetry/resources"),
    import("@opentelemetry/core"),
    import("@opentelemetry/context-async-hooks")
  ]);
  const resource = resourceFromAttributes(
    resourceAttributes(process.env, options.serviceName)
  ).merge(detectResources({ detectors: [envDetector] }));
  const closers = [];
  context2.setGlobalContextManager(
    new ctxHooks.AsyncLocalStorageContextManager().enable()
  );
  propagation2.setGlobalPropagator(new core.W3CTraceContextPropagator());
  if (signalEnabled("traces")) {
    const [{ BasicTracerProvider, BatchSpanProcessor }, { OTLPTraceExporter }] = await Promise.all([
      import("@opentelemetry/sdk-trace-base"),
      import("@opentelemetry/exporter-trace-otlp-proto")
    ]);
    const provider = new BasicTracerProvider({
      resource,
      spanProcessors: [new BatchSpanProcessor(new OTLPTraceExporter())]
    });
    trace2.setGlobalTracerProvider(provider);
    closers.push(() => provider.shutdown());
  }
  let stopRuntime;
  if (signalEnabled("metrics")) {
    const [
      { MeterProvider, PeriodicExportingMetricReader },
      { OTLPMetricExporter }
    ] = await Promise.all([
      import("@opentelemetry/sdk-metrics"),
      import("@opentelemetry/exporter-metrics-otlp-proto")
    ]);
    const interval = options.metricIntervalMs ?? (Number(process.env.OTEL_METRIC_EXPORT_INTERVAL) || 6e4);
    const provider = new MeterProvider({
      resource,
      readers: [
        new PeriodicExportingMetricReader({
          exporter: new OTLPMetricExporter(),
          exportIntervalMillis: interval
        })
      ]
    });
    metrics2.setGlobalMeterProvider(provider);
    stopRuntime = registerRuntimeMetrics(
      provider.getMeter("@shcallaway/mcp-kit")
    );
    ensureInstruments();
    closers.push(() => provider.shutdown());
  }
  const logMode = options.logMode ?? logModeFromEnv();
  if (signalEnabled("logs") && logMode !== "off") {
    const [
      { LoggerProvider, BatchLogRecordProcessor },
      { OTLPLogExporter },
      { logs: logs2 }
    ] = await Promise.all([
      import("@opentelemetry/sdk-logs"),
      import("@opentelemetry/exporter-logs-otlp-proto"),
      import("@opentelemetry/api-logs")
    ]);
    const provider = new LoggerProvider({
      resource,
      processors: [
        new BatchLogRecordProcessor({ exporter: new OTLPLogExporter() })
      ]
    });
    logs2.setGlobalLoggerProvider(provider);
    mirrorConsole(
      String(resource.attributes["service.name"] ?? "app"),
      logMode
    );
    closers.push(() => provider.shutdown());
  }
  const ignored = exporterHosts();
  patchNodeHttpServer();
  patchBunServe();
  patchFetch(ignored);
  patchNodeHttpClient(ignored);
  await patchMcpSdk();
  shutdown = async () => {
    stopRuntime?.();
    await Promise.allSettled(closers.map((close) => close()));
  };
  process.on("SIGTERM", () => {
    const ownsSignal = process.listenerCount("SIGTERM") === 1;
    void shutdownTelemetry().finally(() => {
      if (ownsSignal) process.exit(143);
    });
  });
  return shutdown;
}

// src/telemetry/register.ts
await initTelemetry();
