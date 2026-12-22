/**
 * Egress relay: a residential (or otherwise differently-addressed) node's way
 * of fetching hosts that refuse the gateway's datacenter IPs.
 *
 * Some vendor MCP servers sit behind an edge that 403s cloud/datacenter
 * addresses yet answers a home connection. Run this relay on
 * such a node, expose it ONLY on the personal tailnet (`tailscale serve`), and
 * register the upstream with `network: personal` and the relay URL:
 *
 *   https://<node>.<tailnet>.ts.net/egress/<host>/<path>  ->  https://<host>/<path>
 *
 * Design:
 *  - Fixed allowlist of target hosts (EGRESS_ALLOWED_HOSTS, comma-separated,
 *    exact hostnames). Anything else is a 403, so the relay is never a general
 *    proxy. Redirects are not followed; a redirect to an allowed host is
 *    rewritten to stay inside the relay, any other is dropped.
 *  - HTTPS targets only; the request body and the response stream through
 *    untouched (Streamable HTTP / SSE both work).
 *  - Hop-by-hop headers and everything `tailscale serve` adds about the caller
 *    (Tailscale-*, X-Forwarded-*) are dropped, so the target sees an ordinary
 *    client on this node's address.
 *  - Binds to loopback; reachability is `tailscale serve` + the tailnet policy.
 *  - Logs one line per request (method, host, status), never paths or bodies.
 */

const PORT = Number(process.env.PORT ?? 8789);
const MOUNT = (process.env.EGRESS_MOUNT ?? "/egress").replace(/\/+$/, "");
const ALLOWED = new Set(
  (process.env.EGRESS_ALLOWED_HOSTS ?? "")
    .split(",")
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean),
);

if (ALLOWED.size === 0) {
  console.error("EGRESS_ALLOWED_HOSTS is empty: refusing to start");
  process.exit(1);
}

const HOP_BY_HOP = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "host",
  "content-length",
  "accept-encoding",
  "cookie",
  "forwarded",
  "x-real-ip",
]);

function dropRequestHeader(name: string): boolean {
  return (
    HOP_BY_HOP.has(name) ||
    name.startsWith("tailscale-") ||
    name.startsWith("x-forwarded-")
  );
}

/** `/egress/<host>/<rest>` (mount optional: serve may already strip it). */
function parseTarget(url: URL): { host: string; rest: string } | null {
  let path = url.pathname;
  if (MOUNT && (path === MOUNT || path.startsWith(`${MOUNT}/`))) {
    path = path.slice(MOUNT.length);
  }
  const m = /^\/([^/]+)(\/.*)?$/.exec(path);
  if (!m) return null;
  return { host: (m[1] ?? "").toLowerCase(), rest: m[2] ?? "/" };
}

function fail(status: number, message: string): Response {
  return Response.json({ error: message }, { status });
}

const server = Bun.serve({
  hostname: "127.0.0.1",
  port: PORT,
  idleTimeout: 120,
  async fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === "/health" || url.pathname === `${MOUNT}/health`) {
      return Response.json({ ok: true, hosts: [...ALLOWED] });
    }
    const target = parseTarget(url);
    if (!target) return fail(404, "expected /egress/<host>/<path>");
    if (!ALLOWED.has(target.host)) {
      console.warn(`${req.method} ${target.host} -> 403 (not allowlisted)`);
      return fail(403, "host not allowlisted on this relay");
    }
    const headers = new Headers();
    for (const [name, value] of req.headers) {
      if (!dropRequestHeader(name.toLowerCase())) headers.set(name, value);
    }
    headers.set("accept-encoding", "identity");
    let upstream: Response;
    try {
      upstream = await fetch(
        `https://${target.host}${target.rest}${url.search}`,
        {
          method: req.method,
          headers,
          body:
            req.method === "GET" || req.method === "HEAD"
              ? undefined
              : req.body,
          redirect: "manual",
          signal: req.signal,
        },
      );
    } catch (err) {
      const code =
        err instanceof Error && "code" in err && typeof err.code === "string"
          ? err.code
          : "error";
      console.warn(`${req.method} ${target.host} -> 502 (${code})`);
      return fail(502, `upstream unreachable (${code})`);
    }
    console.log(`${req.method} ${target.host} -> ${upstream.status}`);
    const out = new Headers();
    for (const [name, value] of upstream.headers) {
      const n = name.toLowerCase();
      if (HOP_BY_HOP.has(n) || n === "content-encoding" || n === "set-cookie")
        continue;
      out.set(name, value);
    }
    const location = upstream.headers.get("location");
    if (typeof location === "string" && location !== "") {
      out.delete("location");
      try {
        const next = new URL(location, `https://${target.host}${target.rest}`);
        if (ALLOWED.has(next.hostname.toLowerCase())) {
          out.set(
            "location",
            `${MOUNT}/${next.hostname.toLowerCase()}${next.pathname}${next.search}`,
          );
        }
      } catch {
        // Unparseable Location: leave it out.
      }
    }
    return new Response(upstream.body, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers: out,
    });
  },
});

console.log(
  `egress relay on 127.0.0.1:${server.port}, mount ${MOUNT}, hosts: ${[...ALLOWED].join(", ")}`,
);
