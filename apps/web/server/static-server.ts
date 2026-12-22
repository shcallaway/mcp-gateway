/**
 * Static server for the dashboard on its tailnet node (Railway service `web`
 * behind a `ts-gateway` sidecar).
 * Dependency-free so the deploy bundle needs no install or registry token.
 *
 * - Serves the Vite build (DIST_DIR, default ./dist) with an SPA fallback.
 * - /config.js and the CSP are derived from runtime environment variables.
 * - /healthz for the platform health check.
 */
import { join, normalize, resolve, sep } from "node:path";

import { dashboardConfig } from "./runtime-config";

const root = resolve(process.env.DIST_DIR ?? join(import.meta.dir, "dist"));
const port = Number(process.env.PORT ?? 8080);

const listenHost = process.env.LISTEN_HOST?.trim();

const { headers: security, script: configJs } = dashboardConfig(process.env);

function respond(
  body: string | Bun.BunFile | null,
  init: { status?: number; type?: string; cache: string },
): Response {
  return new Response(body, {
    status: init.status ?? 200,
    headers: {
      ...security,
      ...(typeof init.type === "string" && init.type !== ""
        ? { "content-type": init.type }
        : {}),
      "cache-control": init.cache,
    },
  });
}

const NO_CACHE = "no-cache";
const IMMUTABLE = "public, max-age=31536000, immutable";

/** The file under root for a URL path, or null when it escapes root or is absent. */
async function fileFor(pathname: string): Promise<Bun.BunFile | null> {
  let decoded: string;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  if (decoded.includes("\0")) return null;
  const target = normalize(join(root, decoded));
  if (target !== root && !target.startsWith(root + sep)) return null;
  const file = Bun.file(target);
  return (await file.exists()) && !target.endsWith(sep) ? file : null;
}

Bun.serve({
  port,
  ...(typeof listenHost === "string" && listenHost !== ""
    ? { hostname: listenHost }
    : {}),
  async fetch(req) {
    if (req.method !== "GET" && req.method !== "HEAD")
      return respond("method not allowed", {
        status: 405,
        type: "text/plain",
        cache: NO_CACHE,
      });
    const { pathname } = new URL(req.url);
    if (pathname === "/healthz")
      return respond("ok", { type: "text/plain", cache: "no-store" });
    if (pathname === "/config.js")
      return respond(configJs, {
        type: "text/javascript; charset=utf-8",
        cache: "no-store",
      });
    const file = pathname === "/" ? null : await fileFor(pathname);
    if (file)
      return respond(file, {
        cache: pathname.startsWith("/assets/") ? IMMUTABLE : NO_CACHE,
      });
    // A missing hashed asset is a real 404, not the SPA shell.
    if (pathname.startsWith("/assets/"))
      return respond("not found", {
        status: 404,
        type: "text/plain",
        cache: NO_CACHE,
      });
    const index = Bun.file(join(root, "index.html"));
    if (!(await index.exists()))
      return respond("not built", {
        status: 503,
        type: "text/plain",
        cache: "no-store",
      });
    return respond(index, { cache: NO_CACHE });
  },
});

console.log(`[web] serving ${root} on :${port}`);
