import type { Socket, TCPSocketListener } from "bun";
/**
 * Resolving CONNECT shim, shared by every outbound tailnet connection.
 *
 * tailscaled's outbound HTTP proxy resolves CONNECT hostnames with regular
 * system DNS, not MagicDNS — a name that only exists in the tailnet's split
 * DNS (e.g. tools.internal.example.com) hangs there forever, while
 * CONNECT by IP works fine. So upstream dials go through a shim instead: it
 * resolves the hostname through the connection's own tailscaled and forwards a
 * by-IP CONNECT to that tailscaled's proxy. TLS is untouched — fetch still
 * negotiates SNI against the original hostname.
 *
 * One shim per connection (own listen port, own tailscaled proxy port, own
 * resolver), so a name can never be resolved or dialed through the wrong
 * tailnet.
 */

import { isNonEmpty } from "./strings.js";

export interface RunResult {
  ok: boolean;
  stdout: string;
  stderr: string;
}

export async function run(cmd: string[]): Promise<RunResult> {
  const proc = Bun.spawn(cmd, { stdout: "pipe", stderr: "pipe" });
  const [stdout, stderr] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
  ]);
  const code = await proc.exited;
  return { ok: code === 0, stdout, stderr };
}

/** Resolves a hostname to an IPv4 address through one tailnet; null = unresolvable/refused. */
export type TailnetResolver = (host: string) => Promise<string | null>;

const DNS_TTL_MS = 60_000;
const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;

/**
 * Resolver backed by `tailscale dns query` on the given socket (tailscaled's
 * own resolver, which knows the tailnet's split DNS and MagicDNS). Cached for
 * a minute per host; `clear()` drops the cache when the connection resets.
 */
export function dnsQueryResolver(
  socket: string,
): TailnetResolver & { clear(): void } {
  const cache = new Map<string, { ip: string; at: number }>();
  const resolve = async (host: string): Promise<string | null> => {
    if (IPV4.test(host)) return host;
    const hit = cache.get(host);
    if (hit && Date.now() - hit.at < DNS_TTL_MS) return hit.ip;
    const res = await run([
      "tailscale",
      `--socket=${socket}`,
      "dns",
      "query",
      host,
      "A",
    ]);
    const ip = res.ok
      ? (/\bTypeA\s+(\d{1,3}(?:\.\d{1,3}){3})/.exec(res.stdout)?.[1] ?? null)
      : null;
    if (isNonEmpty(ip)) cache.set(host, { ip, at: Date.now() });
    return ip;
  };
  return Object.assign(resolve, {
    clear: () => {
      cache.clear();
    },
  });
}

interface ShimConn {
  upstream: Socket | null;
  head: string;
}

async function shimTunnel(
  client: Socket<ShimConn>,
  host: string,
  port: number,
  proxyPort: number,
  resolve: TailnetResolver,
): Promise<void> {
  const ip = await resolve(host).catch(() => null);
  if (!isNonEmpty(ip)) {
    client.end(
      `HTTP/1.1 502 Bad Gateway\r\n\r\ncould not resolve ${host} via the tailnet\n`,
    );
    return;
  }
  let headerDone = false;
  let headerBuf = "";
  let upstream: Socket | null = null;
  try {
    upstream = await Bun.connect({
      hostname: "127.0.0.1",
      port: proxyPort,
      socket: {
        data(sock, chunk) {
          if (headerDone) {
            client.write(chunk);
            return;
          }
          // latin1 is byte-preserving, so header parsing can't corrupt the tunnel.
          headerBuf += chunk.toString("latin1");
          const end = headerBuf.indexOf("\r\n\r\n");
          if (end < 0) return;
          if (!/^HTTP\/1\.[01] 200/.test(headerBuf)) {
            client.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
            sock.end();
            return;
          }
          headerDone = true;
          client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
          const rest = headerBuf.slice(end + 4);
          if (rest) client.write(Buffer.from(rest, "latin1"));
        },
        close() {
          client.end();
        },
        error() {
          client.end();
        },
      },
    });
  } catch {
    client.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
    return;
  }
  client.data.upstream = upstream;
  upstream.write(
    `CONNECT ${ip}:${port} HTTP/1.1\r\nHost: ${ip}:${port}\r\n\r\n`,
  );
}

export interface ShimOptions {
  /** Loopback port the shim listens on (what `fetch({proxy})` points at). */
  listenPort: number;
  /** Loopback port of this connection's tailscaled outbound HTTP proxy. */
  proxyPort: number;
  resolve: TailnetResolver;
}

/** Start the shim listener; call once per connection and keep the handle. */
export function startShim(opts: ShimOptions): TCPSocketListener<ShimConn> {
  return Bun.listen<ShimConn>({
    hostname: "127.0.0.1",
    port: opts.listenPort,
    socket: {
      open(client) {
        client.data = { upstream: null, head: "" };
      },
      data(client, chunk) {
        const conn = client.data;
        if (conn.upstream) {
          conn.upstream.write(chunk);
          return;
        }
        conn.head += chunk.toString("latin1");
        if (!conn.head.includes("\r\n\r\n")) return;
        const m = /^CONNECT\s+([^\s:]+):(\d+)\s/.exec(conn.head);
        const host = m?.[1];
        if (host === undefined) {
          client.end("HTTP/1.1 400 Bad Request\r\n\r\n");
          return;
        }
        void shimTunnel(
          client,
          host,
          Number(m?.[2]),
          opts.proxyPort,
          opts.resolve,
        );
      },
      close(client) {
        client.data.upstream?.end();
      },
      error(client) {
        client.data.upstream?.end();
      },
    },
  });
}
