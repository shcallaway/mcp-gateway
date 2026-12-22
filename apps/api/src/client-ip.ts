import { isIP } from "node:net";

// Bind ingress identity to server-observed request metadata, never to an
// arbitrary forwarding header on a directly exposed self-hosted listener.
const addresses = new WeakMap<Headers, string>();

export function setClientIp(
  req: Request,
  peer: string | undefined,
  trustForwarded: boolean,
) {
  const forwarded = req.headers
    .get("x-forwarded-for")
    ?.split(",")
    .at(-1)
    ?.trim();
  const ip =
    trustForwarded &&
    typeof forwarded === "string" &&
    forwarded !== "" &&
    isIP(forwarded)
      ? forwarded
      : peer;
  if (typeof ip === "string" && ip !== "" && isIP(ip))
    addresses.set(req.headers, ip);
}

export function copyClientIp(from: Request, to: Request): Request {
  const ip = addresses.get(from.headers);
  if (typeof ip === "string" && ip !== "") addresses.set(to.headers, ip);
  return to;
}

/** Header the API sets (after stripping any inbound copy) for better-auth. */
export const CLIENT_IP_HEADER = "x-mcp-gateway-client-ip";

const UNKNOWN_IP = "unknown";

export function clientIp(headers: Headers): string {
  return addresses.get(headers) ?? UNKNOWN_IP;
}

/**
 * Copy of `req` whose CLIENT_IP_HEADER carries clientIp(): any client-sent
 * value is replaced, so better-auth (configured to read only this header) sees
 * the same address as the rest of the app.
 */
export function withTrustedClientIp(req: Request): Request {
  const headers = new Headers(req.headers);
  headers.delete(CLIENT_IP_HEADER);
  const ip = clientIp(req.headers);
  if (ip !== UNKNOWN_IP) headers.set(CLIENT_IP_HEADER, ip);
  // Built from parts: Bun's `new Request(req, { headers })` can keep the
  // original headers instead of the replacement set.
  const hasBody = req.method !== "GET" && req.method !== "HEAD";
  const init: RequestInit & { duplex?: "half" } = {
    method: req.method,
    headers,
    redirect: req.redirect,
    signal: req.signal,
  };
  if (hasBody) {
    init.body = req.body;
    // Required by fetch when streaming a request body.
    init.duplex = "half";
  }
  return new Request(req.url, init);
}
