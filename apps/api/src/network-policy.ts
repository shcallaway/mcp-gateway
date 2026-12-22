import { lookup } from "node:dns/promises";
import { BlockList, isIP } from "node:net";

import type { FetchLike } from "@modelcontextprotocol/sdk/shared/transport.js";

const blockedV4 = new BlockList();
const blockedV6 = new BlockList();

for (const [network, prefix] of [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
] as const) {
  blockedV4.addSubnet(network, prefix, "ipv4");
}

for (const [network, prefix] of [
  ["::", 128],
  ["::1", 128],
  ["::ffff:0:0", 96],
  ["64:ff9b::", 96],
  ["64:ff9b:1::", 48],
  ["100::", 64],
  ["2001:db8::", 32],
  ["fc00::", 7],
  ["fe80::", 10],
  ["ff00::", 8],
] as const) {
  blockedV6.addSubnet(network, prefix, "ipv6");
}

const blockedHostnames = new Set([
  "localhost",
  "metadata",
  "metadata.google.internal",
  "metadata.aws.internal",
]);

export class OutboundPolicyError extends Error {
  constructor(message = "upstream address is not permitted") {
    super(message);
  }
}

export type ResolveHost = (
  hostname: string,
) => Promise<Array<{ address: string; family: number }>>;

const resolveHost: ResolveHost = async (hostname) =>
  lookup(hostname, { all: true, order: "verbatim" });

function normalizedHostname(url: URL): string {
  return url.hostname
    .replace(/^\[|\]$/g, "")
    .replace(/\.$/, "")
    .toLowerCase();
}

function addressIsPublic(address: string): boolean {
  const family = isIP(address);
  if (family === 0) return false;
  return family === 4
    ? !blockedV4.check(address, "ipv4")
    : !blockedV6.check(address, "ipv6");
}

export async function validateOutboundUrl(
  value: string | URL,
  options: { allowPrivate?: boolean; resolver?: ResolveHost } = {},
): Promise<URL> {
  let url: URL;
  try {
    url = value instanceof URL ? new URL(value) : new URL(value);
  } catch {
    throw new OutboundPolicyError("invalid upstream URL");
  }
  const allowedSchemes =
    options.allowPrivate === true ? ["https:", "http:"] : ["https:"];
  if (!allowedSchemes.includes(url.protocol)) {
    throw new OutboundPolicyError("upstream URL must use HTTPS");
  }
  if (url.username || url.password) {
    throw new OutboundPolicyError("upstream URL must not include credentials");
  }
  const hostname = normalizedHostname(url);
  if (
    !hostname ||
    blockedHostnames.has(hostname) ||
    hostname.endsWith(".localhost") ||
    hostname.endsWith(".internal") ||
    hostname.endsWith(".local")
  ) {
    throw new OutboundPolicyError();
  }
  if (options.allowPrivate === true) return url;

  const literalFamily = isIP(hostname);
  const addresses = literalFamily
    ? [{ address: hostname, family: literalFamily }]
    : await (options.resolver ?? resolveHost)(hostname).catch(() => {
        throw new OutboundPolicyError(
          "upstream hostname could not be resolved",
        );
      });
  if (
    addresses.length === 0 ||
    addresses.some(({ address }) => !addressIsPublic(address))
  ) {
    throw new OutboundPolicyError();
  }
  return url;
}

export function createSafeFetch(
  options: {
    allowPrivate?: boolean;
    resolver?: ResolveHost;
    baseFetch?: typeof fetch;
    proxy?: string;
  } = {},
): FetchLike {
  const baseFetch = options.baseFetch ?? fetch;
  return async (input, init) => {
    const inputUrl =
      input instanceof Request ? new URL(input.url) : new URL(String(input));
    const url = await validateOutboundUrl(inputUrl, options);
    let destination = url;
    const headers = new Headers(
      init?.headers ?? (input instanceof Request ? input.headers : undefined),
    );
    const requestOptions: BunFetchRequestInit = {
      ...init,
      redirect: "manual",
      ...(typeof options.proxy === "string" && options.proxy !== ""
        ? { proxy: options.proxy }
        : {}),
    };
    // Pin the validated DNS answer into the actual connection. Merely checking
    // DNS and then letting fetch resolve the name again leaves a rebinding race.
    if (options.allowPrivate !== true && isIP(normalizedHostname(url)) === 0) {
      const addresses = await (options.resolver ?? resolveHost)(
        normalizedHostname(url),
      ).catch(() => {
        throw new OutboundPolicyError(
          "upstream hostname could not be resolved",
        );
      });
      if (
        addresses.length === 0 ||
        addresses.some(({ address }) => !addressIsPublic(address))
      ) {
        throw new OutboundPolicyError();
      }
      const address = addresses[0]?.address;
      if (typeof address !== "string" || address === "")
        throw new OutboundPolicyError();
      destination = new URL(url);
      destination.hostname = address.includes(":") ? `[${address}]` : address;
      headers.set("host", url.host);
      requestOptions.tls = {
        ...requestOptions.tls,
        serverName: normalizedHostname(url),
      };
    }
    requestOptions.headers = headers;
    const response = await baseFetch(destination, requestOptions);
    if (response.status >= 300 && response.status < 400) {
      throw new OutboundPolicyError("upstream redirects are not allowed");
    }
    return response;
  };
}
