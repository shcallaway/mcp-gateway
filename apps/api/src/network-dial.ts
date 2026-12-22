/**
 * How an upstream on a given network is dialed — the one place the
 * `network` field turns into a fetch.
 *
 *  - public:   createSafeFetch() (public addresses only), plus the host rules.
 *  - org:   through the DB-configured Organization tailnet's shim (tailnet.ts).
 *  - personal: through the env-configured personal tailnet's shim
 *              (tailnet-serve.ts).
 *
 * Fail closed: a tailnet network that is not up throws TailnetUnavailableError.
 * There is no fallback path from a tailnet network to a public dial. Every
 * request's host is re-checked against the network's allowlist, so a row
 * edited behind the API's back still can't send a bearer token somewhere the
 * network doesn't permit.
 */

import type { FetchLike } from "@modelcontextprotocol/sdk/shared/transport.js";
import type { UpstreamNetwork } from "shared";

import { TailnetUnavailableError } from "./mcp/errors.js";
import { assertHostAllowedOnNetwork } from "./network-hosts.js";
import { createSafeFetch, OutboundPolicyError } from "./network-policy.js";
import { currentPersonalSuffixes, personalProxyUrl } from "./tailnet-serve.js";
import {
  mayUsePersonalTailnet,
  TailnetAccessError,
  tailnetOwnedByOther,
  tailnetProxyUrl,
} from "./tailnet.js";

/** Human name used in errors and health reasons. */
export function networkLabel(network: UpstreamNetwork): string {
  return network === "public" ? "public" : `${network} tailnet`;
}

/** Loopback proxy URL for dials on `network`; throws when it isn't usable for `userId`. */
export function proxyForNetwork(
  network: Exclude<UpstreamNetwork, "public">,
  userId: string,
  slug?: string,
): string {
  const who = slug ? `upstream "${slug}"` : "this server";
  if (network === "org") {
    if (tailnetOwnedByOther(userId))
      throw new TailnetUnavailableError(
        `${who} dials via the org tailnet, but that tailnet is configured by another user`,
        network,
      );
    const proxy = tailnetProxyUrl(userId);
    if (!proxy)
      throw new TailnetUnavailableError(
        `${who} dials via the org tailnet, but the gateway's connection to it is not up — check Settings`,
        network,
      );
    return proxy;
  }
  if (!mayUsePersonalTailnet(userId))
    throw new TailnetUnavailableError(
      `${who} dials via the personal tailnet, which only the gateway's tailnet administrator may use`,
      network,
    );
  const proxy = personalProxyUrl();
  if (!proxy)
    throw new TailnetUnavailableError(
      `${who} dials via the personal tailnet, but the gateway's personal tailnet node is not up (TS_SERVE_AUTHKEY unset or the node is restarting) — it never falls back to a public dial`,
      network,
    );
  return proxy;
}

/** Wrap `inner` so every request's host must be allowed on `network`. */
function hostGuarded(network: UpstreamNetwork, inner: FetchLike): FetchLike {
  return async (input, init) => {
    const url =
      input instanceof Request ? new URL(input.url) : new URL(String(input));
    try {
      assertHostAllowedOnNetwork(network, url, currentPersonalSuffixes());
    } catch (err) {
      throw new OutboundPolicyError(
        err instanceof Error ? err.message : "host not allowed on this network",
      );
    }
    return inner(input, init);
  };
}

/**
 * Fetch for an upstream's MCP traffic and OAuth flows (discovery, DCR, token
 * exchange — the authorization server usually sits on the same private
 * network as the MCP endpoint).
 */
export function fetchForNetwork(
  network: UpstreamNetwork,
  userId: string,
  slug?: string,
): FetchLike {
  if (network === "public") return hostGuarded(network, createSafeFetch());
  const proxy = proxyForNetwork(network, userId, slug);
  return hostGuarded(network, createSafeFetch({ allowPrivate: true, proxy }));
}

/**
 * OAuth-flow variant: same as fetchForNetwork, but a org tailnet owned by
 * another user surfaces as TailnetAccessError (the REST layer's 403).
 */
export function networkAwareFetch(
  network: UpstreamNetwork,
  userId: string,
): FetchLike {
  if (network === "org" && tailnetOwnedByOther(userId))
    throw new TailnetAccessError();
  return fetchForNetwork(network, userId);
}
