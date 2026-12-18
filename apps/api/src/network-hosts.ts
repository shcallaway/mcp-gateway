/**
 * Per-network host policy for upstream URLs. Pure (no runtime imports) so the
 * rules read in one place and apply identically at save time
 * (upstreams-service) and at dial time (network-dial).
 *
 * Why it exists: a bearer token must not leave through the wrong network on a
 * typo. A personal upstream may only name hosts inside the personal tailnet's
 * MagicDNS domain; neither the public internet nor the Organization tailnet may be
 * pointed at it, and tailnet names are never dialed over the public internet.
 *
 *  - personal: only `*.<personal suffix>`.
 *  - org:   unchanged (no suffix list; private names resolve via the organization’s
 *              tailnet DNS), except that the personal tailnet's names are refused.
 *  - public:   any public host except `*.ts.net` (a tailnet name over the open
 *              internet is always a mistake).
 */

import type { UpstreamNetwork } from "shared";

/** Reads a migrated network; an unexpected stored value must not fall back to public. */
export function networkOfRow(row: { network: string }): UpstreamNetwork {
  if (
    row.network === "public" ||
    row.network === "org" ||
    row.network === "personal"
  )
    return row.network;
  throw new NetworkHostError(
    "stored upstream network is not recognized; run database migrations",
  );
}

/** Value to mirror into the deprecated use_tailnet column (older builds read it; any tailnet network fails closed there). */
export function legacyUseTailnet(network: UpstreamNetwork): boolean {
  return network !== "public";
}

export class NetworkHostError extends Error {
  override name = "NetworkHostError";
}

/** Lowercase, bracket- and trailing-dot-free host of a URL. */
export function hostOf(url: URL): string {
  return url.hostname
    .replace(/^\[|\]$/g, "")
    .replace(/\.$/, "")
    .toLowerCase();
}

/** Normalize configured suffixes to the `.example.ts.net` form. */
export function normalizeSuffixes(raw: readonly string[]): string[] {
  return raw
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)
    .map((s) => (s.startsWith(".") ? s : `.${s}`));
}

function underSuffix(host: string, suffixes: readonly string[]): boolean {
  // `.x.ts.net` needs a label before it: the bare tailnet domain isn't a node.
  return suffixes.some((s) => host.endsWith(s) && host.length > s.length);
}

/** Hosts an upstream on `network` may use; null = no suffix restriction. */
export function hostSuffixesFor(
  network: UpstreamNetwork,
  personalSuffixes: readonly string[],
): string[] | null {
  return network === "personal" ? [...personalSuffixes] : null;
}

/** Throws NetworkHostError when `url`'s host isn't allowed on `network`. */
export function assertHostAllowedOnNetwork(
  network: UpstreamNetwork,
  url: URL,
  personalSuffixes: readonly string[] = [],
): void {
  const host = hostOf(url);
  if (network === "personal") {
    if (!underSuffix(host, personalSuffixes))
      throw new NetworkHostError(
        `a personal-network server must use a configured host suffix${personalSuffixes.length ? ` (${personalSuffixes.map((s) => `*${s}`).join(" or ")})` : " (set TAILNET_PERSONAL_HOST_SUFFIXES)"}`,
      );
    return;
  }
  if (underSuffix(host, personalSuffixes))
    throw new NetworkHostError(
      `${host} is a personal-tailnet name; set network to "personal" (it is never dialed via ${network})`,
    );
  if (network === "public" && host.endsWith(".ts.net"))
    throw new NetworkHostError(
      "tailnet (*.ts.net) names are never dialed over the public internet",
    );
}
