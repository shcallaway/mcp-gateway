export function dashboardMutationRejection(
  method: string,
  origin: string | undefined,
  contentType: string | undefined,
  appUrl: string | readonly string[],
): { status: 403 | 415; error: string } | null {
  if (["GET", "HEAD", "OPTIONS"].includes(method)) return null;
  const allowed = (typeof appUrl === "string" ? [appUrl] : appUrl).map(
    (url) => new URL(url).origin,
  );
  if (
    typeof origin !== "string" ||
    origin === "" ||
    !allowed.includes(origin)
  ) {
    return { status: 403, error: "forbidden origin" };
  }
  if (contentType?.toLowerCase().startsWith("application/json") !== true) {
    return { status: 415, error: "content-type must be application/json" };
  }
  return null;
}

/**
 * Origin to advertise to an inbound client: the API origin whose host matches
 * the request's Host header (public domain, or the tailscale serve name), else
 * the canonical API_URL origin. Never echoes an arbitrary Host.
 */
export function apiOriginForHost(
  host: string | undefined,
  apiUrl: string,
  apiOrigins: readonly string[],
): string {
  const fallback = new URL(apiUrl).origin;
  if (typeof host !== "string" || host === "") return fallback;
  const wanted = host.trim().toLowerCase();
  for (const origin of apiOrigins) {
    if (new URL(origin).host.toLowerCase() === wanted) return origin;
  }
  return fallback;
}
