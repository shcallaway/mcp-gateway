function origin(raw: string | undefined, name: string): string | undefined {
  if (typeof raw?.trim() !== "string" || raw?.trim() === "") return undefined;
  try {
    const url = new URL(raw.trim());
    if (
      !["http:", "https:"].includes(url.protocol) ||
      url.username ||
      url.password
    )
      throw new Error("invalid origin");
    return url.origin;
  } catch {
    throw new Error(`${name} must be an absolute URL`);
  }
}

function httpsUrl(raw: string | undefined, name: string): string | undefined {
  if (typeof raw?.trim() !== "string" || raw?.trim() === "") return undefined;
  const url = new URL(raw.trim());
  if (url.protocol !== "https:" || url.username || url.password)
    throw new Error(`${name} must be an HTTPS URL without credentials`);
  return raw.trim();
}

export function dashboardConfig(env: Record<string, string | undefined>) {
  const apiUrl = origin(env.API_URL, "API_URL") ?? "http://localhost:3001";
  const approvalsUrl = origin(env.APPROVALS_URL, "APPROVALS_URL");
  const discordReceiver = httpsUrl(
    env.DISCORD_APPROVALS_RECEIVER_URL,
    "DISCORD_APPROVALS_RECEIVER_URL",
  );
  const discordSetupUrl = httpsUrl(
    env.DISCORD_APPROVALS_SETUP_URL,
    "DISCORD_APPROVALS_SETUP_URL",
  );
  const extra = (env.EXTRA_CONNECT_ORIGINS ?? "")
    .split(",")
    .map((v) => origin(v, "EXTRA_CONNECT_ORIGINS"))
    .filter((v): v is string => v !== undefined);
  const connectSrc = ["'self'", ...new Set([apiUrl, ...extra])];
  const headers = {
    "content-security-policy": [
      "default-src 'self'",
      `connect-src ${connectSrc.join(" ")}`,
      "img-src 'self' data: https:",
      "style-src 'self' 'unsafe-inline'",
      "script-src 'self'",
      "object-src 'none'",
      "base-uri 'self'",
      "frame-ancestors 'none'",
    ].join("; "),
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
  };
  // Only these explicitly browser-visible values are emitted. Never put secrets in them.
  const script = `window.__GATEWAY_CONFIG__ = ${JSON.stringify({ apiUrl, approvalsUrl, discordReceiver, discordSetupUrl })};\n`;
  return { headers, script };
}
