import { Resend } from "resend";
import type { UpstreamHealth, UpstreamHealthStatus } from "shared";

import { config, emailTransport } from "./config";
import { describeHealth } from "./mcp/health-core";

interface Email {
  to: string;
  subject: string;
  text: string;
}

export async function sendEmail(
  email: Email,
): Promise<{ ok: boolean; error?: string }> {
  if (emailTransport === "console") {
    console.log(
      `\n[email:console] to=${email.to} subject=${email.subject}\n${email.text}\n`,
    );
    return { ok: true };
  }
  const resend = new Resend(config.RESEND_API_KEY);
  const result = await resend.emails.send({
    from: config.EMAIL_FROM,
    to: email.to,
    subject: email.subject,
    text: email.text,
  });
  return result.error
    ? { ok: false, error: result.error.message }
    : { ok: true };
}

/** Subject phrase per status: "railway is failing", "workspace needs auth". */
const SUBJECT_PROBLEM: Partial<Record<UpstreamHealthStatus, string>> = {
  needs_auth: "needs auth",
  unreachable: "is unreachable",
  offline: "is offline",
  no_operations: "has no operations",
  degraded: "has failing calls",
  error: "is failing",
};

/** "2026-10-04 17:05 UTC", or null for a missing/invalid timestamp. */
function utcStamp(iso: string | null | undefined): string | null {
  if (typeof iso !== "string" || iso === "") return null;
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return null;
  return `${date.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

interface AlertServer {
  slug: string;
  name: string;
  health: UpstreamHealth;
}

/** Status line, when it broke, and what to do — one line each. */
function serverLines(s: AlertServer): string[] {
  const lines = [describeHealth(s.slug, s.name, { ...s.health, fix: null })];
  const since = utcStamp(s.health.since);
  const lastOk = utcStamp(s.health.lastOkAt);
  if (typeof since === "string" && since !== "") {
    lines.push(
      `Broken since ${since}${typeof lastOk === "string" && lastOk !== "" ? ` (last OK ${lastOk})` : ""}.`,
    );
  } else if (typeof lastOk === "string" && lastOk !== "") {
    lines.push(`Last OK ${lastOk}.`);
  }
  if (typeof s.health.fix === "string" && s.health.fix !== "")
    lines.push(`Fix: ${s.health.fix}`);
  return lines;
}

const SUBJECT_SLUGS_MAX = 60;

/**
 * Alert digest for one owner. Each distinct problem gets a subject that names
 * it, so alerts about different servers don't thread together in the inbox and
 * the subject line alone says what broke.
 */
export function healthAlertEmail(
  to: string,
  servers: AlertServer[],
  dashboardUrl: string,
): Email {
  const [only] = servers;
  if (servers.length === 1 && only) {
    const problem = SUBJECT_PROBLEM[only.health.status] ?? "needs attention";
    return {
      to,
      subject: `mcp-gateway: ${only.slug} ${problem}`,
      text: [
        "Operations from this connection will fail or be missing until it's fixed:",
        "",
        ...serverLines(only),
        "",
        "You'll get one email per problem; alerts re-arm once the connection is healthy again.",
      ].join("\n"),
    };
  }

  const slugs = servers.map((s) => s.slug).join(", ");
  return {
    to,
    subject:
      slugs.length <= SUBJECT_SLUGS_MAX
        ? `mcp-gateway: ${slugs} need attention`
        : `mcp-gateway: ${servers.length} connections need attention`,
    text: [
      `${servers.length} connections on your MCP gateway need attention. Operations from them will fail or be missing until fixed:`,
      "",
      ...servers.flatMap((s) =>
        serverLines(s).map((line, i) => (i === 0 ? `- ${line}` : `  ${line}`)),
      ),
      "",
      `Review and fix: ${dashboardUrl}`,
      "",
      "You'll get one email per problem; alerts re-arm once each connection is healthy again.",
    ].join("\n"),
  };
}
