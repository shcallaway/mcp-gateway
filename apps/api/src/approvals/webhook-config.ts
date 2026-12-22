import type { ApprovalPolicy } from "shared";
/**
 * Webhook registrations (APPROVALS_WEBHOOKS) and what they imply for decisions.
 *
 * A webhook frontend (Dispatch) announces approvals through its signed webhook
 * and decides through the Frontend API with an access token of the OAuth client
 * whose id equals the webhook's name. That decision is recorded with the method
 * `webhook:<name>` (audit `via`). Webhook clients are narrower than the web:
 * they can read, deny, and approve non-strong requests and whole batches, and
 * nothing else (see routes/approvals.ts).
 */
import { z } from "zod";

import { config } from "../config.js";
import { isNonEmpty } from "../strings.js";

const webhookSchema = z.strictObject({
  name: z
    .string()
    .regex(/^[a-z0-9][a-z0-9-]{0,39}$/, "name: lowercase letters, digits, -"),
  url: z.url(),
  secret: z.string().min(32).max(500),
});

export type WebhookConfig = z.infer<typeof webhookSchema>;

/** Parse APPROVALS_WEBHOOKS; invalid entries are refused (logged, not registered). */
export function parseWebhooks(raw: string, deployed: boolean): WebhookConfig[] {
  if (!raw.trim()) return [];
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    console.error("[approvals:webhook] APPROVALS_WEBHOOKS is not valid JSON");
    return [];
  }
  const parsed = z.array(webhookSchema).max(10).safeParse(value);
  if (!parsed.success) {
    console.error(
      "[approvals:webhook] APPROVALS_WEBHOOKS is invalid:",
      z.prettifyError(parsed.error),
    );
    return [];
  }
  return parsed.data.filter((hook) => {
    if (deployed && !hook.url.startsWith("https://")) {
      console.error(
        `[approvals:webhook] ${hook.name}: url must be https; not registered`,
      );
      return false;
    }
    return true;
  });
}

let names: Set<string> | null = null;

/** Names of the registered webhooks (parsed once). */
export function webhookNames(): Set<string> {
  names ??= new Set(
    parseWebhooks(config.APPROVALS_WEBHOOKS, config.deployed).map(
      (hook) => hook.name,
    ),
  );
  return names;
}

/**
 * The webhook name an access token's OAuth client stands for, else null (the
 * approvals app and any unregistered client decide as plain `web`).
 */
export function webhookClient(clientId: string | null): string | null {
  return isNonEmpty(clientId) && webhookNames().has(clientId) ? clientId : null;
}

/** `webhook:<name>` as recorded in decision_method / audit via. */
export const webhookMethod = (name: string) => `webhook:${name}`;

/**
 * Whether a server's policy lets webhook frontends approve its requests: on
 * unless the policy `methods` list holds "no-webhook" (or "no-discord", which
 * turns off every non-web surface).
 */
export function webhookAllowedBy(policy: ApprovalPolicy | null): boolean {
  return !(
    policy?.methods.includes("no-webhook") === true ||
    policy?.methods.includes("no-discord") === true
  );
}
