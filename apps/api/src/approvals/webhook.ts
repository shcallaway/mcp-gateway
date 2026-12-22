/**
 * Signed-webhook approval notifier (PRDs/Approvals app, "Notifier bus"): the
 * future path for push frontends such as Dispatch. Registered from
 * APPROVALS_WEBHOOKS (JSON [{"name","url","secret"}]); nothing is registered
 * by default.
 *
 * Each event is a JSON POST signed with HMAC-SHA256 over
 * `<timestamp>.<raw body>` using the webhook's secret:
 *   X-Approvals-Signature: t=<unix seconds>,v1=<hex digest>
 * Receivers must check the signature and reject timestamps older than ~5
 * minutes. Payloads carry only the redacted Frontend API v1 views (never
 * stored args or results). Webhooks announce only: a decision comes back
 * through the Frontend API, where policy, strength and passkeys apply.
 */

import { createHmac } from "node:crypto";

import { config } from "../config.js";
import { describeError } from "../log.js";
import { batchV1, requestV1 } from "./frontend.js";
import type {
  ApprovalNotifier,
  DecidedApproval,
  PendingApproval,
} from "./notifier.js";
import { loadPolicies } from "./policy-store.js";
import { parseWebhooks, type WebhookConfig } from "./webhook-config.js";

export { parseWebhooks, type WebhookConfig };

const TIMEOUT_MS = 5_000;

/** `t=<ts>,v1=<hex>` for a body. */
export function signWebhook(
  secret: string,
  body: string,
  timestamp = Math.floor(Date.now() / 1000),
): string {
  const digest = createHmac("sha256", secret)
    .update(`${timestamp}.${body}`)
    .digest("hex");
  return `t=${timestamp},v1=${digest}`;
}

async function deliver(
  hook: WebhookConfig,
  type: string,
  data: unknown,
): Promise<void> {
  const body = JSON.stringify({
    type,
    sent_at: new Date().toISOString(),
    data,
  });
  try {
    const response = await fetch(hook.url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "user-agent": "mcp-gateway-approvals",
        "x-approvals-event": type,
        "x-approvals-webhook": hook.name,
        "x-approvals-signature": signWebhook(hook.secret, body),
      },
      body,
      redirect: "error",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!response.ok)
      console.error(
        `[approvals:webhook] ${hook.name} ${type} returned ${response.status}`,
      );
  } catch (err) {
    console.error(
      `[approvals:webhook] ${hook.name} ${type} failed`,
      describeError(err),
    );
  }
}

async function pendingView(item: PendingApproval): Promise<unknown> {
  if (item.kind === "request") {
    const policies = await loadPolicies(item.request.userId);
    return requestV1(item.request, policies);
  }
  const policies = await loadPolicies(item.batch.userId);
  return batchV1(item.batch, policies);
}

export function webhookNotifier(hook: WebhookConfig): ApprovalNotifier {
  return {
    id: `webhook:${hook.name}`,
    enabled: () => true,
    async pending(item) {
      await deliver(hook, "approval.pending", await pendingView(item));
      return false;
    },
    async decided(event: DecidedApproval) {
      await deliver(hook, "approval.decided", event);
    },
    async expired(id: string) {
      await deliver(hook, "approval.expired", { id, status: "expired" });
    },
  };
}

let cached: ApprovalNotifier[] | null = null;

/** Notifiers for APPROVALS_WEBHOOKS (parsed once). */
export function webhookNotifiers(): ApprovalNotifier[] {
  cached ??= parseWebhooks(config.APPROVALS_WEBHOOKS, config.deployed).map(
    webhookNotifier,
  );
  return cached;
}
