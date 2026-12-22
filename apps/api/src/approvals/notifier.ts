import type { ApprovalPolicy } from "shared";

import { describeError } from "../log.js";
import { sendSecurityAlert } from "../security.js";
import type { BatchRow } from "./batch-core.js";
import { approvalUrl, batchUrl, onExpired, type RequestRow } from "./store.js";
import { webhookNotifiers } from "./webhook.js";
import { webpushNotifier } from "./webpush.js";

export type PendingApproval =
  | { kind: "request"; request: RequestRow; policy: ApprovalPolicy | null }
  | { kind: "batch"; batch: BatchRow };

export interface DecidedApproval {
  /** Request (apr_) or batch (apb_) id. */
  id: string;
  /** Outcome: approved | denied (batches: approved means running). */
  status: string;
  /** Frontend the decision came through: web | discord | webhook:<name>. */
  via: string;
}

export interface ApprovalNotifier {
  readonly id: string;
  enabled(): boolean;
  /** Announce a pending request or batch; true when this frontend posted an actionable card. */
  pending(item: PendingApproval): Promise<boolean>;
  /** A decision was recorded (by any frontend, including this one). */
  decided(event: DecidedApproval): Promise<void>;
  /** A pending request or batch expired undecided. */
  expired(id: string): Promise<void>;
  /**
   * An auto-approve window ended (expiry or turn-off). Only frontends that
   * can alert him implement it; the rest ignore the event.
   */
  windowEnded?(event: WindowEndedEvent): Promise<void>;
}

export interface WindowEndedEvent {
  userId: string;
  windowId: string;
  /** Calls the window waved through while it was on. */
  calls: number;
  reason: "revoked" | "expired";
}

function active(): ApprovalNotifier[] {
  return [webpushNotifier, ...webhookNotifiers()].filter((n) => n.enabled());
}

const clean = (value: string) => value.replace(/[`*_~|<>@\r\n]/g, " ");

/**
 * The web approval alert: a link in the security
 * alert channel (Discord webhook, when configured), so a held call is visible.
 */
async function fallbackAlert(item: PendingApproval): Promise<void> {
  if (item.kind === "request") {
    const req = item.request;
    await sendSecurityAlert(
      `🛑 **mcp-gateway approval needed** (${req.strength}): ${req.operationId} requested by ${clean(req.credentialLabel)}. Approve or deny: ${approvalUrl(req.id)}`,
    );
    return;
  }
  const batch = item.batch;
  await sendSecurityAlert(
    `🛑 **mcp-gateway batch approval needed** (${batch.strength ?? "any"}): ${clean(batch.title)} ` +
      `(${batch.itemCount} change${batch.itemCount === 1 ? "" : "s"}, ${batch.gatedCount} need approval) ` +
      `requested by ${clean(batch.credentialLabel)}. Review: ${batchUrl(batch.id)}`,
  );
}

/**
 * Announce a pending request/batch on every notifier. Also sends the web alert.
 */
export async function notifyPending(item: PendingApproval): Promise<void> {
  const notifiers = active();
  await Promise.all(
    notifiers.map((n) =>
      n.pending(item).catch((err: unknown) => {
        console.error(
          `[approvals] ${n.id} pending notification failed`,
          describeError(err),
        );
      }),
    ),
  );
  await fallbackAlert(item).catch((err: unknown) =>
    console.error("[approvals] web alert failed", describeError(err)),
  );
}

/** Tell every notifier about a decision. Fire and forget; never throws. */
export function notifyDecided(event: DecidedApproval): void {
  for (const n of active())
    void n
      .decided(event)
      .catch((err: unknown) =>
        console.error(
          `[approvals] ${n.id} decided notification failed`,
          describeError(err),
        ),
      );
}

/** Tell every notifier an auto-approve window ended. Fire and forget; never throws. */
export function notifyWindowEnded(event: WindowEndedEvent): void {
  for (const n of active())
    if (n.windowEnded)
      void n
        .windowEnded(event)
        .catch((err: unknown) =>
          console.error(
            `[approvals] ${n.id} window-ended notification failed`,
            describeError(err),
          ),
        );
}

export function notifyExpired(id: string): void {
  for (const n of active())
    void n
      .expired(id)
      .catch((err: unknown) =>
        console.error(
          `[approvals] ${n.id} expired notification failed`,
          describeError(err),
        ),
      );
}

onExpired(({ requests, batches }) => {
  for (const id of [...requests, ...batches]) notifyExpired(id);
});
