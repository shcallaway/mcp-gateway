import { createHash } from "node:crypto";

import { and, desc, eq } from "drizzle-orm";
/**
 * Web Push notifier (PRDs/Approvals app, "Notifier bus"): wakes the approvals
 * browser or PWA when a request or batch is held. One adapter on the same
 * bus as Discord and the signed webhooks, so it only announces; the decision
 * still goes through the Frontend API (policy, strength and passkeys apply).
 *
 * - Subscriptions live in push_subscriptions (one row per browser install,
 *   keys sealed), registered through POST /approvals/api/v1/push/subscriptions.
 * - Payloads are minimal: a fixed title, `agent · server:tool` (a batch shows
 *   `N calls`) and the app path. No args, previews or batch titles.
 * - Decided and expired events send nothing: iOS requires every push to show
 *   a visible notification (silent pushes get the subscription revoked), so
 *   an "approved" follow-up would be a second banner. A stale notification
 *   opens the request, which shows its final state.
 * - A push service answering 404/410 deletes the row. Endpoints are limited
 *   to the browsers' push services, since the gateway POSTs to them.
 */
import type { PushDevicesV1 } from "shared";
import webpush from "web-push";
import { z } from "zod";

import { config } from "../config.js";
import { open, seal } from "../crypto.js";
import { db } from "../db/client.js";
import { pushSubscriptions } from "../db/schema.js";
import { parseJsonWith, prop } from "../guards.js";
import { describeError } from "../log.js";
import { isNonEmpty } from "../strings.js";
import type {
  ApprovalNotifier,
  PendingApproval,
  WindowEndedEvent,
} from "./notifier.js";

/** Hosts (exact or `.suffix`) of the push services Apple, Google, Mozilla and Microsoft run. */
const PUSH_HOSTS = [
  ".push.apple.com",
  "fcm.googleapis.com",
  ".push.services.mozilla.com",
  ".notify.windows.com",
];

/** Approvals expire after 6 h; a push the device missed past that is moot. */
const TTL_SECONDS = 6 * 60 * 60;
const TIMEOUT_MS = 5_000;

export const pushEnabled = () => config.vapid !== null;
export const vapidPublicKey = () => config.vapid?.publicKey ?? null;

/** True for an https URL on a known push service (no userinfo, no port games). */
export function isPushEndpoint(endpoint: string): boolean {
  let url: URL;
  try {
    url = new URL(endpoint);
  } catch {
    return false;
  }
  if (url.protocol !== "https:" || url.username || url.password) return false;
  if (url.port && url.port !== "443") return false;
  const host = url.hostname.toLowerCase();
  return PUSH_HOSTS.some((h) =>
    h.startsWith(".") ? host.endsWith(h) : host === h,
  );
}

const pushKeysSchema = z.object({ p256dh: z.string(), auth: z.string() });
export type PushKeys = z.infer<typeof pushKeysSchema>;

export interface PushMessage {
  title: string;
  body: string;
  /** App path the notification opens (same origin as the service worker). */
  url: string;
  /** Replaces an earlier notification with the same tag. */
  tag: string;
}

const clip = (value: string, max = 120) =>
  value.length > max ? `${value.slice(0, max - 1)}…` : value;

/** The notification for a held request or batch. */
function messageFor(item: PendingApproval): PushMessage {
  if (item.kind === "request") {
    const req = item.request;
    return {
      title: "Approval needed",
      // A call the AI reviewer held says why, so the phone shows what to look at.
      body: isNonEmpty(req.judgeReason)
        ? `${clip(`${req.credentialLabel} · ${req.operationId}`)}\n${clip(req.judgeReason, 140)}`
        : clip(`${req.credentialLabel} · ${req.operationId}`),
      url: `/r/${encodeURIComponent(req.id)}`,
      tag: req.id,
    };
  }
  const batch = item.batch;
  const n = batch.gatedCount;
  // The AI reviewer's flags (approvals/batch.ts item previews): say how many
  // and why the first, so the phone shows what to look at.
  const flagged = batch.itemsPreview.filter(
    (p) => p.judge?.verdict === "escalate",
  );
  const head = clip(
    `${batch.credentialLabel} · ${n} ${n === 1 ? "call" : "calls"}`,
  );
  return {
    title: "Approval needed",
    body: flagged[0]?.judge
      ? `${head}\nAI flagged ${flagged.length}: ${clip(flagged[0].judge.reason, 120)}`
      : head,
    url: `/b/${encodeURIComponent(batch.id)}`,
    tag: batch.id,
  };
}

/**
 * The one push an auto-approve window sends: when it ends. Calls it waved
 * through send nothing. Opens the app's inbox.
 */
function windowEndedMessage(event: WindowEndedEvent): PushMessage {
  const n = event.calls;
  return {
    title: "Auto-approve ended",
    body: `${n} ${n === 1 ? "call" : "calls"} ran`,
    url: "/",
    tag: `auto-approve:${event.windowId}`,
  };
}

/** Add or refresh this install's subscription (idempotent per endpoint). */
export async function saveSubscription(input: {
  userId: string;
  endpoint: string;
  keys: PushKeys;
  origin: string | null;
  label?: string | undefined;
}): Promise<number> {
  const keysSealed = seal(JSON.stringify(input.keys));
  await db
    .insert(pushSubscriptions)
    .values({
      id: `psub_${crypto.randomUUID()}`,
      userId: input.userId,
      endpoint: input.endpoint,
      keysSealed,
      origin: input.origin,
      label: input.label,
    })
    .onConflictDoUpdate({
      target: pushSubscriptions.endpoint,
      set: {
        userId: input.userId,
        keysSealed,
        origin: input.origin,
        ...(input.label !== undefined ? { label: input.label } : {}),
      },
    });
  return countSubscriptions(input.userId);
}

/** Legacy subscriptions predate device labels; only report what the provider tells us. */
function legacyDeviceLabel(endpoint: string): string {
  const host = new URL(endpoint).hostname;
  if (host.endsWith(".push.apple.com")) return "Apple device";
  if (host === "fcm.googleapis.com") return "Chrome or Chromium browser";
  if (host.endsWith(".push.services.mozilla.com")) return "Firefox";
  if (host.endsWith(".notify.windows.com")) return "Microsoft Edge";
  return "Unknown browser";
}

export async function listPushDevices(userId: string): Promise<PushDevicesV1> {
  const rows = await db
    .select({
      endpoint: pushSubscriptions.endpoint,
      label: pushSubscriptions.label,
      createdAt: pushSubscriptions.createdAt,
    })
    .from(pushSubscriptions)
    .where(eq(pushSubscriptions.userId, userId))
    .orderBy(desc(pushSubscriptions.createdAt));
  return {
    devices: rows
      .filter((row) => isPushEndpoint(row.endpoint))
      .map((row) => ({
        fingerprint: createHash("sha256").update(row.endpoint).digest("hex"),
        label: row.label ?? legacyDeviceLabel(row.endpoint),
        created_at: row.createdAt.toISOString(),
      })),
  };
}

export async function deleteSubscription(
  userId: string,
  endpoint: string,
): Promise<number> {
  await db
    .delete(pushSubscriptions)
    .where(
      and(
        eq(pushSubscriptions.userId, userId),
        eq(pushSubscriptions.endpoint, endpoint),
      ),
    );
  return countSubscriptions(userId);
}

async function countSubscriptions(userId: string): Promise<number> {
  const rows = await db
    .select({ id: pushSubscriptions.id })
    .from(pushSubscriptions)
    .where(eq(pushSubscriptions.userId, userId));
  return rows.length;
}

export interface PushOutcome {
  sent: number;
  failed: number;
  removed: number;
}

type SubscriptionRow = typeof pushSubscriptions.$inferSelect;

async function sendOne(
  row: SubscriptionRow,
  payload: string,
): Promise<"sent" | "failed" | "removed"> {
  const vapid = config.vapid;
  if (!vapid) return "failed";
  try {
    const keys = parseJsonWith(pushKeysSchema, open(row.keysSealed));
    await webpush.sendNotification({ endpoint: row.endpoint, keys }, payload, {
      TTL: TTL_SECONDS,
      urgency: "high",
      timeout: TIMEOUT_MS,
      vapidDetails: {
        subject: vapid.subject,
        publicKey: vapid.publicKey,
        privateKey: vapid.privateKey,
      },
    });
    await db
      .update(pushSubscriptions)
      .set({ lastOkAt: new Date() })
      .where(eq(pushSubscriptions.id, row.id));
    return "sent";
  } catch (err) {
    const status = prop(err, "statusCode");
    if (status === 404 || status === 410) {
      await db
        .delete(pushSubscriptions)
        .where(eq(pushSubscriptions.id, row.id));
      return "removed";
    }
    console.error(
      `[approvals:push] send failed (${typeof status === "number" ? status : "no status"})`,
      describeError(err),
    );
    return "failed";
  }
}

/** Send a message to a user's installs (or just one endpoint). */
export async function sendPush(
  userId: string,
  message: PushMessage,
  endpoint?: string,
): Promise<PushOutcome> {
  const rows = await db
    .select()
    .from(pushSubscriptions)
    .where(
      isNonEmpty(endpoint)
        ? and(
            eq(pushSubscriptions.userId, userId),
            eq(pushSubscriptions.endpoint, endpoint),
          )
        : eq(pushSubscriptions.userId, userId),
    );
  const payload = JSON.stringify(message);
  const results = await Promise.all(
    rows
      .filter((row) => isPushEndpoint(row.endpoint))
      .map((row) => sendOne(row, payload)),
  );
  return {
    sent: results.filter((r) => r === "sent").length,
    failed: results.filter((r) => r === "failed").length,
    removed: results.filter((r) => r === "removed").length,
  };
}

export const TEST_MESSAGE: PushMessage = {
  title: "Approvals",
  body: "Notifications are on for this device.",
  url: "/",
  tag: "test",
};

export const webpushNotifier: ApprovalNotifier = {
  id: "webpush",
  enabled: pushEnabled,
  pending(item) {
    const id = item.kind === "request" ? item.request.id : item.batch.id;
    const userId =
      item.kind === "request" ? item.request.userId : item.batch.userId;
    // Fire and forget: the held call's reply never waits on a push service.
    void sendPush(userId, messageFor(item))
      .then((o) => {
        console.log(
          `[approvals:push] ${id} sent=${o.sent} failed=${o.failed} removed=${o.removed}`,
        );
      })
      .catch((err: unknown) => {
        console.error("[approvals:push] pending failed", describeError(err));
      });
    // Not an actionable card: the web alert fallback still runs.
    return Promise.resolve(false);
  },
  // iOS needs every push to be visible, so decisions send nothing (see header).
  async decided() {
    // Nothing to send: see the header.
  },
  async expired() {
    // Nothing to send: see the header.
  },
  async windowEnded(event) {
    const o = await sendPush(event.userId, windowEndedMessage(event));
    console.log(
      `[approvals:push] window ${event.windowId} ended (${event.reason}) sent=${o.sent} failed=${o.failed} removed=${o.removed}`,
    );
  },
};
