import type { ApprovalPolicy } from "shared";

import { notifyPending } from "./notifier.js";
import type { RequestRow } from "./store.js";

/** Notify about a pending standalone request. */
export async function notifyRequest(
  req: RequestRow,
  policy: ApprovalPolicy | null,
): Promise<void> {
  return notifyPending({ kind: "request", request: req, policy });
}
