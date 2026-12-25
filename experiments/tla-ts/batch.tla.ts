// Two ordered items: a gated request and an ungated sibling. Model calls as
// inert counters; no upstreams, secrets, or product code execute here.
const approvalPageCap = 200; // packages/shared/src/approvals-api.ts:185–188
const recoverWithoutRestart = false; // no periodic running-batch recovery

type Item = "pending" | "approved" | "claimed" | "done" | "failed" | "skipped";
let size = 0;
let batch: "absent" | "pending" | "running" | "terminal" = "absent";
let first: Item = "pending";
let second: Item = "pending";
let active = false;
let restarted = false;
let storageFaultUsed = false;
let storageAvailable = true;
let callsFirst = 0;
let callsSecond = 0;

// batch.ts:488–489; collapse 1–200 items to two execution classes.
export function submit(count: 2 | 100 | 101 | 200) {
  if (batch !== "absent") return;
  size = count;
  batch = "pending";
}

// Approval, durable running status, and in-process kickoff.
export function approve() {
  if (batch !== "pending" || size > approvalPageCap) return;
  batch = "running";
  first = "approved";
  second = "approved";
  active = true;
}

// Atomic claims, followed separately by the modeled upstream call.
export function claimFirst() {
  if (!active || first !== "approved") return;
  first = "claimed";
}
export function callFirst(ok: boolean) {
  if (!active || first !== "claimed") return;
  callsFirst += 1;
  first = ok ? "done" : "failed";
}
export function claimSecond() {
  if (!active || first !== "done" || second !== "approved") return;
  second = "claimed";
}
export function callSecond(ok: boolean) {
  if (!active || second !== "claimed") return;
  callsSecond += 1;
  second = ok ? "done" : "failed";
}
export function skipTail() {
  if (!active || first !== "failed" || second !== "approved") return;
  second = "skipped";
}
export function finish() {
  if (!active || (first !== "done" && first !== "failed")) return;
  if (second !== "done" && second !== "failed" && second !== "skipped") return;
  batch = "terminal";
  active = false;
}

// batch.ts:1303–1305,1328–1340: failure at first runner read, before a claim.
export function failInitialRead() {
  if (!active || first !== "approved" || storageFaultUsed || restarted) return;
  storageFaultUsed = true;
  storageAvailable = false;
  active = false;
}
export function storageRecovers() {
  if (storageAvailable) return;
  storageAvailable = true;
  if (recoverWithoutRestart && batch === "running") active = true;
}
// batch.ts:1343–1352; recover on boot. One restart boundary suffices here.
export function restart() {
  if (batch !== "running" || restarted || !storageAvailable) return;
  restarted = true;
  active = true;
  if (first === "claimed") first = "failed";
  if (second === "claimed") second = "failed";
}

export const fullBatchCanBeSelected = () =>
  batch !== "pending" || size <= approvalPageCap;
export const atMostOnce = () => callsFirst <= 1 && callsSecond <= 1;
export const ordered = () =>
  callsSecond === 0 || (first === "done" && callsFirst === 1);
export const terminalHasNoUnfinishedItems = () =>
  batch !== "terminal" ||
  ((first === "done" || first === "failed") &&
    (second === "done" || second === "failed" || second === "skipped"));
// Safety proxy for no stranding: once storage is back, work must have a runner
// (or a scheduled retry, if the modeled recovery is enabled). No fairness claim.
export const noOrphanAfterStorageRecovers = () =>
  batch !== "running" || !storageAvailable || active;
