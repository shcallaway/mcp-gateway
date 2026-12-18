/**
 * Commit-on-main check for promotes the judge could otherwise approve.
 *
 * The judge can't tell a routine promote from a promote of an unmerged
 * commit: the sha is masked in the args it sees and it has no repo access.
 * So code checks it first. The exec upstream's read-only `validateCommitSha`
 * (GitHub Compare API against monorepo `main`) says whether the sha is
 * reachable from main. Anything but a clean yes holds the call for the operator:
 * not on main, no sha, an error, a timeout, an unparsable answer.
 */

import { describeError } from "../log.js";
import { connFromRow } from "../mcp/conn.js";
import { executeOnUpstream } from "../mcp/upstream.js";
import { getOwnedUpstreamBySlug } from "../upstreams-service.js";

/** Operations that ship a commit: the only ones with a sha to check. */
const PROMOTE_OPERATIONS = new Set([
  "startPromoteWorkflow",
  "promoteDeployment",
]);
const EXEC_SLUG = "exec";
const CHECK_TIMEOUT_MS = 8_000;
const FOUND_TTL_MS = 10 * 60_000;
/** A commit that isn't on main yet may be merged a minute later: don't pin that answer for long. */
const MISSING_TTL_MS = 60_000;

export type MainCheck =
  | { ok: true }
  | {
      ok: false;
      reason: "commit not on main" | "couldn't verify";
      detail: string;
    };

/** Whether a gated call is a promote whose sha must be checked. */
export const isPromoteCall = (slug: string, operationId: string): boolean =>
  slug === EXEC_SLUG && PROMOTE_OPERATIONS.has(operationId);

const cache = new Map<string, { onMain: boolean; until: number }>();

function parseOnMain(text: string): boolean | null {
  const start = text.indexOf("{");
  const end = text.lastIndexOf("}");
  if (start < 0 || end <= start) return null;
  try {
    const body = JSON.parse(text.slice(start, end + 1)) as {
      result?: { onMain?: unknown };
    };
    return typeof body.result?.onMain === "boolean" ? body.result.onMain : null;
  } catch {
    return null;
  }
}

/** Is `sha` reachable from monorepo main? Never throws; a failure is `couldn't verify`. */
export async function checkShaOnMain(
  userId: string,
  sha: unknown,
): Promise<MainCheck> {
  const unverified = (detail: string): MainCheck => ({
    ok: false,
    reason: "couldn't verify",
    detail,
  });
  if (typeof sha !== "string" || !/^[0-9a-f]{40}$/.test(sha))
    return unverified("the call has no 40-character commit sha");

  const hit = cache.get(sha);
  if (hit && hit.until > Date.now())
    return hit.onMain
      ? { ok: true }
      : {
          ok: false,
          reason: "commit not on main",
          detail: `${sha.slice(0, 7)} is not reachable from main`,
        };

  try {
    const upstream = await getOwnedUpstreamBySlug(userId, EXEC_SLUG);
    if (!upstream || upstream.enabled === false)
      return unverified("the exec server is not available");
    const result = await Promise.race([
      executeOnUpstream(connFromRow(upstream), "validateCommitSha", { sha }),
      new Promise<never>((_, reject) =>
        setTimeout(
          () => reject(new Error(`timed out after ${CHECK_TIMEOUT_MS} ms`)),
          CHECK_TIMEOUT_MS,
        ).unref(),
      ),
    ]);
    const text = (result.content ?? [])
      .map((c) => (c.type === "text" ? (c as { text: string }).text : ""))
      .join("\n");
    if (result.isError === true)
      return unverified(`validateCommitSha failed: ${text.slice(0, 120)}`);
    const onMain = parseOnMain(text);
    if (onMain === null)
      return unverified("unreadable validateCommitSha answer");
    cache.set(sha, {
      onMain,
      until: Date.now() + (onMain ? FOUND_TTL_MS : MISSING_TTL_MS),
    });
    return onMain
      ? { ok: true }
      : {
          ok: false,
          reason: "commit not on main",
          detail: `${sha.slice(0, 7)} is not reachable from main`,
        };
  } catch (err) {
    return unverified(describeError(err).slice(0, 160));
  }
}

/**
 * The hold reason for a gated call the judge must not see, or null when the
 * call is not a promote or its commit is on main. Callers escalate on a string.
 */
export async function promoteHoldReason(call: {
  userId: string;
  slug: string;
  operationId: string;
  input: unknown;
}): Promise<string | null> {
  if (!isPromoteCall(call.slug, call.operationId)) return null;
  const sha = (call.input as { sha?: unknown } | null | undefined)?.sha;
  const check = await checkShaOnMain(call.userId, sha);
  return check.ok ? null : `${check.reason}: ${check.detail}`;
}
