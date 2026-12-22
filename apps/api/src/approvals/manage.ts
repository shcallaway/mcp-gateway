/**
 * Approval-gated management for tokens holding the "manage_gated" scope.
 *
 * Reads (list_servers, test_server, get_notes, get_tailnet) run freely; every
 * change to the gateway's configuration is ALWAYS held for the owner's
 * decision, whatever the approval policies say (no policy can exempt it), and
 * needs enforcement (APPROVALS_MODE=enforce plus a registered passkey): in
 * shadow/off mode the change is refused rather than run unapproved.
 *
 * Risky changes need the "strong" (passkey) approval: removing a server,
 * changing where an existing server points or how it authenticates, tailnet
 * settings, and changing or removing a server's approval policy. A policy
 * change is validated against the policy schema before it's queued, and its
 * card shows a line-by-line before/after diff (`policy_diff`). It only takes
 * effect once the operator approves it with his passkey: execute.ts passes
 * `passkeyApproved` to update_server, which is the only way past the
 * policy step-up outside the approvals app.
 *
 * The approval card shows a purpose-built preview (slug, name, URL, auth type,
 * tailnet, notes; was/becomes for updates; key names chosen so jsonb
 * keeps "was" first) instead of the generic redacted
 * args, because the generic masker hides fields like authType. Secrets
 * (bearer tokens, OAuth client secrets, tailnet auth keys, secret-looking URL
 * query values) never appear in it.
 */

import {
  type ApprovalPolicyInput,
  networkOfInput,
  type UpstreamNetwork,
  upstreamUpdateSchema,
} from "shared";
import { z } from "zod";

import { truncate, wellFormed } from "../json-safe.js";
import {
  gatewayOpsCatalog,
  parseGatewayOpInput,
  resolveModeToken,
} from "../mcp/gateway-ops.js";
import { TailnetAccessError, tailnetView } from "../tailnet.js";
import {
  getOwnedUpstreamBySlug,
  toView,
  UpstreamServiceError,
} from "../upstreams-service.js";
import { ENABLED_MODES, isLoosening, ModeError, resolveTtl } from "./modes.js";
import { getPolicy } from "./policy-store.js";
import type { GateDecision } from "./policy.js";
import { looksSecret, SECRET_KEY } from "./redact.js";

/** Rule recorded on held management requests (not a policy; can't be edited). */
const MANAGE_GATED_RULE = "manage_gated: always (built in)";

const MASKED_NEW = "[new value, masked]";
const NOTES_PREVIEW = 1_500;

/**
 * Changes a manage_gated token may run WITHOUT approval (the operator's call,
 * an MCP client adds new MCP servers on its own). Only additive,
 * non-privileged steps: registering a NEW public (non-tailnet) upstream and
 * starting its OAuth sign-in. Removing, re-pointing, credential or policy
 * changes on existing servers, notes and tailnet settings stay held, and a
 * tailnet add stays held because it reaches the private network.
 */
export function isAutoApprovedManageChange(
  operationId: string,
  input: unknown,
): boolean {
  if (operationId === "connect_oauth") return true;
  // Back to the normal policy only tightens: no approval needed.
  if (operationId === "set_approval_mode")
    return (input as { mode?: unknown } | null | undefined)?.mode === "policy";
  if (operationId !== "add_server") return false;
  const added = (input ?? {}) as { network?: unknown; useTailnet?: unknown };
  // Only an explicit public network (or none at all, the default) runs
  // unattended; anything else, including an unrecognized value, is held.
  if (added.network !== undefined) return added.network === "public";
  return added.useTailnet === undefined || added.useTailnet === false;
}

/** Rule recorded on manage_gated changes that run without approval. */
const MANAGE_AUTO_RULE =
  "manage_gated: new public server / OAuth connect runs without approval (built in)";

/** Decision for an auto-approved manage change: overrides the gateway policy. */
export const MANAGE_AUTO_DECISION: GateDecision = {
  gated: false,
  rule: MANAGE_AUTO_RULE,
  strength: "any",
};

/** True for gateway:* ops that change configuration (not marked read-only). */
export function isManageChange(operationId: string): boolean {
  const op = gatewayOpsCatalog.find((o) => o.operation_id === operationId);
  return Boolean(op && op.read_only !== true);
}

/** URL with its password and secret-looking query values masked. */
function previewUrl(raw: string): string {
  try {
    const url = new URL(raw);
    if (url.password) url.password = "masked";
    for (const [key, value] of Array.from(url.searchParams.entries())) {
      if (SECRET_KEY.test(key) || looksSecret(value))
        url.searchParams.set(key, "masked");
    }
    // URLSearchParams turns a bare `?login` into `?login=`; keep the original
    // text when nothing was masked.
    return url.password || url.search !== new URL(raw).search
      ? url.toString()
      : raw;
  } catch {
    return looksSecret(raw) ? "[masked]" : truncate(raw, 300);
  }
}

function clip(text: string | null | undefined): string | null {
  if (text === null || text === undefined) return null;
  if (text.length <= NOTES_PREVIEW) return wellFormed(text);
  const head = truncate(text, NOTES_PREVIEW);
  return `${head}… [${text.length - head.length} more chars]`;
}

function plain(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  return looksSecret(value) ? "[masked]" : truncate(value, 200);
}

async function existing(userId: string, slug: string) {
  const row = await getOwnedUpstreamBySlug(userId, slug);
  if (!row)
    throw new UpstreamServiceError(`no server with slug "${slug}"`, 404);
  return row;
}

function serverSummary(row: Awaited<ReturnType<typeof existing>>) {
  const view = toView(row);
  return {
    slug: view.slug,
    name: view.name,
    url:
      typeof view.url === "string" && view.url !== ""
        ? previewUrl(view.url)
        : null,
    auth_type: view.authType,
    network: view.network,
    enabled: view.enabled,
  };
}

const updateInput = z.strictObject({
  slug: z.string().min(1),
  patch: upstreamUpdateSchema,
});

/** Fields of update_server whose change needs the strong approval. */
const STRONG_UPDATE_FIELDS = [
  "url",
  "authToken",
  "oauthClientId",
  "oauthClientSecret",
  "oauthRedirectMode",
  "oauthLoopbackPort",
  "network",
  "keepCredentials",
] as const;

/** Servers added by earlier items of the same batch (not in the DB yet). */
export type PendingAdds = Map<
  string,
  { name: string; url: string; authType: string; network: UpstreamNetwork }
>;

export interface ManageHold {
  decision: GateDecision;
  /** Approval-card preview (already secret-free). */
  preview: Record<string, unknown>;
}

type HoldFn = (
  strength: "any" | "strong",
  preview: Record<string, unknown>,
) => ManageHold;

async function holdAddServer(
  userId: string,
  input: unknown,
  hold: HoldFn,
  pendingAdds: PendingAdds | undefined,
): Promise<ManageHold> {
  const v = input as {
    slug: string;
    name: string;
    url: string;
    authType: string;
    network?: UpstreamNetwork;
    useTailnet?: boolean;
    description?: string;
    notes?: string;
    authToken?: string;
    oauthClientId?: string;
    oauthClientSecret?: string;
    oauthRedirectMode?: string;
    oauthLoopbackPort?: number;
    approval?: unknown;
  };
  if (
    pendingAdds?.has(v.slug) === true ||
    (await getOwnedUpstreamBySlug(userId, v.slug))
  )
    throw new UpstreamServiceError(
      `a server with slug "${v.slug}" already exists`,
      409,
    );
  return hold("any", {
    slug: v.slug,
    name: v.name,
    url: previewUrl(v.url),
    auth_type: v.authType,
    network: networkOfInput(v) ?? "public",
    description: v.description ?? null,
    notes: clip(v.notes),
    ...(typeof v.oauthRedirectMode === "string" && v.oauthRedirectMode !== ""
      ? { oauth_redirect_mode: v.oauthRedirectMode }
      : {}),
    ...(typeof v.oauthLoopbackPort === "number" && v.oauthLoopbackPort !== 0
      ? { oauth_loopback_port: v.oauthLoopbackPort }
      : {}),
    ...(typeof v.authToken === "string" && v.authToken !== ""
      ? { bearer_token: MASKED_NEW }
      : {}),
    ...(typeof v.oauthClientId === "string" && v.oauthClientId !== ""
      ? { oauth_client_id: plain(v.oauthClientId) }
      : {}),
    ...(typeof v.oauthClientSecret === "string" && v.oauthClientSecret !== ""
      ? { oauth_client_secret: MASKED_NEW }
      : {}),
    ...(v.approval !== undefined && v.approval !== null
      ? { approval_policy: v.approval }
      : {}),
  });
}

const previewIfUrl = (value: unknown) =>
  typeof value === "string" ? previewUrl(value) : value;

async function holdUpdateServer(
  userId: string,
  input: unknown,
  hold: HoldFn,
): Promise<ManageHold> {
  // Parsing validates `approval` against the policy schema, so an invalid
  // policy is rejected here and never queued.
  const { slug, patch } = updateInput.parse(input);
  const row = await existing(userId, slug);
  const before = toView(row);
  const changes: Record<string, { was: unknown; becomes: unknown }> = {};
  let policyPreview: Record<string, unknown> | undefined;
  if (patch.approval !== undefined) {
    const was = await getPolicy(userId, row.slug);
    const becomes = patch.approval ?? null;
    const diff = policyDiff(was, becomes);
    if (diff.length > 0) {
      policyPreview = {
        policy_diff: diff,
        approval_policy: { was, becomes },
      };
      changes.approval_policy = {
        was: was ? "[policy, see policy_diff]" : "[none]",
        becomes: becomes ? "[policy, see policy_diff]" : "[removed]",
      };
    }
  }
  const compare = (
    field: string,
    was: unknown,
    next: unknown,
    show: (value: unknown) => unknown = (value) => value,
  ) => {
    if (next === undefined || next === was) return;
    changes[field] = { was: show(was), becomes: show(next) };
  };
  compare("slug", before.slug, patch.slug);
  compare("name", before.name, patch.name);
  compare("description", before.description, patch.description);
  compare("notes", before.notes, patch.notes, (value) =>
    typeof value === "string" ? clip(value) : value,
  );
  compare("url", before.url, patch.url, previewIfUrl);
  compare("network", before.network, networkOfInput(patch));
  compare("enabled", before.enabled, patch.enabled);
  compare(
    "oauth_redirect_mode",
    before.oauthRedirectMode,
    patch.oauthRedirectMode,
  );
  compare(
    "oauth_loopback_port",
    before.oauthLoopbackPort,
    patch.oauthLoopbackPort,
  );
  if (
    patch.keepCredentials === true &&
    (patch.url !== undefined || networkOfInput(patch) !== undefined)
  )
    changes.credentials = {
      was: "[stored]",
      becomes: "[kept across the move]",
    };
  if (patch.authToken !== undefined)
    changes.bearer_token = {
      was:
        typeof row.authTokenCiphertext === "string" &&
        row.authTokenCiphertext !== ""
          ? "[set]"
          : "[none]",
      becomes: MASKED_NEW,
    };
  if (patch.oauthClientId !== undefined)
    changes.oauth_client_id = {
      was:
        typeof row.oauthClientInfoCiphertext === "string" &&
        row.oauthClientInfoCiphertext !== ""
          ? "[stored client]"
          : "[none]",
      becomes: plain(patch.oauthClientId),
    };
  if (patch.oauthClientSecret !== undefined)
    changes.oauth_client_secret = {
      was:
        typeof row.oauthClientInfoCiphertext === "string" &&
        row.oauthClientInfoCiphertext !== ""
          ? "[stored client]"
          : "[none]",
      becomes: MASKED_NEW,
    };
  if (Object.keys(changes).length === 0)
    throw new UpstreamServiceError(
      `update_server for "${slug}" changes nothing; nothing was queued.`,
      400,
    );
  // Policy changes are the approval barrier itself: always passkey.
  const strong =
    policyPreview !== undefined ||
    STRONG_UPDATE_FIELDS.some((field) => {
      // `network` may arrive as the deprecated useTailnet boolean.
      if (
        (field === "network" ? networkOfInput(patch) : patch[field]) ===
        undefined
      )
        return false;
      if (field === "url") return patch.url !== before.url;
      if (field === "network") return networkOfInput(patch) !== before.network;
      if (field === "oauthRedirectMode")
        return patch.oauthRedirectMode !== before.oauthRedirectMode;
      if (field === "oauthLoopbackPort")
        return patch.oauthLoopbackPort !== before.oauthLoopbackPort;
      if (field === "keepCredentials") return patch.keepCredentials === true;
      return true;
    });
  return hold(strong ? "strong" : "any", {
    server: serverSummary(row),
    changes,
    ...policyPreview,
  });
}

async function holdRemoveServer(
  userId: string,
  input: unknown,
  hold: HoldFn,
): Promise<ManageHold> {
  const { slug } = input as { slug: string };
  return hold("strong", {
    server: serverSummary(await existing(userId, slug)),
  });
}

async function holdSetNotes(
  userId: string,
  input: unknown,
  hold: HoldFn,
): Promise<ManageHold> {
  const { slug, notes } = input as { slug: string; notes: string | null };
  const row = await existing(userId, slug);
  return hold("any", {
    server: serverSummary(row),
    changes: { notes: { was: clip(row.notes), becomes: clip(notes) } },
  });
}

async function holdSetTailnet(
  userId: string,
  input: unknown,
  hold: HoldFn,
): Promise<ManageHold> {
  const v = input as {
    enabled?: boolean;
    authKey?: string | null;
    hostname?: string;
  };
  let current: { enabled: boolean; hostname: string | null } | null = null;
  try {
    current = await tailnetView(userId);
  } catch (err) {
    if (!(err instanceof TailnetAccessError)) throw err;
    throw new UpstreamServiceError(err.message, 403);
  }
  const changes: Record<string, { was: unknown; becomes: unknown }> = {};
  if (v.enabled !== undefined)
    changes.enabled = { was: current.enabled, becomes: v.enabled };
  if (v.hostname !== undefined)
    changes.hostname = { was: current.hostname, becomes: v.hostname };
  if (v.authKey !== undefined)
    changes.auth_key = {
      was: "[write-only]",
      becomes: v.authKey === null ? "[cleared]" : MASKED_NEW,
    };
  if (Object.keys(changes).length === 0)
    throw new UpstreamServiceError(
      "set_tailnet changes nothing; nothing was queued.",
      400,
    );
  return hold("strong", { changes });
}

async function holdSetApprovalMode(
  userId: string,
  input: unknown,
  hold: HoldFn,
): Promise<ManageHold> {
  const v = input as {
    token: string;
    mode: "policy" | "read-only" | "auto" | "yolo";
    ttl?: string;
    server?: string;
  };
  const token = await resolveModeToken(userId, v.token);
  if (typeof v.server === "string" && v.server !== "")
    await existing(userId, v.server);
  if (!isLoosening(v.mode))
    return hold("any", {
      token: token.name,
      becomes: "policy (normal approvals)",
    });
  if (!ENABLED_MODES.includes(v.mode))
    throw new UpstreamServiceError(`${v.mode} mode is not enabled yet`, 400);
  let seconds: number;
  try {
    seconds = resolveTtl(v.mode, v.ttl);
  } catch (err) {
    if (err instanceof ModeError)
      throw new UpstreamServiceError(err.message, 400);
    throw err;
  }
  return hold("strong", {
    token: token.name,
    becomes: v.mode,
    server: v.server ?? "every server",
    lasts: `${Math.round(seconds / 60)} minutes from approval, then back to normal approvals`,
    never_applies_to: "gateway:* operations and calls held for management",
  });
}

async function holdConnectOauth(
  userId: string,
  input: unknown,
  hold: HoldFn,
  pendingAdds: PendingAdds | undefined,
): Promise<ManageHold> {
  const { slug } = input as { slug: string };
  const added = pendingAdds?.get(slug);
  if (added && !(await getOwnedUpstreamBySlug(userId, slug))) {
    if (added.authType !== "oauth")
      throw new UpstreamServiceError(
        `"${slug}" is not an oauth server; nothing was queued.`,
        400,
      );
    return hold("any", {
      server: {
        slug,
        name: added.name,
        url: previewUrl(added.url),
        auth_type: added.authType,
        network: added.network,
        added_earlier_in_this_batch: true,
      },
      after_approval:
        "returns an authorize_url the operator opens to grant consent",
    });
  }
  const row = await existing(userId, slug);
  if (row.authType !== "oauth")
    throw new UpstreamServiceError(
      `"${slug}" is not an oauth server; nothing was queued.`,
      400,
    );
  return hold("any", {
    server: {
      ...serverSummary(row),
      oauth_redirect_mode: toView(row).oauthRedirectMode,
    },
    after_approval:
      "returns an authorize_url the operator opens to grant consent",
  });
}

/**
 * Validate one gated management change and describe it for the approval
 * card. Throws UpstreamServiceError (shown to the agent, nothing created)
 * for invalid input (including an invalid approval policy), unknown servers
 * and no-op updates.
 */
export async function manageHold(
  userId: string,
  operationId: string,
  rawInput: unknown,
  pendingAdds?: PendingAdds,
): Promise<ManageHold> {
  const input = parseGatewayOpInput(operationId, rawInput);
  const hold: HoldFn = (strength, preview) => ({
    decision: { gated: true, rule: MANAGE_GATED_RULE, strength },
    preview: { change: operationId.replace(/_/g, " "), ...preview },
  });

  switch (operationId) {
    case "add_server":
      return holdAddServer(userId, input, hold, pendingAdds);
    case "update_server":
      return holdUpdateServer(userId, input, hold);
    case "remove_server":
      return holdRemoveServer(userId, input, hold);
    case "set_notes":
      return holdSetNotes(userId, input, hold);
    case "set_tailnet":
      return holdSetTailnet(userId, input, hold);
    case "set_approval_mode":
      return holdSetApprovalMode(userId, input, hold);
    case "connect_oauth":
      return holdConnectOauth(userId, input, hold, pendingAdds);
    default:
      // Any future write op is gated too (fail closed), with the generic
      // strong approval until it gets a purpose-built preview.
      return hold("strong", {
        input_keys: Object.keys(input ?? {}),
      });
  }
}

/** Flatten a policy into ordered `path: value` entries for diffing. */
function policyEntries(
  policy: ApprovalPolicyInput | null,
): Map<string, string> {
  const out = new Map<string, string>();
  if (!policy) return out;
  const { tools, ...rest } = policy;
  for (const [key, value] of Object.entries(rest))
    if (value !== undefined) out.set(key, JSON.stringify(value));
  for (const [name, rule] of Object.entries(tools ?? {}))
    out.set(`tools[${JSON.stringify(name)}]`, JSON.stringify(rule));
  return out;
}

/**
 * Readable line diff of two policies for the approval card: "- path: old"
 * for removed/changed entries, "+ path: new" for added/changed ones. Empty
 * when the policies are equivalent (the change is a no-op).
 */
function policyDiff(
  was: ApprovalPolicyInput | null,
  becomes: ApprovalPolicyInput | null,
): string[] {
  const a = policyEntries(was);
  const b = policyEntries(becomes);
  const lines: string[] = [];
  for (const [path, value] of a)
    if (b.get(path) !== value) lines.push(`- ${path}: ${value}`);
  for (const [path, value] of b)
    if (a.get(path) !== value) lines.push(`+ ${path}: ${value}`);
  if ((was === null) === (becomes === null) && lines.length === 0) return [];
  if (was === null) lines.unshift("(no policy before)");
  if (becomes === null)
    lines.push("(policy removed: nothing on this server needs approval)");
  return lines;
}
