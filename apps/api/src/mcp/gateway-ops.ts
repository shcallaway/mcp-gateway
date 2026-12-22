/**
 * The built-in "gateway" pseudo-server: configuration operations exposed
 * through the MCP connection itself, for tokens holding the "manage" scope
 * (run directly) or "manage_gated" (reads run, changes wait for approval:
 * approvals/manage.ts).
 * Implemented locally (never proxied); reuses the same service functions as
 * the dashboard REST API.
 */

import { and, eq, isNull } from "drizzle-orm";
import type { CatalogOperation } from "shared";
import {
  approvalModeSchema,
  tailnetSettingsUpdateSchema,
  upstreamCreateSchema,
  upstreamUpdateSchema,
} from "shared";
import { z } from "zod";

import { backtestInputSchema, judgeBacktest } from "../approvals/backtest.js";
import {
  enableMode,
  endModes,
  isLoosening,
  listActiveModes,
  ModeError,
  resolveTtl,
  ENABLED_MODES,
} from "../approvals/modes.js";
import { loadPolicies } from "../approvals/policy-store.js";
import { db } from "../db/client.js";
import { gatewayTokens } from "../db/schema.js";
import {
  TailnetAccessError,
  tailnetView,
  updateTailnetSettings,
} from "../tailnet.js";
import { startOauth, testUpstream } from "../upstreams-connect.js";
import {
  UpstreamServiceError,
  createUpstream,
  deleteUpstream,
  getOwnedUpstreamBySlug,
  listUpstreams,
  toView,
  updateUpstream,
} from "../upstreams-service.js";
import { connFromRow } from "./conn.js";
import { getCatalog } from "./upstream.js";

export interface GatewayOpOptions {
  /**
   * Set only by approvals/execute.ts for a request the owner approved with
   * a passkey: lets update_server change an existing approval policy and
   * set_approval_mode turn a loosened mode on.
   */
  passkeyApproved?: boolean;
  /** The approval that allowed this call (who decided, through which frontend). */
  approval?: { id: string; decidedBy: string | null; via: string | null };
}

interface GatewayOp {
  id: string;
  description: string;
  readOnly: boolean;
  destructive: boolean;
  schema: z.ZodType;
  handler: (
    userId: string,
    input: unknown,
    options?: GatewayOpOptions,
  ) => Promise<unknown>;
}

const bySlug = z.strictObject({
  slug: z.string().min(1).describe("Slug of a configured server"),
});

async function requireBySlug(userId: string, input: unknown) {
  const { slug } = bySlug.parse(input ?? {});
  const row = await getOwnedUpstreamBySlug(userId, slug);
  if (!row)
    throw new UpstreamServiceError(`no server with slug "${slug}"`, 404);
  return row;
}

/** Surface tailnet admin/ownership refusals as a clean 403, not a crash. */
async function tailnetAccess<T>(run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (err) {
    if (err instanceof TailnetAccessError)
      throw new UpstreamServiceError(err.message, 403);
    throw err;
  }
}

const setApprovalModeSchema = z.strictObject({
  token: z
    .string()
    .min(1)
    .describe("Name or id of the gateway access token the mode applies to"),
  mode: approvalModeSchema.describe(
    "policy = back to normal; read-only = upstream-marked reads skip approval; auto = a judge model approves " +
      "or escalates; yolo = everything runs (never gateway:* operations)",
  ),
  ttl: z
    .string()
    .optional()
    .describe(
      'How long the mode lasts, e.g. "30m", "1h", "7d". Defaults: read-only 7d, auto 24h, yolo 1h (max 8h)',
    ),
  server: z
    .string()
    .min(1)
    .optional()
    .describe("Limit the mode to one server slug (default: every server)"),
});

/** Find the live access token a mode applies to, by id or exact name. */
export async function resolveModeToken(userId: string, ref: string) {
  const rows = await db
    .select({ id: gatewayTokens.id, name: gatewayTokens.name })
    .from(gatewayTokens)
    .where(
      and(eq(gatewayTokens.userId, userId), isNull(gatewayTokens.revokedAt)),
    );
  const byId = rows.find((r) => r.id === ref);
  if (byId) return byId;
  const byName = rows.filter((r) => r.name === ref);
  if (byName.length === 1) return byName[0] as (typeof rows)[number];
  throw new UpstreamServiceError(
    byName.length > 1
      ? `several access tokens are named "${ref}"; pass the token id`
      : `no live access token "${ref}"`,
    404,
  );
}

const OPS: GatewayOp[] = [
  {
    id: "list_servers",
    description:
      "List all MCP servers configured on this gateway account, including auth type and connection state.",
    readOnly: true,
    destructive: false,
    schema: z.strictObject({}),
    handler: async (userId) => {
      const policies = await loadPolicies(userId);
      return {
        servers: (await listUpstreams(userId)).map((row) => ({
          ...toView(row),
          approval: policies.get(row.slug) ?? null,
        })),
        gateway_approval: policies.get("gateway") ?? null,
      };
    },
  },
  {
    id: "add_server",
    description:
      "Register a new upstream MCP server. authType: 'bearer' (provide authToken), 'none' (public), or 'oauth' " +
      "(optionally provide oauthClientId/oauthClientSecret for providers without dynamic registration; then run connect_oauth). " +
      "An optional description (what the server does) is shown to agents in `search`. " +
      "Set network (public | org | personal; default public) to choose how the gateway dials it: org = the Organization tailnet, personal = the personal tailnet (configured MagicDNS suffixes only). A tailnet server whose tailnet is down errors; it never falls back to a public dial. useTailnet is a deprecated alias (true = org). " +
      "New operations appear in `search` namespaced as '<slug>:<operation>'. " +
      "Optional `approval` sets the tool-approval policy: {default: none|writes|all, tools: {<name or glob>: " +
      "never|always|writes|{when: {arg, equals|matches|in}}}, strength: any|strong}. Exact name > glob > default; " +
      "`writes` gates any tool not marked readOnlyHint.",
    readOnly: false,
    destructive: false,
    schema: upstreamCreateSchema,
    handler: async (userId, input) => ({
      server: toView(
        await createUpstream(userId, upstreamCreateSchema.parse(input ?? {})),
      ),
    }),
  },
  {
    id: "update_server",
    description:
      "Update a configured server by slug. Accepts any of: slug, name, description (null clears), url, authToken, " +
      "oauthClientId/oauthClientSecret, oauthRedirectMode (gateway|loopback), oauthLoopbackPort (loopback callback port for clients pre-registered on a fixed port; null = default), network (public|org|personal), keepCredentials (true keeps the stored bearer token or OAuth tokens when url/network changes, for a host that fronts the same app such as a tailnet rename; passkey approval), enabled, approval (tool-approval policy; null removes it). " +
      "With an approval-gated (manage_gated) token, an approval change always waits for the operator's passkey " +
      "approval and the card shows a before/after diff of the policy.",
    readOnly: false,
    destructive: false,
    schema: z.strictObject({
      slug: z.string().min(1),
      patch: upstreamUpdateSchema,
    }),
    handler: async (userId, input, options) => {
      const { slug, patch } = z
        .strictObject({ slug: z.string().min(1), patch: upstreamUpdateSchema })
        .parse(input ?? {});
      const row = await getOwnedUpstreamBySlug(userId, slug);
      if (!row)
        throw new UpstreamServiceError(`no server with slug "${slug}"`, 404);
      return {
        server: toView(
          await updateUpstream(row, patch, {
            passkeyApproved: options?.passkeyApproved === true,
          }),
        ),
      };
    },
  },
  {
    id: "remove_server",
    description:
      "Remove a configured server by slug. Its operations disappear from the gateway immediately.",
    readOnly: false,
    destructive: true,
    schema: bySlug,
    handler: async (userId, input) => {
      const row = await requireBySlug(userId, input);
      await deleteUpstream(row);
      return { removed: row.slug };
    },
  },
  {
    id: "test_server",
    description:
      "Test connectivity to a configured server by slug; reports its operation count and dialect.",
    readOnly: true,
    destructive: false,
    schema: bySlug,
    handler: async (userId, input) =>
      testUpstream(await requireBySlug(userId, input)),
  },
  {
    id: "get_notes",
    description:
      "Read a server's usage documentation: operator-curated `notes` and the server's own published " +
      "`instructions` (from its MCP initialize, when reachable). Read before set_notes — set_notes replaces the whole note.",
    readOnly: true,
    destructive: false,
    schema: bySlug,
    handler: async (userId, input) => {
      const row = await requireBySlug(userId, input);
      let instructions: string | undefined;
      try {
        instructions = (await getCatalog(connFromRow(row))).instructions;
      } catch {
        // Unreachable server: notes are still useful on their own.
      }
      return {
        slug: row.slug,
        notes: row.notes,
        ...(typeof instructions === "string" && instructions !== ""
          ? { instructions }
          : {}),
      };
    },
  },
  {
    id: "set_notes",
    description:
      "Save usage notes for a server (null clears). Notes are durable operational knowledge surfaced to every " +
      "gateway client: in `search` results (server_notes) and appended to failed `execute` calls. Record hard-won " +
      "quirks tersely — exact enum values, required-but-unobvious params, endpoint gotchas — not narratives. " +
      "REPLACES the entire note: call get_notes first and merge to preserve existing content.",
    readOnly: false,
    destructive: false,
    schema: z.strictObject({
      slug: z.string().min(1).describe("Slug of a configured server"),
      notes: z
        .string()
        .max(4000)
        .nullable()
        .describe(
          "Full replacement note text (markdown, ≤4000 chars); null clears",
        ),
    }),
    handler: async (userId, input) => {
      const { slug, notes } = z
        .strictObject({
          slug: z.string().min(1),
          notes: z.string().max(4000).nullable(),
        })
        .parse(input ?? {});
      const row = await getOwnedUpstreamBySlug(userId, slug);
      if (!row)
        throw new UpstreamServiceError(`no server with slug "${slug}"`, 404);
      const updated = await updateUpstream(row, { notes });
      return { slug: updated.slug, notes: updated.notes };
    },
  },
  {
    id: "get_tailnet",
    description:
      "Read the gateway's Tailscale connections. Top-level fields describe the organization connection (enabled flag, whether an " +
      "auth key is stored — write-only —, hostname, live status); `networks` reports the org and personal " +
      "outbound networks side by side (configured, status, error, node name/IPs, allowed host suffixes). The organization " +
      "connection is owned by the user who configured it; the personal one is env-configured and reserved for that user.",
    readOnly: true,
    destructive: false,
    schema: z.strictObject({}),
    handler: (userId) => tailnetAccess(() => tailnetView(userId)),
  },
  {
    id: "set_tailnet",
    description:
      "Update the gateway's Tailscale connection: enabled, authKey (write-only; null clears), hostname. Applies " +
      "immediately — enabling joins the tailnet with the stored key, disabling disconnects — and returns the " +
      "resulting status. The first user to write claims ownership; other users are refused.",
    readOnly: false,
    destructive: false,
    schema: tailnetSettingsUpdateSchema,
    handler: (userId, input) =>
      tailnetAccess(() =>
        updateTailnetSettings(
          userId,
          tailnetSettingsUpdateSchema.parse(input ?? {}),
        ),
      ),
  },
  {
    id: "get_approval_mode",
    description:
      "Approval modes currently on (per access token: mode, server scope, expiry, who approved it). A token with no entry " +
      "is on its normal approval policies.",
    readOnly: true,
    destructive: false,
    schema: z.strictObject({}),
    handler: async (userId) => ({ modes: await listActiveModes(userId) }),
  },
  {
    id: "judge_backtest",
    description:
      "Replay the operator's decided approval history (default 90 days) through auto mode's judge model and report where it " +
      "would have approved, especially on calls he denied. Pass batches:true to replay decided batches instead (share that would run on their own, 0 denied batches approved, busiest hours; synthetic:true adds the risky synthetic batches). Read-only; spends a few hundred small-model calls.",
    readOnly: true,
    destructive: false,
    schema: backtestInputSchema,
    handler: async (userId, input) => judgeBacktest(userId, input),
  },
  {
    id: "set_approval_mode",
    description:
      "Set how one access token's gated calls are handled for a limited time. Turning on read-only, auto or yolo " +
      "is always held for the operator's passkey and expires on its own (read-only 7d, auto 24h, yolo 1h up to 8h); " +
      "mode `policy` (back to normal) runs at once without approval. No mode ever applies to gateway:* operations, " +
      "so a session can't change its own mode. Prefer asking the operator before proposing a loosened mode; never retry a denied one.",
    readOnly: false,
    destructive: false,
    schema: setApprovalModeSchema,
    handler: async (userId, input, options) => {
      const v = setApprovalModeSchema.parse(input ?? {});
      const token = await resolveModeToken(userId, v.token);
      const serverSlug = v.server ?? "";
      if (v.mode === "policy") {
        const ended = await endModes({
          userId,
          credentialId: token.id,
          ...(typeof v.server === "string" && v.server !== ""
            ? { serverSlug }
            : {}),
          reason: "reverted",
        });
        return { token: token.name, mode: "policy", ended };
      }
      if (!isLoosening(v.mode) || options?.passkeyApproved !== true)
        throw new UpstreamServiceError(
          `turning on ${v.mode} needs the operator's passkey approval`,
          403,
        );
      if (!ENABLED_MODES.includes(v.mode))
        throw new UpstreamServiceError(
          `${v.mode} mode is not enabled yet`,
          400,
        );
      if (
        typeof v.server === "string" &&
        v.server !== "" &&
        !(await getOwnedUpstreamBySlug(userId, v.server))
      )
        throw new UpstreamServiceError(
          `no server with slug "${v.server}"`,
          404,
        );
      let ttlSeconds: number;
      try {
        ttlSeconds = resolveTtl(v.mode, v.ttl);
      } catch (err) {
        if (err instanceof ModeError)
          throw new UpstreamServiceError(err.message, 400);
        throw err;
      }
      return {
        mode: await enableMode({
          userId,
          credential: { id: token.id, label: token.name },
          mode: v.mode,
          serverSlug,
          ttlSeconds,
          setBy: options.approval?.decidedBy ?? userId,
          via: options.approval?.via ?? "web",
          approvalRequestId: options.approval?.id ?? null,
        }),
      };
    },
  },
  {
    id: "connect_oauth",
    description:
      "Begin the OAuth authorization flow for an oauth-type server. Returns an authorize_url that a human must open " +
      "in a browser to grant consent; the gateway stores tokens automatically when the callback completes. " +
      "For loopback-mode servers (providers that reject the gateway callback) the owner must finish in the dashboard " +
      "by pasting the address of the page that fails to load after consent.",
    readOnly: false,
    destructive: false,
    schema: bySlug,
    handler: async (userId, input) => {
      const row = await requireBySlug(userId, input);
      const result = await startOauth(row);
      if (result.connected === true) return { connected: true };
      return result.redirectMode === "loopback"
        ? {
            authorize_url: result.url,
            redirect_mode: "loopback",
            next_step:
              "Open the URL signed in to the gateway dashboard, approve, then paste the address of the page that fails to load into the server's Finish sign-in box on the dashboard. Don't paste it into chat.",
          }
        : { authorize_url: result.url };
    },
  },
];

export const gatewayOpsCatalog: CatalogOperation[] = OPS.map((op) => ({
  operation_id: op.id,
  description: op.description,
  read_only: op.readOnly,
  destructive: op.destructive,
  input_schema: z.toJSONSchema(op.schema),
}));

function findOp(operationId: string): GatewayOp {
  const op = OPS.find((o) => o.id === operationId);
  if (!op) {
    throw new UpstreamServiceError(
      `Unknown gateway operation "${operationId}". Valid: ${OPS.map((o) => o.id).join(", ")}`,
      404,
    );
  }
  return op;
}

/** Validate a gateway:* op's input against its schema (UpstreamServiceError 400/404). */
export function parseGatewayOpInput(
  operationId: string,
  input: unknown,
): unknown {
  const parsed = findOp(operationId).schema.safeParse(input ?? {});
  if (!parsed.success) {
    throw new UpstreamServiceError(
      `Invalid input for "gateway:${operationId}": ${z.prettifyError(parsed.error)}`,
      400,
    );
  }
  return parsed.data;
}

export async function executeGatewayOp(
  userId: string,
  operationId: string,
  input: unknown,
  options?: GatewayOpOptions,
): Promise<unknown> {
  const op = findOp(operationId);
  return op.handler(userId, parseGatewayOpInput(operationId, input), options);
}
