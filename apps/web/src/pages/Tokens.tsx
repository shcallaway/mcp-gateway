import {
  ResourceList,
  Page,
  Button,
  Checkbox,
  Code,
  CodeBlock,
  ConfirmDialog,
  FormActions,
  Dialog,
  EmptyState,
  Field,
  ActionMessage,
  Input,
  PageSection,
  SecretReveal,
  SectionHeader,
  Select,
  Stack,
} from "@shcallaway/gui";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type {
  GatewayTokenCreated,
  GatewayTokenView,
  UpstreamView,
} from "shared";
import {
  gatewayTokenViewSchema,
  gatewayTokenCreatedSchema,
  upstreamViewSchema,
} from "shared";
import { z } from "zod";

import { api, apiTyped, API_URL } from "../lib/api";
import { pageStatus } from "../lib/page-status";
import { isNonEmpty } from "../lib/strings";
import { fmtDate, parseIpList } from "../lib/token-format";

const connectCommand = (token: string) =>
  `claude mcp add --transport http mcp-gateway ${API_URL}/mcp --header "Authorization: Bearer ${token}"`;

type TokenAccess = "execute" | "manage_gated" | "manage" | "agent";

const ACCESS_HINT: Record<TokenAccess, string> = {
  manage: "Can add, edit and remove servers over MCP. Expires after 7 days.",
  manage_gated:
    "Reads run directly; every change waits for your approval. Expires after 90 days.",
  agent:
    "Connect a local agent without access to hosted operations. Expires after 90 days.",
  execute:
    "Search and execute operations on your servers. Expires after 90 days.",
};

const isTokenAccess = (value: string): value is TokenAccess =>
  value === "execute" ||
  value === "manage_gated" ||
  value === "manage" ||
  value === "agent";

export function Tokens() {
  const queryClient = useQueryClient();
  const {
    data: rows = [],
    isLoading,
    isError,
    error: loadError,
    refetch,
  } = useQuery({
    queryKey: ["tokens"],
    queryFn: () => apiTyped("/api/tokens", z.array(gatewayTokenViewSchema)),
  });
  const { data: upstreams = [] } = useQuery({
    queryKey: ["upstreams"],
    queryFn: () => apiTyped("/api/upstreams", z.array(upstreamViewSchema)),
  });

  const [created, setCreated] = useState<GatewayTokenCreated | null>(null);
  const [revoking, setRevoking] = useState<GatewayTokenView | null>(null);
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<GatewayTokenView | null>(null);
  const invalidate = () =>
    queryClient.invalidateQueries({ queryKey: ["tokens"] });

  const revoke = useMutation({
    mutationFn: (id: string) => api(`/api/tokens/${id}`, { method: "DELETE" }),
    onSettled: () => {
      setRevoking(null);
      void invalidate();
    },
  });

  return (
    <Page
      title="Access tokens"
      description="A token is the single credential an MCP client needs to reach every connected server."
      action={
        <Button
          onClick={() => {
            setCreating(true);
          }}
        >
          Create token
        </Button>
      }
      status={pageStatus(isLoading, isError)}
      error={
        loadError
          ? `Couldn't load your tokens (${loadError.message}).`
          : undefined
      }
      onRetry={() => void refetch()}
    >
      <PageSection>
        {created && (
          <SecretReveal
            title="Token created"
            description="Copy it now. It won't be shown again."
            value={created.token}
          >
            <CodeBlock
              label="Connect Claude Code"
              value={connectCommand(created.token)}
              wrap
            />
          </SecretReveal>
        )}
        {rows.length === 0 ? (
          <EmptyState
            title="No active tokens"
            description="Create a token to connect an MCP client."
          />
        ) : (
          <TokenRows rows={rows} onEdit={setEditing} onRevoke={setRevoking} />
        )}
      </PageSection>

      <PageSection>
        <SectionHeader
          title="Connecting"
          description={
            <>
              The gateway speaks Streamable HTTP at <Code>{API_URL}/mcp</Code>{" "}
              and exposes two tools: <Code>search</Code> to discover operations
              across all your servers, and <Code>execute</Code> to run one (IDs
              look like <Code>spotify:playMusic</Code>).
            </>
          }
        />
      </PageSection>

      <CreateTokenFlow
        open={creating}
        onOpenChange={setCreating}
        upstreams={upstreams}
        onCreated={(token) => {
          setCreated(token);
          void invalidate();
        }}
      />

      <EditTokenFlow
        token={editing}
        onClose={() => {
          setEditing(null);
        }}
        onSaved={() => void invalidate()}
      />

      <ConfirmDialog
        open={revoking !== null}
        onOpenChange={(open) => {
          if (!open) setRevoking(null);
        }}
        title={`Revoke "${revoking?.name ?? ""}"?`}
        description="Clients using it lose access immediately."
        confirmLabel="Revoke"
        destructive
        loading={revoke.isPending}
        onConfirm={() => {
          if (revoking) revoke.mutate(revoking.id);
        }}
      />
    </Page>
  );
}

function TokenRows({
  rows,
  onEdit,
  onRevoke,
}: {
  rows: GatewayTokenView[];
  onEdit: (token: GatewayTokenView) => void;
  onRevoke: (token: GatewayTokenView) => void;
}) {
  return (
    <ResourceList
      aria-label="Access tokens"
      items={rows.map((t) => ({
        id: t.id,
        title: t.name,
        description: [
          `${t.prefix}…`,
          t.scopes.includes("manage") ? "Full management" : null,
          accessSummary(t),
          `Created ${fmtDate(t.createdAt)}`,
          `Last used ${isNonEmpty(t.lastUsedAt) ? fmtDate(t.lastUsedAt) : "never"}`,
          isNonEmpty(t.expiresAt)
            ? `Expires ${fmtDate(t.expiresAt)}`
            : "No expiry",
        ]
          .filter((part) => part !== null)
          .join(" · "),
        menu: [
          {
            label: "Edit",
            onSelect: () => {
              onEdit(t);
            },
          },
          {
            label: "Revoke",
            onSelect: () => {
              onRevoke(t);
            },
          },
        ],
      }))}
    />
  );
}

function CreateTokenFlow({
  open,
  onOpenChange,
  upstreams,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  upstreams: UpstreamView[];
  onCreated: (token: GatewayTokenCreated) => void;
}) {
  const [name, setName] = useState("");
  const [access, setAccess] = useState<TokenAccess>("execute");
  const [agent, setAgent] = useState(false);
  const [readOnly, setReadOnly] = useState(false);
  const [ipLock, setIpLock] = useState("");
  const [selectedSlugs, setSelectedSlugs] = useState<string[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  const create = useMutation({
    mutationFn: () =>
      apiTyped("/api/tokens", gatewayTokenCreatedSchema, {
        method: "POST",
        body: JSON.stringify({
          name,
          // Management rides the /mcp connection, so it implies execute.
          execute: access !== "agent",
          manage: access === "manage",
          manageGated: access === "manage_gated",
          agent: access === "agent" || agent,
          readOnly,
          ...(selectedSlugs === null ? {} : { upstreamSlugs: selectedSlugs }),
          ...(parseIpList(ipLock).length > 0
            ? { allowedCidrs: parseIpList(ipLock) }
            : {}),
        }),
      }),
    onSuccess: (token) => {
      onCreated(token);
      onOpenChange(false);
      setName("");
      setAccess("execute");
      setAgent(false);
      setReadOnly(false);
      setIpLock("");
      setSelectedSlugs(null);
      setError(null);
    },
    onError: (err) => {
      setError(err.message);
    },
  });

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Create token"
      footer={
        <FormActions
          form="create-token"
          submitLabel={create.isPending ? "Creating…" : "Create token"}
          submitting={create.isPending}
          submitDisabled={name.length === 0}
          onCancel={() => {
            onOpenChange(false);
          }}
        />
      }
    >
      <form
        id="create-token"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <Stack>
          <Field label="Name">
            <Input
              required
              placeholder="Claude Code on my laptop"
              value={name}
              onChange={(e) => {
                setName(e.target.value);
              }}
            />
          </Field>
          <Field label="Access" hint={ACCESS_HINT[access]}>
            <Select
              value={access}
              onChange={(e) => {
                const value = e.target.value;
                if (isTokenAccess(value)) setAccess(value);
              }}
            >
              <option value="execute">Search and execute</option>
              <option value="manage_gated">
                Search, execute and manage with approval
              </option>
              <option value="agent">Local agent only</option>
              <option value="manage">
                Search, execute and manage (no approval)
              </option>
            </Select>
          </Field>
          <>
            <CheckRow
              id="token-read-only"
              checked={readOnly}
              onChange={setReadOnly}
              label="Read-only"
              hint="Only operations marked read-only."
            />
            <CheckRow
              id="token-limit-servers"
              checked={selectedSlugs !== null}
              onChange={(v) => {
                setSelectedSlugs(v ? upstreams.map((up) => up.slug) : null);
              }}
              label="Selected servers"
              hint="Limit the token to the servers you tick below."
            />
            {selectedSlugs !== null &&
              upstreams.map((upstream) => (
                <CheckRow
                  key={upstream.id}
                  id={`token-server-${upstream.slug}`}
                  checked={selectedSlugs.includes(upstream.slug)}
                  onChange={(v) => {
                    setSelectedSlugs((current) => {
                      const list = current ?? [];
                      return v
                        ? [...new Set([...list, upstream.slug])]
                        : list.filter((slug) => slug !== upstream.slug);
                    });
                  }}
                  label={upstream.name}
                  hint={upstream.slug}
                />
              ))}
            <CheckRow
              id="token-agent"
              checked={access === "agent" || agent}
              disabled={access === "agent"}
              onChange={setAgent}
              label="Local agent"
              hint="Allow a local agent to connect (e.g. 1Password)."
            />
          </>
          <Field
            label="IP allowlist"
            optional
            hint="The token only works from these IPs or CIDR ranges. Leave empty for clients without a fixed IP."
          >
            <Input
              placeholder="203.0.113.7, 198.51.100.0/24"
              value={ipLock}
              onChange={(e) => {
                setIpLock(e.target.value);
              }}
            />
          </Field>
          <ActionMessage tone="error">{error}</ActionMessage>
        </Stack>
      </form>
    </Dialog>
  );
}

function EditTokenFlow({
  token,
  onClose,
  onSaved,
}: {
  token: GatewayTokenView | null;
  onClose: () => void;
  onSaved: () => void;
}) {
  const [editIps, setEditIps] = useState("");
  const [editError, setEditError] = useState<string | null>(null);
  const [editGated, setEditGated] = useState(false);
  // Start from the token being edited each time a different one is opened.
  const [seen, setSeen] = useState<GatewayTokenView | null>(null);
  if (token !== seen) {
    setSeen(token);
    if (token) {
      setEditIps(token.allowedCidrs?.join(", ") ?? "");
      setEditGated(token.scopes.includes("manage_gated"));
      setEditError(null);
    }
  }

  const updateIps = useMutation({
    mutationFn: ({
      id,
      cidrs,
      gated,
    }: {
      id: string;
      cidrs: string[];
      gated?: boolean;
    }) =>
      apiTyped(`/api/tokens/${id}`, gatewayTokenViewSchema, {
        method: "PATCH",
        body: JSON.stringify({
          allowedCidrs: cidrs.length > 0 ? cidrs : null,
          ...(gated === undefined ? {} : { manageGated: gated }),
        }),
      }),
    onSuccess: () => {
      onClose();
      setEditError(null);
      onSaved();
    },
    onError: (err) => {
      setEditError(err.message);
    },
  });

  return (
    <Dialog
      open={token !== null}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title={`Edit "${token?.name ?? ""}"`}
      footer={
        <FormActions
          form="edit-token"
          submitLabel="Save"
          submitting={updateIps.isPending}
          onCancel={onClose}
        />
      }
    >
      <form
        id="edit-token"
        onSubmit={(e) => {
          e.preventDefault();
          if (!token) return;
          updateIps.mutate({
            id: token.id,
            cidrs: parseIpList(editIps),
            ...(token.scopes.includes("manage") ||
            editGated === token.scopes.includes("manage_gated")
              ? {}
              : { gated: editGated }),
          });
        }}
      >
        <Stack>
          {token && !token.scopes.includes("manage") ? (
            <CheckRow
              id="edit-token-gated"
              checked={editGated}
              onChange={setEditGated}
              label="Manage servers with approval"
            />
          ) : null}
          <Field label="IP allowlist" optional hint="Empty means any IP.">
            <Input
              placeholder="203.0.113.7, 198.51.100.0/24"
              value={editIps}
              onChange={(e) => {
                setEditIps(e.target.value);
              }}
            />
          </Field>
          <ActionMessage tone="error">{editError}</ActionMessage>
        </Stack>
      </form>
    </Dialog>
  );
}

function CheckRow({
  id,
  checked,
  disabled,
  onChange,
  label,
  hint,
}: {
  id: string;
  checked: boolean;
  disabled?: boolean;
  onChange: (v: boolean) => void;
  label: string;
  hint?: string;
}) {
  return (
    <Field label={label} {...(hint === undefined ? {} : { hint })}>
      <Checkbox
        id={id}
        checked={checked}
        disabled={disabled}
        onCheckedChange={(v) => {
          onChange(v === true);
        }}
      />
    </Field>
  );
}

function accessLevel(t: GatewayTokenView): string {
  if (t.scopes.includes("manage")) return "Search, execute and manage";
  if (t.scopes.includes("manage_gated"))
    return "Search, execute, manage with approval";
  if (t.scopes.includes("execute")) return "Search and execute";
  return t.scopes.includes("agent") ? "Local agent only" : "No access";
}

/** One plain sentence of what the token may do, instead of a badge per scope. */
function accessSummary(t: GatewayTokenView): string {
  const level = accessLevel(t);
  const parts = [level];
  if (t.readOnly) parts.push("read-only");
  if (t.allowedUpstreamSlugs !== null)
    parts.push(
      `${t.allowedUpstreamSlugs.length} server${t.allowedUpstreamSlugs.length === 1 ? "" : "s"}`,
    );
  if (t.scopes.includes("agent") && level !== "Local agent only")
    parts.push("local agent");
  if (t.allowedCidrs !== null)
    parts.push(`only from ${t.allowedCidrs.join(", ")}`);
  return parts.join(" · ");
}
