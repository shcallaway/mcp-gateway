import {
  Page,
  Badge,
  Button,
  Checkbox,
  Code,
  CodeBlock,
  ConfirmDialog,
  Dialog,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  EmptyState,
  EmptyStateActions,
  EmptyStateDescription,
  EmptyStateTitle,
  Field,
  ActionMessage,
  Input,
  Label,
  PageSection,
  SecretReveal,
  SectionHeader,
  Select,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@shcallaway/gui";
import { MoreHorizontal } from "@shcallaway/gui/icons";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type {
  GatewayTokenCreated,
  GatewayTokenView,
  UpstreamView,
} from "shared";

import { api, API_URL } from "../lib/api";
import { pageStatus } from "../lib/page-status";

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
    queryFn: () => api<GatewayTokenView[]>("/api/tokens"),
  });
  const { data: upstreams = [] } = useQuery({
    queryKey: ["upstreams"],
    queryFn: () => api<UpstreamView[]>("/api/upstreams"),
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
      actions={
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
          <EmptyState>
            <EmptyStateTitle>No active tokens</EmptyStateTitle>
            <EmptyStateDescription>
              Create a token to connect an MCP client.
            </EmptyStateDescription>
            <EmptyStateActions>
              <Button
                onClick={() => {
                  setCreating(true);
                }}
              >
                Create token
              </Button>
            </EmptyStateActions>
          </EmptyState>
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
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Name</TableHead>
          <TableHead className="hidden md:table-cell">Access</TableHead>
          <TableHead className="hidden lg:table-cell">Created</TableHead>
          <TableHead className="hidden sm:table-cell">Last used</TableHead>
          <TableHead className="hidden sm:table-cell">Expires</TableHead>
          <TableHead>
            <span className="sr-only">Actions</span>
          </TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((t) => (
          <TableRow key={t.id}>
            <TableCell className="max-w-0 min-w-40 whitespace-normal">
              <div className="flex flex-wrap items-center gap-x-2">
                <span className="font-medium">{t.name}</span>
                {t.scopes.includes("manage") && (
                  <Badge tone="warning">full management</Badge>
                )}
              </div>
              <Code className="text-xs text-muted-foreground">{t.prefix}…</Code>
              <div className="text-xs text-muted-foreground md:hidden">
                {accessSummary(t)}
              </div>
            </TableCell>
            <TableCell className="hidden whitespace-normal text-muted-foreground md:table-cell">
              {accessSummary(t)}
            </TableCell>
            <TableCell className="hidden text-muted-foreground lg:table-cell">
              {fmtDate(t.createdAt)}
            </TableCell>
            <TableCell className="hidden text-muted-foreground sm:table-cell">
              {typeof t.lastUsedAt === "string" && t.lastUsedAt !== ""
                ? fmtDate(t.lastUsedAt)
                : "Never"}
            </TableCell>
            <TableCell className="hidden text-muted-foreground sm:table-cell">
              {typeof t.expiresAt === "string" && t.expiresAt !== ""
                ? fmtDate(t.expiresAt)
                : "No expiry"}
            </TableCell>
            <TableCell className="w-px">
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button
                    size="icon"
                    variant="ghost"
                    aria-label={`Actions for ${t.name}`}
                  >
                    <MoreHorizontal />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  <DropdownMenuItem
                    onSelect={() => {
                      onEdit(t);
                    }}
                  >
                    Edit
                  </DropdownMenuItem>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem
                    variant="destructive"
                    onSelect={() => {
                      onRevoke(t);
                    }}
                  >
                    Revoke
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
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
      api<GatewayTokenCreated>("/api/tokens", {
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
        <Button
          type="submit"
          form="create-token"
          loading={create.isPending}
          disabled={name.length === 0}
        >
          {create.isPending ? "Creating…" : "Create token"}
        </Button>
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
          <Stack gap="sm">
            <Label>Limits</Label>
            <CheckRow
              id="token-read-only"
              checked={readOnly}
              onChange={setReadOnly}
              label="Read-only: only operations marked read-only"
            />
            <CheckRow
              id="token-limit-servers"
              checked={selectedSlugs !== null}
              onChange={(v) => {
                setSelectedSlugs(v ? upstreams.map((up) => up.slug) : null);
              }}
              label="Only selected servers"
            />
            {selectedSlugs !== null &&
              upstreams.map((upstream) => (
                <div className="ml-6" key={upstream.id}>
                  <CheckRow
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
                    label={`${upstream.name} (${upstream.slug})`}
                  />
                </div>
              ))}
            <CheckRow
              id="token-agent"
              checked={access === "agent" || agent}
              disabled={access === "agent"}
              onChange={setAgent}
              label="Allow a local agent to connect (e.g. 1Password)"
            />
          </Stack>
          <Field
            label="IP allowlist (optional)"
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
      api<GatewayTokenView>(`/api/tokens/${id}`, {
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
        <Button type="submit" form="edit-token" loading={updateIps.isPending}>
          Save
        </Button>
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
          <Field label="IP allowlist" hint="Empty means any IP.">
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
}: {
  id: string;
  checked: boolean;
  disabled?: boolean;
  onChange: (v: boolean) => void;
  label: string;
}) {
  return (
    <div className="flex items-start gap-2">
      <Checkbox
        id={id}
        checked={checked}
        disabled={disabled}
        onCheckedChange={(v) => {
          onChange(v === true);
        }}
        className="mt-0.5"
      />
      <Label htmlFor={id} className="font-normal">
        {label}
      </Label>
    </div>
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

/** One date format for every credential date: "Dec 15, 2026". */
function fmtDate(iso: string): string {
  return new Date(iso).toLocaleDateString("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
  });
}

/** Split a comma/space/newline separated IP list. */
function parseIpList(value: string): string[] {
  return value
    .split(/[\s,]+/)
    .map((part) => part.trim())
    .filter(Boolean);
}
