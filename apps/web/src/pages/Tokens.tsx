import {
  AppPage,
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

  const [name, setName] = useState("");
  const [access, setAccess] = useState<
    "execute" | "manage_gated" | "manage" | "agent"
  >("execute");
  const [agent, setAgent] = useState(false);
  const [readOnly, setReadOnly] = useState(false);
  const [ipLock, setIpLock] = useState("");
  const [editingIps, setEditingIps] = useState<GatewayTokenView | null>(null);
  const [editIps, setEditIps] = useState("");
  const [editError, setEditError] = useState<string | null>(null);
  const [selectedSlugs, setSelectedSlugs] = useState<string[] | null>(null);
  const [created, setCreated] = useState<GatewayTokenCreated | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [revoking, setRevoking] = useState<GatewayTokenView | null>(null);
  const [creating, setCreating] = useState(false);
  const [editGated, setEditGated] = useState(false);
  const invalidate = () =>
    queryClient.invalidateQueries({ queryKey: ["tokens"] });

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
      setCreated(token);
      setCreating(false);
      setName("");
      setAccess("execute");
      setAgent(false);
      setReadOnly(false);
      setIpLock("");
      setSelectedSlugs(null);
      setError(null);
      void invalidate();
    },
    onError: (err) => setError(err.message),
  });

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
      setEditingIps(null);
      setEditError(null);
      void invalidate();
    },
    onError: (err) => setEditError(err.message),
  });

  const revoke = useMutation({
    mutationFn: (id: string) => api(`/api/tokens/${id}`, { method: "DELETE" }),
    onSettled: () => {
      setRevoking(null);
      void invalidate();
    },
  });

  const connectCommand = (token: string) =>
    `claude mcp add --transport http mcp-gateway ${API_URL}/mcp --header "Authorization: Bearer ***"`;

  return (
    <AppPage
      title="Access tokens"
      description="A token is the single credential an MCP client needs to reach every connected server."
      actions={<Button onClick={() => setCreating(true)}>Create token</Button>}
      status={isLoading ? "loading" : isError ? "error" : "ready"}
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
              <Button onClick={() => setCreating(true)}>Create token</Button>
            </EmptyStateActions>
          </EmptyState>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead className="hidden md:table-cell">Access</TableHead>
                <TableHead className="hidden lg:table-cell">Created</TableHead>
                <TableHead className="hidden sm:table-cell">
                  Last used
                </TableHead>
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
                    <Code className="text-xs text-muted-foreground">
                      {t.prefix}…
                    </Code>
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
                    {t.lastUsedAt ? fmtDate(t.lastUsedAt) : "Never"}
                  </TableCell>
                  <TableCell className="hidden text-muted-foreground sm:table-cell">
                    {t.expiresAt ? fmtDate(t.expiresAt) : "No expiry"}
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
                            setEditingIps(t);
                            setEditIps(t.allowedCidrs?.join(", ") ?? "");
                            setEditGated(t.scopes.includes("manage_gated"));
                            setEditError(null);
                          }}
                        >
                          Edit
                        </DropdownMenuItem>
                        <DropdownMenuSeparator />
                        <DropdownMenuItem
                          variant="destructive"
                          onSelect={() => setRevoking(t)}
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

      <Dialog
        open={creating}
        onOpenChange={setCreating}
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
                onChange={(e) => setName(e.target.value)}
              />
            </Field>
            <Field
              label="Access"
              hint={
                access === "manage"
                  ? "Can add, edit and remove servers over MCP. Expires after 7 days."
                  : access === "manage_gated"
                    ? "Reads run directly; every change waits for your approval. Expires after 90 days."
                    : access === "agent"
                      ? "Connect a local agent without access to hosted operations. Expires after 90 days."
                      : "Search and execute operations on your servers. Expires after 90 days."
              }
            >
              <Select
                value={access}
                onChange={(e) => {
                  const value = e.target.value;
                  if (
                    value === "execute" ||
                    value === "manage_gated" ||
                    value === "manage" ||
                    value === "agent"
                  )
                    setAccess(value);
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
                onChange={(v) =>
                  setSelectedSlugs(v ? upstreams.map((up) => up.slug) : null)
                }
                label="Only selected servers"
              />
              {selectedSlugs !== null &&
                upstreams.map((upstream) => (
                  <div className="ml-6" key={upstream.id}>
                    <CheckRow
                      id={`token-server-${upstream.slug}`}
                      checked={selectedSlugs.includes(upstream.slug)}
                      onChange={(v) =>
                        setSelectedSlugs((current) => {
                          const list = current ?? [];
                          return v
                            ? [...new Set([...list, upstream.slug])]
                            : list.filter((slug) => slug !== upstream.slug);
                        })
                      }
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
                onChange={(e) => setIpLock(e.target.value)}
              />
            </Field>
            <ActionMessage tone="error">{error}</ActionMessage>
          </Stack>
        </form>
      </Dialog>

      <Dialog
        open={editingIps !== null}
        onOpenChange={(open) => {
          if (!open) setEditingIps(null);
        }}
        title={`Edit "${editingIps?.name ?? ""}"`}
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
            if (!editingIps) return;
            updateIps.mutate({
              id: editingIps.id,
              cidrs: parseIpList(editIps),
              ...(editingIps.scopes.includes("manage") ||
              editGated === editingIps.scopes.includes("manage_gated")
                ? {}
                : { gated: editGated }),
            });
          }}
        >
          <Stack>
            {editingIps && !editingIps.scopes.includes("manage") ? (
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
                onChange={(e) => setEditIps(e.target.value)}
              />
            </Field>
            <ActionMessage tone="error">{editError}</ActionMessage>
          </Stack>
        </form>
      </Dialog>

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
    </AppPage>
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
        onCheckedChange={(v) => onChange(v === true)}
        className="mt-0.5"
      />
      <Label htmlFor={id} className="font-normal">
        {label}
      </Label>
    </div>
  );
}

/** One plain sentence of what the token may do, instead of a badge per scope. */
function accessSummary(t: GatewayTokenView): string {
  const parts = [
    t.scopes.includes("manage")
      ? "Search, execute and manage"
      : t.scopes.includes("manage_gated")
        ? "Search, execute, manage with approval"
        : t.scopes.includes("execute")
          ? "Search and execute"
          : t.scopes.includes("agent")
            ? "Local agent only"
            : "No access",
  ];
  if (t.readOnly) parts.push("read-only");
  if (t.allowedUpstreamSlugs !== null)
    parts.push(
      `${t.allowedUpstreamSlugs.length} server${t.allowedUpstreamSlugs.length === 1 ? "" : "s"}`,
    );
  if (t.scopes.includes("agent") && parts[0] !== "Local agent only")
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
