import {
  Alert,
  AlertDescription,
  Badge,
  Button,
  Code,
  ConfirmDialog,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  EmptyState,
  EmptyStateActions,
  EmptyStateDescription,
  EmptyStateTitle,
  ListPage,
  type ListStatus,
  FilterBar,
  ActionMessage,
  Inline,
  Input,
  Label,
  StatStrip,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  ToggleGroup,
  ToggleGroupItem,
} from "@shcallaway/gui";
import { MoreHorizontal } from "@shcallaway/gui/icons";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Fragment, useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import type {
  OauthStartResult,
  UpstreamTestResult,
  UpstreamView,
} from "shared";

import { api } from "../lib/api";
import {
  HEALTH_LABEL,
  HEALTH_TONE,
  timeAgo,
  useUpstreams,
} from "../lib/upstreams";
import { ServerDetail, TestOutcome } from "./ServerDetail";
import { ServerForm } from "./ServerForm";

export function Upstreams() {
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const {
    data: rows = [],
    isLoading,
    error: loadError,
    refetch,
  } = useUpstreams();

  const [editing, setEditing] = useState<UpstreamView | "new" | null>(null);
  const [removing, setRemoving] = useState<UpstreamView | null>(null);
  const [testResults, setTestResults] = useState<
    Record<string, UpstreamTestResult | "testing">
  >({});
  const [banner, setBanner] = useState<{
    kind: "ok" | "error";
    text: string;
  } | null>(null);
  const [browsing, setBrowsing] = useState<string | null>(null);
  // Loopback sign-in pages opened this session, so the paste box can offer
  // the link again if the browser blocked the new tab.
  const [signInLinks, setSignInLinks] = useState<Record<string, string>>({});

  // Surface the result of an OAuth redirect (?oauth=connected|error).
  useEffect(() => {
    const oauth = searchParams.get("oauth");
    if (!oauth) return;
    const slug = searchParams.get("upstream");
    if (oauth === "connected") {
      setBanner({
        kind: "ok",
        text: `OAuth connection${slug ? ` to ${slug}` : ""} completed. Checking it now…`,
      });
      // The API re-checks the server right after connecting; pick that up.
      setTimeout(
        () => void queryClient.invalidateQueries({ queryKey: ["upstreams"] }),
        4000,
      );
    } else {
      const reason = searchParams.get("reason") ?? "";
      setBanner({
        kind: "error",
        text: `OAuth connection${slug ? ` to ${slug}` : ""} failed: ${
          OAUTH_FAILURE[reason] ?? "unexpected error"
        }. Click Connect to try again.`,
      });
    }
    // Drop only the OAuth params — keep any search query (?q=) in place.
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        for (const k of ["oauth", "upstream", "reason"]) next.delete(k);
        return next;
      },
      { replace: true },
    );
  }, [searchParams, setSearchParams, queryClient]);

  // The search box writes ?q= (so a search survives reloads and is linkable);
  // match it against every field shown on the card. The input is driven by
  // local state: router navigations are async, so binding it straight to the
  // URL drops keystrokes when typing fast.
  const [searchText, setSearchText] = useState(searchParams.get("q") ?? "");
  const searchRef = useRef<HTMLInputElement>(null);
  const query = searchText.trim();
  const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
  const attentionOnly = searchParams.get("attention") === "1";
  const attentionCount = rows.filter((u) => u.attention).length;
  const shownRows = rows
    .filter((u) => {
      if (attentionOnly && !u.attention) return false;
      if (terms.length === 0) return true;
      const haystack = [
        u.name,
        u.slug,
        u.description,
        u.notes,
        u.url,
        u.transport === "agent" ? "local agent" : null,
        u.authType,
        u.enabled ? null : "disabled",
        HEALTH_LABEL[u.health.status],
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return terms.every((t) => haystack.includes(t));
    })
    // Problems first; otherwise keep the server's (creation) order.
    .toSorted((a, b) => Number(b.attention) - Number(a.attention));

  const setAttentionOnly = (on: boolean) =>
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (on) next.set("attention", "1");
        else next.delete("attention");
        return next;
      },
      { replace: true },
    );

  const updateSearch = (value: string) => {
    setSearchText(value);
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (value) next.set("q", value);
        else next.delete("q");
        return next;
      },
      { replace: true },
    );
  };
  const clearSearch = () => updateSearch("");

  // Press "/" anywhere on the page to jump to the search box.
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.key !== "/" || e.metaKey || e.ctrlKey || e.altKey) return;
      const el = e.target as HTMLElement | null;
      if (
        el &&
        (el.tagName === "INPUT" ||
          el.tagName === "TEXTAREA" ||
          el.tagName === "SELECT" ||
          el.isContentEditable)
      )
        return;
      e.preventDefault();
      searchRef.current?.focus();
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const browsingServer = rows.find((u) => u.id === browsing) ?? null;
  const status: ListStatus = isLoading
    ? "loading"
    : loadError
      ? "error"
      : rows.length === 0
        ? "empty"
        : shownRows.length === 0
          ? "no-results"
          : "ready";

  const invalidate = () =>
    queryClient.invalidateQueries({ queryKey: ["upstreams"] });

  const toggle = useMutation({
    mutationFn: (u: UpstreamView) =>
      api(`/api/upstreams/${u.id}`, {
        method: "PATCH",
        body: JSON.stringify({ enabled: !u.enabled }),
      }),
    onSettled: invalidate,
  });

  const remove = useMutation({
    mutationFn: (id: string) =>
      api(`/api/upstreams/${id}`, { method: "DELETE" }),
    onSettled: () => {
      setRemoving(null);
      void invalidate();
    },
  });

  async function test(id: string) {
    setTestResults((r) => ({ ...r, [id]: "testing" }));
    const result = await api<UpstreamTestResult>(`/api/upstreams/${id}/test`, {
      method: "POST",
    }).catch((err): UpstreamTestResult => ({ ok: false, error: err.message }));
    setTestResults((r) => ({ ...r, [id]: result }));
    // The test recorded fresh health; refresh badges and the nav count.
    void invalidate();
  }

  async function connect(u: UpstreamView) {
    setBanner(null);
    // Loopback sign-in keeps this page open (the paste box lives here), so
    // the provider opens in a new tab. Open it now, inside the click, so
    // mobile browsers don't block it as a popup.
    const tab =
      u.oauthRedirectMode === "loopback" ? window.open("", "_blank") : null;
    if (tab) tab.opener = null;
    try {
      const result = await api<OauthStartResult>(
        `/api/upstreams/${u.id}/oauth/start`,
        { method: "POST" },
      );
      if (result.url && result.redirectMode === "loopback") {
        const url = result.url;
        setSignInLinks((links) => ({ ...links, [u.id]: url }));
        if (tab) tab.location.href = url;
        else window.open(url, "_blank", "noopener");
        void invalidate();
      } else if (result.url) {
        tab?.close();
        window.location.href = result.url;
      } else if (result.connected) {
        tab?.close();
        setBanner({ kind: "ok", text: "Already authorized." });
        void invalidate();
      }
    } catch (err) {
      tab?.close();
      setBanner({
        kind: "error",
        text: err instanceof Error ? err.message : String(err),
      });
    }
  }

  async function finishSignIn(u: UpstreamView, callbackUrl: string) {
    await api(`/api/upstreams/${u.id}/oauth/complete`, {
      method: "POST",
      body: JSON.stringify({ callback_url: callbackUrl }),
    });
    setSignInLinks(({ [u.id]: _done, ...rest }) => rest);
    setBanner({
      kind: "ok",
      text: `OAuth connection to ${u.slug} completed. Checking it now…`,
    });
    void invalidate();
    setTimeout(() => void invalidate(), 4000);
  }

  return (
    <ListPage
      title="Connected servers"
      description="Remote MCP servers — plus local ones relayed by an agent — exposed through your gateway connection."
      actions={<Button onClick={() => setEditing("new")}>Add server</Button>}
      status={status}
      error={
        loadError
          ? `Couldn't load your servers (${loadError.message}).`
          : undefined
      }
      onRetry={() => void refetch()}
      filters={
        <FilterBar
          search={{
            ref: searchRef,
            "aria-label": "Search servers",
            placeholder: "Search servers",
            value: searchText,
            onChange: (e) => updateSearch(e.target.value),
            onKeyDown: (e) => {
              if (e.key === "Escape") {
                updateSearch("");
                e.currentTarget.blur();
              }
            },
          }}
          trailing={
            query
              ? `${shownRows.length} of ${rows.length} servers match`
              : undefined
          }
        >
          {(attentionCount > 0 || attentionOnly) && (
            <ToggleGroup
              type="single"
              aria-label="Filter servers"
              value={attentionOnly ? "attention" : "all"}
              onValueChange={(v) => {
                if (v) setAttentionOnly(v === "attention");
              }}
              className="w-fit"
            >
              <ToggleGroupItem value="all">All ({rows.length})</ToggleGroupItem>
              <ToggleGroupItem value="attention">
                Needs attention ({attentionCount})
              </ToggleGroupItem>
            </ToggleGroup>
          )}
        </FilterBar>
      }
      emptyState={
        <EmptyState>
          <EmptyStateTitle>No servers yet</EmptyStateTitle>
          <EmptyStateDescription>
            Add your first MCP server — you'll need its <Code>/mcp</Code> URL
            and either a bearer token or an OAuth-capable endpoint.
          </EmptyStateDescription>
        </EmptyState>
      }
      noResultsState={
        attentionOnly && attentionCount === 0 ? (
          <EmptyState>
            <EmptyStateTitle>No connections need attention</EmptyStateTitle>
            <EmptyStateDescription>
              Nothing needs attention right now.
            </EmptyStateDescription>
            <EmptyStateActions>
              <Button variant="outline" onClick={() => setAttentionOnly(false)}>
                Show all servers
              </Button>
            </EmptyStateActions>
          </EmptyState>
        ) : (
          <EmptyState>
            <EmptyStateTitle>No servers match "{query}"</EmptyStateTitle>
            <EmptyStateActions>
              <Button variant="outline" onClick={clearSearch}>
                Clear search
              </Button>
            </EmptyStateActions>
          </EmptyState>
        )
      }
    >
      <>
        {rows.length > 0 && (
          <StatStrip
            items={[
              { label: "Servers", value: rows.length },
              {
                label: "Connected",
                value: rows.filter(
                  (u) =>
                    u.enabled &&
                    (u.health.status === "ok" || u.health.status === "healthy"),
                ).length,
              },
              { label: "Need attention", value: attentionCount },
              {
                label: "Operations",
                value: rows.reduce((n, u) => n + (u.operationCount ?? 0), 0),
              },
            ]}
          />
        )}
        {banner ? (
          <Alert tone={banner.kind === "ok" ? "success" : "danger"}>
            <AlertDescription>{banner.text}</AlertDescription>
          </Alert>
        ) : null}
      </>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Server</TableHead>
            <TableHead className="hidden sm:table-cell">Status</TableHead>
            <TableHead className="hidden md:table-cell">Auth</TableHead>
            <TableHead numeric className="hidden md:table-cell">
              Operations
            </TableHead>
            <TableHead className="hidden lg:table-cell">Checked</TableHead>
            <TableHead>
              <span className="sr-only">Actions</span>
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {shownRows.map((u) => (
            <ServerRow
              key={u.id}
              upstream={u}
              test={testResults[u.id]}
              signInLink={signInLinks[u.id] ?? null}
              onConnect={() => void connect(u)}
              onFinishSignIn={(url) => finishSignIn(u, url)}
              onBrowse={() => setBrowsing(u.id)}
              onTest={() => void test(u.id)}
              onToggle={() => toggle.mutate(u)}
              onEdit={() => setEditing(u)}
              onRemove={() => setRemoving(u)}
            />
          ))}
        </TableBody>
      </Table>

      {browsingServer && (
        <ServerDetail
          upstream={browsingServer}
          test={testResults[browsingServer.id]}
          onClose={() => setBrowsing(null)}
        />
      )}

      {editing !== null && (
        <ServerForm
          upstream={editing === "new" ? null : editing}
          onClose={() => {
            setEditing(null);
            void invalidate();
          }}
        />
      )}

      <ConfirmDialog
        open={removing !== null}
        onOpenChange={(open) => {
          if (!open) setRemoving(null);
        }}
        title={`Remove "${removing?.name ?? ""}"?`}
        description="Its operations disappear from the gateway."
        confirmLabel="Remove"
        destructive
        loading={remove.isPending}
        onConfirm={() => {
          if (removing) remove.mutate(removing.id);
        }}
      />
    </ListPage>
  );
}

function ServerRow({
  upstream: u,
  test: t,
  signInLink,
  onConnect,
  onFinishSignIn,
  onBrowse,
  onTest,
  onToggle,
  onEdit,
  onRemove,
}: {
  upstream: UpstreamView;
  test: UpstreamTestResult | "testing" | undefined;
  signInLink: string | null;
  onConnect: () => void;
  onFinishSignIn: (callbackUrl: string) => Promise<void>;
  onBrowse: () => void;
  onTest: () => void;
  onToggle: () => void;
  onEdit: () => void;
  onRemove: () => void;
}) {
  const h = u.health;
  const fixAction =
    !u.enabled || !u.attention || h.status === "offline"
      ? null
      : h.status === "needs_auth"
        ? u.authType === "oauth"
          ? "connect"
          : u.transport === "http"
            ? "edit"
            : null
        : "test";
  // One decided action per state: the fix when something is wrong (or the
  // first Connect), otherwise Operations. Everything else lives in the menu.
  const primary =
    fixAction === "connect" ||
    (u.enabled && u.authType === "oauth" && !u.oauthConnected)
      ? {
          label: u.oauthConnected ? "Reconnect" : "Connect",
          onClick: onConnect,
        }
      : fixAction === "test"
        ? { label: "Test again", onClick: onTest }
        : fixAction === "edit"
          ? { label: "Update token", onClick: onEdit }
          : null;
  const statusTone = u.enabled ? HEALTH_TONE[h.status] : "neutral";
  const statusLabel = u.enabled ? HEALTH_LABEL[h.status] : "disabled";
  const checked = timeAgo(h.checkedAt);
  const showSignIn =
    u.authType === "oauth" &&
    u.oauthRedirectMode === "loopback" &&
    (u.oauthAwaitingPaste || signInLink);
  return (
    <Fragment>
      <TableRow>
        <TableCell className="max-w-0 min-w-48 whitespace-normal">
          <div className="font-medium">{u.name}</div>
          <div className="truncate text-xs text-muted-foreground">
            {u.transport === "agent"
              ? "Local agent · stdio"
              : (u.description ?? u.url)}
          </div>
          {t && <TestOutcome result={t} />}
          <div className="mt-2 flex flex-wrap items-center gap-2 sm:hidden">
            <Badge tone={statusTone}>{statusLabel}</Badge>
            {primary && (
              <Button
                size="sm"
                loading={primary.label === "Test again" && t === "testing"}
                onClick={primary.onClick}
              >
                {primary.label}
              </Button>
            )}
          </div>
        </TableCell>
        <TableCell className="hidden whitespace-nowrap sm:table-cell">
          <Badge
            tone={statusTone}
            title={checked ? `Last checked ${checked}` : "Not checked yet"}
          >
            {statusLabel}
          </Badge>
        </TableCell>
        <TableCell className="hidden text-muted-foreground md:table-cell">
          {u.authType === "oauth"
            ? "OAuth"
            : u.authType === "bearer"
              ? "Token"
              : "None"}
        </TableCell>
        <TableCell numeric className="hidden md:table-cell">
          {u.queryFirst ? "Query-first" : (u.operationCount ?? "-")}
        </TableCell>
        <TableCell className="hidden text-muted-foreground lg:table-cell">
          {checked ?? "-"}
        </TableCell>
        <TableCell className="w-px whitespace-nowrap">
          <div className="flex items-center justify-end gap-1">
            {primary && (
              <Button
                size="sm"
                className="hidden sm:inline-flex"
                loading={primary.label === "Test again" && t === "testing"}
                onClick={primary.onClick}
              >
                {primary.label}
              </Button>
            )}
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button
                  size="icon"
                  variant="ghost"
                  aria-label={`More actions for ${u.name}`}
                >
                  <MoreHorizontal />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                <DropdownMenuItem onSelect={onBrowse}>
                  Browse operations
                </DropdownMenuItem>
                {primary?.label !== "Test again" ? (
                  <DropdownMenuItem onSelect={onTest}>
                    Test connection
                  </DropdownMenuItem>
                ) : null}
                {u.authType === "oauth" && primary?.onClick !== onConnect ? (
                  <DropdownMenuItem onSelect={onConnect}>
                    Reconnect
                  </DropdownMenuItem>
                ) : null}
                {u.transport === "http" && primary?.label !== "Update token" ? (
                  <DropdownMenuItem onSelect={onEdit}>Edit</DropdownMenuItem>
                ) : null}
                <DropdownMenuItem onSelect={onToggle}>
                  {u.enabled ? "Disable" : "Enable"}
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem variant="destructive" onSelect={onRemove}>
                  Remove
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </TableCell>
      </TableRow>
      {showSignIn && (
        <TableRow>
          <TableCell colSpan={6} className="whitespace-normal">
            <FinishSignIn
              signInLink={signInLink}
              onSubmit={onFinishSignIn}
              onStartOver={onConnect}
            />
          </TableCell>
        </TableRow>
      )}
    </Fragment>
  );
}

/**
 * Loopback-mode Connect: the provider redirects to a local address that
 * can't load; the owner pastes that address here to finish.
 */
function FinishSignIn({
  signInLink,
  onSubmit,
  onStartOver,
}: {
  signInLink: string | null;
  onSubmit: (callbackUrl: string) => Promise<void>;
  onStartOver: () => void;
}) {
  const [value, setValue] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!value.trim()) return;
    setBusy(true);
    setError(null);
    try {
      await onSubmit(value.trim());
      setValue("");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="space-y-2">
      <Label htmlFor="finish-sign-in" className="font-medium">
        Finish sign-in
      </Label>
      <p className="text-xs text-muted-foreground">
        After approving, you'll land on a page that can't load. Copy its full
        address and paste it here. On a phone, if the page opened inside another
        app, open it in Safari to see the address.
      </p>
      <Input
        id="finish-sign-in"
        autoComplete="off"
        autoCapitalize="off"
        autoCorrect="off"
        spellCheck={false}
        inputMode="url"
        placeholder="http://127.0.0.1:…/callback?code=…"
        value={value}
        onChange={(e) => setValue(e.target.value)}
      />
      <ActionMessage tone="error">{error}</ActionMessage>
      <Inline>
        <Button type="submit" size="sm" loading={busy} disabled={!value.trim()}>
          Finish sign-in
        </Button>
        {signInLink && (
          <Button size="sm" variant="outline" asChild>
            <a href={signInLink} target="_blank" rel="noopener noreferrer">
              Open sign-in page
            </a>
          </Button>
        )}
        <Button
          type="button"
          size="sm"
          variant="ghost"
          onClick={() => {
            setError(null);
            setValue("");
            onStartOver();
          }}
        >
          Start over
        </Button>
      </Inline>
    </form>
  );
}

/** Why a server isn't healthy, since when, and what to do. */
/** Human text for ?oauth=error&reason= codes from the API's OAuth callback. */
const OAUTH_FAILURE: Record<string, string> = {
  "missing state": "the provider's response was incomplete",
  unknown_or_expired_state: "the sign-in link expired (they last 10 minutes)",
  session_mismatch: "you were signed in as a different user",
  browser_mismatch: "it was finished in a different browser than it started in",
  provider_denied: "access was denied at the provider",
  missing_code: "the provider didn't return an authorization code",
  missing_upstream_url: "the server has no URL",
  token_exchange_incomplete: "the provider didn't issue tokens",
  token_exchange_failed: "exchanging the code for tokens failed",
};
