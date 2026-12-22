import {
  Alert,
  AlertDescription,
  Button,
  Code,
  ConfirmDialog,
  EmptyState,
  EmptyStateActions,
  EmptyStateDescription,
  EmptyStateTitle,
  ListPage,
  type ListStatus,
  FilterBar,
  StatStrip,
  Table,
  TableBody,
  TableHead,
  TableHeader,
  TableRow,
  ToggleGroup,
  ToggleGroupItem,
} from "@shcallaway/gui";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import type { UpstreamTestResult, UpstreamView } from "shared";
import { oauthStartResultSchema, upstreamTestResultSchema } from "shared";

import { ServerDetail } from "../components/ServerDetail";
import { ServerForm } from "../components/ServerForm";
import { ServerRow } from "../components/ServerRow";
import { api, apiTyped } from "../lib/api";
import { isNonEmpty } from "../lib/strings";
import { HEALTH_LABEL, useUpstreams } from "../lib/upstreams";

function useOauthRedirectBanner(
  setBanner: (banner: { kind: "ok" | "error"; text: string }) => void,
) {
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  // Surface the result of an OAuth redirect (?oauth=connected|error).
  useEffect(() => {
    const oauth = searchParams.get("oauth");
    if (!isNonEmpty(oauth)) return;
    const slug = searchParams.get("upstream");
    if (oauth === "connected") {
      setBanner({
        kind: "ok",
        text: `OAuth connection${isNonEmpty(slug) ? ` to ${slug}` : ""} completed. Checking it now…`,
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
        text: `OAuth connection${isNonEmpty(slug) ? ` to ${slug}` : ""} failed: ${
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
  }, [searchParams, setSearchParams, queryClient, setBanner]);
}

function useServerSearch(rows: UpstreamView[]) {
  const [searchParams, setSearchParams] = useSearchParams();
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

  const setAttentionOnly = (on: boolean) => {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (on) next.set("attention", "1");
        else next.delete("attention");
        return next;
      },
      { replace: true },
    );
  };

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
  const clearSearch = () => {
    updateSearch("");
  };

  // Press "/" anywhere on the page to jump to the search box.
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.key !== "/" || e.metaKey || e.ctrlKey || e.altKey) return;
      const el = e.target;
      if (
        el instanceof HTMLElement &&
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
    return () => {
      window.removeEventListener("keydown", onKey);
    };
  }, []);
  return {
    searchText,
    searchRef,
    query,
    attentionOnly,
    attentionCount,
    shownRows,
    setAttentionOnly,
    updateSearch,
    clearSearch,
  };
}

function listStatus(
  isLoading: boolean,
  loadError: Error | null,
  rows: UpstreamView[],
  shownRows: UpstreamView[],
): ListStatus {
  if (isLoading) return "loading";
  if (loadError) return "error";
  if (rows.length === 0) return "empty";
  return shownRows.length === 0 ? "no-results" : "ready";
}

function ServerTableHeader() {
  return (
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
  );
}

function NoServers() {
  return (
    <EmptyState>
      <EmptyStateTitle>No servers yet</EmptyStateTitle>
      <EmptyStateDescription>
        Add your first MCP server — you'll need its <Code>/mcp</Code> URL and
        either a bearer token or an OAuth-capable endpoint.
      </EmptyStateDescription>
    </EmptyState>
  );
}

function NoResults({
  attentionOnly,
  attentionCount,
  query,
  onShowAll,
  onClearSearch,
}: {
  attentionOnly: boolean;
  attentionCount: number;
  query: string;
  onShowAll: () => void;
  onClearSearch: () => void;
}) {
  return attentionOnly && attentionCount === 0 ? (
    <EmptyState>
      <EmptyStateTitle>No connections need attention</EmptyStateTitle>
      <EmptyStateDescription>
        Nothing needs attention right now.
      </EmptyStateDescription>
      <EmptyStateActions>
        <Button variant="outline" onClick={onShowAll}>
          Show all servers
        </Button>
      </EmptyStateActions>
    </EmptyState>
  ) : (
    <EmptyState>
      <EmptyStateTitle>No servers match "{query}"</EmptyStateTitle>
      <EmptyStateActions>
        <Button variant="outline" onClick={onClearSearch}>
          Clear search
        </Button>
      </EmptyStateActions>
    </EmptyState>
  );
}

function ServerStats({
  rows,
  attentionCount,
}: {
  rows: UpstreamView[];
  attentionCount: number;
}) {
  return (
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
  );
}

function useOauthSignIn(
  setBanner: (banner: { kind: "ok" | "error"; text: string } | null) => void,
  invalidate: () => Promise<void> | void,
) {
  // Loopback sign-in pages opened this session, so the paste box can offer
  // the link again if the browser blocked the new tab.
  const [signInLinks, setSignInLinks] = useState<Record<string, string>>({});

  async function connect(u: UpstreamView) {
    setBanner(null);
    // Loopback sign-in keeps this page open (the paste box lives here), so
    // the provider opens in a new tab. Open it now, inside the click, so
    // mobile browsers don't block it as a popup.
    const tab =
      u.oauthRedirectMode === "loopback" ? window.open("", "_blank") : null;
    if (tab) tab.opener = null;
    try {
      const result = await apiTyped(
        `/api/upstreams/${u.id}/oauth/start`,
        oauthStartResultSchema,
        { method: "POST" },
      );
      if (isNonEmpty(result.url) && result.redirectMode === "loopback") {
        const url = result.url;
        setSignInLinks((links) => ({ ...links, [u.id]: url }));
        if (tab) tab.location.href = url;
        else window.open(url, "_blank", "noopener");
        void invalidate();
      } else if (isNonEmpty(result.url)) {
        tab?.close();
        window.location.href = result.url;
      } else if (result.connected === true) {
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

  return { signInLinks, connect, finishSignIn };
}

function useServerTest(invalidate: () => Promise<unknown>) {
  const [testResults, setTestResults] = useState<
    Record<string, UpstreamTestResult | "testing">
  >({});
  async function test(id: string) {
    setTestResults((r) => ({ ...r, [id]: "testing" }));
    const result = await apiTyped(
      `/api/upstreams/${id}/test`,
      upstreamTestResultSchema,
      {
        method: "POST",
      },
    ).catch((err: unknown): UpstreamTestResult => ({
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    }));
    setTestResults((r) => ({ ...r, [id]: result }));
    // The test recorded fresh health; refresh badges and the nav count.
    void invalidate();
  }
  return { testResults, test };
}

export function Upstreams() {
  const queryClient = useQueryClient();
  const {
    data: rows = [],
    isLoading,
    error: loadError,
    refetch,
  } = useUpstreams();

  const [editing, setEditing] = useState<UpstreamView | "new" | null>(null);
  const [removing, setRemoving] = useState<UpstreamView | null>(null);
  const [banner, setBanner] = useState<{
    kind: "ok" | "error";
    text: string;
  } | null>(null);
  const [browsing, setBrowsing] = useState<string | null>(null);
  useOauthRedirectBanner(setBanner);

  const {
    searchText,
    searchRef,
    query,
    attentionOnly,
    attentionCount,
    shownRows,
    setAttentionOnly,
    updateSearch,
    clearSearch,
  } = useServerSearch(rows);

  const browsingServer = rows.find((u) => u.id === browsing) ?? null;
  const status = listStatus(isLoading, loadError, rows, shownRows);

  const invalidate = () =>
    queryClient.invalidateQueries({ queryKey: ["upstreams"] });
  const { signInLinks, connect, finishSignIn } = useOauthSignIn(
    setBanner,
    invalidate,
  );

  const { testResults, test } = useServerTest(invalidate);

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

  return (
    <ListPage
      title="Connected servers"
      description="Remote MCP servers — plus local ones relayed by an agent — exposed through your gateway connection."
      actions={
        <Button
          onClick={() => {
            setEditing("new");
          }}
        >
          Add server
        </Button>
      }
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
            onChange: (e) => {
              updateSearch(e.target.value);
            },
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
      emptyState={<NoServers />}
      noResultsState={
        <NoResults
          attentionOnly={attentionOnly}
          attentionCount={attentionCount}
          query={query}
          onShowAll={() => {
            setAttentionOnly(false);
          }}
          onClearSearch={clearSearch}
        />
      }
    >
      <>
        {rows.length > 0 && (
          <ServerStats rows={rows} attentionCount={attentionCount} />
        )}
        {banner ? (
          <Alert tone={banner.kind === "ok" ? "success" : "danger"}>
            <AlertDescription>{banner.text}</AlertDescription>
          </Alert>
        ) : null}
      </>
      <Table>
        <ServerTableHeader />
        <TableBody>
          {shownRows.map((u) => (
            <ServerRow
              key={u.id}
              upstream={u}
              test={testResults[u.id]}
              signInLink={signInLinks[u.id] ?? null}
              onConnect={() => void connect(u)}
              onFinishSignIn={(url) => finishSignIn(u, url)}
              onBrowse={() => {
                setBrowsing(u.id);
              }}
              onTest={() => void test(u.id)}
              onToggle={() => {
                toggle.mutate(u);
              }}
              onEdit={() => {
                setEditing(u);
              }}
              onRemove={() => {
                setRemoving(u);
              }}
            />
          ))}
        </TableBody>
      </Table>

      {browsingServer && (
        <ServerDetail
          upstream={browsingServer}
          test={testResults[browsingServer.id]}
          onClose={() => {
            setBrowsing(null);
          }}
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
