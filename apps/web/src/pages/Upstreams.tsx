import {
  Dialog,
  ActionMessage,
  Button,
  ListPage,
  type ListStatus,
} from "@shcallaway/gui";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import type { UpstreamTestResult, UpstreamView } from "shared";
import { oauthStartResultSchema, upstreamTestResultSchema } from "shared";

import { ServerDetail, TestResult } from "../components/ServerDetail";
import { ServerForm } from "../components/ServerForm";
import {
  FinishSignIn,
  primaryActionOf,
  serverItem,
  type ServerItemHandlers,
} from "../components/ServerItems";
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

  return {
    searchText,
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

function useOauthSignIn(
  setBanner: (banner: { kind: "ok" | "error"; text: string } | null) => void,
  invalidate: () => Promise<void> | void,
  onLoopback: (id: string) => void,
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
        onLoopback(u.id);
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
  const [finishing, setFinishing] = useState<string | null>(null);
  const [showTest, setShowTest] = useState<string | null>(null);
  const [banner, setBanner] = useState<{
    kind: "ok" | "error";
    text: string;
  } | null>(null);
  const [browsing, setBrowsing] = useState<string | null>(null);
  useOauthRedirectBanner(setBanner);

  const {
    searchText,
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
    setFinishing,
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
    onSettled: invalidate,
  });

  const handlersFor = (u: UpstreamView): ServerItemHandlers => ({
    test: testResults[u.id],
    signInLink: signInLinks[u.id] ?? null,
    onConnect: () => void connect(u),
    onFinishSignIn: () => {
      setFinishing(u.id);
    },
    onBrowse: () => {
      setBrowsing(u.id);
    },
    onTest: () => {
      setShowTest(u.id);
      void test(u.id);
    },
    onToggle: () => {
      toggle.mutate(u);
    },
    onEdit: () => {
      setEditing(u);
    },
    onRemove: () => {
      remove.mutate(u.id);
    },
  });
  const finishingServer = rows.find((u) => u.id === finishing) ?? null;
  const testedServer = rows.find((u) => u.id === showTest) ?? null;
  const testedResult = showTest === null ? undefined : testResults[showTest];

  return (
    <>
      <ListPage
        title="Connected servers"
        description="Remote MCP servers — plus local ones relayed by an agent — exposed through your gateway connection."
        action={
          <Button
            onClick={() => {
              setEditing("new");
            }}
          >
            Add server
          </Button>
        }
        {...(banner
          ? {
              meta: (
                <ActionMessage tone={banner.kind === "ok" ? "notice" : "error"}>
                  {banner.text}
                </ActionMessage>
              ),
            }
          : {})}
        status={status}
        error={
          loadError
            ? `Couldn't load your servers (${loadError.message}).`
            : undefined
        }
        onRetry={() => void refetch()}
        search={{
          value: searchText,
          onChange: updateSearch,
          placeholder: "Search servers",
        }}
        filters={
          attentionCount > 0 || attentionOnly
            ? [
                {
                  label: "Show",
                  value: attentionOnly ? "attention" : "all",
                  onChange: (v: string) => {
                    setAttentionOnly(v === "attention");
                  },
                  options: [
                    { value: "all", label: `All (${rows.length})` },
                    {
                      value: "attention",
                      label: `Needs attention (${attentionCount})`,
                    },
                  ],
                },
              ]
            : []
        }
        onClearFilters={() => {
          clearSearch();
          setAttentionOnly(false);
        }}
        empty={{
          title: "No servers yet",
          description:
            "Add your first MCP server — you'll need its /mcp URL and either a bearer token or an OAuth-capable endpoint.",
        }}
        aria-label="Servers"
        items={shownRows.map((u) => serverItem(u, handlersFor(u)))}
      />

      {browsingServer && (
        <ServerDetail
          upstream={browsingServer}
          test={testResults[browsingServer.id]}
          action={primaryActionOf(browsingServer, handlersFor(browsingServer))}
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

      {finishingServer && (
        <Dialog
          open
          title={`Finish sign-in to ${finishingServer.name}`}
          onOpenChange={(open) => {
            if (!open) setFinishing(null);
          }}
        >
          <FinishSignIn
            signInLink={signInLinks[finishingServer.id] ?? null}
            onSubmit={async (url) => {
              await finishSignIn(finishingServer, url);
              setFinishing(null);
            }}
            onStartOver={() => void connect(finishingServer)}
          />
        </Dialog>
      )}

      {testedServer && testedResult !== undefined && (
        <Dialog
          open
          title={`Test ${testedServer.name}`}
          onOpenChange={(open) => {
            if (!open) setShowTest(null);
          }}
        >
          <TestResult result={testedResult} />
        </Dialog>
      )}
    </>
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
