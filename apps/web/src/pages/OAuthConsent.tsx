import {
  AuthScreen,
  Button,
  Checkbox,
  Code,
  Facts,
  ActionMessage,
  Inline,
  Label,
  LoadingState,
  Stack,
  TextLink,
} from "@shcallaway/gui";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { z } from "zod";

import { api, apiTyped } from "../lib/api";
import { useSession } from "../lib/auth";
import { isNonEmpty } from "../lib/strings";

/**
 * OAuth consent for inbound MCP clients (e.g. a claude.ai custom connector).
 * The API's authorize endpoint redirects here with the authorization request
 * signed by better-auth's oauth-provider (client_id, scope, ..., exp, sig). The
 * client shown and configured is resolved server-side from that signed query
 * (an unsigned or tampered one is rejected); approving posts it back to
 * better-auth, which answers with the client's redirect URI carrying the
 * authorization code.
 */
const consentRequestSchema = z.object({
  clientId: z.string(),
  name: z.string().nullable(),
  icon: z.string().nullable(),
  redirectHosts: z.array(z.string()),
  upstreams: z.array(z.object({ slug: z.string(), name: z.string() })),
  policy: z.object({
    upstreamSlugs: z.array(z.string()).nullable(),
    readOnly: z.boolean(),
  }),
});
type ConsentRequest = z.infer<typeof consentRequestSchema>;

export function OAuthConsent() {
  const { data: session, isPending } = useSession();
  const { search } = useLocation();
  // The raw signed query: re-encoding it would break the signature.
  const oauthQuery = new URLSearchParams(search).has("sig")
    ? search.replace(/^\?/, "")
    : null;
  const {
    data: client,
    isError: clientFailed,
    error: clientError,
    refetch: retryClient,
    isFetching: clientFetching,
  } = useQuery({
    queryKey: ["oauth-consent", oauthQuery],
    queryFn: () =>
      apiTyped(
        `/api/oauth-clients/consent?oauth_query=${encodeURIComponent(oauthQuery ?? "")}`,
        consentRequestSchema,
      ),
    enabled: Boolean(oauthQuery) && Boolean(session),
    retry: false,
  });
  if (isPending) return <LoadingState className="min-h-dvh" />;

  if (!session) {
    return (
      <AuthScreen
        title="MCP Gateway"
        description={
          <>
            You need to{" "}
            <TextLink asChild>
              <Link to={`/login${isNonEmpty(oauthQuery) ? search : ""}`}>
                sign in
              </Link>
            </TextLink>{" "}
            before you can authorize this connection.
          </>
        }
      />
    );
  }

  if (!isNonEmpty(oauthQuery)) {
    return (
      <AuthScreen
        title="MCP Gateway"
        description="This authorization request is missing or incomplete. Start the connection again from your MCP client."
      />
    );
  }

  // Never offer Authorize before the client and its policy are known.
  if (clientFailed) {
    return (
      <AuthScreen
        title="Couldn't load this request"
        description={
          <>
            {clientError instanceof Error
              ? clientError.message
              : "The request failed."}{" "}
            If it keeps failing, start the connection again from your MCP
            client.
          </>
        }
      >
        <Button
          className="w-full"
          loading={clientFetching}
          onClick={() => void retryClient()}
        >
          Try again
        </Button>
      </AuthScreen>
    );
  }

  if (!client) {
    return (
      <AuthScreen title="Authorize access">
        <LoadingState label="Loading the client's request" />
      </AuthScreen>
    );
  }

  return (
    <ConsentForm
      key={oauthQuery}
      client={client}
      oauthQuery={oauthQuery}
      email={session.user.email}
    />
  );
}

function ConsentForm({
  client,
  oauthQuery,
  email,
}: {
  client: ConsentRequest;
  oauthQuery: string;
  email: string;
}) {
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<"approve" | "deny" | null>(null);
  const [readOnly, setReadOnly] = useState(client.policy.readOnly);
  const [selectedSlugs, setSelectedSlugs] = useState(
    client.policy.upstreamSlugs,
  );

  async function decide(accept: boolean) {
    setBusy(accept ? "approve" : "deny");
    setError(null);
    try {
      if (accept && oauthQuery) {
        await api(
          `/api/oauth-clients/consent/policy?oauth_query=${encodeURIComponent(oauthQuery)}`,
          {
            method: "PUT",
            body: JSON.stringify({ upstreamSlugs: selectedSlugs, readOnly }),
          },
        );
      }
      const { url } = await apiTyped(
        "/auth/oauth2/consent",
        z.object({ url: z.string() }),
        {
          method: "POST",
          body: JSON.stringify({ accept, oauth_query: oauthQuery }),
        },
      );
      window.location.href = url;
    } catch (e) {
      setBusy(null);
      setError(e instanceof Error ? e.message : "consent request failed");
    }
  }

  return (
    <AuthScreen
      title="Authorize access"
      description={
        <>
          <span className="font-medium text-foreground">
            {client.name ?? "An unnamed MCP client"}
          </span>{" "}
          wants to connect to your gateway as{" "}
          <span className="font-medium text-foreground">{email}</span>.
        </>
      }
    >
      <p className="mb-4 text-sm text-muted-foreground">
        It can search and execute operations on your connected servers within
        the policy below. It can&apos;t add, remove or reconfigure servers.
      </p>
      <Facts
        className="mb-5"
        items={[
          ...(client.redirectHosts.length
            ? [
                {
                  label: "Redirects to",
                  value: client.redirectHosts.join(", "),
                },
              ]
            : []),
          {
            label: "Client ID",
            value: <Code className="break-all">{client.clientId}</Code>,
          },
        ]}
      />
      <Stack gap="sm" className="mb-5">
        <div className="flex items-start gap-2">
          <Checkbox
            id="oauth-read-only"
            checked={readOnly}
            onCheckedChange={(value) => {
              setReadOnly(value === true);
            }}
          />
          <Label htmlFor="oauth-read-only" className="font-normal">
            Read-only: block operations unless the upstream explicitly marks
            them read-only
          </Label>
        </div>
        <div className="flex items-start gap-2">
          <Checkbox
            id="oauth-limit-servers"
            checked={selectedSlugs !== null}
            onCheckedChange={(value) => {
              setSelectedSlugs(
                value === true ? client.upstreams.map((up) => up.slug) : null,
              );
            }}
          />
          <Label htmlFor="oauth-limit-servers" className="font-normal">
            Limit this client to selected servers
          </Label>
        </div>
        {selectedSlugs !== null &&
          client.upstreams.map((upstream) => (
            <div className="ml-6 flex items-start gap-2" key={upstream.slug}>
              <Checkbox
                id={`oauth-server-${upstream.slug}`}
                checked={selectedSlugs.includes(upstream.slug)}
                onCheckedChange={(value) => {
                  setSelectedSlugs((current) => {
                    const list = current ?? [];
                    return value === true
                      ? [...new Set([...list, upstream.slug])]
                      : list.filter((slug) => slug !== upstream.slug);
                  });
                }}
              />
              <Label
                htmlFor={`oauth-server-${upstream.slug}`}
                className="font-normal"
              >
                {upstream.name} ({upstream.slug})
              </Label>
            </div>
          ))}
      </Stack>
      <Inline className="[&>*]:flex-1">
        <Button
          variant="outline"
          onClick={() => void decide(false)}
          loading={busy === "deny"}
          disabled={busy !== null}
        >
          {busy === "deny" ? "Denying…" : "Deny"}
        </Button>
        <Button
          onClick={() => void decide(true)}
          loading={busy === "approve"}
          disabled={busy !== null}
        >
          {busy === "approve" ? "Authorizing…" : "Authorize"}
        </Button>
      </Inline>
      <ActionMessage tone="error" className="mt-3">
        {error}
      </ActionMessage>
    </AuthScreen>
  );
}
