import { Link } from "react-router-dom";
import {
  AppPage,
  Button,
  Code,
  Field,
  ActionMessage,
  Input,
  SettingsSection,
  Stack,
  StatusDot,
} from "@shcallaway/gui";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { TailnetView } from "shared";
import { APPROVALS_URL, api } from "../lib/api";

const STATUS_LABEL: Record<TailnetView["status"], string> = {
  disabled: "Disabled",
  starting: "Starting…",
  connected: "Connected",
  error: "Error",
};

const STATUS_TONE = {
  disabled: "neutral",
  starting: "warning",
  connected: "success",
  error: "danger",
} as const satisfies Record<TailnetView["status"], string>;

export function Settings() {
  const queryClient = useQueryClient();
  const {
    data: tailnet,
    isPending,
    isError,
    refetch,
  } = useQuery({
    queryKey: ["tailnet"],
    queryFn: () => api<TailnetView>("/api/tailnet"),
    // Keep the status dot honest while a join/leave settles.
    refetchInterval: (q) =>
      q.state.data?.status === "starting" ? 2000 : 15000,
  });

  const [authKey, setAuthKey] = useState("");
  const [hostname, setHostname] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const save = useMutation({
    mutationFn: (body: {
      enabled?: boolean;
      authKey?: string;
      hostname?: string;
    }) =>
      api<TailnetView>("/api/tailnet", {
        method: "PUT",
        body: JSON.stringify(body),
      }),
    onSuccess: (view) => {
      queryClient.setQueryData(["tailnet"], view);
      setAuthKey("");
      setHostname(null);
      setError(null);
    },
    onError: (err) => setError(err.message),
  });

  return (
    <AppPage
      title="Settings"
      status={isPending ? "loading" : isError ? "error" : "ready"}
      error="Couldn't load tailnet settings."
      onRetry={() => void refetch()}
    >
      {tailnet && (
        <SettingsSection
          title="Tailnet"
          description="Servers configured for the Organization tailnet connect through this gateway. The personal tailnet is configured on the server."
        >
          <Stack>
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <StatusDot
                tone={STATUS_TONE[tailnet.status]}
                pulse={tailnet.status === "starting"}
                className="font-medium"
              >
                {STATUS_LABEL[tailnet.status]}
              </StatusDot>
              {tailnet.status === "connected" && tailnet.dnsName && (
                <span className="text-muted-foreground">
                  as <Code>{tailnet.dnsName}</Code>
                  {tailnet.ips?.length ? ` (${tailnet.ips.join(", ")})` : ""}
                </span>
              )}
              {tailnet.status === "error" && tailnet.error && (
                <span className="text-destructive">{tailnet.error}</span>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <span className="font-medium">Personal tailnet</span>
              <StatusDot
                tone={STATUS_TONE[tailnet.networks.personal.status]}
                pulse={tailnet.networks.personal.status === "starting"}
              >
                {tailnet.networks.personal.configured
                  ? STATUS_LABEL[tailnet.networks.personal.status]
                  : "Not configured"}
              </StatusDot>
              {tailnet.networks.personal.status === "connected" &&
                tailnet.networks.personal.dnsName && (
                  <span className="text-muted-foreground">
                    as <Code>{tailnet.networks.personal.dnsName}</Code>
                  </span>
                )}
              {tailnet.networks.personal.status === "error" &&
                tailnet.networks.personal.error && (
                  <span className="text-destructive">
                    {tailnet.networks.personal.error}
                  </span>
                )}
            </div>

            <form
              className="max-w-md"
              onSubmit={(e) => {
                e.preventDefault();
                const body: { authKey?: string; hostname?: string } = {};
                if (authKey) body.authKey = authKey;
                if (hostname !== null && hostname !== tailnet.hostname)
                  body.hostname = hostname;
                if (Object.keys(body).length > 0) save.mutate(body);
              }}
            >
              <Stack>
                <Field
                  label="Auth key"
                  hint="Generate a reusable + ephemeral key in the Tailscale admin console. Stored encrypted; never shown again."
                >
                  <Input
                    type="password"
                    placeholder={
                      tailnet.authKeySet
                        ? "a key is stored — leave blank to keep it"
                        : "tskey-auth-…"
                    }
                    value={authKey}
                    onChange={(e) => setAuthKey(e.target.value)}
                  />
                </Field>
                <Field
                  label="Hostname"
                  hint="How this gateway appears in the tailnet admin console."
                >
                  <Input
                    value={hostname ?? tailnet.hostname}
                    onChange={(e) => setHostname(e.target.value)}
                  />
                </Field>
                <ActionMessage tone="error">{error}</ActionMessage>
                <div>
                  <Button
                    type="submit"
                    loading={save.isPending}
                    disabled={
                      !authKey &&
                      (hostname === null || hostname === tailnet.hostname)
                    }
                  >
                    {save.isPending ? "Saving…" : "Save"}
                  </Button>
                </div>
              </Stack>
            </form>
            <div>
              <Button
                variant="outline"
                loading={save.isPending}
                disabled={!tailnet.enabled && !tailnet.authKeySet}
                onClick={() => {
                  setError(null);
                  save.mutate({ enabled: !tailnet.enabled });
                }}
              >
                {tailnet.enabled
                  ? "Disable Organization tailnet"
                  : "Enable Organization tailnet"}
              </Button>
            </div>
          </Stack>
        </SettingsSection>
      )}
      <SettingsSection
        title="Tool approvals"
        description="Manage server policies, gated calls and passkeys."
      >
        <div className="flex flex-wrap gap-2">
          {APPROVALS_URL ? (
            <Button asChild variant="outline">
              <a href={APPROVALS_URL}>Open approvals</a>
            </Button>
          ) : (
            <span className="self-center text-sm text-muted-foreground">
              Approvals UI not configured
            </span>
          )}
          <Button asChild variant="ghost">
            <Link to="/approver-clients">Approver clients</Link>
          </Button>
        </div>
      </SettingsSection>
    </AppPage>
  );
}
