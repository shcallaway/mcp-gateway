import {
  Alert,
  AlertDescription,
  SettingsPage,
  Badge,
  Button,
  Code,
  Facts,
  Field,
  ActionMessage,
  Input,
  SettingsSection,
  Stack,
} from "@shcallaway/gui";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import type { TailnetView } from "shared";
import { tailnetViewSchema } from "shared";

import { APPROVALS_URL, apiTyped } from "../lib/api";
import { pageStatus } from "../lib/page-status";
import { isNonEmpty } from "../lib/strings";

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

function ipsSuffix(ips: readonly string[] | undefined): string {
  return ips !== undefined && ips.length > 0 ? ` (${ips.join(", ")})` : "";
}

export function Settings() {
  const queryClient = useQueryClient();
  const {
    data: tailnet,
    isPending,
    isError,
    refetch,
  } = useQuery({
    queryKey: ["tailnet"],
    queryFn: () => apiTyped("/api/tailnet", tailnetViewSchema),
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
      apiTyped("/api/tailnet", tailnetViewSchema, {
        method: "PUT",
        body: JSON.stringify(body),
      }),
    onSuccess: (view) => {
      queryClient.setQueryData(["tailnet"], view);
      setAuthKey("");
      setHostname(null);
      setError(null);
    },
    onError: (err) => {
      setError(err.message);
    },
  });

  return (
    <SettingsPage
      title="Settings"
      status={pageStatus(isPending, isError)}
      error="Couldn't load tailnet settings."
      onRetry={() => void refetch()}
    >
      {tailnet && (
        <SettingsSection
          title="Tailnet"
          description="Servers configured for the Organization tailnet connect through this gateway. The personal tailnet is configured on the server."
        >
          <Stack>
            <Facts
              items={[
                {
                  label: "Organization tailnet",
                  value: (
                    <Badge
                      tone={STATUS_TONE[tailnet.status]}
                      title={
                        tailnet.status === "error"
                          ? (tailnet.error ?? undefined)
                          : undefined
                      }
                    >
                      {STATUS_LABEL[tailnet.status]}
                    </Badge>
                  ),
                },
                ...(tailnet.status === "connected" &&
                isNonEmpty(tailnet.dnsName)
                  ? [
                      {
                        label: "Device",
                        value: (
                          <span className="break-all">
                            <Code>{tailnet.dnsName}</Code>
                            {ipsSuffix(tailnet.ips)}
                          </span>
                        ),
                      },
                    ]
                  : []),
                {
                  label: "Personal tailnet",
                  value: (
                    <Badge tone={STATUS_TONE[tailnet.networks.personal.status]}>
                      {tailnet.networks.personal.configured
                        ? STATUS_LABEL[tailnet.networks.personal.status]
                        : "Not configured"}
                    </Badge>
                  ),
                },
              ]}
            />
            {tailnet.status === "error" && isNonEmpty(tailnet.error) && (
              <Alert tone="danger">
                <AlertDescription>{tailnet.error}</AlertDescription>
              </Alert>
            )}
            {tailnet.networks.personal.status === "error" &&
              isNonEmpty(tailnet.networks.personal.error) && (
                <Alert tone="danger">
                  <AlertDescription>
                    {tailnet.networks.personal.error}
                  </AlertDescription>
                </Alert>
              )}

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
                    onChange={(e) => {
                      setAuthKey(e.target.value);
                    }}
                  />
                </Field>
                <Field
                  label="Hostname"
                  hint="How this gateway appears in the tailnet admin console."
                >
                  <Input
                    value={hostname ?? tailnet.hostname}
                    onChange={(e) => {
                      setHostname(e.target.value);
                    }}
                  />
                </Field>
                <ActionMessage tone="error">{error}</ActionMessage>
                <div className="flex flex-wrap gap-2">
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
                  <Button
                    type="button"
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
            </form>
          </Stack>
        </SettingsSection>
      )}
      <SettingsSection
        title="Tool approvals"
        description="Manage server policies, gated calls and passkeys."
      >
        <div className="flex flex-wrap gap-2">
          {isNonEmpty(APPROVALS_URL) ? (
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
    </SettingsPage>
  );
}
