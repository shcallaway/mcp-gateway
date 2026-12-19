import {
  AppPage,
  Button,
  Card,
  CardBody,
  CodeBlock,
  ConfirmDialog,
  DataList,
  DataListItem,
  EmptyState,
  Field,
  ActionMessage,
  Input,
  ListRow,
  ListRowActions,
  ListRowContent,
  ListRowDescription,
  ListRowMeta,
  ListRowTitle,
  ListRowTrailing,
  PageSection,
  SectionHeader,
  Select,
  Stack,
  TextLink,
} from "@shcallaway/gui";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api, APPROVALS_URL, runtime } from "../lib/api";

interface Credential {
  id: string;
  label: string | null;
  createdAt: string | null;
  lastUsedAt: string | null;
}
type Key = Credential & { expiresAt: string };
type Subscription = Credential & { url: string };
interface Inventory {
  keys: Key[];
  subscriptions: Subscription[];
  urls: string[];
}
interface Credentials {
  key?: string;
  signing_secret?: string;
  subscription_id?: string;
}
type Update = {
  action: "rotate" | "revoke";
  kind: "key" | "subscription";
  item: Key | Subscription;
};
type Operation =
  | { action: "connect"; label: string; url: string }
  | {
      action:
        | "rotate-key"
        | "revoke-key"
        | "rotate-subscription"
        | "revoke-subscription";
      id: string;
    };

const PATH = "/api/approver-clients";
const INVENTORY = ["approver-clients"] as const;
// The optional setup shortcut is specific to the operator's Discord receiver.
const discordReceiver = runtime.discordReceiver;
const setupUrl = runtime.discordSetupUrl;
const railwayVariables =
  discordReceiver && setupUrl?.startsWith("https://") ? setupUrl : undefined;
const approvalsApp =
  APPROVALS_URL && URL.canParse(APPROVALS_URL)
    ? new URL(APPROVALS_URL)
    : undefined;

async function change(operation: Operation): Promise<Credentials> {
  if (
    typeof PublicKeyCredential === "undefined" ||
    typeof PublicKeyCredential.parseRequestOptionsFromJSON !== "function"
  ) {
    throw new Error("Use a current browser with passkey support.");
  }
  const { options } = await api<{
    options: PublicKeyCredentialRequestOptionsJSON;
  }>(`${PATH}/options`, {
    method: "POST",
    body: "{}",
  });
  const credential = await navigator.credentials.get({
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
  });
  if (!(credential instanceof PublicKeyCredential))
    throw new Error("Passkey confirmation canceled.");
  return api(`${PATH}/change`, {
    method: "POST",
    body: JSON.stringify({ operation, assertion: credential.toJSON() }),
  });
}

function displayDate(value: string | null, missing: string) {
  return value
    ? new Date(value).toLocaleString(undefined, {
        dateStyle: "medium",
        timeStyle: "short",
      })
    : missing;
}

function CredentialList({
  items,
  kind,
  busy,
  update,
}: {
  items: (Key | Subscription)[];
  kind: Update["kind"];
  busy: boolean;
  update: (value: Update) => void;
}) {
  if (!items.length)
    return (
      <EmptyState>
        {kind === "key"
          ? "No approver keys."
          : "No notification subscriptions."}
      </EmptyState>
    );
  return (
    <DataList>
      {items.map((item) => (
        <DataListItem key={item.id}>
          <ListRow>
            <ListRowContent>
              <ListRowTitle>
                {item.label ?? "Unlabeled subscription"}
              </ListRowTitle>
              {"url" in item && (
                <ListRowDescription className="break-all">
                  {item.url}
                </ListRowDescription>
              )}
            </ListRowContent>
            <ListRowTrailing>
              <ListRowMeta>
                <span>
                  Created: {displayDate(item.createdAt, "not recorded")}
                </span>
                {"expiresAt" in item && (
                  <span>
                    {Date.parse(item.expiresAt) <= Date.now()
                      ? "Expired"
                      : "Expires"}
                    : {displayDate(item.expiresAt, "not recorded")}
                  </span>
                )}
                <span>
                  {kind === "key" ? "Last used" : "Last delivered"}:{" "}
                  {displayDate(item.lastUsedAt, "not recorded")}
                </span>
              </ListRowMeta>
              <ListRowActions>
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={busy}
                  onClick={() => update({ action: "rotate", kind, item })}
                >
                  Rotate
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={busy}
                  onClick={() => update({ action: "revoke", kind, item })}
                >
                  Revoke
                </Button>
              </ListRowActions>
            </ListRowTrailing>
          </ListRow>
        </DataListItem>
      ))}
    </DataList>
  );
}

export function ApproverClients() {
  const queryClient = useQueryClient();
  const inventory = useQuery({
    queryKey: INVENTORY,
    queryFn: () => api<Inventory>(PATH),
    retry: false,
  });
  const [label, setLabel] = useState("");
  const [url, setUrl] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [pending, setPending] = useState<Update | null>(null);
  const [reveal, setReveal] = useState<{
    block: string;
    railway: boolean;
  } | null>(null);
  useEffect(() => {
    const clear = () => setReveal(null);
    window.addEventListener("pagehide", clear);
    return () => window.removeEventListener("pagehide", clear);
  }, []);
  const urls = inventory.data?.urls ?? [];
  const selected = urls.includes(url)
    ? url
    : urls.length === 1
      ? (urls[0] ?? "")
      : "";

  async function submit(operation: Operation, railway: boolean) {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      const result = await change(operation);
      const lines = [
        result.key && `APPROVALS_APPROVER_KEY=${result.key}`,
        result.subscription_id &&
          `APPROVALS_SUBSCRIPTION_ID=${result.subscription_id}`,
        result.signing_secret &&
          `APPROVALS_WEBHOOK_SECRET=${result.signing_secret}`,
      ].filter(Boolean);
      if (lines.length) setReveal({ block: lines.join("\n"), railway });
      setPending(null);
      if (operation.action === "connect") setLabel("");
      void queryClient.invalidateQueries({ queryKey: INVENTORY });
    } catch (e) {
      setPending(null);
      setError(
        e instanceof DOMException && e.name === "NotAllowedError"
          ? "Passkey confirmation canceled or timed out. Try again."
          : e instanceof Error
            ? e.message
            : "The client change failed.",
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <AppPage
      title="Approver clients"
      status={
        inventory.isPending ? "loading" : inventory.isError ? "error" : "ready"
      }
      error="Couldn't load approver clients."
      onRetry={() => void inventory.refetch()}
      breadcrumbs={[
        { label: "Settings", href: "/settings" },
        { label: "Approver clients" },
      ]}
    >
      {approvalsApp && ["http:", "https:"].includes(approvalsApp.protocol) && (
        <PageSection>
          <SectionHeader title="Built-in" />
          <DataList>
            <DataListItem>
              <ListRow>
                <ListRowContent>
                  <ListRowTitle>
                    <TextLink href={approvalsApp.href}>
                      approvals-app ({approvalsApp.host})
                    </TextLink>
                  </ListRowTitle>
                  <ListRowDescription>
                    Signs in as you with your passkey, no key needed.
                  </ListRowDescription>
                </ListRowContent>
              </ListRow>
            </DataListItem>
          </DataList>
        </PageSection>
      )}
      {inventory.data && (
        <>
          <PageSection>
            <SectionHeader
              title="Connect a client"
              description="Keys are for headless clients such as bots and chat apps. Issue a key valid for 30 days and subscribe the client to approval updates."
            />
            {urls.length ? (
              <Card>
                <CardBody>
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      void submit(
                        { action: "connect", label, url: selected },
                        selected === discordReceiver,
                      );
                    }}
                  >
                    <Stack>
                      <Field label="Client label">
                        <Input
                          required
                          maxLength={40}
                          pattern={String.raw`[a-z][a-z0-9_\-]{0,39}`}
                          placeholder="discord"
                          value={label}
                          onChange={(e) => setLabel(e.target.value)}
                        />
                      </Field>
                      <Field label="Notify URL">
                        <Select
                          required
                          value={selected}
                          onChange={(e) => setUrl(e.target.value)}
                        >
                          <option value="" disabled>
                            Select a URL
                          </option>
                          {urls.map((url) => (
                            <option key={url} value={url}>
                              {url}
                            </option>
                          ))}
                        </Select>
                      </Field>
                      <div>
                        <Button
                          type="submit"
                          loading={busy && !pending}
                          disabled={busy || Boolean(reveal) || !selected}
                        >
                          Connect client
                        </Button>
                      </div>
                    </Stack>
                  </form>
                </CardBody>
              </Card>
            ) : (
              <EmptyState>
                No notification URLs have been allowlisted.
              </EmptyState>
            )}
            <ActionMessage tone="error">{error}</ActionMessage>
            {reveal && (
              <Card>
                <CardBody>
                  <Stack>
                    <SectionHeader
                      title="Copy credentials now"
                      description="These values won't be shown again. Paste them into your client's environment settings, not into chat."
                    />
                    <CodeBlock
                      label="Environment variables"
                      value={reveal.block}
                      copyLabel="Copy environment variables"
                      wrap
                    />
                    {reveal.railway && railwayVariables && (
                      <p>
                        Open{" "}
                        <TextLink
                          href={railwayVariables}
                          target="_blank"
                          rel="noopener noreferrer"
                        >
                          approvals-discord on Railway
                        </TextLink>
                        , choose <strong>Raw Editor</strong>, and add these
                        lines without replacing existing variables.
                      </p>
                    )}
                    <div>
                      <Button variant="outline" onClick={() => setReveal(null)}>
                        Done
                      </Button>
                    </div>
                  </Stack>
                </CardBody>
              </Card>
            )}
          </PageSection>
          <PageSection>
            <SectionHeader title="Approver keys" />
            <CredentialList
              kind="key"
              items={inventory.data.keys}
              busy={busy || Boolean(reveal)}
              update={setPending}
            />
          </PageSection>
          <PageSection>
            <SectionHeader title="Notification subscriptions" />
            <CredentialList
              kind="subscription"
              items={inventory.data.subscriptions}
              busy={busy || Boolean(reveal)}
              update={setPending}
            />
          </PageSection>
          <ConfirmDialog
            open={pending !== null}
            onOpenChange={(open) => {
              if (!open && !busy) setPending(null);
            }}
            title={
              pending
                ? `${pending.action === "rotate" ? "Rotate" : "Revoke"} ${pending.kind}?`
                : "Confirm change"
            }
            description={
              pending?.action === "rotate"
                ? "The current credential stops working immediately. Confirm with your passkey, then update the client."
                : "The client loses access to this credential immediately. Confirm with your passkey."
            }
            destructive
            loading={busy}
            confirmLabel={pending?.action === "rotate" ? "Rotate" : "Revoke"}
            onConfirm={() => {
              if (pending)
                void submit(
                  {
                    action: `${pending.action}-${pending.kind}`,
                    id: pending.item.id,
                  },
                  "url" in pending.item
                    ? pending.item.url === discordReceiver
                    : pending.item.label === "discord",
                );
            }}
          />
        </>
      )}
    </AppPage>
  );
}
