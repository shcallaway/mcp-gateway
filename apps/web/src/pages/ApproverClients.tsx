import {
  SettingsPage,
  Badge,
  Button,
  Card,
  CardBody,
  CodeBlock,
  ConfirmDialog,
  DataList,
  DataListItem,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  EmptyState,
  Field,
  ActionMessage,
  Input,
  ListRow,
  ListRowContent,
  ListRowDescription,
  ListRowTitle,
  PageSection,
  SectionHeader,
  Select,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  TextLink,
} from "@shcallaway/gui";
import { MoreHorizontal } from "@shcallaway/gui/icons";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { z } from "zod";

import { apiTyped, APPROVALS_URL, runtime } from "../lib/api";
import { pageStatus } from "../lib/page-status";
import { isNonEmpty } from "../lib/strings";

const credentialShape = {
  id: z.string(),
  label: z.string().nullable(),
  createdAt: z.string().nullable(),
  lastUsedAt: z.string().nullable(),
};
const keySchema = z.object({ ...credentialShape, expiresAt: z.string() });
const subscriptionSchema = z.object({ ...credentialShape, url: z.string() });
type Key = z.infer<typeof keySchema>;
type Subscription = z.infer<typeof subscriptionSchema>;
const optionsResponseSchema = z.object({
  options: z.object({
    challenge: z.string(),
    timeout: z.number().exactOptional(),
    rpId: z.string().exactOptional(),
    userVerification: z
      .enum(["discouraged", "preferred", "required"])
      .exactOptional(),
    allowCredentials: z
      .array(
        z.object({
          id: z.string(),
          type: z.literal("public-key"),
          transports: z
            .array(z.enum(["ble", "hybrid", "internal", "nfc", "usb"]))
            .exactOptional(),
        }),
      )
      .exactOptional(),
  }),
});
const inventorySchema = z.object({
  keys: z.array(keySchema),
  subscriptions: z.array(subscriptionSchema),
  urls: z.array(z.string()),
});
const credentialsSchema = z.object({
  key: z.string().optional(),
  signing_secret: z.string().optional(),
  subscription_id: z.string().optional(),
});
type Credentials = z.infer<typeof credentialsSchema>;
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
  isNonEmpty(discordReceiver) && setupUrl?.startsWith("https://") === true
    ? setupUrl
    : undefined;
const approvalsApp =
  isNonEmpty(APPROVALS_URL) && URL.canParse(APPROVALS_URL)
    ? new URL(APPROVALS_URL)
    : undefined;

async function change(operation: Operation): Promise<Credentials> {
  if (
    typeof PublicKeyCredential === "undefined" ||
    typeof PublicKeyCredential.parseRequestOptionsFromJSON !== "function"
  ) {
    throw new TypeError("Use a current browser with passkey support.");
  }
  const { options } = await apiTyped(`${PATH}/options`, optionsResponseSchema, {
    method: "POST",
    body: "{}",
  });
  const credential = await navigator.credentials.get({
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
  });
  if (!(credential instanceof PublicKeyCredential))
    throw new TypeError("Passkey confirmation canceled.");
  return apiTyped(`${PATH}/change`, credentialsSchema, {
    method: "POST",
    body: JSON.stringify({ operation, assertion: credential.toJSON() }),
  });
}

function displayDate(value: string | null, missing: string) {
  return isNonEmpty(value)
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
  const [now] = useState(() => Date.now());
  if (!items.length)
    return (
      <EmptyState>
        {kind === "key"
          ? "No approver keys."
          : "No notification subscriptions."}
      </EmptyState>
    );
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>{kind === "key" ? "Label" : "Subscription"}</TableHead>
          <TableHead className="hidden md:table-cell">Created</TableHead>
          {kind === "key" && (
            <TableHead className="hidden md:table-cell">Expires</TableHead>
          )}
          <TableHead className="hidden sm:table-cell">
            {kind === "key" ? "Last used" : "Last delivered"}
          </TableHead>
          <TableHead>
            <span className="sr-only">Actions</span>
          </TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {items.map((item) => (
          <TableRow key={item.id}>
            <TableCell className="max-w-0 min-w-40 whitespace-normal">
              <div className="font-medium">
                {item.label ?? "Unlabeled subscription"}
              </div>
              {"url" in item && (
                <div className="text-xs break-all text-muted-foreground">
                  {item.url}
                </div>
              )}
            </TableCell>
            <TableCell className="hidden text-muted-foreground md:table-cell">
              {displayDate(item.createdAt, "not recorded")}
            </TableCell>
            {"expiresAt" in item && (
              <TableCell className="hidden text-muted-foreground md:table-cell">
                {Date.parse(item.expiresAt) <= now ? (
                  <Badge tone="danger">Expired</Badge>
                ) : null}{" "}
                {displayDate(item.expiresAt, "not recorded")}
              </TableCell>
            )}
            <TableCell className="hidden text-muted-foreground sm:table-cell">
              {displayDate(item.lastUsedAt, "not recorded")}
            </TableCell>
            <TableCell className="w-px">
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button
                    size="icon"
                    variant="ghost"
                    disabled={busy}
                    aria-label={`Actions for ${item.label ?? "subscription"}`}
                  >
                    <MoreHorizontal />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  <DropdownMenuItem
                    onSelect={() => {
                      update({ action: "rotate", kind, item });
                    }}
                  >
                    Rotate
                  </DropdownMenuItem>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem
                    variant="destructive"
                    onSelect={() => {
                      update({ action: "revoke", kind, item });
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

function ConnectClientForm({
  urls,
  selected,
  label,
  setLabel,
  setUrl,
  loading,
  disabled,
  onConnect,
}: {
  urls: string[];
  selected: string;
  label: string;
  setLabel: (label: string) => void;
  setUrl: (url: string) => void;
  loading: boolean;
  disabled: boolean;
  onConnect: () => void;
}) {
  return urls.length ? (
    <Card>
      <CardBody>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            onConnect();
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
                onChange={(e) => {
                  setLabel(e.target.value);
                }}
              />
            </Field>
            <Field label="Notify URL">
              <Select
                required
                value={selected}
                onChange={(e) => {
                  setUrl(e.target.value);
                }}
              >
                <option value="" disabled>
                  Select a URL
                </option>
                {urls.map((notifyUrl) => (
                  <option key={notifyUrl} value={notifyUrl}>
                    {notifyUrl}
                  </option>
                ))}
              </Select>
            </Field>
            <div>
              <Button
                type="submit"
                loading={loading}
                disabled={disabled || !selected}
              >
                Connect client
              </Button>
            </div>
          </Stack>
        </form>
      </CardBody>
    </Card>
  ) : (
    <EmptyState>No notification URLs have been allowlisted.</EmptyState>
  );
}

/** The chosen notify URL, or the only one on offer. */
function selectedUrl(urls: string[], url: string): string {
  if (urls.includes(url)) return url;
  return urls.length === 1 ? (urls[0] ?? "") : "";
}

function changeErrorMessage(e: unknown): string {
  if (e instanceof DOMException && e.name === "NotAllowedError")
    return "Passkey confirmation canceled or timed out. Try again.";
  return e instanceof Error ? e.message : "The client change failed.";
}

function confirmTitle(pending: Update | null): string {
  if (!pending) return "Confirm change";
  return `${pending.action === "rotate" ? "Rotate" : "Revoke"} ${pending.kind}?`;
}

function confirmDescription(pending: Update | null): string {
  return pending?.action === "rotate"
    ? "The current credential stops working immediately. Confirm with your passkey, then update the client."
    : "The client loses access to this credential immediately. Confirm with your passkey.";
}

export function ApproverClients() {
  const queryClient = useQueryClient();
  const inventory = useQuery({
    queryKey: INVENTORY,
    queryFn: () => apiTyped(PATH, inventorySchema),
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
    const clear = () => {
      setReveal(null);
    };
    window.addEventListener("pagehide", clear);
    return () => {
      window.removeEventListener("pagehide", clear);
    };
  }, []);
  const urls = inventory.data?.urls ?? [];
  const selected = selectedUrl(urls, url);

  async function submit(operation: Operation, railway: boolean) {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      const result = await change(operation);
      const lines = [
        isNonEmpty(result.key) && `APPROVALS_APPROVER_KEY=${result.key}`,
        isNonEmpty(result.subscription_id) &&
          `APPROVALS_SUBSCRIPTION_ID=${result.subscription_id}`,
        isNonEmpty(result.signing_secret) &&
          `APPROVALS_WEBHOOK_SECRET=${result.signing_secret}`,
      ].filter(Boolean);
      if (lines.length) setReveal({ block: lines.join("\n"), railway });
      setPending(null);
      if (operation.action === "connect") setLabel("");
      void queryClient.invalidateQueries({ queryKey: INVENTORY });
    } catch (e) {
      setPending(null);
      setError(changeErrorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <SettingsPage
      title="Approver clients"
      status={pageStatus(inventory.isPending, inventory.isError)}
      error="Couldn't load approver clients."
      onRetry={() => void inventory.refetch()}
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
            <ConnectClientForm
              urls={urls}
              selected={selected}
              label={label}
              setLabel={setLabel}
              setUrl={setUrl}
              loading={busy && !pending}
              disabled={busy || Boolean(reveal)}
              onConnect={() =>
                void submit(
                  { action: "connect", label, url: selected },
                  selected === discordReceiver,
                )
              }
            />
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
                    {reveal.railway && railwayVariables !== undefined && (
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
                      <Button
                        variant="outline"
                        onClick={() => {
                          setReveal(null);
                        }}
                      >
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
            title={confirmTitle(pending)}
            description={confirmDescription(pending)}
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
    </SettingsPage>
  );
}
