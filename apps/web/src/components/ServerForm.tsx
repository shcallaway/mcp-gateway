/** The add/edit server form (split from Upstreams.tsx). */
import {
  Button,
  Checkbox,
  Code,
  Dialog,
  Field,
  ActionMessage,
  Input,
  Label,
  Stack,
  Textarea,
  ToggleGroup,
  ToggleGroupItem,
} from "@shcallaway/gui";
import { useState } from "react";
import {
  type OauthRedirectMode,
  type UpstreamAuthType,
  type UpstreamNetwork,
  type UpstreamView,
  upstreamAuthTypeSchema,
  upstreamNetworkSchema,
} from "shared";

import { api } from "../lib/api";

export interface UpstreamForm {
  slug: string;
  name: string;
  description: string;
  notes: string;
  url: string;
  authType: UpstreamAuthType;
  network: UpstreamNetwork;
  authToken: string;
  oauthClientId: string;
  oauthClientSecret: string;
  oauthRedirectMode: OauthRedirectMode;
}

const emptyForm: UpstreamForm = {
  slug: "",
  name: "",
  description: "",
  notes: "",
  url: "",
  authType: "bearer",
  network: "public",
  authToken: "",
  oauthClientId: "",
  oauthClientSecret: "",
  oauthRedirectMode: "gateway",
};

export const NETWORK_LABEL: Record<UpstreamNetwork, string> = {
  public: "Public",
  org: "Organization tailnet",
  personal: "Personal tailnet",
};

export const AUTH_LABEL: Record<UpstreamAuthType, string> = {
  bearer: "Bearer token",
  oauth: "OAuth",
  none: "None (public)",
};

function updatePatch(form: UpstreamForm, upstream: UpstreamView) {
  const patch: Record<string, string | boolean | null> = {
    slug: form.slug,
    name: form.name,
    description: form.description.trim() || null,
    notes: form.notes.trim() || null,
    url: form.url,
    network: form.network,
  };
  if (form.authType === "bearer" && form.authToken)
    patch.authToken = form.authToken;
  if (form.authType === "oauth" && form.oauthClientId) {
    patch.oauthClientId = form.oauthClientId;
    if (form.oauthClientSecret)
      patch.oauthClientSecret = form.oauthClientSecret;
  }
  if (
    form.authType === "oauth" &&
    form.oauthRedirectMode !== upstream.oauthRedirectMode
  )
    patch.oauthRedirectMode = form.oauthRedirectMode;
  return patch;
}

function createBody(form: UpstreamForm) {
  const body: Record<string, string | boolean> = {
    slug: form.slug,
    name: form.name,
    url: form.url,
    authType: form.authType,
    network: form.network,
  };
  if (form.description.trim()) body.description = form.description.trim();
  if (form.notes.trim()) body.notes = form.notes.trim();
  if (form.authType === "bearer") body.authToken = form.authToken;
  if (form.authType === "oauth" && form.oauthClientId) {
    body.oauthClientId = form.oauthClientId;
    if (form.oauthClientSecret) body.oauthClientSecret = form.oauthClientSecret;
  }
  if (form.authType === "oauth" && form.oauthRedirectMode === "loopback")
    body.oauthRedirectMode = "loopback";
  return body;
}

type SetField = (
  key: keyof UpstreamForm,
) => (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => void;

/** The credentials fields for the chosen auth type. */
function AuthFields({
  form,
  upstream,
  set,
  setForm,
}: {
  form: UpstreamForm;
  upstream: UpstreamView | null;
  set: SetField;
  setForm: React.Dispatch<React.SetStateAction<UpstreamForm>>;
}) {
  if (form.authType === "bearer") {
    return (
      <Field label="Bearer token">
        <Input
          type="password"
          required={!upstream}
          placeholder={
            upstream
              ? "leave blank to keep current token"
              : "the server's MCP_AUTH_TOKEN"
          }
          value={form.authToken}
          onChange={set("authToken")}
        />
      </Field>
    );
  }
  if (form.authType === "oauth") {
    return (
      <>
        <Field label="OAuth client ID (optional)">
          <Input
            placeholder="leave blank to auto-register with the server"
            value={form.oauthClientId}
            onChange={set("oauthClientId")}
          />
        </Field>
        {form.oauthClientId && (
          <Field label="OAuth client secret (optional)">
            <Input
              type="password"
              value={form.oauthClientSecret}
              onChange={set("oauthClientSecret")}
            />
          </Field>
        )}
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Checkbox
              id="up-loopback"
              checked={form.oauthRedirectMode === "loopback"}
              onCheckedChange={(v) => {
                setForm((f) => ({
                  ...f,
                  oauthRedirectMode: v === true ? "loopback" : "gateway",
                }));
              }}
            />
            <Label htmlFor="up-loopback" className="font-normal">
              Finish sign-in by pasting the address (loopback)
            </Label>
          </div>
          <p className="text-xs text-muted-foreground">
            For providers that refuse the gateway's own sign-in callback.
            Connect switches to this automatically when the provider rejects the
            callback during registration.
          </p>
        </div>
        <p className="text-xs text-muted-foreground">
          After saving, click <strong>Connect</strong> on the server card to
          authorize.
        </p>
      </>
    );
  }
  return null;
}

function initialForm(upstream: UpstreamView | null): UpstreamForm {
  if (!upstream) return emptyForm;
  return {
    ...emptyForm,
    slug: upstream.slug,
    name: upstream.name,
    description: upstream.description ?? "",
    notes: upstream.notes ?? "",
    url: upstream.url ?? "",
    authType: upstream.authType,
    network: upstream.network,
    oauthRedirectMode: upstream.oauthRedirectMode,
  };
}

export function ServerForm({
  upstream,
  onClose,
}: {
  upstream: UpstreamView | null;
  onClose: () => void;
}) {
  const [form, setForm] = useState<UpstreamForm>(initialForm(upstream));
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function save(e: React.SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (upstream) {
        const patch = updatePatch(form, upstream);
        await api(`/api/upstreams/${upstream.id}`, {
          method: "PATCH",
          body: JSON.stringify(patch),
        });
      } else {
        const body = createBody(form);
        await api("/api/upstreams", {
          method: "POST",
          body: JSON.stringify(body),
        });
      }
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  }

  const set =
    (key: keyof UpstreamForm) =>
    (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => {
      setForm((f) => ({ ...f, [key]: e.target.value }));
    };

  return (
    <Dialog
      open
      onClose={onClose}
      title={upstream ? `Edit ${upstream.name}` : "Add server"}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" form="upstream-form" loading={busy}>
            {busy ? "Saving…" : "Save"}
          </Button>
        </>
      }
    >
      <form id="upstream-form" onSubmit={(e) => void save(e)}>
        <Stack>
          <Field label="Name">
            <Input
              required
              placeholder="Spotify"
              value={form.name}
              onChange={set("name")}
            />
          </Field>
          <Field
            label="Slug"
            hint={
              <>
                Prefixes every operation ID, e.g. <Code>spotify:playMusic</Code>
                . Lowercase letters, digits, dashes.
              </>
            }
          >
            <Input
              required
              placeholder="spotify"
              value={form.slug}
              onChange={set("slug")}
            />
          </Field>
          <Field
            label="Description (optional)"
            hint={
              <>
                Tells agents what this server does — shown in the{" "}
                <Code>search</Code> tool's server list.
              </>
            }
          >
            <Input
              maxLength={200}
              placeholder="Music playback and playlist management"
              value={form.description}
              onChange={set("description")}
            />
          </Field>
          <Field
            label="Usage notes (optional)"
            hint={
              <>
                How to use this server well — shown to agents in{" "}
                <Code>search</Code> results and on failed calls. Agents can
                update it via <Code>gateway:set_notes</Code>.
              </>
            }
          >
            <Textarea
              maxLength={4000}
              rows={4}
              placeholder={
                "Quirks and gotchas agents should know, e.g.\nsort_by only accepts RECEIVED_AT | SENDER_NAME | RECIPIENT_NAME"
              }
              value={form.notes}
              onChange={set("notes")}
            />
          </Field>
          <Field label="MCP endpoint URL">
            <Input
              required
              type="url"
              placeholder="https://spotify.example.com/mcp"
              value={form.url}
              onChange={set("url")}
            />
          </Field>
          <div className="grid gap-1.5">
            <Label id="up-network-label">Network</Label>
            <ToggleGroup
              type="single"
              aria-labelledby="up-network-label"
              value={form.network}
              onValueChange={(v) => {
                const network = upstreamNetworkSchema.safeParse(v);
                if (network.success)
                  setForm((f) => ({ ...f, network: network.data }));
              }}
            >
              <ToggleGroupItem value="public">Public</ToggleGroupItem>
              <ToggleGroupItem value="org">
                Organization tailnet
              </ToggleGroupItem>
              <ToggleGroupItem value="personal">
                Personal tailnet
              </ToggleGroupItem>
            </ToggleGroup>
            <p className="text-xs text-muted-foreground">
              How the gateway dials this server. A tailnet server errors when
              its tailnet is down — it never falls back to the public internet.
              Personal accepts only hosts matching the configured MagicDNS
              suffixes.
            </p>
          </div>
          <div className="grid gap-1.5">
            <Label id="up-auth-label">Authentication</Label>
            <ToggleGroup
              type="single"
              aria-labelledby="up-auth-label"
              value={form.authType}
              disabled={Boolean(upstream)}
              onValueChange={(v) => {
                const authType = upstreamAuthTypeSchema.safeParse(v);
                if (authType.success)
                  setForm((f) => ({ ...f, authType: authType.data }));
              }}
              className="w-full"
            >
              {(["bearer", "oauth", "none"] as const).map((t) => (
                <ToggleGroupItem key={t} value={t}>
                  {AUTH_LABEL[t]}
                </ToggleGroupItem>
              ))}
            </ToggleGroup>
            {upstream && (
              <p className="text-xs text-muted-foreground">
                Auth type can't change after creation.
              </p>
            )}
          </div>
          <AuthFields
            form={form}
            upstream={upstream}
            set={set}
            setForm={setForm}
          />
          <ActionMessage tone="error">{error}</ActionMessage>
        </Stack>
      </form>
    </Dialog>
  );
}
