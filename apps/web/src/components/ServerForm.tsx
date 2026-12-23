/** The add/edit server form (split from Upstreams.tsx). */
import {
  ChoiceGroup,
  Checkbox,
  DetailSheet,
  Field,
  ActionMessage,
  Input,
  Stack,
  Textarea,
  FormActions,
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
      <Field
        label="Bearer token"
        {...(upstream
          ? { hint: "Leave blank to keep the current token." }
          : {})}
      >
        <Input
          type="password"
          required={!upstream}
          placeholder="the server's MCP_AUTH_TOKEN"
          value={form.authToken}
          onChange={set("authToken")}
        />
      </Field>
    );
  }
  if (form.authType === "oauth") {
    return (
      <>
        <Field
          label="OAuth client ID (optional)"
          hint="Leave blank to register automatically. Then click Connect on the server to authorize."
        >
          <Input value={form.oauthClientId} onChange={set("oauthClientId")} />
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
        <Field
          label="Loopback"
          hint="Finish sign-in by pasting the address, for providers that refuse the gateway's callback. Turns on automatically if one does."
        >
          <Checkbox
            checked={form.oauthRedirectMode === "loopback"}
            onCheckedChange={(v) => {
              setForm((f) => ({
                ...f,
                oauthRedirectMode: v === true ? "loopback" : "gateway",
              }));
            }}
          />
        </Field>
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
    <DetailSheet
      open
      onClose={onClose}
      title={upstream ? `Edit ${upstream.name}` : "Add server"}
      footer={
        <FormActions
          form="upstream-form"
          submitLabel="Save"
          submitting={busy}
          onCancel={onClose}
        />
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
            hint="Prefixes every operation ID, for example spotify:playMusic. Lowercase letters, digits, dashes."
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
            hint="What this server does, shown to agents in the server list."
          >
            <Textarea
              maxLength={200}
              rows={4}
              placeholder="Music playback and playlist management"
              value={form.description}
              onChange={set("description")}
            />
          </Field>
          <Field
            label="Usage notes (optional)"
            hint="Tips agents see in search results and on failed calls."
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
          <Field label="MCP endpoint URL" hint="The server's full MCP address.">
            <Input
              required
              type="url"
              placeholder="https://spotify.example.com/mcp"
              value={form.url}
              onChange={set("url")}
            />
          </Field>
          <Field
            label="Network"
            hint="How the gateway reaches this server. A tailnet server never falls back to the public internet."
          >
            <ChoiceGroup
              aria-label="Network"
              value={form.network}
              onValueChange={(v) => {
                const network = upstreamNetworkSchema.safeParse(v);
                if (network.success)
                  setForm((f) => ({ ...f, network: network.data }));
              }}
              options={(["public", "org", "personal"] as const).map((n) => ({
                value: n,
                label: NETWORK_LABEL[n],
              }))}
            />
          </Field>
          {upstream ? (
            <Field
              label="Authentication"
              hint="Can't change after the server is added."
            >
              <Input readOnly value={AUTH_LABEL[form.authType]} />
            </Field>
          ) : (
            <Field label="Authentication">
              <ChoiceGroup
                aria-label="Authentication"
                value={form.authType}
                onValueChange={(v) => {
                  const authType = upstreamAuthTypeSchema.safeParse(v);
                  if (authType.success)
                    setForm((f) => ({ ...f, authType: authType.data }));
                }}
                options={(["bearer", "oauth", "none"] as const).map((t) => ({
                  value: t,
                  label: AUTH_LABEL[t],
                }))}
              />
            </Field>
          )}
          <AuthFields
            form={form}
            upstream={upstream}
            set={set}
            setForm={setForm}
          />
          <ActionMessage tone="error">{error}</ActionMessage>
        </Stack>
      </form>
    </DetailSheet>
  );
}
