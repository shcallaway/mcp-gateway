/** How a server appears in the servers list, and the sign-in paste form. */
import {
  ActionMessage,
  Button,
  Field,
  Inline,
  Input,
  type ResourceListItem,
} from "@shcallaway/gui";
import { useState } from "react";
import type { UpstreamTestResult, UpstreamView } from "shared";

import { isNonEmpty } from "../lib/strings";
import { HEALTH_STATUS, timeAgo } from "../lib/upstreams";

export type FixAction = "connect" | "test" | "edit" | null;

/** What would fix a server that needs attention, if anything. */
function fixActionOf(u: UpstreamView): FixAction {
  if (!u.enabled || !u.attention || u.health.status === "offline") return null;
  if (u.health.status !== "needs_auth") return "test";
  if (u.authType === "oauth") return "connect";
  return u.transport === "http" ? "edit" : null;
}

const AUTH_TYPE_LABEL: Partial<Record<UpstreamView["authType"], string>> = {
  oauth: "OAuth",
  bearer: "Token",
};

export interface ServerItemHandlers {
  test: UpstreamTestResult | "testing" | undefined;
  signInLink: string | null;
  onConnect: () => void;
  onFinishSignIn: () => void;
  onBrowse: () => void;
  onTest: () => void;
  onToggle: () => void;
  onEdit: () => void;
  onRemove: () => void;
}

interface RowAction {
  label: string;
  onClick: () => void;
}

function primaryActionOf(
  u: UpstreamView,
  h: ServerItemHandlers,
): RowAction | null {
  const fix = fixActionOf(u);
  if (
    u.authType === "oauth" &&
    u.oauthRedirectMode === "loopback" &&
    (u.oauthAwaitingPaste || isNonEmpty(h.signInLink))
  )
    return { label: "Finish sign-in", onClick: h.onFinishSignIn };
  if (
    fix === "connect" ||
    (u.enabled && u.authType === "oauth" && !u.oauthConnected)
  )
    return {
      label: u.oauthConnected ? "Reconnect" : "Connect",
      onClick: h.onConnect,
    };
  if (fix === "test") return { label: "Test again", onClick: h.onTest };
  if (fix === "edit") return { label: "Update token", onClick: h.onEdit };
  return null;
}

function menuOf(
  u: UpstreamView,
  primary: RowAction | null,
  h: ServerItemHandlers,
): NonNullable<ResourceListItem["menu"]> {
  const menu: NonNullable<ResourceListItem["menu"]> = [
    { label: "Browse operations", onSelect: h.onBrowse },
  ];
  if (primary?.label !== "Test again")
    menu.push({ label: "Test connection", onSelect: h.onTest });
  if (
    u.authType === "oauth" &&
    primary?.label !== "Connect" &&
    primary?.label !== "Reconnect"
  )
    menu.push({ label: "Reconnect", onSelect: h.onConnect });
  if (u.transport === "http" && primary?.label !== "Update token")
    menu.push({ label: "Edit", onSelect: h.onEdit });
  menu.push(
    u.enabled
      ? {
          label: "Disable",
          onSelect: h.onToggle,
          confirm: {
            title: `Disable "${u.name}"?`,
            description:
              "Its operations stop being available through the gateway until you enable it again.",
            confirmLabel: "Disable",
          },
        }
      : { label: "Enable", onSelect: h.onToggle },
    {
      label: "Remove",
      onSelect: h.onRemove,
      confirm: {
        title: `Remove "${u.name}"?`,
        description: "Its operations disappear from the gateway.",
        confirmLabel: "Remove",
      },
    },
  );
  return menu;
}

function operationsText(u: UpstreamView): string | null {
  if (u.queryFirst === true) return "Query-first";
  if (u.operationCount === null || u.operationCount === undefined) return null;
  return `${u.operationCount} operations`;
}

export function serverItem(
  u: UpstreamView,
  h: ServerItemHandlers,
): ResourceListItem {
  const health = u.health;
  const primary = primaryActionOf(u, h);
  const checked = timeAgo(health.checkedAt);
  const description = [
    u.transport === "agent" ? "Local agent · stdio" : (u.description ?? u.url),
    AUTH_TYPE_LABEL[u.authType],
    operationsText(u),
    isNonEmpty(checked) ? `Checked ${checked}` : "Not checked yet",
    u.enabled && u.attention && isNonEmpty(health.reason)
      ? health.reason
      : null,
  ]
    .filter((part) => isNonEmpty(part))
    .join(" · ");
  return {
    id: u.id,
    title: u.name,
    description,
    status: u.enabled ? HEALTH_STATUS[health.status] : "off",
    ...(primary === null
      ? {}
      : {
          action: {
            label: primary.label,
            loading: primary.label === "Test again" && h.test === "testing",
            onClick: primary.onClick,
          },
        }),
    menu: menuOf(u, primary, h),
  };
}

/**
 * Loopback-mode Connect: the provider redirects to a local address that
 * can't load; the owner pastes that address here to finish.
 */
export function FinishSignIn({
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

  async function submit(e: React.SyntheticEvent<HTMLFormElement>) {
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
    <form onSubmit={(e) => void submit(e)}>
      <Field
        label="Address"
        hint="After approving, you'll land on a page that can't load. Copy its full address and paste it here. On a phone, if the page opened inside another app, open it in Safari to see the address."
      >
        <Input
          autoComplete="off"
          autoCapitalize="off"
          autoCorrect="off"
          spellCheck={false}
          inputMode="url"
          placeholder="http://127.0.0.1:…/callback?code=…"
          value={value}
          onChange={(e) => {
            setValue(e.target.value);
          }}
        />
      </Field>
      <ActionMessage tone="error">{error}</ActionMessage>
      <Inline>
        <Button type="submit" loading={busy} disabled={!value.trim()}>
          Finish sign-in
        </Button>
        {isNonEmpty(signInLink) && (
          <Button variant="outline" asChild>
            <a href={signInLink} target="_blank" rel="noopener noreferrer">
              Open sign-in page
            </a>
          </Button>
        )}
        <Button
          type="button"
          variant="outline"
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
