/** One row of the servers table (split from Upstreams.tsx). */
import {
  Badge,
  Button,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  ActionMessage,
  Inline,
  Input,
  Label,
  TableCell,
  TableRow,
} from "@shcallaway/gui";
import { MoreHorizontal } from "@shcallaway/gui/icons";
import { Fragment, useState } from "react";
import type { UpstreamTestResult, UpstreamView } from "shared";

import { HEALTH_LABEL, HEALTH_TONE, timeAgo } from "../lib/upstreams";
import { TestOutcome } from "./ServerDetail";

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

export interface RowAction {
  label: string;
  onClick: () => void;
}

function primaryActionOf(
  u: UpstreamView,
  fixAction: FixAction,
  on: { onConnect: () => void; onTest: () => void; onEdit: () => void },
): RowAction | null {
  if (
    fixAction === "connect" ||
    (u.enabled && u.authType === "oauth" && !u.oauthConnected)
  )
    return {
      label: u.oauthConnected ? "Reconnect" : "Connect",
      onClick: on.onConnect,
    };
  if (fixAction === "test") return { label: "Test again", onClick: on.onTest };
  if (fixAction === "edit")
    return { label: "Update token", onClick: on.onEdit };
  return null;
}

function RowMenu({
  upstream: u,
  primary,
  onBrowse,
  onTest,
  onConnect,
  onEdit,
  onToggle,
  onRemove,
}: {
  upstream: UpstreamView;
  primary: RowAction | null;
  onBrowse: () => void;
  onTest: () => void;
  onConnect: () => void;
  onEdit: () => void;
  onToggle: () => void;
  onRemove: () => void;
}) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button
          size="icon"
          variant="ghost"
          aria-label={`More actions for ${u.name}`}
        >
          <MoreHorizontal />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuItem onSelect={onBrowse}>
          Browse operations
        </DropdownMenuItem>
        {primary?.label !== "Test again" ? (
          <DropdownMenuItem onSelect={onTest}>Test connection</DropdownMenuItem>
        ) : null}
        {u.authType === "oauth" && primary?.onClick !== onConnect ? (
          <DropdownMenuItem onSelect={onConnect}>Reconnect</DropdownMenuItem>
        ) : null}
        {u.transport === "http" && primary?.label !== "Update token" ? (
          <DropdownMenuItem onSelect={onEdit}>Edit</DropdownMenuItem>
        ) : null}
        <DropdownMenuItem onSelect={onToggle}>
          {u.enabled ? "Disable" : "Enable"}
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuItem variant="destructive" onSelect={onRemove}>
          Remove
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

export function ServerRow({
  upstream: u,
  test: t,
  signInLink,
  onConnect,
  onFinishSignIn,
  onBrowse,
  onTest,
  onToggle,
  onEdit,
  onRemove,
}: {
  upstream: UpstreamView;
  test: UpstreamTestResult | "testing" | undefined;
  signInLink: string | null;
  onConnect: () => void;
  onFinishSignIn: (callbackUrl: string) => Promise<void>;
  onBrowse: () => void;
  onTest: () => void;
  onToggle: () => void;
  onEdit: () => void;
  onRemove: () => void;
}) {
  const h = u.health;
  const fixAction = fixActionOf(u);
  // One decided action per state: the fix when something is wrong (or the
  // first Connect), otherwise Operations. Everything else lives in the menu.
  const primary = primaryActionOf(u, fixAction, { onConnect, onTest, onEdit });
  const statusTone = u.enabled ? HEALTH_TONE[h.status] : "neutral";
  const statusLabel = u.enabled ? HEALTH_LABEL[h.status] : "disabled";
  const checked = timeAgo(h.checkedAt);
  const showSignIn =
    u.authType === "oauth" &&
    u.oauthRedirectMode === "loopback" &&
    (u.oauthAwaitingPaste ||
      (typeof signInLink === "string" && signInLink !== ""));
  return (
    <Fragment>
      <TableRow>
        <TableCell className="max-w-0 min-w-48 whitespace-normal">
          <div className="font-medium">{u.name}</div>
          <div className="truncate text-xs text-muted-foreground">
            {u.transport === "agent"
              ? "Local agent · stdio"
              : (u.description ?? u.url)}
          </div>
          {t !== undefined && <TestOutcome result={t} />}
          <div className="mt-2 flex flex-wrap items-center gap-2 sm:hidden">
            <Badge tone={statusTone}>{statusLabel}</Badge>
            {primary && (
              <Button
                size="sm"
                loading={primary.label === "Test again" && t === "testing"}
                onClick={primary.onClick}
              >
                {primary.label}
              </Button>
            )}
          </div>
        </TableCell>
        <TableCell className="hidden whitespace-nowrap sm:table-cell">
          <Badge
            tone={statusTone}
            title={
              typeof checked === "string" && checked !== ""
                ? `Last checked ${checked}`
                : "Not checked yet"
            }
          >
            {statusLabel}
          </Badge>
        </TableCell>
        <TableCell className="hidden text-muted-foreground md:table-cell">
          {AUTH_TYPE_LABEL[u.authType] ?? "None"}
        </TableCell>
        <TableCell numeric className="hidden md:table-cell">
          {u.queryFirst === true ? "Query-first" : (u.operationCount ?? "-")}
        </TableCell>
        <TableCell className="hidden text-muted-foreground lg:table-cell">
          {checked ?? "-"}
        </TableCell>
        <TableCell className="w-px whitespace-nowrap">
          <div className="flex items-center justify-end gap-1">
            {primary && (
              <Button
                size="sm"
                className="hidden sm:inline-flex"
                loading={primary.label === "Test again" && t === "testing"}
                onClick={primary.onClick}
              >
                {primary.label}
              </Button>
            )}
            <RowMenu
              upstream={u}
              primary={primary}
              onBrowse={onBrowse}
              onTest={onTest}
              onConnect={onConnect}
              onEdit={onEdit}
              onToggle={onToggle}
              onRemove={onRemove}
            />
          </div>
        </TableCell>
      </TableRow>
      {showSignIn && (
        <TableRow>
          <TableCell colSpan={6} className="whitespace-normal">
            <FinishSignIn
              signInLink={signInLink}
              onSubmit={onFinishSignIn}
              onStartOver={onConnect}
            />
          </TableCell>
        </TableRow>
      )}
    </Fragment>
  );
}

/**
 * Loopback-mode Connect: the provider redirects to a local address that
 * can't load; the owner pastes that address here to finish.
 */
function FinishSignIn({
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
    <form onSubmit={(e) => void submit(e)} className="space-y-2">
      <Label htmlFor="finish-sign-in" className="font-medium">
        Finish sign-in
      </Label>
      <p className="text-xs text-muted-foreground">
        After approving, you'll land on a page that can't load. Copy its full
        address and paste it here. On a phone, if the page opened inside another
        app, open it in Safari to see the address.
      </p>
      <Input
        id="finish-sign-in"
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
      <ActionMessage tone="error">{error}</ActionMessage>
      <Inline>
        <Button type="submit" size="sm" loading={busy} disabled={!value.trim()}>
          Finish sign-in
        </Button>
        {typeof signInLink === "string" && signInLink !== "" && (
          <Button size="sm" variant="outline" asChild>
            <a href={signInLink} target="_blank" rel="noopener noreferrer">
              Open sign-in page
            </a>
          </Button>
        )}
        <Button
          type="button"
          size="sm"
          variant="ghost"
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
