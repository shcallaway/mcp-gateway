/** The server detail panel and test results (split from Upstreams.tsx). */
import {
  Alert,
  AlertDescription,
  Badge,
  Code,
  CodeBlock,
  Input,
  LoadingState,
  Facts,
  Sheet,
  SheetClose,
  Stack,
} from "@shcallaway/gui";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import type {
  CatalogOperation,
  UpstreamOperationsResult,
  UpstreamTestResult,
  UpstreamView,
} from "shared";

import { api } from "../lib/api";
import { HEALTH_TONE } from "../lib/upstreams";
import { NETWORK_LABEL, AUTH_LABEL } from "./ServerForm";

/** Human labels for how the gateway talks to a server. */
const MODE_LABEL = {
  gateway: "search/execute catalog",
  tools: "native MCP tools",
} as const;

/** The longer reason a server is unhealthy; shown on its detail sheet, never in a row. */
function problemOf(u: UpstreamView): string | null {
  const h = u.health;
  return u.enabled &&
    h.status !== "ok" &&
    h.status !== "unknown" &&
    typeof h.reason === "string" &&
    h.reason !== ""
    ? `${h.reason}${
        h.status === "offline"
          ? " Start the local agent on the machine that hosts it."
          : ""
      }`
    : null;
}

/** The server's detail: how it connects, its latest test, and its operations. */
export function ServerDetail({
  upstream: u,
  test: t,
  onClose,
}: {
  upstream: UpstreamView;
  test: UpstreamTestResult | "testing" | undefined;
  onClose: () => void;
}) {
  return (
    <Sheet open onClose={onClose} title={u.name} className="overflow-y-auto">
      <SheetClose />
      <Stack>
        <div className="pr-8">
          <h2 className="text-lg font-semibold">{u.name}</h2>
          {typeof u.description === "string" && u.description !== "" && (
            <p className="text-muted-foreground">{u.description}</p>
          )}
        </div>
        <Facts
          items={[
            { label: "Slug", value: <Code>{u.slug}</Code> },
            {
              label: "Endpoint",
              value:
                u.transport === "agent" ? (
                  "Local stdio server, relayed by your agent"
                ) : (
                  <span className="break-all">{u.url}</span>
                ),
            },
            {
              label: "Authentication",
              value: AUTH_LABEL[u.authType],
            },
            { label: "Network", value: NETWORK_LABEL[u.network] },
          ]}
        />
        {typeof problemOf(u) === "string" && problemOf(u) !== "" && (
          <Alert
            tone={HEALTH_TONE[u.health.status] === "danger" ? "danger" : "info"}
          >
            <AlertDescription>{problemOf(u)}</AlertDescription>
          </Alert>
        )}
        {t !== undefined && <TestResult result={t} />}
        <OperationsBrowser upstream={u} />
      </Stack>
    </Sheet>
  );
}

/** Short outcome of a connection test for a row; the full result is on the detail sheet. */
export function TestOutcome({
  result: t,
}: {
  result: UpstreamTestResult | "testing";
}) {
  if (t === "testing") return <Badge tone="neutral">Testing…</Badge>;
  if (!t.ok) return <Badge tone="danger">Test failed</Badge>;
  if (t.queryFirst === true) return <Badge tone="info">Reachable</Badge>;
  if (t.operations === 0) return <Badge tone="warning">No operations</Badge>;
  return <Badge tone="success">Reachable</Badge>;
}

function TestResult({ result: t }: { result: UpstreamTestResult | "testing" }) {
  if (t === "testing")
    return <p className="text-sm text-muted-foreground">Testing…</p>;
  if (!t.ok)
    return (
      <Alert tone="danger">
        <AlertDescription>{t.error}</AlertDescription>
      </Alert>
    );
  const mode = t.mode ? ` · ${MODE_LABEL[t.mode]}` : "";
  if (t.queryFirst === true)
    return (
      <Alert tone="info">
        <AlertDescription>
          Reachable, query-first: search with a term to discover operations.
        </AlertDescription>
      </Alert>
    );
  if (t.operations === 0)
    return (
      <Alert tone="info">
        <AlertDescription>
          Reachable but exposes 0 operations{mode}.
        </AlertDescription>
      </Alert>
    );
  return (
    <Alert tone="success">
      <AlertDescription>
        Reachable with {t.operations} operations{mode}.
      </AlertDescription>
    </Alert>
  );
}

function OperationsBrowser({ upstream }: { upstream: UpstreamView }) {
  const [filter, setFilter] = useState("");
  const [expanded, setExpanded] = useState<string | null>(null);
  const { data, isLoading, error } = useQuery({
    queryKey: ["operations", upstream.id],
    queryFn: () =>
      api<UpstreamOperationsResult>(`/api/upstreams/${upstream.id}/operations`),
    staleTime: 60_000,
  });

  if (isLoading)
    return <LoadingState label="Loading operations…" className="py-6" />;
  if (error)
    return (
      <Alert tone="danger">
        <AlertDescription>{error.message}</AlertDescription>
      </Alert>
    );
  if (!data) return null;

  const q = filter.trim().toLowerCase();
  const shown = data.operations.filter(
    (op) =>
      q === "" ||
      op.operation_id.toLowerCase().includes(q) ||
      (op.title ?? "").toLowerCase().includes(q) ||
      op.description.toLowerCase().includes(q),
  );

  return (
    <Stack gap="sm">
      {typeof data.instructions === "string" && data.instructions !== "" && (
        <CodeBlock
          label="Server instructions (published by the server itself)"
          value={data.instructions}
          wrap
        />
      )}
      <div className="flex flex-wrap items-center gap-3">
        <Input
          aria-label="Filter operations"
          placeholder={`Filter ${data.operations.length} operations…`}
          value={filter}
          onChange={(e) => {
            setFilter(e.target.value);
          }}
          className="max-w-xs"
        />
        <span className="text-xs text-muted-foreground">
          {shown.length} of {data.operations.length} · via{" "}
          {MODE_LABEL[data.mode]} · call as{" "}
          <Code>{upstream.slug}:&lt;operation&gt;</Code>
        </span>
      </div>
      <ul className="flex flex-col gap-1">
        {shown.map((op) => (
          <OperationRow
            key={op.operation_id}
            op={op}
            slug={upstream.slug}
            expanded={expanded === op.operation_id}
            onToggle={() => {
              setExpanded(
                expanded === op.operation_id ? null : op.operation_id,
              );
            }}
          />
        ))}
      </ul>
      {shown.length === 0 && (
        <p className="py-3 text-muted-foreground">
          No operations match "{filter}".
        </p>
      )}
    </Stack>
  );
}

function OperationRow({
  op,
  slug,
  expanded,
  onToggle,
}: {
  op: CatalogOperation;
  slug: string;
  expanded: boolean;
  onToggle: () => void;
}) {
  return (
    <li className="py-2">
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={expanded}
        className="flex w-full min-w-0 flex-wrap items-baseline gap-x-2 gap-y-1 rounded-sm text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring sm:flex-nowrap"
      >
        {/* Long operation ids wrap on phones instead of widening the page. */}
        <Code className="min-w-0 font-medium [overflow-wrap:anywhere] sm:shrink-0">
          {slug}:{op.operation_id}
        </Code>
        {op.read_only === true && (
          <Badge variant="secondary" size="sm" className="uppercase">
            read-only
          </Badge>
        )}
        {op.destructive === true && (
          <Badge tone="danger" size="sm" className="uppercase">
            destructive
          </Badge>
        )}
        <span className="min-w-0 basis-full truncate text-muted-foreground sm:basis-auto">
          {op.title ?? op.description}
        </span>
      </button>
      {expanded && (
        <Stack gap="sm" className="mt-2 pl-1">
          {op.description && <p>{op.description}</p>}
          {op.input_schema !== undefined && (
            <CodeBlock
              label="Input schema"
              value={JSON.stringify(op.input_schema, null, 2)}
            />
          )}
        </Stack>
      )}
    </li>
  );
}
