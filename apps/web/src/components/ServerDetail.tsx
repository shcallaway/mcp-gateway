/** The server detail panel and test results (split from Upstreams.tsx). */
import {
  Dialog,
  ResourceList,
  Alert,
  AlertDescription,
  AlertTitle,
  CodeBlock,
  Input,
  LoadingState,
  Facts,
  type FactItem,
  DetailSheet,
  MetaLine,
  Stack,
  Button,
  Disclosure,
  DisclosureContent,
  DisclosureTrigger,
  Prose,
} from "@shcallaway/gui";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import type { UpstreamTestResult, UpstreamView } from "shared";
import { upstreamOperationsResultSchema } from "shared";
import { z } from "zod";

import { apiTyped } from "../lib/api";
import { isNonEmpty } from "../lib/strings";
import { isFailing, serverStatus } from "../lib/upstreams";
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
    isNonEmpty(h.reason)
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
  action,
  onClose,
}: {
  upstream: UpstreamView;
  test: UpstreamTestResult | "testing" | undefined;
  /** The server's one fix (Connect, Reconnect, Test again), so you can act without closing. */
  action: { label: string; onClick: () => void } | null;
  onClose: () => void;
}) {
  return (
    <DetailSheet
      open
      onClose={onClose}
      title={u.name}
      status={serverStatus(u)}
      {...(action === null
        ? {}
        : {
            footer: (
              <Button type="button" onClick={action.onClick}>
                {action.label}
              </Button>
            ),
          })}
    >
      <Stack>
        <Facts
          items={[
            isNonEmpty(u.description)
              ? { label: "Description", value: u.description }
              : null,
            { label: "Slug", value: u.slug, code: true },
            u.transport === "agent"
              ? {
                  label: "Endpoint",
                  value: "Local stdio server, relayed by your agent",
                }
              : { label: "Endpoint", value: u.url, code: true },
            {
              label: "Authentication",
              value: AUTH_LABEL[u.authType],
            },
            { label: "Network", value: NETWORK_LABEL[u.network] },
            {
              label: "Call as",
              value: `${u.slug}:<operation>`,
              code: true,
            },
          ].filter((item) => item !== null)}
        />
        {isNonEmpty(problemOf(u)) && (
          <Alert tone={isFailing(u.health.status) ? "danger" : "warning"}>
            <AlertTitle>
              {isFailing(u.health.status)
                ? "This server is failing"
                : "This server needs attention"}
            </AlertTitle>
            <AlertDescription>{problemOf(u)}</AlertDescription>
          </Alert>
        )}
        {t !== undefined && <TestResult result={t} />}
        <OperationsBrowser upstream={u} />
      </Stack>
    </DetailSheet>
  );
}

export function TestResult({
  result: t,
}: {
  result: UpstreamTestResult | "testing";
}) {
  if (t === "testing") return <p>Testing…</p>;
  if (!t.ok)
    return (
      <Alert tone="danger">
        <AlertTitle>The last test failed</AlertTitle>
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

const parameterSchema = z.object({
  type: z.union([z.string(), z.array(z.string())]).optional(),
  description: z.string().optional(),
});
const objectSchema = z.object({
  properties: z.record(z.string(), parameterSchema),
  required: z.array(z.string()).optional(),
});

/** A JSON schema's parameters as name / "type, required · description" facts. */
function parametersOf(schema: unknown): FactItem[] {
  const parsed = objectSchema.safeParse(schema);
  if (!parsed.success) return [];
  const needed = parsed.data.required ?? [];
  return Object.entries(parsed.data.properties).map(([name, spec]) => {
    const kind = Array.isArray(spec.type) ? spec.type.join(" | ") : spec.type;
    const head = [kind, needed.includes(name) ? "required" : null]
      .filter((part) => isNonEmpty(part))
      .join(", ");
    return {
      label: name,
      value: [head, spec.description]
        .filter((part) => isNonEmpty(part))
        .join(" · "),
    };
  });
}

function OperationsBrowser({ upstream }: { upstream: UpstreamView }) {
  const [filter, setFilter] = useState("");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const { data, isLoading, error } = useQuery({
    queryKey: ["operations", upstream.id],
    queryFn: () =>
      apiTyped(
        `/api/upstreams/${upstream.id}/operations`,
        upstreamOperationsResultSchema,
      ),
    staleTime: 60_000,
  });

  if (isLoading) return <LoadingState label="Loading operations…" />;
  if (error)
    return (
      <Alert tone="danger">
        <AlertDescription>{error.message}</AlertDescription>
      </Alert>
    );
  if (!data) return null;

  const q = filter.trim().toLowerCase();
  const opened = data.operations.find((op) => op.operation_id === expanded);
  const shown = data.operations.filter(
    (op) =>
      q === "" ||
      op.operation_id.toLowerCase().includes(q) ||
      (op.title ?? "").toLowerCase().includes(q) ||
      op.description.toLowerCase().includes(q),
  );

  return (
    <Stack gap="sm">
      {isNonEmpty(data.instructions) && (
        <Disclosure>
          <DisclosureTrigger>Server instructions</DisclosureTrigger>
          <DisclosureContent>
            <Stack gap="sm">
              <Prose>
                {data.instructions
                  .split(/\n\s*\n/)
                  .map((paragraph) => paragraph.trim())
                  .filter((paragraph) => paragraph !== "")
                  .map((paragraph) => (
                    <p key={paragraph}>{paragraph}</p>
                  ))}
              </Prose>
              <div>
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => {
                    void navigator.clipboard
                      .writeText(data.instructions ?? "")
                      .then(() => {
                        setCopied(true);
                        setTimeout(() => {
                          setCopied(false);
                        }, 1500);
                      });
                  }}
                >
                  {copied ? "Copied" : "Copy"}
                </Button>
              </div>
            </Stack>
          </DisclosureContent>
        </Disclosure>
      )}
      <Stack gap="sm">
        <Input
          aria-label="Filter operations"
          placeholder={`Filter ${data.operations.length} operations…`}
          value={filter}
          onChange={(e) => {
            setFilter(e.target.value);
          }}
        />
        <MetaLine
          items={[
            q === ""
              ? `${data.operations.length} operations`
              : `${shown.length} of ${data.operations.length} operations`,
          ]}
        />
      </Stack>
      <ResourceList
        aria-label="Operations"
        items={shown.map((op) => ({
          id: op.operation_id,
          title: op.operation_id,
          description: [
            op.read_only === true ? "Read-only" : null,
            op.destructive === true ? "Destructive" : null,
            op.title ?? op.description,
          ]
            .filter((part) => isNonEmpty(part))
            .join(" · "),
          onOpen: () => {
            setExpanded(op.operation_id);
          },
        }))}
      />
      {opened !== undefined && (
        <Dialog
          open
          title={opened.operation_id}
          onOpenChange={(open) => {
            if (!open) setExpanded(null);
          }}
        >
          <Stack gap="sm">
            {opened.description && <p>{opened.description}</p>}
            <Facts
              items={[
                {
                  label: "Call as",
                  value: `${upstream.slug}:${opened.operation_id}`,
                  code: true,
                },
                ...parametersOf(opened.input_schema),
              ]}
            />
            {opened.input_schema !== undefined && (
              <Disclosure>
                <DisclosureTrigger>Details</DisclosureTrigger>
                <DisclosureContent>
                  <CodeBlock
                    label="Input schema"
                    value={JSON.stringify(opened.input_schema, null, 2)}
                  />
                </DisclosureContent>
              </Disclosure>
            )}
          </Stack>
        </Dialog>
      )}
      {shown.length === 0 && <p>No operations match "{filter}".</p>}
    </Stack>
  );
}
