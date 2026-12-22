import { createHash } from "node:crypto";

import type { CatalogOperation } from "shared";
import { z } from "zod";

import { parseJsonWith } from "../guards.js";
import { isNonEmpty } from "../strings.js";

const cursorSchema = z.object({ signature: z.string(), after: z.string() });

const MAX_SEARCH_BYTES = 128 * 1024;
type Operation = CatalogOperation & { server: string };
interface PageInput {
  query?: string | undefined;
  server?: string | undefined;
  limit?: number | undefined;
  cursor?: string | undefined;
  includeInputSchema?: boolean | undefined;
  context?: unknown;
}
function compareStrings(a: string, b: string): number {
  if (a < b) return -1;
  return a > b ? 1 : 0;
}
const bytes = (value: unknown) => Buffer.byteLength(JSON.stringify(value));

/** Stateless keyset pagination: each page rechecks visibility and discovers current catalogs. */
export function searchPage(
  operations: Operation[],
  args: PageInput,
  scope: string,
  metadata: Record<string, unknown>,
) {
  const signature = createHash("sha256")
    .update(
      JSON.stringify([
        scope,
        args.query ?? "",
        args.server ?? "",
        args.includeInputSchema ?? false,
        args.context ?? null,
      ]),
    )
    .digest("hex");
  let after = "";
  if (isNonEmpty(args.cursor)) {
    try {
      const cursor = parseJsonWith(
        cursorSchema,
        Buffer.from(args.cursor, "base64url").toString(),
      );
      if (cursor.signature !== signature) throw new Error("stale cursor");
      after = cursor.after;
    } catch {
      throw new Error(
        "Invalid cursor for this search. Repeat the original filters or start a new search.",
      );
    }
  }
  const allSorted = [
    ...new Map(operations.map((op) => [op.operation_id, op])).values(),
  ].toSorted((a, b) => compareStrings(a.operation_id, b.operation_id));
  const exact = allSorted.find(
    (op) => op.operation_id.toLowerCase() === args.query?.trim().toLowerCase(),
  );
  const sorted = exact ? [exact] : allSorted;
  const remaining = sorted.filter((op) => op.operation_id > after);
  const page: Operation[] = [];
  const result: Record<string, unknown> = {
    total: sorted.length,
    operations: page,
  };
  // Metadata is useful, but must never crowd out catalog entries.
  for (const [key, value] of Object.entries(metadata)) {
    if (bytes(value) <= 12_000 && bytes(result) + bytes(value) < 24_000)
      result[key] = value;
    else result.metadata_omitted = true;
  }
  let last = after;
  for (const op of remaining) {
    if (page.length >= (args.limit ?? 25)) break;
    const { input_schema: _inputSchema, ...compact } = op;
    const include =
      args.includeInputSchema === true ||
      sorted.length === 1 ||
      op.operation_id.toLowerCase() === args.query?.trim().toLowerCase();
    const entry = (include ? op : compact) as Operation;
    if (bytes(result) + bytes(entry) + 2048 > MAX_SEARCH_BYTES) {
      if (page.length) break;
      // Never silently truncate a schema into something unsafe to execute from.
      result.error = `Operation ${op.operation_id} exceeds the response size limit. Inspect its upstream schema directly.`;
      last = op.operation_id;
      break;
    }
    page.push(entry);
    last = op.operation_id;
  }
  if (remaining.some((op) => op.operation_id > last))
    result.next_cursor = Buffer.from(
      JSON.stringify({ signature, after: last }),
    ).toString("base64url");
  result.schema_hint =
    "Use an exact namespaced operation ID as query, or includeInputSchema: true, to retrieve full schemas.";
  if (bytes(result) > MAX_SEARCH_BYTES)
    return {
      total: sorted.length,
      operations: [],
      error:
        "Search response exceeds the size limit. Narrow the server or operation query.",
    };
  return result;
}
