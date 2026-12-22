import { readdirSync, readFileSync, statSync } from "node:fs";
/**
 * Forbidden-tool guard for auto-approve windows (approvals/auto-approve.ts).
 *
 * A window loosens the approval barrier, so no agent, token or MCP operation
 * may create, extend, list or revoke one: only the Frontend API v1 (his
 * dashboard session or the approvals bearer) may. This check fails the build
 * when:
 *   1. a file under src/mcp, or any MCP-facing approvals module, mentions the
 *      window module, table or functions;
 *   2. a gateway operation (id, title, description) names auto-approve;
 *   3. a module other than the allowlisted ones imports auto-approve.ts;
 *   4. the webhook-frontend allowlist (webhookMayCall) names auto-approve.
 *
 * It also covers select-all bulk decisions (approvals/bulk-decide.ts): one
 * session/bearer call can decide up to 100 items, so no MCP-facing code may
 * touch the module, only routes/approvals.ts may import it, and webhook
 * frontends may not call /decisions.
 *
 * "Always ask me" pins (approvals/pins.ts) get the same treatment: one
 * session/bearer call can unpin a tool, so no MCP-facing code may touch the
 * module, only routes/approvals.ts may import it, and webhook frontends may
 * not call /pins.
 *
 * Run: bun run guard (apps/api). No unit tests; this is a static scan.
 */
import { join, relative } from "node:path";

import { isNonEmpty } from "../src/strings.js";

const SRC = join(import.meta.dirname, "..", "src");

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return walk(path);
    return path.endsWith(".ts") ? [path] : [];
  });
}

const files = walk(SRC).map((path) => ({
  rel: relative(SRC, path).replaceAll("\\", "/"),
  text: readFileSync(path, "utf8"),
}));

/** Modules that may import approvals/auto-approve.ts. */
const ALLOWED_IMPORTERS = new Set([
  "approvals/store.ts", // gate(): the hold path
  "approvals/batch-create.ts", // createBatch(): every item covered
  "routes/approvals.ts", // Frontend API v1
  "index.ts", // sweeper
]);

/** Anything that reaches an agent: MCP handlers, gateway ops, batch ops. */
const mcpFacing = (rel: string) =>
  rel.startsWith("mcp/") || rel === "approvals/batch-mcp.ts";

const TOKENS =
  /auto-approve\.js|auto_approve_windows|autoApproveWindows|createWindow|revokeWindow|autoApproveState|activeWindow|WindowError/;
// A separator is required: `isAutoApprovedManageChange` is unrelated.
const NAMES = /auto[-_ ]approve|approval[-_ ]window|autoApproveWindow/i;

/** Select-all bulk decision module: Frontend API v1 only. */
const BULK_TOKENS =
  /bulk-decide\.js|decideBulk|bulkChallengeKey|bulkDigest|BulkError|approval_bulk_decided/;
const BULK_IMPORTERS = new Set(["routes/approvals-decisions.ts"]);

/** "Always ask me" pins module: Frontend API v1 only (session or bearer, never a webhook). */
const PIN_TOKENS =
  /approvals\/pins\.js|\.\/pins\.js|listPins|pinServer|setPin\b|globReach|PinError|pin_set|pin_cleared/;
const PIN_IMPORTERS = new Set(["routes/approvals.ts"]);

const problems: string[] = [];

for (const { rel, text } of files) {
  if (rel !== "approvals/bulk-decide.ts") {
    const bulkImport = /from\s+["'][^"']*bulk-decide\.js["']/.test(text);
    if (bulkImport && !BULK_IMPORTERS.has(rel))
      problems.push(`${rel}: imports bulk-decide.ts but is not allowlisted`);
    if (mcpFacing(rel) && BULK_TOKENS.test(text))
      problems.push(`${rel}: MCP-facing code touches bulk decisions`);
  }
  if (rel !== "approvals/pins.ts") {
    const pinImport = /from\s+["'][^"']*(?:approvals\/|\.\/)pins\.js["']/.test(
      text,
    );
    if (pinImport && !PIN_IMPORTERS.has(rel))
      problems.push(`${rel}: imports pins.ts but is not allowlisted`);
    if (mcpFacing(rel) && PIN_TOKENS.test(text))
      problems.push(`${rel}: MCP-facing code touches pins`);
  }
  if (rel === "approvals/auto-approve.ts") continue;
  const imports =
    /from\s+["'][^"']*approvals\/auto-approve\.js["']|from\s+["']\.\/auto-approve\.js["']/.test(
      text,
    );
  if (imports && !ALLOWED_IMPORTERS.has(rel))
    problems.push(`${rel}: imports auto-approve.ts but is not allowlisted`);
  if (mcpFacing(rel)) {
    if (TOKENS.test(text))
      problems.push(`${rel}: MCP-facing code touches auto-approve windows`);
    if (NAMES.test(text))
      problems.push(
        `${rel}: MCP-facing code mentions auto-approve (operation ids, titles and descriptions must not)`,
      );
  }
}

const routes = files.find((f) => f.rel === "routes/approvals.ts");
const hook = routes?.text.match(/function webhookMayCall[\s\S]*?\n}\n/)?.[0];
if (!isNonEmpty(hook))
  problems.push("routes/approvals.ts: webhookMayCall not found");
else if (NAMES.test(hook))
  problems.push("routes/approvals.ts: webhookMayCall allows auto-approve");

if (hook?.includes("decisions") === true)
  problems.push("routes/approvals.ts: webhookMayCall allows bulk /decisions");

if (hook?.includes("pins") === true)
  problems.push("routes/approvals.ts: webhookMayCall allows /pins");

if (problems.length > 0) {
  console.error(`auto-approve guard failed:\n- ${problems.join("\n- ")}`);
  process.exit(1);
}
console.log(
  `auto-approve guard ok (${files.length} files scanned, ${files.filter((f) => mcpFacing(f.rel)).length} MCP-facing)`,
);
