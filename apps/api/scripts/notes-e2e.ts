import { Client } from "@modelcontextprotocol/sdk/client/index.js";
/**
 * Local end-to-end exercise of the upstream-notes feature against a running
 * dev api (bun run start) with the seeded test token. Not a CI test — a
 * scriptable smoke check: add a real upstream, set notes, and verify they
 * surface in get_notes, search results, and failed execute calls.
 *
 * Usage: ECM_KEY=<key> bun scripts/notes-e2e.ts
 */
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

import { parseJson, prop } from "../src/guards.js";
import { isNonEmpty } from "../src/strings.js";

const TOKEN =
  "mcpgw_localtest0000000000000000000000000000000000000000000000000000";
const ECM_KEY = process.env.ECM_KEY;
if (!isNonEmpty(ECM_KEY)) throw new Error("set ECM_KEY");

const client = new Client({ name: "notes-e2e", version: "1.0.0" });
await client.connect(
  new StreamableHTTPClientTransport(new URL("http://localhost:3001/mcp"), {
    requestInit: { headers: { Authorization: `Bearer ${TOKEN}` } },
  }),
);

function isError(res: unknown): boolean {
  return prop(res, "isError") === true;
}

function text(res: unknown): string {
  const content = prop(res, "content");
  if (!Array.isArray(content)) return "";
  return content
    .filter((c) => prop(c, "type") === "text")
    .map((c) => prop(c, "text"))
    .filter((t) => typeof t === "string")
    .join("\n---\n");
}

const failures: string[] = [];
function check(name: string, ok: boolean, detail?: string) {
  console.log(
    `${ok ? "PASS" : "FAIL"} ${name}${isNonEmpty(detail) ? ` — ${detail}` : ""}`,
  );
  if (!ok) failures.push(name);
}

// 1. add the real ECM server as an upstream
const add: unknown = await client.callTool({
  name: "execute",
  arguments: {
    operation_id: "gateway:add_server",
    input: {
      slug: "virtual-mail",
      name: "Virtual Mail",
      description: "Earth Class Mail",
      url: "https://api.earthclassmail.com/v2/mcp",
      authType: "bearer",
      authToken: ECM_KEY,
    },
  },
});
check("add_server", !isError(add), isError(add) ? text(add) : undefined);

// 2. set notes
const NOTE =
  "list_mail_items: sort_by accepts only RECEIVED_AT | SENDER_NAME | RECIPIENT_NAME; sort_desc is required. " +
  "get_mail_item_text requires page_count. URL/check tools take a batch mail_item_ids array.";
const set: unknown = await client.callTool({
  name: "execute",
  arguments: {
    operation_id: "gateway:set_notes",
    input: { slug: "virtual-mail", notes: NOTE },
  },
});
check(
  "set_notes",
  !isError(set) && text(set).includes("sort_by"),
  text(set).slice(0, 120),
);

// 3. get_notes returns notes + live vendor instructions
const get: unknown = await client.callTool({
  name: "execute",
  arguments: {
    operation_id: "gateway:get_notes",
    input: { slug: "virtual-mail" },
  },
});
const gotText = text(get);
check("get_notes has notes", gotText.includes("sort_by accepts only"));
check(
  "get_notes has vendor instructions",
  gotText.includes("pmb"),
  gotText.slice(0, 100),
);

// 4. search surfaces server_notes for matched servers
const search: unknown = await client.callTool({
  name: "search",
  arguments: { query: "virtual-mail:list_mail" },
});
const searchParsed = parseJson(text(search));
const vm = prop(prop(searchParsed, "server_notes"), "virtual-mail");
const vmNotes = prop(vm, "notes");
const vmInstructions = prop(vm, "instructions");
check(
  "search server_notes.notes",
  typeof vmNotes === "string" && vmNotes.includes("sort_by"),
);
check(
  "search server_notes.instructions",
  typeof vmInstructions === "string" && vmInstructions.includes("pmb"),
);

// 5. search that matches nothing from virtual-mail carries no virtual-mail entry
const miss: unknown = await client.callTool({
  name: "search",
  arguments: { query: "gateway:list_servers" },
});
const missParsed = parseJson(text(miss));
check(
  "no notes for unmatched server",
  prop(prop(missParsed, "server_notes"), "virtual-mail") === undefined,
);

// 6. failed execute appends the notes
const bad: unknown = await client.callTool({
  name: "execute",
  arguments: {
    operation_id: "virtual-mail:list_mail_items",
    input: { pmb: "88339" },
  },
});
check("failed execute is error", isError(bad));
check(
  "failed execute appends notes",
  text(bad).includes('Server notes for "virtual-mail"'),
  text(bad).slice(0, 200),
);

// cleanup
await client.callTool({
  name: "execute",
  arguments: {
    operation_id: "gateway:remove_server",
    input: { slug: "virtual-mail" },
  },
});

await client.close();
if (failures.length > 0) {
  console.error(`\n${failures.length} check(s) failed`);
  process.exit(1);
}
console.log("\nall checks passed");
