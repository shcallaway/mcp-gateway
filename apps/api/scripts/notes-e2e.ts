/**
 * Local end-to-end exercise of the upstream-notes feature against a running
 * dev api (bun run start) with the seeded test token. Not a CI test — a
 * scriptable smoke check: add a real upstream, set notes, and verify they
 * surface in get_notes, search results, and failed execute calls.
 *
 * Usage: ECM_KEY=<key> bun scripts/notes-e2e.ts
 */

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const TOKEN =
  "mcpgw_localtest0000000000000000000000000000000000000000000000000000";
const ECM_KEY = process.env.ECM_KEY;
if (typeof ECM_KEY !== "string" || ECM_KEY === "")
  throw new Error("set ECM_KEY");

const client = new Client({ name: "notes-e2e", version: "1.0.0" });
await client.connect(
  new StreamableHTTPClientTransport(new URL("http://localhost:3001/mcp"), {
    requestInit: { headers: { Authorization: `Bearer ${TOKEN}` } },
  }),
);

function text(res: unknown): string {
  const content =
    (res as { content?: Array<{ type: string; text?: string }> }).content ?? [];
  return content
    .filter((c) => c.type === "text")
    .map((c) => c.text)
    .join("\n---\n");
}

const failures: string[] = [];
function check(name: string, ok: boolean, detail?: string) {
  console.log(
    `${ok ? "PASS" : "FAIL"} ${name}${typeof detail === "string" && detail !== "" ? ` — ${detail}` : ""}`,
  );
  if (!ok) failures.push(name);
}

// 1. add the real ECM server as an upstream
const add = await client.callTool({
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
check("add_server", !add.isError, add.isError ? text(add) : undefined);

// 2. set notes
const NOTE =
  "list_mail_items: sort_by accepts only RECEIVED_AT | SENDER_NAME | RECIPIENT_NAME; sort_desc is required. " +
  "get_mail_item_text requires page_count. URL/check tools take a batch mail_item_ids array.";
const set = await client.callTool({
  name: "execute",
  arguments: {
    operation_id: "gateway:set_notes",
    input: { slug: "virtual-mail", notes: NOTE },
  },
});
check(
  "set_notes",
  !set.isError && text(set).includes("sort_by"),
  text(set).slice(0, 120),
);

// 3. get_notes returns notes + live vendor instructions
const get = await client.callTool({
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
const search = await client.callTool({
  name: "search",
  arguments: { query: "virtual-mail:list_mail" },
});
const searchParsed = JSON.parse(text(search)) as {
  server_notes?: Record<string, { notes?: string; instructions?: string }>;
};
const vm = searchParsed.server_notes?.["virtual-mail"];
check("search server_notes.notes", Boolean(vm?.notes?.includes("sort_by")));
check(
  "search server_notes.instructions",
  Boolean(vm?.instructions?.includes("pmb")),
);

// 5. search that matches nothing from virtual-mail carries no virtual-mail entry
const miss = await client.callTool({
  name: "search",
  arguments: { query: "gateway:list_servers" },
});
const missParsed = JSON.parse(text(miss)) as {
  server_notes?: Record<string, unknown>;
};
check(
  "no notes for unmatched server",
  missParsed.server_notes?.["virtual-mail"] === undefined,
);

// 6. failed execute appends the notes
const bad = await client.callTool({
  name: "execute",
  arguments: {
    operation_id: "virtual-mail:list_mail_items",
    input: { pmb: "88339" },
  },
});
check("failed execute is error", bad.isError === true);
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
