import { readFileSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";

import { isNonEmpty } from "../src/lib/strings";
import { dashboardConfig } from "./runtime-config";

export function serve(indexPath?: string) {
  const { headers, script } = dashboardConfig(process.env);
  const body = isNonEmpty(indexPath) ? readFileSync(indexPath) : script;
  const type = isNonEmpty(indexPath) ? "text/html" : "text/javascript";
  return (req: IncomingMessage, res: ServerResponse) => {
    if (req.method !== "GET" && req.method !== "HEAD") {
      res
        .writeHead(405, { Allow: "GET, HEAD", "cache-control": "no-store" })
        .end();
      return;
    }
    res.writeHead(200, {
      ...headers,
      "cache-control": "no-store",
      "content-type": `${type}; charset=utf-8`,
    });
    res.end(req.method === "HEAD" ? undefined : body);
  };
}
