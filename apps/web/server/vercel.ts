import { readFileSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";

import { dashboardConfig } from "./runtime-config";

export function serve(indexPath?: string) {
  const { headers, script } = dashboardConfig(process.env);
  const body =
    typeof indexPath === "string" && indexPath !== ""
      ? readFileSync(indexPath)
      : script;
  const type =
    typeof indexPath === "string" && indexPath !== ""
      ? "text/html"
      : "text/javascript";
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
