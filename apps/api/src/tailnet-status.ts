import { z } from "zod";

import { parseJsonWith } from "./guards.js";

const nodeSchema = z.object({
  DNSName: z.string().nullish(),
  TailscaleIPs: z.array(z.string()).nullish(),
});

const statusSchema = z.object({
  Self: nodeSchema.nullish(),
  Peer: z.record(z.string(), nodeSchema).nullish(),
});

/** The fields of `tailscale status --json` the gateway reads (throws on bad JSON). */
export function parseTailnetStatus(
  stdout: string,
): z.infer<typeof statusSchema> {
  return parseJsonWith(statusSchema, stdout);
}
