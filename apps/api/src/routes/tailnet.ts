import { Hono } from "hono";
import { tailnetSettingsUpdateSchema } from "shared";

import {
  TailnetAccessError,
  tailnetView,
  updateTailnetSettings,
} from "../tailnet.js";

// Admin allowlist + ownership are enforced inside tailnetView /
// updateTailnetSettings, shared with the MCP gateway:*_tailnet ops.
type Env = { Variables: { userId: string; userEmail: string } };

export const tailnetRoute = new Hono<Env>()
  .get("/", async (c) => {
    try {
      return c.json(await tailnetView(c.get("userId")));
    } catch (err) {
      if (err instanceof TailnetAccessError)
        return c.json({ error: err.message }, 403);
      throw err;
    }
  })
  .put("/", async (c) => {
    const parsed = tailnetSettingsUpdateSchema.safeParse(
      await c.req.json().catch(() => ({})),
    );
    if (!parsed.success)
      return c.json(
        { error: parsed.error.issues[0]?.message ?? "invalid input" },
        400,
      );
    try {
      return c.json(await updateTailnetSettings(c.get("userId"), parsed.data));
    } catch (err) {
      if (err instanceof TailnetAccessError)
        return c.json({ error: err.message }, 403);
      throw err;
    }
  });
