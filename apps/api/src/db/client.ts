import { drizzle } from "drizzle-orm/node-postgres";
import { Pool } from "pg";

import { config } from "../config";
import * as schema from "./schema";

export const pool = new Pool({
  connectionString: config.DATABASE_URL,
  max: 10,
  // Railway's proxy silently kills idle connections; retire ours first so we
  // never query a dead socket (multi-second stalls) — and fail fast otherwise.
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 10_000,
  keepAlive: true,
});

// Without a listener, an idle client error is an uncaught exception that
// crashes the process (surfacing as 502s while the container restarts).
pool.on("error", (err) => {
  console.error("[db] idle client error (connection dropped):", err.message);
});

export const db = drizzle(pool, { schema });
