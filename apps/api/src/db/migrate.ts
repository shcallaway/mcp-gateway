import { migrate } from "drizzle-orm/node-postgres/migrator";

import { db, pool } from "./client";

await migrate(db, { migrationsFolder: `${import.meta.dir}/../../drizzle` });
console.log("[migrate] done");
await pool.end();
