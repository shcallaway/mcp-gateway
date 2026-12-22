import { prop } from "./guards.js";
import { isNonEmpty } from "./strings.js";
/**
 * Log-safe error rendering. Drizzle's DrizzleQueryError embeds the bound query
 * parameters in its message ("Failed query: …\nparams: …"), and the default
 * error printers dump that verbatim — so a failed token lookup would write the
 * bearer token itself into the logs. Everything that logs an error which may
 * have come from the database goes through describeError instead.
 */

const MAX_CAUSES = 5;
const MAX_FRAMES = 8;

function stripParams(message: string): string {
  return message.replace(/\n\s*params:[\s\S]*$/, "");
}

function describeOne(err: unknown): string {
  if (!(err instanceof Error)) return String(err);
  // DrizzleQueryError carries the SQL separately; prefer it over the message.
  const query = prop(err, "query");
  const message =
    typeof query === "string"
      ? `Failed query: ${query}`
      : stripParams(err.message);
  return `${err.name}: ${message}`;
}

/** One error plus its cause chain, with query params removed and a short stack. */
export function describeError(err: unknown): string {
  const parts: string[] = [describeOne(err)];
  const frames =
    err instanceof Error && isNonEmpty(err.stack)
      ? err.stack
          .split("\n")
          .filter((line) => line.trimStart().startsWith("at "))
          .slice(0, MAX_FRAMES)
      : [];
  parts.push(...frames);
  let cause = err instanceof Error ? err.cause : undefined;
  for (let i = 0; cause !== undefined && i < MAX_CAUSES; i++) {
    parts.push(`  caused by ${describeOne(cause)}`);
    cause = cause instanceof Error ? cause.cause : undefined;
  }
  return parts.join("\n");
}
