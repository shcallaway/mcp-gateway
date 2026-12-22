import type { z } from "zod";

/** True for any non-null object (arrays included), so its keys can be read safely. */
export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

/** Read one property of an unknown value; undefined when it is not an object. */
export function prop(value: unknown, key: string): unknown {
  return isObject(value) ? value[key] : undefined;
}

/** Unwrap a value that is present by construction (an in-range index, a row just inserted). */
export function required<T>(value: T | undefined, what: string): T {
  if (value === undefined) throw new Error(`expected ${what}`);
  return value;
}

/** JSON.parse with an honest `unknown` result: callers narrow it with a schema. */
export function parseJson(text: string): unknown {
  const parsed: unknown = JSON.parse(text);
  return parsed;
}

/** Parse JSON text and validate it against a schema (throws on bad JSON or a mismatch). */
export function parseJsonWith<S extends z.ZodType>(
  schema: S,
  text: string,
): z.infer<S> {
  return schema.parse(parseJson(text));
}

/** An object value as a string-keyed record; anything else becomes an empty record. */
export function recordOf(value: unknown): Record<string, unknown> {
  return isObject(value) ? value : {};
}

/** A response body as `unknown`, to be validated before use. */
export async function readJson(response: Response): Promise<unknown> {
  const body: unknown = await response.json();
  return body;
}
