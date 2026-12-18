/**
 * Unicode-safe truncation and JSON serialization.
 *
 * JS strings are UTF-16: `slice(0, n)` can cut an emoji's surrogate pair in
 * half, and JSON.stringify then emits the orphan as a `\udXXX` escape that
 * Postgres rejects for json/jsonb ("invalid input syntax for type json"). Cut
 * on code point boundaries, and never hand an orphan surrogate to a JSON column.
 */

import { customType } from "drizzle-orm/pg-core";

const REPLACEMENT = "\uFFFD";
const LONE_SURROGATE =
  /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

const isHigh = (code: number) => code >= 0xd800 && code <= 0xdbff;
const isLow = (code: number) => code >= 0xdc00 && code <= 0xdfff;

/** The string with every unpaired surrogate replaced by U+FFFD. */
export function wellFormed(value: string): string {
  return LONE_SURROGATE.test(value)
    ? value.replace(LONE_SURROGATE, REPLACEMENT)
    : value;
}

/**
 * At most `max` UTF-16 code units, never ending inside a surrogate pair (the
 * pair is dropped whole), and always well-formed.
 */
export function truncate(value: string, max: number): string {
  if (value.length <= max) return wellFormed(value);
  let end = Math.max(0, max);
  if (
    end > 0 &&
    isHigh(value.charCodeAt(end - 1)) &&
    isLow(value.charCodeAt(end))
  )
    end -= 1;
  return wellFormed(value.slice(0, end));
}

// `\\` (an escaped backslash, skipped so `\\ud83d` text is left alone) or a
// surrogate `\uXXXX` escape. JSON.stringify only escapes unpaired surrogates,
// so any surrogate escape it emits is an orphan.
const SURROGATE_ESCAPE = /\\\\|\\u[dD][89a-fA-F][0-9a-fA-F]{2}/g;

/**
 * JSON.stringify whose output is always valid for Postgres json/jsonb:
 * orphan surrogates (in values or keys, at any depth) become U+FFFD.
 */
export function safeJsonStringify(value: unknown): string {
  const text = JSON.stringify(value);
  if (text === undefined) return text as unknown as string;
  return text.replace(SURROGATE_ESCAPE, (m) => (m === "\\\\" ? m : "\\ufffd"));
}

/**
 * Drop-in for drizzle's jsonb(): same SQL type, but values are serialized with
 * safeJsonStringify so a lone surrogate can never fail an insert or update.
 */
export const jsonb = <T = unknown>(name: string) =>
  customType<{ data: T; driverData: string }>({
    dataType: () => "jsonb",
    toDriver: (value) => safeJsonStringify(value),
    fromDriver: (value) =>
      (typeof value === "string" ? JSON.parse(value) : value) as T,
  })(name);
