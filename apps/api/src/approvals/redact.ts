/**
 * Args hashing (pins an approval to the exact call) and secret masking for
 * approval cards and the audit trail.
 */

import { createHash } from "node:crypto";

import { truncate, wellFormed } from "../json-safe.js";

/** JSON with object keys sorted recursively, so equal args hash equally. */
function compareStrings(a: string, b: string): number {
  if (a < b) return -1;
  return a > b ? 1 : 0;
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object")
    return JSON.stringify(value ?? null);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .toSorted(([a], [b]) => compareStrings(a, b));
  return `{${entries
    .map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`)
    .join(",")}}`;
}

export function argsHash(
  operationId: string,
  input: unknown,
  context: unknown,
): string {
  return createHash("sha256")
    .update(
      canonicalJson({
        operation_id: operationId,
        input: input ?? {},
        context: context ?? null,
      }),
    )
    .digest("hex");
}

export const SECRET_KEY =
  /(pass(word|phrase)?|secret|token|api[_-]?key|apikey|auth(orization)?|credential|private[_-]?key|cookie|session|otp|pin|cvc|cvv|card[_-]?number|ssn)/i;

/** Containers whose values are secrets by convention (env var maps); keys stay visible. */
const SECRET_CONTAINER = /^(variables|vars|env|environment|secrets|headers)$/i;

/** Values that look like credentials even under an innocent key. */
const SECRET_VALUE = [
  /^(sk|pk|rk)_(live|test)_[A-Za-z0-9]{8,}/,
  /^(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}/,
  /^xox[abposr]-[A-Za-z0-9-]{10,}/,
  /^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/,
  /^(mcpgw|opmcp|vmcp|plmcp|limcp|xdms)_[A-Za-z0-9]{16,}/,
  /^-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /^AKIA[0-9A-Z]{16}$/,
  /^[A-Fa-f0-9]{40,}$/,
  /^[A-Za-z0-9+/_-]{40,}={0,2}$/,
];

const MAX_STRING = 300;
const MAX_DEPTH = 6;
const MAX_KEYS = 50;

export function looksSecret(value: string): boolean {
  return SECRET_VALUE.some((re) => re.test(value.trim()));
}

function maskLeaves(value: unknown, depth = 0): unknown {
  if (value === undefined) return value;
  if (value === null || typeof value !== "object") return "[masked]";
  if (depth >= MAX_DEPTH) return "[masked]";
  if (Array.isArray(value)) return value.map((v) => maskLeaves(v, depth + 1));
  return Object.fromEntries(
    Object.keys(value as object)
      .slice(0, MAX_KEYS)
      .map((k) => [
        k,
        maskLeaves((value as Record<string, unknown>)[k], depth + 1),
      ]),
  );
}

/**
 * Redacted, size-bounded copy of call arguments: secret-looking keys and
 * values become "[masked]", env-var maps keep only their keys, long strings
 * (message bodies) are cut short.
 */
export function redactArgs(value: unknown, depth = 0, key = ""): unknown {
  if (value === null || value === undefined) return value;
  if (key && SECRET_KEY.test(key) && typeof value !== "boolean")
    return "[masked]";
  if (key && SECRET_CONTAINER.test(key) && typeof value === "object")
    return maskLeaves(value);
  if (typeof value === "string") {
    if (looksSecret(value)) return "[masked]";
    if (value.length <= MAX_STRING) return wellFormed(value);
    const head = truncate(value, MAX_STRING);
    return `${head}… [${value.length - head.length} more chars]`;
  }
  if (typeof value !== "object") return value;
  if (depth >= MAX_DEPTH) return "[nested]";
  if (Array.isArray(value)) {
    const items = value.slice(0, MAX_KEYS).map((v) => redactArgs(v, depth + 1));
    if (value.length > MAX_KEYS)
      items.push(`[${value.length - MAX_KEYS} more items]`);
    return items;
  }
  const out: Record<string, unknown> = {};
  const entries = Object.entries(value as Record<string, unknown>);
  for (const [k, v] of entries.slice(0, MAX_KEYS))
    out[wellFormed(k)] = redactArgs(v, depth + 1, k);
  if (entries.length > MAX_KEYS)
    out["…"] = `${entries.length - MAX_KEYS} more keys`;
  return out;
}
