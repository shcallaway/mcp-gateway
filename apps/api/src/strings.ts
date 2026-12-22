/** True for a non-empty string; narrows `string | null | undefined` (and `unknown`) to `string`. */
export function isNonEmpty(value: unknown): value is string {
  return typeof value === "string" && value !== "";
}
