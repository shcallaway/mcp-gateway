/** The string, or undefined when it is missing or empty (an unset env var or query parameter). */
export function nonEmpty(value: string | null | undefined): string | undefined {
  return value === undefined || value === null || value === ""
    ? undefined
    : value;
}
