/** The page status for a data query: loading until it settles, then error or ready. */
export function pageStatus(
  isPending: boolean,
  isError: boolean,
): "loading" | "error" | "ready" {
  if (isPending) return "loading";
  return isError ? "error" : "ready";
}
