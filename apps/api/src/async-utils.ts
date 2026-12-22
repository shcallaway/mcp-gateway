/** Resolve after `ms` milliseconds. */
export function sleep(ms: number): Promise<void> {
  return new Promise<void>((resolve) => {
    setTimeout(resolve, ms);
  });
}

/**
 * Rejection handler for best-effort work (cleanup, background refreshes,
 * notifications): a failure there must not surface or crash the process.
 */
export function ignoreError(): void {
  // Intentionally empty: the caller does not depend on this work succeeding.
}
