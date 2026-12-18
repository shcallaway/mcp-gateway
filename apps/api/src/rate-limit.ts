import { clientIp } from "./client-ip.js";

/** Outcome of a limiter check. `resetAt` is the epoch-ms when the current window ends. */
export type RateLimitDecision = {
  allowed: boolean;
  resetAt: number;
};

export class FixedWindowRateLimiter {
  private readonly entries = new Map<
    string,
    { count: number; resetAt: number }
  >();
  private checks = 0;

  check(
    key: string,
    max: number,
    windowMs: number,
    now = Date.now(),
  ): RateLimitDecision {
    this.checks += 1;
    if (this.checks % 1_000 === 0) {
      for (const [entryKey, entry] of this.entries) {
        if (entry.resetAt <= now) this.entries.delete(entryKey);
      }
    }
    const current = this.entries.get(key);
    if (!current || current.resetAt <= now) {
      const resetAt = now + windowMs;
      this.entries.set(key, { count: 1, resetAt });
      return { allowed: true, resetAt };
    }
    current.count += 1;
    return { allowed: current.count <= max, resetAt: current.resetAt };
  }

  allow(key: string, max: number, windowMs: number, now = Date.now()): boolean {
    return this.check(key, max, windowMs, now).allowed;
  }
}

/**
 * Build a structured, actionable 429 payload + headers from a limiter decision.
 * Clients get a machine-readable `code`, a `reset_at` ISO timestamp, and
 * `retry_after_seconds`; the standard `Retry-After` header carries the same.
 */
export function rateLimitedResponse(
  decision: Pick<RateLimitDecision, "resetAt">,
  now = Date.now(),
): {
  body: {
    error: string;
    code: "rate_limited";
    reset_at: string;
    retry_after_seconds: number;
  };
  headers: Record<string, string>;
} {
  const retryAfterSeconds = Math.max(
    0,
    Math.ceil((decision.resetAt - now) / 1000),
  );
  const resetAt = new Date(decision.resetAt).toISOString();
  return {
    body: {
      error: "rate limited",
      code: "rate_limited",
      reset_at: resetAt,
      retry_after_seconds: retryAfterSeconds,
    },
    headers: {
      "Retry-After": String(retryAfterSeconds),
      "Access-Control-Expose-Headers": "Retry-After",
    },
  };
}

/** Trusted client IP (client-ip.ts); kept under this name for existing callers. */
export function requestIp(headers: Headers): string {
  return clientIp(headers);
}
