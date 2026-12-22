/**
 * Pacing for the gateway's own outbound dials to upstream MCP servers.
 *
 * Every upstream catalog fetch opens a fresh MCP session (initialize,
 * initialized, tools/list, ...), and a cold or expired catalog cache used to
 * refetch all ~70 upstreams at once, once per concurrent search. The self-hosted
 * upstreams (and the gateway itself) sit behind Railway's edge, which answers a
 * burst from one source with a plain-text `429 rate limited` before the request
 * reaches the app. That same limit then also refused the client's calls to the
 * gateway. Background catalog work therefore runs through a small semaphore
 * and pauses, with jitter, whenever any dial is told to slow down.
 */

import { StreamableHTTPError } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

import { sleep } from "../async-utils.js";

/** Concurrent background catalog fetches (the health sweep already used 4). */
const CATALOG_DIAL_CONCURRENCY = 4;

/** First pause after an upstream answers 429; doubles per consecutive 429 up to the cap. */
const THROTTLE_BASE_MS = 15_000;
const THROTTLE_MAX_MS = 5 * 60_000;

/** Connect-phase retries for a call a user is waiting on: short, bounded, jittered. */
export const CONNECT_THROTTLE_RETRIES = 2;
const CONNECT_RETRY_BASE_MS = 1_000;

/** Full jitter (50-100% of `ms`) so retries from different callers do not line up. */
export function jittered(ms: number, random = Math.random): number {
  return Math.round(ms * (0.5 + random() / 2));
}

/** HTTP 429 from the MCP transport (the request was refused, never processed). */
export function isThrottled(err: unknown): boolean {
  let cur: unknown = err;
  for (let depth = 0; depth < 4 && cur !== null && cur !== undefined; depth++) {
    if (cur instanceof StreamableHTTPError && cur.code === 429) return true;
    cur = (cur as { cause?: unknown }).cause;
  }
  return false;
}

/** Delay before the nth connect retry (1-based): 1s, 2s, ... jittered. */
export function connectRetryDelayMs(attempt: number): number {
  return jittered(CONNECT_RETRY_BASE_MS * 2 ** (attempt - 1));
}

class Semaphore {
  private active = 0;
  private readonly waiting: Array<() => void> = [];

  constructor(private readonly max: number) {}

  async run<T>(fn: () => Promise<T>): Promise<T> {
    if (this.active >= this.max) {
      await new Promise<void>((resolve) => {
        this.waiting.push(resolve);
      });
    } else {
      this.active += 1;
    }
    try {
      return await fn();
    } finally {
      const next = this.waiting.shift();
      if (next) next();
      else this.active -= 1;
    }
  }
}

/**
 * Process-wide pause that every background dial honours. The edge limit is per
 * source, not per upstream, so one 429 slows all of them.
 */
class DialThrottle {
  private pausedUntil = 0;
  private streak = 0;

  constructor(private readonly now: () => number = Date.now) {}

  /** An upstream refused a dial with 429. Returns the pause applied, in ms. */
  noteThrottled(): number {
    this.streak += 1;
    const pause = jittered(
      Math.min(THROTTLE_BASE_MS * 2 ** (this.streak - 1), THROTTLE_MAX_MS),
    );
    this.pausedUntil = Math.max(this.pausedUntil, this.now() + pause);
    return pause;
  }

  /** A dial got through: the next 429 starts from the short pause again. */
  noteOk(): void {
    this.streak = 0;
  }

  remainingMs(): number {
    return Math.max(0, this.pausedUntil - this.now());
  }

  async wait(): Promise<void> {
    const ms = this.remainingMs();
    if (ms > 0) await sleep(ms);
  }
}

export const catalogDials = new Semaphore(CATALOG_DIAL_CONCURRENCY);
export const dialThrottle = new DialThrottle();
