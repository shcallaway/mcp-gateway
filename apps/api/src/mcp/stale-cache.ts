/**
 * Stale-if-error cache for the per-request DB lookups on /mcp (token auth and
 * the caller's upstream rows), so a short Postgres stall doesn't take the
 * gateway down for clients that were just working.
 *
 * - Within `freshMs` of a successful load, the cached value is returned
 *   without touching the DB.
 * - After that the DB is asked again. When a previous value is still within
 *   `maxStaleMs` (and the value's own expiry), the load is raced against
 *   `raceMs`: if it fails or is slower than that, the stale value is served
 *   and the load keeps running in the background to refresh the entry.
 * - With nothing usable cached, the load is awaited and its error propagates.
 * - A null result (unknown/revoked token) is never cached and evicts the key.
 */

import { ignoreError } from "../async-utils.js";
import { describeError } from "../log.js";

export interface StaleCacheOptions<V> {
  freshMs: number;
  maxStaleMs: number;
  raceMs: number;
  maxEntries?: number;
  /** Absolute epoch-ms after which a value must never be served (e.g. token expiry). */
  expiresAt?: (value: V) => number | undefined;
  now?: () => number;
  label: string;
}

interface Entry<V> {
  value: V;
  loadedAt: number;
}

const TIMED_OUT = Symbol("timed out");

export class StaleCache<V> {
  private readonly entries = new Map<string, Entry<V>>();
  /** One DB load per key at a time, so a stall doesn't pile queries onto the pool. */
  private readonly inflight = new Map<string, Promise<V | null>>();
  private readonly now: () => number;

  constructor(private readonly opts: StaleCacheOptions<V>) {
    this.now = opts.now ?? Date.now;
  }

  async get(key: string, load: () => Promise<V | null>): Promise<V | null> {
    const entry = this.usable(key);
    if (entry && this.now() - entry.loadedAt < this.opts.freshMs)
      return entry.value;

    const pending = this.load(key, load);
    if (!entry) return pending;

    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<typeof TIMED_OUT>((resolve) => {
      timer = setTimeout(() => {
        resolve(TIMED_OUT);
      }, this.opts.raceMs);
    });
    try {
      const result = await Promise.race([pending, timeout]);
      if (result !== TIMED_OUT) return result;
      console.warn(
        `[cache] ${this.opts.label}: DB slower than ${this.opts.raceMs}ms, serving cached value`,
      );
    } catch (err) {
      console.warn(
        `[cache] ${this.opts.label}: DB lookup failed, serving cached value:`,
        describeError(err),
      );
    } finally {
      clearTimeout(timer);
    }
    // The background load may still land; don't let its rejection go unhandled.
    pending.catch(ignoreError);
    return entry.value;
  }

  private load(key: string, load: () => Promise<V | null>): Promise<V | null> {
    const existing = this.inflight.get(key);
    if (existing) return existing;
    const pending = load()
      .then((value) => {
        this.store(key, value);
        return value;
      })
      .finally(() => this.inflight.delete(key));
    this.inflight.set(key, pending);
    return pending;
  }

  private usable(key: string): Entry<V> | undefined {
    const entry = this.entries.get(key);
    if (!entry) return undefined;
    const now = this.now();
    const expiry = this.opts.expiresAt?.(entry.value);
    if (
      now - entry.loadedAt >= this.opts.maxStaleMs ||
      (expiry !== undefined && now >= expiry)
    ) {
      this.entries.delete(key);
      return undefined;
    }
    return entry;
  }

  private store(key: string, value: V | null): void {
    this.entries.delete(key);
    if (value === null) return;
    this.entries.set(key, { value, loadedAt: this.now() });
    // Map iteration is insertion order, so the first key is the least recently loaded.
    const max = this.opts.maxEntries ?? 1000;
    if (this.entries.size > max) {
      const oldest = this.entries.keys().next().value;
      if (oldest !== undefined) this.entries.delete(oldest);
    }
  }
}
