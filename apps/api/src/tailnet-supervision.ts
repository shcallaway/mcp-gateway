import { required } from "./guards.js";
/**
 * Crash-restart policy and output capture for the managed tailscaled child
 * (tailnet.ts). Pure pieces live here so they can be unit-tested without
 * pulling in the db client that tailnet.ts imports.
 */

/** Delay before restart attempt N (1-based); later attempts stay at the cap. */
const RESTART_BACKOFF_MS = [1_000, 2_000, 5_000, 15_000, 30_000, 60_000];

/** A daemon that survives this long is stable — the next crash starts the backoff ladder over. */
export const RESTART_STABLE_MS = 5 * 60_000;

export function restartDelayMs(attempt: number): number {
  const index = Math.min(Math.max(attempt, 1), RESTART_BACKOFF_MS.length) - 1;
  return required(RESTART_BACKOFF_MS[index], "backoff step");
}

export function describeExit(
  code: number | null,
  signal: string | number | null,
): string {
  if (signal !== null && signal !== "" && signal !== 0)
    return `signal ${signal}`;
  if (code !== null) return `exit code ${code}`;
  return "unknown cause";
}

/**
 * Keeps the last lines of tailscaled's output so an unexpected exit can be
 * logged with context — the process is otherwise silent in our logs, which is
 * how an earlier crash left no trace of its cause. Bounded in both line count
 * and line length so a chatty daemon can't grow memory.
 */
export class OutputRing {
  private lines: string[] = [];
  private pending = "";

  constructor(
    private readonly maxLines = 100,
    private readonly maxLineLength = 400,
  ) {}

  push(text: string): void {
    this.pending += text;
    let newline = this.pending.indexOf("\n");
    while (newline >= 0) {
      this.add(this.pending.slice(0, newline));
      this.pending = this.pending.slice(newline + 1);
      newline = this.pending.indexOf("\n");
    }
    // A line that never terminates must not buffer unboundedly.
    if (this.pending.length > this.maxLineLength) {
      this.add(this.pending);
      this.pending = "";
    }
  }

  snapshot(): string[] {
    if (this.pending) {
      this.add(this.pending);
      this.pending = "";
    }
    return [...this.lines];
  }

  clear(): void {
    this.lines = [];
    this.pending = "";
  }

  private add(line: string): void {
    const trimmed = line.replace(/\r$/, "");
    if (!trimmed) return;
    this.lines.push(
      trimmed.length > this.maxLineLength
        ? `${trimmed.slice(0, this.maxLineLength)}…`
        : trimmed,
    );
    if (this.lines.length > this.maxLines) this.lines.shift();
  }
}
