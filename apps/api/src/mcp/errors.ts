/**
 * Typed upstream failures, so connection health can be classified without
 * parsing error messages (see health-core.ts). Messages stay human-readable
 * for logs; classification never echoes them to users.
 */

/** The upstream rejected the gateway's credentials, or OAuth needs a fresh consent. */
export class UpstreamAuthError extends Error {
  override name = "UpstreamAuthError";
  /**
   * "reauthorize": the credentials are unusable (expired, revoked, no refresh
   * token) and only a new Connect fixes it, so the connection needs auth.
   * "insufficient_scope": the credentials are fine but this call needs a scope
   * they lack. That says nothing about the connection's health.
   */
  readonly kind: "reauthorize" | "insufficient_scope";
  /**
   * Gateway-authored, log- and user-safe explanation of the cause (upstream
   * text is reduced to sanitized error codes and scope names).
   */
  readonly reason: string | undefined;

  constructor(
    message: string,
    options?: ErrorOptions & {
      kind?: "reauthorize" | "insufficient_scope";
      reason?: string;
    },
  ) {
    super(message, options);
    this.kind = options?.kind ?? "reauthorize";
    this.reason = options?.reason;
  }
}

/** A local (agent-relayed) server whose agent isn't connected. */
export class AgentOfflineError extends Error {
  override name = "AgentOfflineError";
}

/** No answer within a deadline (agent RPC or the gateway's own per-upstream cap). */
export class UpstreamTimeoutError extends Error {
  override name = "UpstreamTimeoutError";
  constructor(
    message: string,
    readonly timeoutMs: number,
    /** A tool call that may be blocked on a human approval prompt — not a health signal. */
    readonly mayAwaitApproval = false,
  ) {
    super(message);
  }
}

/** The upstream dials via the tailnet, but the tailnet isn't usable for it. */
export class TailnetUnavailableError extends Error {
  override name = "TailnetUnavailableError";
  constructor(
    message: string,
    /** Which tailnet network the upstream needed. */
    readonly network: "org" | "personal" = "org",
  ) {
    super(message);
  }
}

/** The agent relayed an error from its local server. */
export class AgentRpcError extends Error {
  override name = "AgentRpcError";
  constructor(
    message: string,
    readonly method: "list_tools" | "call_tool",
  ) {
    super(message);
  }
}

/** A gateway-dialect upstream's own `search` tool returned an error. */
export class UpstreamSearchError extends Error {
  override name = "UpstreamSearchError";
  constructor(
    message: string,
    /** While listing the catalog (a health failure), not answering a query. */
    readonly duringCatalog = false,
  ) {
    super(message);
  }
}

/** Reject with UpstreamTimeoutError if `promise` hasn't settled within `ms`. */
export function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(
      () =>
        reject(
          new UpstreamTimeoutError(
            `no response within ${ms / 1000}s — skipped`,
            ms,
          ),
        ),
      ms,
    );
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (err: unknown) => {
        clearTimeout(timer);
        reject(err instanceof Error ? err : new Error(String(err)));
      },
    );
  });
}
