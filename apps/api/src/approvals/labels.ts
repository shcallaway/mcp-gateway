/**
 * Display labels for the Frontend API views:
 * status text, PT timestamps and plain-English policy rule labels.
 */

export const STATUS_LABEL: Record<string, string> = {
  shadow: "shadow (ran without approval)",
  pending: "waiting for you",
  approved: "approved",
  executing: "running",
  done: "approved · ran",
  failed: "approved · failed",
  denied: "denied",
  expired: "expired",
  skipped: "skipped (not run)",
};

export const BATCH_LABEL: Record<string, string> = {
  pending: "waiting for you",
  running: "approved · running",
  done: "done",
  partial: "partly done",
  failed: "failed",
  denied: "denied",
  expired: "expired",
};

const PT_PARTS = new Intl.DateTimeFormat("en-US", {
  timeZone: "America/Los_Angeles",
  year: "numeric",
  month: "short",
  day: "numeric",
  hour: "numeric",
  minute: "2-digit",
});

/** "Oct 26, 8:13 AM PT" (year added when it isn't the current one). */
export function formatPt(date: Date, now: Date = new Date()): string {
  const parts = Object.fromEntries(
    PT_PARTS.formatToParts(date).map((p) => [p.type, p.value]),
  );
  const nowYear = PT_PARTS.formatToParts(now).find(
    (p) => p.type === "year",
  )?.value;
  const year = parts.year !== nowYear ? `, ${parts.year}` : "";
  return `${parts.month} ${parts.day}${year}, ${parts.hour}:${parts.minute} ${parts.dayPeriod} PT`;
}

/**
 * Short plain-English label for a policy rule string as produced by
 * evaluatePolicy (`tools["x"]: always`, `default: writes`, ...). Display
 * only: the raw rule stays one tap away.
 */
export function ruleLabel(rule: string): string {
  if (rule.startsWith("manage_gated:")) return "gateway change by an agent";
  // new_recipient checks append " — <outcome>" (approvals/recipients.ts):
  // "new recipient: to=a@b.com" reads well on its own.
  const dash = rule.indexOf(" — ");
  if (dash >= 0) {
    const outcome = rule.slice(dash + 3);
    if (outcome.startsWith("new recipient: ")) return outcome;
    return `${baseRuleLabel(rule.slice(0, dash))} (${outcome})`;
  }
  return baseRuleLabel(rule);
}

function baseRuleLabel(rule: string): string {
  const tool = /^tools\["(.*)"\]: (.*)$/s.exec(rule);
  const body = tool?.[2] ?? rule;
  if (body === "always") return "always asks";
  if (body === "writes") return "write tool";
  if (body === "default: all") return "every call asks";
  if (body === "default: writes") return "write tool";
  if (body === "default: none" || body === "never") return "no approval";
  if (body === "no policy") return "no policy";
  const cond = /^when (.*)$/s.exec(body);
  if (cond) {
    try {
      const when = JSON.parse(cond[1] ?? "") as unknown;
      const label = conditionText(when);
      if (label) return label;
    } catch {
      // fall through
    }
    return "conditional rule";
  }
  return "policy rule";
}

/** Plain-English text for one parsed rule condition, or null if unknown. */
function conditionText(when: unknown): string | null {
  if (when === "new_recipient") return "new recipient";
  if (when === "outside_owner") return "outside owner";
  if (typeof when !== "object" || when === null) return null;
  const w = when as Record<string, unknown>;
  if ("new_recipient" in w) return "new recipient";
  if (Array.isArray(w.all)) {
    const parts = w.all.map(conditionText);
    return parts.every((p) => p) ? parts.join(" and ") : null;
  }
  if (Array.isArray(w.any)) {
    const parts = w.any.map(conditionText);
    return parts.every((p) => p) ? parts.join(" or ") : null;
  }
  if (typeof w.arg === "string") {
    if (w.matches !== undefined) return `${w.arg} matches a guarded pattern`;
    if (w.not_in !== undefined) return `${w.arg} is not on the allowlist`;
    return `${w.arg} is a guarded value`;
  }
  return null;
}
