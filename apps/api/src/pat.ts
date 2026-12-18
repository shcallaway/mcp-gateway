import { createHash, randomBytes } from "node:crypto";

/** "mcpgw_" + 6 chars — enough to recognize a token in a list, useless to an attacker. */
const PREFIX_LEN = 12;

export function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

export function generateToken(): {
  token: string;
  hash: string;
  prefix: string;
} {
  const token = `mcpgw_${randomBytes(32).toString("hex")}`;
  return { token, hash: hashToken(token), prefix: token.slice(0, PREFIX_LEN) };
}

/**
 * Extract a gateway PAT from an Authorization header: Bearer scheme with the
 * mcpgw_ prefix, or null. Resolution then goes through a sha256-hash lookup
 * (hashToken) so no raw-token comparison is ever performed.
 */
export function parseBearerToken(
  authorizationHeader: string | undefined,
): string | null {
  const header = authorizationHeader ?? "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  return token.startsWith("mcpgw_") ? token : null;
}
