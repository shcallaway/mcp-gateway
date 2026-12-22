import {
  type AuthenticationResponseJSON,
  type AuthenticatorTransport,
  generateAuthenticationOptions,
  generateRegistrationOptions,
  type RegistrationResponseJSON,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
/**
 * Passkeys (WebAuthn) for strong approvals. Challenges live in memory for 5
 * minutes, keyed by user + purpose (single API instance; a restart just means
 * retrying the ceremony).
 */
import { and, eq } from "drizzle-orm";
import { z } from "zod";

import { config } from "../config.js";
import { db } from "../db/client.js";
import { webauthnCredentials } from "../db/schema.js";
import { required } from "../guards.js";
import { isNonEmpty } from "../strings.js";
import { forgetPasskeyCount } from "./policy-store.js";

const CHALLENGE_TTL_MS = 5 * 60_000;
const challenges = new Map<
  string,
  { challenge: string; at: number; rpId?: string | undefined }
>();
/** How long a passkey-add step-up on one host lets a new host enroll (see passkeyAddGrants). */
const ENROLL_GRANT_TTL_MS = 10 * 60_000;
/**
 * userId -> expiry of a verified "passkey-add" step-up. Enrolling a passkey on
 * a host where the user has none usable (a new RP id: the tailnet approvals
 * name next to the old public one) can't be stepped up with a passkey from
 * that host, because the old passkeys are bound to the old RP id and the
 * browser won't offer them on the new page. A step-up verified on a host that
 * has one authorizes exactly one enrollment on such a host within the TTL.
 * In memory like the challenges (single API instance).
 */
const passkeyAddGrants = new Map<string, number>();

/** RP id new passkeys are registered under (WEBAUTHN_RP_ID, default the API host). */
export const rpId = config.webauthnRpId;
/** RP ids accepted when verifying (WEBAUTHN_RP_IDS + rpId). */
const expectedRpIds = config.webauthnRpIds;
/** Origins a ceremony may come from (API origin + WEBAUTHN_ORIGINS). */
const expectedOrigins = config.webauthnOrigins;
/** RP id of passkeys stored before rp_id was recorded. */
const legacyRpId = new URL(config.API_URL).hostname;

type StoredPasskey = typeof webauthnCredentials.$inferSelect;

export const passkeyRpId = (c: Pick<StoredPasskey, "rpId">): string =>
  c.rpId ?? legacyRpId;

/** Whether a page on `origin` may use passkeys bound to `rp` (same host or a parent domain). */
function rpIdFits(rp: string, origin: string | null | undefined): boolean {
  if (!isNonEmpty(origin)) return true;
  let host: string;
  try {
    host = new URL(origin).hostname;
  } catch {
    return false;
  }
  return host === rp || host.endsWith(`.${rp}`);
}

/** Whether an optional request field was supplied at all (not undefined or null). */
export const isPresent = (value: unknown): boolean =>
  value !== undefined && value !== null;

/** Whether `origin` is one the gateway accepts WebAuthn ceremonies from. */
export function isCeremonyOrigin(origin: string | null | undefined): boolean {
  return isNonEmpty(origin) && expectedOrigins.includes(origin);
}

function remember(key: string, challenge: string, rp?: string) {
  const now = Date.now();
  for (const [k, v] of challenges)
    if (now - v.at > CHALLENGE_TTL_MS) challenges.delete(k);
  challenges.set(key, { challenge, at: now, rpId: rp });
}

function takeEntry(key: string) {
  const entry = challenges.get(key);
  challenges.delete(key);
  if (!entry || Date.now() - entry.at > CHALLENGE_TTL_MS) return null;
  return entry;
}

function take(key: string): string | null {
  return takeEntry(key)?.challenge ?? null;
}

/**
 * RP id to register a passkey under for a page on `origin`: the registration
 * RP id (WEBAUTHN_RP_ID) when the page may use it, else the first accepted RP
 * id that fits (e.g. approvals.<tailnet>.ts.net on the tailnet host). Null
 * when none fits: the browser would refuse the ceremony anyway.
 */
function registrationRpIdFor(origin: string | null | undefined): string | null {
  if (rpIdFits(rpId, origin)) return rpId;
  return expectedRpIds.find((rp) => rpIdFits(rp, origin)) ?? null;
}

const TRANSPORT_LIST = [
  "ble",
  "cable",
  "hybrid",
  "internal",
  "nfc",
  "smart-card",
  "usb",
] as const;
const TRANSPORTS: ReadonlySet<string> = new Set(TRANSPORT_LIST);

const registrationSchema = z.object({
  id: z.string(),
  rawId: z.string(),
  response: z.object({
    clientDataJSON: z.string(),
    attestationObject: z.string(),
    authenticatorData: z.string().optional(),
    transports: z.array(z.enum(TRANSPORT_LIST)).optional(),
    publicKeyAlgorithm: z.number().optional(),
    publicKey: z.string().optional(),
  }),
  clientExtensionResults: z.object({}),
  type: z.literal("public-key"),
});

function isTransport(value: string): value is AuthenticatorTransport {
  return TRANSPORTS.has(value);
}

function transportsOf(value: string | null): AuthenticatorTransport[] {
  return (value?.split(",") ?? []).filter(isTransport);
}

export async function listPasskeys(userId: string) {
  return db
    .select()
    .from(webauthnCredentials)
    .where(eq(webauthnCredentials.userId, userId));
}

/** Null when no accepted RP id fits the page's origin. */
export async function registrationOptions(
  userId: string,
  email: string,
  origin?: string | null,
) {
  const rp = registrationRpIdFor(origin);
  if (!isNonEmpty(rp)) return null;
  const existing = await listPasskeys(userId);
  const options = await generateRegistrationOptions({
    rpName: "mcp-gateway approvals",
    rpID: rp,
    userName: email,
    userID: new TextEncoder().encode(userId),
    attestationType: "none",
    excludeCredentials: existing.map((c) => ({
      id: c.id,
      transports: transportsOf(c.transports),
    })),
    authenticatorSelection: {
      residentKey: "preferred",
      userVerification: "required",
    },
  });
  remember(`reg:${userId}`, options.challenge, rp);
  return options;
}

export async function registerPasskey(
  userId: string,
  rawResponse: unknown,
  name: string,
): Promise<boolean> {
  const parsedResponse = registrationSchema.safeParse(rawResponse);
  if (!parsedResponse.success) return false;
  const reg = parsedResponse.data.response;
  const response: RegistrationResponseJSON = {
    ...parsedResponse.data,
    response: {
      clientDataJSON: reg.clientDataJSON,
      attestationObject: reg.attestationObject,
      ...(reg.authenticatorData === undefined
        ? {}
        : { authenticatorData: reg.authenticatorData }),
      ...(reg.transports === undefined ? {} : { transports: reg.transports }),
      ...(reg.publicKeyAlgorithm === undefined
        ? {}
        : { publicKeyAlgorithm: reg.publicKeyAlgorithm }),
      ...(reg.publicKey === undefined ? {} : { publicKey: reg.publicKey }),
    },
  };
  const pending = takeEntry(`reg:${userId}`);
  if (!pending) return false;
  // The RP id the options were issued for (the page's), not always WEBAUTHN_RP_ID.
  const registeredRpId = pending.rpId ?? rpId;
  const verification = await verifyRegistrationResponse({
    response,
    expectedChallenge: pending.challenge,
    expectedOrigin: expectedOrigins,
    expectedRPID: registeredRpId,
    requireUserVerification: true,
  });
  if (!verification.verified) return false;
  const { credential } = verification.registrationInfo;
  await db.insert(webauthnCredentials).values({
    id: credential.id,
    userId,
    publicKey: Buffer.from(credential.publicKey).toString("base64url"),
    counter: credential.counter,
    transports: credential.transports?.join(",") ?? null,
    rpId: registeredRpId,
    name: name.slice(0, 80) || "Passkey",
  });
  forgetPasskeyCount(userId);
  return true;
}

export async function deletePasskey(userId: string, id: string) {
  await db
    .delete(webauthnCredentials)
    .where(
      and(
        eq(webauthnCredentials.userId, userId),
        eq(webauthnCredentials.id, id),
      ),
    );
  forgetPasskeyCount(userId);
}

/** Passkeys whose RP id is accepted and fits a page on `origin` (null = any). */
async function usablePasskeys(userId: string, origin?: string | null) {
  return (await listPasskeys(userId)).filter(
    (c) =>
      expectedRpIds.includes(passkeyRpId(c)) &&
      rpIdFits(passkeyRpId(c), origin),
  );
}

/**
 * Options for a step-up assertion bound to one approval request. One RP id
 * per ceremony: among the user's passkeys whose RP id is accepted and fits
 * the page's `origin` (null = any), prefer the registration RP id (so a
 * re-registered parent-domain passkey wins over an old host-bound one).
 * Null when no passkey is usable there.
 */
export async function assertionOptions(
  userId: string,
  requestId: string,
  origin?: string | null,
) {
  const usable = await usablePasskeys(userId, origin);
  if (usable.length === 0) return null;
  const rps = [...new Set(usable.map(passkeyRpId))];
  const chosen = rps.includes(rpId) ? rpId : required(rps[0], "passkey rp id");
  const existing = usable.filter((c) => passkeyRpId(c) === chosen);
  const options = await generateAuthenticationOptions({
    rpID: chosen,
    userVerification: "required",
    allowCredentials: existing.map((c) => ({
      id: c.id,
      transports: transportsOf(c.transports),
    })),
  });
  remember(`auth:${userId}:${requestId}`, options.challenge);
  return options;
}

const assertionSchema = z.object({
  id: z.string(),
  rawId: z.string(),
  response: z.object({
    clientDataJSON: z.string(),
    authenticatorData: z.string(),
    signature: z.string(),
    userHandle: z.string().optional(),
  }),
  clientExtensionResults: z.object({}),
  type: z.literal("public-key"),
});

/** Verify a passkey assertion from the browser; anything malformed is simply not verified. */
export async function verifyAssertion(
  userId: string,
  requestId: string,
  rawResponse: unknown,
  origin?: string,
): Promise<boolean> {
  const parsedResponse = assertionSchema.safeParse(rawResponse);
  if (!parsedResponse.success) return false;
  const { userHandle, ...assertionResponse } = parsedResponse.data.response;
  const response: AuthenticationResponseJSON = {
    ...parsedResponse.data,
    response: {
      ...assertionResponse,
      ...(userHandle === undefined ? {} : { userHandle }),
    },
  };
  const expectedChallenge = take(`auth:${userId}:${requestId}`);
  if (!isNonEmpty(expectedChallenge)) return false;
  const rows = await db
    .select()
    .from(webauthnCredentials)
    .where(
      and(
        eq(webauthnCredentials.userId, userId),
        eq(webauthnCredentials.id, response.id),
      ),
    )
    .limit(1);
  const stored = rows[0];
  // A passkey bound to an RP id that's no longer accepted can't approve.
  if (!stored || !expectedRpIds.includes(passkeyRpId(stored))) return false;
  const verification = await verifyAuthenticationResponse({
    response,
    expectedChallenge,
    expectedOrigin: origin ?? expectedOrigins,
    expectedRPID: passkeyRpId(stored),
    requireUserVerification: true,
    credential: {
      id: stored.id,
      publicKey: new Uint8Array(Buffer.from(stored.publicKey, "base64url")),
      counter: stored.counter,
      transports: transportsOf(stored.transports),
    },
  });
  if (!verification.verified) return false;
  await db
    .update(webauthnCredentials)
    .set({
      counter: verification.authenticationInfo.newCounter,
      lastUsedAt: new Date(),
    })
    .where(eq(webauthnCredentials.id, stored.id));
  return true;
}

/**
 * Passkey step-up for security-setting changes (approval policies, adding or
 * removing passkeys). Once the user has a passkey, a dashboard session alone
 * is not enough to weaken the approval barrier: the change must carry a
 * fresh assertion for `purpose`. With no passkey yet there is nothing to step
 * up to (and approvals run in shadow mode), so the session suffices.
 */
export type StepUpPurpose =
  | "passkey-add"
  | "passkey-delete"
  | "approver-keys"
  | "policy"
  | "auto-approve"
  | "pins";

const stepUpKey = (purpose: StepUpPurpose) => `stepup:${purpose}`;

/** Null when the user has no passkey usable from `origin` (or none at all). */
export async function stepUpOptions(
  userId: string,
  purpose: StepUpPurpose,
  origin?: string | null,
) {
  return assertionOptions(userId, stepUpKey(purpose), origin);
}

export async function verifyStepUp(
  userId: string,
  purpose: StepUpPurpose,
  assertion: unknown,
  origin?: string | null,
): Promise<boolean> {
  const passkeys = await listPasskeys(userId);
  if (passkeys.length === 0) return true;
  if (!isPresent(assertion) || typeof assertion !== "object") {
    // First passkey on a new host: no passkey of the user's fits this page, so
    // the page can't produce an assertion. A recent passkey-add step-up from a
    // host that has one stands in, once.
    if (purpose === "passkey-add" && isNonEmpty(origin))
      return takeEnrollGrant(userId, origin);
    return false;
  }
  const verified = await verifyAssertion(
    userId,
    stepUpKey(purpose),
    assertion,
  ).catch(() => false);
  if (verified && purpose === "passkey-add")
    passkeyAddGrants.set(userId, Date.now() + ENROLL_GRANT_TTL_MS);
  return verified;
}

async function takeEnrollGrant(userId: string, origin: string) {
  const expires = passkeyAddGrants.get(userId);
  if (typeof expires !== "number" || expires === 0 || expires < Date.now())
    return false;
  // Only for a host where nothing of his fits; elsewhere the normal step-up applies.
  if ((await usablePasskeys(userId, origin)).length > 0) return false;
  if (registrationRpIdFor(origin) === null) return false;
  passkeyAddGrants.delete(userId);
  return true;
}
