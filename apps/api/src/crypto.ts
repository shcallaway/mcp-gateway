/**
 * AES-256-GCM sealing for stored secrets (upstream bearer tokens).
 * Key comes from ENCRYPTION_KEY (32 bytes, base64). Output format:
 * base64(iv[12] || ciphertext || tag[16]).
 */

import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

import { config } from "./config";

const key = Buffer.from(config.ENCRYPTION_KEY, "base64");
if (key.length !== 32) {
  throw new Error("ENCRYPTION_KEY must be 32 bytes of base64");
}

export function seal(plaintext: string): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const enc = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  return Buffer.concat([iv, enc, cipher.getAuthTag()]).toString("base64");
}

export function open(sealed: string): string {
  const raw = Buffer.from(sealed, "base64");
  const iv = raw.subarray(0, 12);
  const tag = raw.subarray(raw.length - 16);
  const enc = raw.subarray(12, raw.length - 16);
  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(enc), decipher.final()]).toString(
    "utf8",
  );
}
