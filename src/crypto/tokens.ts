/**
 * Opaque secret tokens (refresh tokens, email-verification links, password-reset links).
 *
 * The rule these all follow: **generate with a CSPRNG, hand the plaintext to the user once,
 * and store only a hash.** A database leak then yields nothing usable - the same reasoning
 * as password hashing, except these secrets are already high-entropy, so a fast hash
 * (SHA-256) is correct. Slow KDFs exist to compensate for low-entropy human passwords;
 * using one here would only add latency.
 *
 * Lookup is by hash, so we can find a token record without ever storing the secret.
 */

import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { encodeBase64Url } from "./base64url.js";

/** 32 bytes = 256 bits of entropy. Guessing is not a threat at this size. */
export function generateToken(bytes = 32): string {
  return encodeBase64Url(randomBytes(bytes));
}

export function hashToken(token: string): string {
  return createHash("sha256").update(token, "utf8").digest("base64url");
}

/** Constant-time comparison of two hex/base64 digest strings. */
export function safeCompare(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

/**
 * Recovery codes for 2FA: shown once at enrollment, stored hashed, each usable once.
 * Formatted in groups for legibility when a human copies them onto paper.
 */
export function generateRecoveryCodes(count = 10): string[] {
  return Array.from({ length: count }, () => {
    const raw = randomBytes(5).toString("hex").toUpperCase(); // 10 hex chars
    return `${raw.slice(0, 5)}-${raw.slice(5)}`;
  });
}
