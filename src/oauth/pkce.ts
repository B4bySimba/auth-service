/**
 * PKCE — Proof Key for Code Exchange (RFC 7636).
 *
 * The problem it solves: in the plain Authorization Code flow, anything that intercepts the
 * redirect (a malicious app registered for the same URL scheme, a proxy, browser history)
 * can steal the `code` and redeem it. PKCE binds the code to the client that started the
 * flow:
 *
 *   1. Client generates a random `code_verifier`, keeps it secret.
 *   2. Client sends `code_challenge = BASE64URL(SHA256(verifier))` with the auth request.
 *   3. Client sends the raw `verifier` when redeeming the code.
 *   4. Server checks SHA256(verifier) === the challenge it stored.
 *
 * A stolen code is useless without the verifier, which never traveled over the network in a
 * interceptable position. We implement S256 only — the `plain` method offers no protection
 * against an interceptor who can also see the initial request.
 */

import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { encodeBase64Url } from "../crypto/base64url.js";

export interface PkcePair {
  verifier: string;
  challenge: string;
  method: "S256";
}

/** RFC 7636 requires a verifier of 43–128 unreserved characters; 32 random bytes gives 43. */
export function createPkcePair(): PkcePair {
  const verifier = encodeBase64Url(randomBytes(32));
  return { verifier, challenge: challengeFor(verifier), method: "S256" };
}

export function challengeFor(verifier: string): string {
  return createHash("sha256").update(verifier, "ascii").digest("base64url");
}

/** Server-side check, in constant time. */
export function verifyChallenge(verifier: string, challenge: string): boolean {
  const expected = Buffer.from(challengeFor(verifier));
  const actual = Buffer.from(challenge);
  if (expected.length !== actual.length) return false;
  return timingSafeEqual(expected, actual);
}

/** CSRF defense for the redirect: an opaque value echoed back and compared. */
export function createState(): string {
  return encodeBase64Url(randomBytes(16));
}

export function createNonce(): string {
  return encodeBase64Url(randomBytes(16));
}
