/**
 * JWT (RFC 7519) implemented from scratch on node:crypto. No jsonwebtoken, no jose.
 *
 * A JWT is three base64url segments joined by dots:
 *
 *     base64url(header) . base64url(payload) . base64url(signature)
 *     └──────────── signing input ─────────┘
 *
 * The signature covers the *encoded* header and payload - which is why verification must
 * re-derive the signing input from the raw segments rather than re-serializing the decoded
 * objects (JSON key order would differ and the signature would not match).
 *
 * Supported algorithms:
 *   HS256 - HMAC-SHA256 with a shared secret (symmetric)
 *   RS256 - RSASSA-PKCS1-v1_5 + SHA-256 with an RSA key pair (asymmetric)
 *
 * Security decisions baked in here:
 *   - The caller states the expected algorithm; we never trust `header.alg` to select the
 *     verifier. That is the classic "alg confusion" / `alg: none` attack.
 *   - HMAC comparison is timing-safe.
 */

import { createHmac, createSign, createVerify, timingSafeEqual, type KeyLike } from "node:crypto";
import { decodeBase64Url, decodeJson, encodeBase64Url, encodeJson } from "./base64url.js";
import { TokenError, TokenExpiredError } from "../errors.js";

export type Algorithm = "HS256" | "RS256";

export interface JwtHeader {
  alg: Algorithm;
  typ: "JWT";
  kid?: string;
}

/** Registered claims (RFC 7519 §4.1) plus whatever the application adds. */
export interface JwtClaims {
  iss?: string;
  sub?: string;
  aud?: string | string[];
  exp?: number; // seconds since epoch
  nbf?: number;
  iat?: number;
  jti?: string;
  [key: string]: unknown;
}

export interface SignOptions {
  algorithm: Algorithm;
  /** HS256: the shared secret. RS256: the PRIVATE key. */
  key: string | Buffer | KeyLike;
  /** Seconds until expiry; sets `exp`. */
  expiresInSeconds?: number;
  issuer?: string;
  audience?: string | string[];
  keyId?: string;
  /** Injectable clock (seconds) so tests are deterministic. */
  now?: () => number;
}

export interface VerifyOptions {
  /** The algorithm we REQUIRE. A token declaring anything else is rejected outright. */
  algorithm: Algorithm;
  /** HS256: the shared secret. RS256: the PUBLIC key. */
  key: string | Buffer | KeyLike;
  issuer?: string;
  audience?: string;
  /** Allowed clock skew in seconds (default 0). */
  clockToleranceSeconds?: number;
  now?: () => number;
}

const nowSeconds = (): number => Math.floor(Date.now() / 1000);

export function sign(claims: JwtClaims, options: SignOptions): string {
  const clock = options.now ?? nowSeconds;
  const iat = clock();

  const header: JwtHeader = { alg: options.algorithm, typ: "JWT" };
  if (options.keyId !== undefined) header.kid = options.keyId;

  const payload: JwtClaims = { ...claims, iat };
  if (options.expiresInSeconds !== undefined) payload["exp"] = iat + options.expiresInSeconds;
  if (options.issuer !== undefined) payload["iss"] = options.issuer;
  if (options.audience !== undefined) payload["aud"] = options.audience;

  const signingInput = `${encodeJson(header)}.${encodeJson(payload)}`;
  const signature = createSignature(signingInput, options.algorithm, options.key);
  return `${signingInput}.${signature}`;
}

export function verify(token: string, options: VerifyOptions): JwtClaims {
  const clock = options.now ?? nowSeconds;
  const tolerance = options.clockToleranceSeconds ?? 0;

  const parts = token.split(".");
  if (parts.length !== 3) throw new TokenError("Malformed token: expected 3 segments");
  const [headerSeg, payloadSeg, signatureSeg] = parts as [string, string, string];

  let header: JwtHeader;
  let claims: JwtClaims;
  try {
    header = decodeJson(headerSeg) as JwtHeader;
    claims = decodeJson(payloadSeg) as JwtClaims;
  } catch {
    throw new TokenError("Malformed token: segments are not valid base64url JSON");
  }
  if (typeof claims !== "object" || claims === null) throw new TokenError("Malformed payload");

  // Never let the token choose its own verification algorithm.
  if (header.alg !== options.algorithm) {
    throw new TokenError(`Unexpected algorithm "${String(header.alg)}"`);
  }

  const signingInput = `${headerSeg}.${payloadSeg}`;
  if (!verifySignature(signingInput, signatureSeg, options.algorithm, options.key)) {
    throw new TokenError("Signature verification failed");
  }

  validateClaims(claims, options, clock(), tolerance);
  return claims;
}

/** Read the payload WITHOUT verifying. Only for logging/debugging - never for decisions. */
export function decodeUnsafe(token: string): { header: JwtHeader; claims: JwtClaims } {
  const parts = token.split(".");
  if (parts.length !== 3) throw new TokenError("Malformed token: expected 3 segments");
  return {
    header: decodeJson(parts[0] as string) as JwtHeader,
    claims: decodeJson(parts[1] as string) as JwtClaims,
  };
}

function createSignature(
  input: string,
  algorithm: Algorithm,
  key: string | Buffer | KeyLike,
): string {
  if (algorithm === "HS256") {
    return encodeBase64Url(createHmac("sha256", key as string | Buffer).update(input).digest());
  }
  const signer = createSign("RSA-SHA256");
  signer.update(input);
  signer.end();
  return encodeBase64Url(signer.sign(key as Parameters<typeof signer.sign>[0]));
}

function verifySignature(
  input: string,
  signatureSeg: string,
  algorithm: Algorithm,
  key: string | Buffer | KeyLike,
): boolean {
  let signature: Buffer;
  try {
    signature = decodeBase64Url(signatureSeg);
  } catch {
    return false;
  }

  if (algorithm === "HS256") {
    const expected = createHmac("sha256", key as string | Buffer).update(input).digest();
    // Length check first: timingSafeEqual throws on length mismatch.
    if (expected.length !== signature.length) return false;
    return timingSafeEqual(expected, signature);
  }

  const verifier = createVerify("RSA-SHA256");
  verifier.update(input);
  verifier.end();
  try {
    return verifier.verify(key as Parameters<typeof verifier.verify>[0], signature);
  } catch {
    return false;
  }
}

function validateClaims(
  claims: JwtClaims,
  options: VerifyOptions,
  now: number,
  tolerance: number,
): void {
  if (claims["exp"] !== undefined) {
    if (typeof claims["exp"] !== "number") throw new TokenError("exp must be a number");
    if (now >= claims["exp"] + tolerance) throw new TokenExpiredError("Token has expired");
  }

  if (claims["nbf"] !== undefined) {
    if (typeof claims["nbf"] !== "number") throw new TokenError("nbf must be a number");
    if (now + tolerance < claims["nbf"]) throw new TokenError("Token is not yet valid (nbf)");
  }

  if (claims["iat"] !== undefined && typeof claims["iat"] !== "number") {
    throw new TokenError("iat must be a number");
  }

  if (options.issuer !== undefined && claims["iss"] !== options.issuer) {
    throw new TokenError(`Issuer mismatch: expected "${options.issuer}"`);
  }

  if (options.audience !== undefined) {
    const aud = claims["aud"];
    const list = Array.isArray(aud) ? aud : aud === undefined ? [] : [aud];
    if (!list.includes(options.audience)) {
      throw new TokenError(`Audience mismatch: expected "${options.audience}"`);
    }
  }
}
