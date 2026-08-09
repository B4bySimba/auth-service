/**
 * TOTP (RFC 6238) built on HOTP (RFC 4226), from scratch.
 *
 * HOTP(K, C) = truncate(HMAC-SHA1(K, C)) mod 10^digits
 *   where C is an 8-byte big-endian counter.
 *
 * TOTP is HOTP with C = floor((now - T0) / period). That is the whole idea: a time-derived
 * counter means both sides compute the same value without communicating.
 *
 * The "dynamic truncation" step is the non-obvious part. Rather than taking a fixed slice of
 * the 20-byte HMAC, HOTP uses the low nibble of the last byte as an OFFSET into the digest,
 * then reads 4 bytes there and masks the top bit (to dodge sign issues in languages with
 * signed ints). Sampling a key-dependent position means an attacker can't target one region
 * of the digest.
 *
 * Verified in tests against the official RFC 4226 and RFC 6238 test vectors.
 */

import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

export type TotpAlgorithm = "sha1" | "sha256" | "sha512";

export interface TotpOptions {
  digits?: number; // default 6
  period?: number; // seconds, default 30
  algorithm?: TotpAlgorithm; // default sha1 (what authenticator apps use)
  t0?: number; // epoch offset in seconds, default 0
}

/** HOTP: RFC 4226. `counter` is a bigint so counters above 2^53 stay exact. */
export function hotp(
  secret: Buffer,
  counter: bigint,
  options: { digits?: number; algorithm?: TotpAlgorithm } = {},
): string {
  const digits = options.digits ?? 6;
  const algorithm = options.algorithm ?? "sha1";

  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(counter);

  const digest = createHmac(algorithm, secret).update(counterBuf).digest();

  // Dynamic truncation (RFC 4226 §5.3).
  const offset = (digest[digest.length - 1] as number) & 0x0f;
  const binary =
    (((digest[offset] as number) & 0x7f) << 24) |
    (((digest[offset + 1] as number) & 0xff) << 16) |
    (((digest[offset + 2] as number) & 0xff) << 8) |
    ((digest[offset + 3] as number) & 0xff);

  return (binary % 10 ** digits).toString().padStart(digits, "0");
}

/** Counter for a given time - exposed so tests can pin it. */
export function counterFor(timeSeconds: number, period: number, t0: number): bigint {
  return BigInt(Math.floor((timeSeconds - t0) / period));
}

export function totp(secret: Buffer, timeSeconds: number, options: TotpOptions = {}): string {
  const period = options.period ?? 30;
  const t0 = options.t0 ?? 0;
  const hotpOpts: { digits?: number; algorithm?: TotpAlgorithm } = {};
  if (options.digits !== undefined) hotpOpts.digits = options.digits;
  if (options.algorithm !== undefined) hotpOpts.algorithm = options.algorithm;
  return hotp(secret, counterFor(timeSeconds, period, t0), hotpOpts);
}

/**
 * Verify a submitted code, accepting `window` steps of drift on either side (default 1, i.e.
 * ±30s) because phone clocks drift. Comparison is timing-safe.
 */
export function verifyTotp(
  secret: Buffer,
  code: string,
  timeSeconds: number,
  options: TotpOptions & { window?: number } = {},
): boolean {
  const window = options.window ?? 1;
  const period = options.period ?? 30;
  const submitted = Buffer.from(code.trim());

  for (let drift = -window; drift <= window; drift++) {
    const candidate = totp(secret, timeSeconds + drift * period, options);
    const expected = Buffer.from(candidate);
    if (expected.length === submitted.length && timingSafeEqual(expected, submitted)) {
      return true;
    }
  }
  return false;
}

// --- Base32 (RFC 4648) - the encoding authenticator apps expect for secrets -------------

const B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function encodeBase32(data: Buffer): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of data) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function decodeBase32(input: string): Buffer {
  const clean = input.toUpperCase().replace(/=+$/, "").replace(/\s/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const char of clean) {
    const idx = B32_ALPHABET.indexOf(char);
    if (idx === -1) throw new TypeError(`Invalid base32 character "${char}"`);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** A fresh 20-byte secret (matches SHA-1's block expectations and app conventions). */
export function generateSecret(): { raw: Buffer; base32: string } {
  const raw = randomBytes(20);
  return { raw, base32: encodeBase32(raw) };
}

/** The otpauth:// URI that authenticator apps scan as a QR code. */
export function otpauthUrl(params: {
  secretBase32: string;
  accountName: string;
  issuer: string;
  digits?: number;
  period?: number;
  algorithm?: TotpAlgorithm;
}): string {
  const label = encodeURIComponent(`${params.issuer}:${params.accountName}`);
  const query = new URLSearchParams({
    secret: params.secretBase32,
    issuer: params.issuer,
    algorithm: (params.algorithm ?? "sha1").toUpperCase(),
    digits: String(params.digits ?? 6),
    period: String(params.period ?? 30),
  });
  return `otpauth://totp/${label}?${query.toString()}`;
}
