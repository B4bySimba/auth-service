/**
 * Password hashing with scrypt (RFC 7914) via node:crypto.
 *
 * scrypt is memory-hard: unlike PBKDF2, raising N raises the *memory* an attacker needs per
 * guess, which is what defeats GPU/ASIC cracking rigs. Argon2id would be the modern first
 * choice but is not in the Node standard library, and pulling a native dependency would
 * defeat the purpose of this project - scrypt is the strongest stdlib-only option.
 *
 * Stored format (self-describing, so cost parameters can be raised later without breaking
 * existing hashes - see `needsRehash`):
 *
 *     scrypt$N$r$p$<salt-base64>$<hash-base64>
 *
 * Every user gets a fresh 16-byte random salt, so identical passwords hash differently and
 * one rainbow table cannot cover two accounts.
 */

import { randomBytes, scrypt as scryptCb, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";

const scrypt = promisify(scryptCb) as (
  password: string | Buffer,
  salt: Buffer,
  keylen: number,
  options: { N: number; r: number; p: number; maxmem: number },
) => Promise<Buffer>;

export interface ScryptParams {
  N: number; // CPU/memory cost - must be a power of 2
  r: number; // block size
  p: number; // parallelization
}

/**
 * Defaults target roughly 100ms on a modern server. N=2^15 with r=8 needs ~32 MB per hash,
 * which is the property that makes mass cracking expensive.
 */
export const DEFAULT_PARAMS: ScryptParams = { N: 32768, r: 8, p: 1 };

const KEY_LENGTH = 32;
const SALT_LENGTH = 16;

/** scrypt needs maxmem >= 128 * N * r; give headroom so Node doesn't refuse the request. */
function maxmemFor(params: ScryptParams): number {
  return 256 * params.N * params.r;
}

export async function hashPassword(
  password: string,
  params: ScryptParams = DEFAULT_PARAMS,
): Promise<string> {
  const salt = randomBytes(SALT_LENGTH);
  const derived = await scrypt(password.normalize("NFKC"), salt, KEY_LENGTH, {
    ...params,
    maxmem: maxmemFor(params),
  });
  return [
    "scrypt",
    params.N,
    params.r,
    params.p,
    salt.toString("base64"),
    derived.toString("base64"),
  ].join("$");
}

/**
 * Verify a password against a stored hash. Always does the full KDF work and compares in
 * constant time, so timing reveals neither the password nor how much of it was right.
 */
export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const parsed = parseStored(stored);
  if (!parsed) return false;

  const derived = await scrypt(password.normalize("NFKC"), parsed.salt, parsed.hash.length, {
    N: parsed.N,
    r: parsed.r,
    p: parsed.p,
    maxmem: maxmemFor(parsed),
  });
  if (derived.length !== parsed.hash.length) return false;
  return timingSafeEqual(derived, parsed.hash);
}

/** True when a stored hash used weaker parameters than we now require - rehash on next login. */
export function needsRehash(stored: string, params: ScryptParams = DEFAULT_PARAMS): boolean {
  const parsed = parseStored(stored);
  if (!parsed) return true;
  return parsed.N < params.N || parsed.r < params.r || parsed.p < params.p;
}

interface ParsedHash extends ScryptParams {
  salt: Buffer;
  hash: Buffer;
}

function parseStored(stored: string): ParsedHash | null {
  const parts = stored.split("$");
  if (parts.length !== 6 || parts[0] !== "scrypt") return null;
  const [, nStr, rStr, pStr, saltB64, hashB64] = parts as [
    string, string, string, string, string, string,
  ];
  const N = Number(nStr);
  const r = Number(rStr);
  const p = Number(pStr);
  if (!Number.isInteger(N) || !Number.isInteger(r) || !Number.isInteger(p)) return null;
  return { N, r, p, salt: Buffer.from(saltB64, "base64"), hash: Buffer.from(hashB64, "base64") };
}

/** Minimum-viable password policy. Length is the dominant factor; see docs/design.md. */
export function validatePasswordStrength(password: string): string[] {
  const problems: string[] = [];
  if (password.length < 12) problems.push("must be at least 12 characters");
  if (password.length > 1024) problems.push("must be at most 1024 characters");
  if (/^\s|\s$/.test(password)) problems.push("must not start or end with whitespace");
  return problems;
}
