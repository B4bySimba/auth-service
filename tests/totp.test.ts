import assert from "node:assert/strict";
import { test } from "node:test";
import {
  decodeBase32,
  encodeBase32,
  generateSecret,
  hotp,
  otpauthUrl,
  totp,
  verifyTotp,
} from "../src/crypto/totp.js";

// RFC 4226 Appendix D: the ASCII secret "12345678901234567890".
const RFC_SECRET = Buffer.from("12345678901234567890", "ascii");

test("HOTP matches the RFC 4226 Appendix D test vectors", () => {
  const expected = [
    "755224", "287082", "359152", "969429", "338314",
    "254676", "287922", "162583", "399871", "520489",
  ];
  expected.forEach((code, counter) => {
    assert.equal(hotp(RFC_SECRET, BigInt(counter)), code, `counter ${counter}`);
  });
});

test("TOTP matches the RFC 6238 Appendix B test vectors (SHA-1, 8 digits)", () => {
  const vectors: Array<[number, string]> = [
    [59, "94287082"],
    [1111111109, "07081804"],
    [1111111111, "14050471"],
    [1234567890, "89005924"],
    [2000000000, "69279037"],
    [20000000000, "65353130"],
  ];
  for (const [time, code] of vectors) {
    assert.equal(totp(RFC_SECRET, time, { digits: 8 }), code, `t=${time}`);
  }
});

test("TOTP is stable within a period and changes across periods", () => {
  // Step 33 spans [990, 1019]; 1050 falls in step 35.
  const a = totp(RFC_SECRET, 1000);
  const b = totp(RFC_SECRET, 1019); // same step
  const c = totp(RFC_SECRET, 1050); // later step
  assert.equal(a, b);
  assert.notEqual(a, c);
});

test("verifyTotp accepts drift inside the window and rejects outside it", () => {
  const t = 1_700_000_000;
  const code = totp(RFC_SECRET, t);
  assert.ok(verifyTotp(RFC_SECRET, code, t));
  assert.ok(verifyTotp(RFC_SECRET, code, t + 30), "one step late still accepted");
  assert.ok(verifyTotp(RFC_SECRET, code, t - 30), "one step early still accepted");
  assert.equal(verifyTotp(RFC_SECRET, code, t + 120), false, "far outside window rejected");
});

test("verifyTotp rejects wrong codes and malformed input", () => {
  const t = 1_700_000_000;
  assert.equal(verifyTotp(RFC_SECRET, "000000", t - 1_000_000), false);
  assert.equal(verifyTotp(RFC_SECRET, "", t), false);
  assert.equal(verifyTotp(RFC_SECRET, "12345", t), false); // wrong length
});

test("base32 round-trips and matches known encodings", () => {
  // RFC 4648 test vectors.
  assert.equal(encodeBase32(Buffer.from("f")), "MY");
  assert.equal(encodeBase32(Buffer.from("fo")), "MZXQ");
  assert.equal(encodeBase32(Buffer.from("foo")), "MZXW6");
  assert.equal(encodeBase32(Buffer.from("foobar")), "MZXW6YTBOI");
  assert.equal(decodeBase32("MZXW6YTBOI").toString(), "foobar");

  const secret = generateSecret();
  assert.deepEqual(decodeBase32(secret.base32), secret.raw);
});

test("base32 decode rejects invalid characters", () => {
  assert.throws(() => decodeBase32("MZXW6!!!"), /Invalid base32/);
});

test("otpauth URL has the fields authenticator apps require", () => {
  const url = otpauthUrl({
    secretBase32: "MZXW6YTBOI",
    accountName: "user@example.com",
    issuer: "AuthService",
  });
  assert.match(url, /^otpauth:\/\/totp\/AuthService%3Auser%40example\.com\?/);
  assert.match(url, /secret=MZXW6YTBOI/);
  assert.match(url, /digits=6/);
  assert.match(url, /period=30/);
});
