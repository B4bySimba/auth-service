import assert from "node:assert/strict";
import { test } from "node:test";
import {
  hashPassword,
  needsRehash,
  validatePasswordStrength,
  verifyPassword,
} from "../src/crypto/password.js";

// Low cost so the suite stays fast. Production uses DEFAULT_PARAMS (N=32768).
const FAST = { N: 1024, r: 8, p: 1 };

test("hash format is self-describing and carries the parameters", async () => {
  const hash = await hashPassword("correct horse battery staple", FAST);
  const parts = hash.split("$");
  assert.equal(parts.length, 6);
  assert.equal(parts[0], "scrypt");
  assert.equal(parts[1], String(FAST.N));
});

test("correct password verifies, wrong password does not", async () => {
  const hash = await hashPassword("correct horse battery staple", FAST);
  assert.equal(await verifyPassword("correct horse battery staple", hash), true);
  assert.equal(await verifyPassword("Correct horse battery staple", hash), false);
  assert.equal(await verifyPassword("", hash), false);
});

test("identical passwords produce different hashes (per-user salt)", async () => {
  const a = await hashPassword("same-password-here", FAST);
  const b = await hashPassword("same-password-here", FAST);
  assert.notEqual(a, b, "salts must differ");
  // ...yet both verify.
  assert.ok(await verifyPassword("same-password-here", a));
  assert.ok(await verifyPassword("same-password-here", b));
});

test("unicode passwords are normalized so equivalent forms match", async () => {
  // "é" as one codepoint vs "e" + combining accent — visually identical.
  const composed = "passwordé-long-enough";
  const decomposed = "passwordé-long-enough";
  const hash = await hashPassword(composed, FAST);
  assert.equal(await verifyPassword(decomposed, hash), true);
});

test("malformed stored hashes are rejected, not crashed on", async () => {
  for (const bad of ["", "nonsense", "scrypt$x$8$1$aaa$bbb", "bcrypt$1$2$3$4$5", "a$b$c"]) {
    assert.equal(await verifyPassword("whatever", bad), false, `input: ${bad}`);
  }
});

test("needsRehash detects hashes below current cost parameters", async () => {
  const weak = await hashPassword("some-long-password", { N: 1024, r: 8, p: 1 });
  assert.equal(needsRehash(weak, { N: 32768, r: 8, p: 1 }), true);
  assert.equal(needsRehash(weak, { N: 1024, r: 8, p: 1 }), false);
  assert.equal(needsRehash("garbage"), true);
});

test("strength policy flags short and whitespace-padded passwords", () => {
  assert.deepEqual(validatePasswordStrength("a".repeat(12)), []);
  assert.ok(validatePasswordStrength("short").length > 0);
  assert.ok(validatePasswordStrength(" padded-password ").some((p) => /whitespace/.test(p)));
  assert.ok(validatePasswordStrength("a".repeat(2000)).some((p) => /at most/.test(p)));
});
