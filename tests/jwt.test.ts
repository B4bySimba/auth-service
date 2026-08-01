import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { test } from "node:test";
import { decodeBase64Url, encodeBase64Url } from "../src/crypto/base64url.js";
import { decodeUnsafe, sign, verify } from "../src/crypto/jwt.js";
import { TokenError, TokenExpiredError } from "../src/errors.js";

const SECRET = "test-secret-value";
const NOW = 1_700_000_000;
const at = (t: number) => () => t;

test("base64url round-trips and rejects invalid alphabet", () => {
  assert.equal(encodeBase64Url(Buffer.from("hello?>")), "aGVsbG8_Pg");
  assert.equal(decodeBase64Url("aGVsbG8_Pg").toString(), "hello?>");
  // No padding in the output.
  assert.ok(!encodeBase64Url(Buffer.from("a")).includes("="));
  assert.throws(() => decodeBase64Url("has spaces"), TypeError);
  assert.throws(() => decodeBase64Url("plus+slash/"), TypeError);
});

test("HS256 sign then verify round-trips claims", () => {
  const token = sign({ sub: "user-1", role: "admin" }, {
    algorithm: "HS256",
    key: SECRET,
    expiresInSeconds: 60,
    now: at(NOW),
  });
  assert.equal(token.split(".").length, 3);

  const claims = verify(token, { algorithm: "HS256", key: SECRET, now: at(NOW) });
  assert.equal(claims["sub"], "user-1");
  assert.equal(claims["role"], "admin");
  assert.equal(claims["iat"], NOW);
  assert.equal(claims["exp"], NOW + 60);
});

test("verification fails on a tampered payload", () => {
  const token = sign({ sub: "user-1", role: "user" }, {
    algorithm: "HS256", key: SECRET, now: at(NOW),
  });
  const [header, , signature] = token.split(".") as [string, string, string];
  const forged = JSON.stringify({ sub: "user-1", role: "admin", iat: NOW });
  const tampered = `${header}.${encodeBase64Url(Buffer.from(forged))}.${signature}`;

  assert.throws(
    () => verify(tampered, { algorithm: "HS256", key: SECRET, now: at(NOW) }),
    TokenError,
  );
});

test("verification fails with the wrong secret", () => {
  const token = sign({ sub: "u" }, { algorithm: "HS256", key: SECRET, now: at(NOW) });
  assert.throws(
    () => verify(token, { algorithm: "HS256", key: "other-secret", now: at(NOW) }),
    TokenError,
  );
});

test('the "alg: none" / algorithm-confusion attack is rejected', () => {
  // Attacker crafts an unsigned token claiming alg "none".
  const header = encodeBase64Url(Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })));
  const payload = encodeBase64Url(Buffer.from(JSON.stringify({ sub: "admin" })));
  assert.throws(
    () => verify(`${header}.${payload}.`, { algorithm: "HS256", key: SECRET, now: at(NOW) }),
    /Unexpected algorithm/,
  );
});

test("an RS256 token is not accepted by an HS256 verifier (and vice versa)", () => {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const rsToken = sign({ sub: "u" }, { algorithm: "RS256", key: privateKey, now: at(NOW) });
  assert.throws(
    () => verify(rsToken, { algorithm: "HS256", key: SECRET, now: at(NOW) }),
    /Unexpected algorithm/,
  );

  const hsToken = sign({ sub: "u" }, { algorithm: "HS256", key: SECRET, now: at(NOW) });
  assert.throws(
    () => verify(hsToken, { algorithm: "RS256", key: publicKey, now: at(NOW) }),
    /Unexpected algorithm/,
  );
});

test("RS256 signs with the private key and verifies with the public key", () => {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const token = sign({ sub: "user-2" }, {
    algorithm: "RS256",
    key: privateKey,
    expiresInSeconds: 300,
    keyId: "key-1",
    now: at(NOW),
  });

  const claims = verify(token, { algorithm: "RS256", key: publicKey, now: at(NOW) });
  assert.equal(claims["sub"], "user-2");
  assert.equal(decodeUnsafe(token).header.kid, "key-1");

  // A different key pair must not validate it.
  const other = generateKeyPairSync("rsa", { modulusLength: 2048 });
  assert.throws(
    () => verify(token, { algorithm: "RS256", key: other.publicKey, now: at(NOW) }),
    TokenError,
  );
});

test("exp is enforced, with optional clock tolerance", () => {
  const token = sign({ sub: "u" }, {
    algorithm: "HS256", key: SECRET, expiresInSeconds: 30, now: at(NOW),
  });
  assert.ok(verify(token, { algorithm: "HS256", key: SECRET, now: at(NOW + 29) }));
  assert.throws(
    () => verify(token, { algorithm: "HS256", key: SECRET, now: at(NOW + 31) }),
    TokenExpiredError,
  );
  // Tolerance lets a slightly-late clock through.
  assert.ok(
    verify(token, {
      algorithm: "HS256", key: SECRET, now: at(NOW + 35), clockToleranceSeconds: 10,
    }),
  );
});

test("nbf rejects tokens used too early", () => {
  const token = sign({ sub: "u", nbf: NOW + 100 }, {
    algorithm: "HS256", key: SECRET, now: at(NOW),
  });
  assert.throws(
    () => verify(token, { algorithm: "HS256", key: SECRET, now: at(NOW) }),
    /not yet valid/,
  );
  assert.ok(verify(token, { algorithm: "HS256", key: SECRET, now: at(NOW + 101) }));
});

test("iss and aud are validated when expected values are supplied", () => {
  const token = sign({ sub: "u" }, {
    algorithm: "HS256",
    key: SECRET,
    issuer: "auth-service",
    audience: ["web", "mobile"],
    now: at(NOW),
  });

  assert.ok(
    verify(token, {
      algorithm: "HS256", key: SECRET, issuer: "auth-service", audience: "mobile", now: at(NOW),
    }),
  );
  assert.throws(
    () => verify(token, { algorithm: "HS256", key: SECRET, issuer: "someone-else", now: at(NOW) }),
    /Issuer mismatch/,
  );
  assert.throws(
    () => verify(token, { algorithm: "HS256", key: SECRET, audience: "desktop", now: at(NOW) }),
    /Audience mismatch/,
  );
});

test("malformed tokens are rejected cleanly, never crash", () => {
  for (const bad of ["", "a", "a.b", "a.b.c.d", "...", "!!!.???.###"]) {
    assert.throws(
      () => verify(bad, { algorithm: "HS256", key: SECRET, now: at(NOW) }),
      TokenError,
      `input: ${JSON.stringify(bad)}`,
    );
  }
});
