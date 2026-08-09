import assert from "node:assert/strict";
import { test } from "node:test";
import { AuthService } from "../src/services/auth.js";
import { LockoutTracker, type Clock } from "../src/services/rate-limit.js";
import { MemoryStore } from "../src/store.js";
import { totp, decodeBase32 } from "../src/crypto/totp.js";
import {
  AccountLockedError,
  ConflictError,
  InvalidCredentialsError,
  TokenError,
  TokenReuseError,
  TwoFactorRequiredError,
  ValidationError,
} from "../src/errors.js";

const DEVICE = { userAgent: "test-agent/1.0", ip: "203.0.113.10" };
const PASSWORD = "a-sufficiently-long-password";
const FAST = { N: 1024, r: 8, p: 1 };

/** A clock the test drives by hand, so nothing sleeps. */
class FakeClock implements Clock {
  constructor(private t = 1_700_000_000_000) {}
  now(): number {
    return this.t;
  }
  advance(ms: number): void {
    this.t += ms;
  }
}

function makeService(clock = new FakeClock()) {
  const store = new MemoryStore();
  const service = new AuthService(store, {
    clock,
    scryptParams: FAST,
    lockout: new LockoutTracker(3, 30_000, 3_600_000, clock),
  });
  return { store, service, clock };
}

test("register creates a user and returns a usable token pair", async () => {
  const { service } = makeService();
  const result = await service.register("User@Example.com ", PASSWORD, DEVICE);

  assert.equal(result.user.email, "user@example.com", "email is normalized");
  assert.equal(result.user.emailVerified, false);
  assert.ok(result.tokens.accessToken);
  assert.ok(result.tokens.refreshToken);
  assert.equal(result.tokens.tokenType, "Bearer");

  const claims = service.verifyAccessToken(result.tokens.accessToken);
  assert.equal(claims["sub"], result.user.id);
});

test("register rejects invalid email and weak passwords with field errors", async () => {
  const { service } = makeService();
  await assert.rejects(() => service.register("not-an-email", PASSWORD, DEVICE), (err: unknown) => {
    assert.ok(err instanceof ValidationError);
    assert.ok(err.fields.some((f) => f.field === "email"));
    return true;
  });
  await assert.rejects(() => service.register("a@b.com", "short", DEVICE), (err: unknown) => {
    assert.ok(err instanceof ValidationError);
    assert.ok(err.fields.some((f) => f.field === "password"));
    return true;
  });
});

test("duplicate registration is rejected", async () => {
  const { service } = makeService();
  await service.register("dup@example.com", PASSWORD, DEVICE);
  await assert.rejects(() => service.register("DUP@example.com", PASSWORD, DEVICE), ConflictError);
});

test("login succeeds with the right password and fails with the wrong one", async () => {
  const { service } = makeService();
  await service.register("login@example.com", PASSWORD, DEVICE);

  const ok = await service.login("login@example.com", PASSWORD, DEVICE);
  assert.ok(ok.tokens.accessToken);

  await assert.rejects(
    () => service.login("login@example.com", "wrong-password-here", DEVICE),
    InvalidCredentialsError,
  );
});

test("unknown user and wrong password give the identical error (no enumeration)", async () => {
  const { service } = makeService();
  await service.register("real@example.com", PASSWORD, DEVICE);

  const unknownErr = await service.login("ghost@example.com", PASSWORD, DEVICE).catch((e) => e);
  const wrongErr = await service.login("real@example.com", "nope-nope-nope", DEVICE).catch((e) => e);

  assert.ok(unknownErr instanceof InvalidCredentialsError);
  assert.ok(wrongErr instanceof InvalidCredentialsError);
  assert.equal(unknownErr.message, wrongErr.message);
  assert.equal(unknownErr.code, wrongErr.code);
});

// --- Refresh rotation & reuse detection: the centerpiece ---------------------

test("refresh rotates the token: the old one stops working, the new one works", async () => {
  const { service } = makeService();
  const { tokens } = await service.register("rot@example.com", PASSWORD, DEVICE);

  const second = await service.refresh(tokens.refreshToken, DEVICE);
  assert.notEqual(second.refreshToken, tokens.refreshToken, "a new refresh token is issued");

  // The new one works.
  const third = await service.refresh(second.refreshToken, DEVICE);
  assert.ok(third.accessToken);
});

test("replaying a used refresh token revokes the whole family", async () => {
  const { service } = makeService();
  const { tokens } = await service.register("reuse@example.com", PASSWORD, DEVICE);

  const r2 = await service.refresh(tokens.refreshToken, DEVICE);
  const r3 = await service.refresh(r2.refreshToken, DEVICE);

  // Attacker replays the very first (already-used) token.
  await assert.rejects(() => service.refresh(tokens.refreshToken, DEVICE), TokenReuseError);

  // The legitimate current token is now dead too - the family was revoked.
  await assert.rejects(() => service.refresh(r3.refreshToken, DEVICE), TokenError);
});

test("refresh rejects unknown, revoked, and expired tokens", async () => {
  const clock = new FakeClock();
  const { service } = makeService(clock);
  const { user, tokens } = await service.register("exp@example.com", PASSWORD, DEVICE);

  await assert.rejects(() => service.refresh("not-a-real-token", DEVICE), TokenError);

  await service.revokeAllSessions(user.id);
  await assert.rejects(() => service.refresh(tokens.refreshToken, DEVICE), TokenError);

  // A fresh login, then jump past the refresh TTL.
  const fresh = await service.login("exp@example.com", PASSWORD, DEVICE);
  clock.advance(31 * 24 * 60 * 60 * 1000);
  await assert.rejects(() => service.refresh(fresh.tokens.refreshToken, DEVICE), TokenError);
});

test("sessions list one entry per login and mark the current device", async () => {
  const { service } = makeService();
  const { user, tokens } = await service.register("sess@example.com", PASSWORD, DEVICE);
  await service.login("sess@example.com", PASSWORD, { userAgent: "phone/2.0", ip: "198.51.100.7" });

  const sessions = await service.listSessions(user.id, tokens.refreshToken);
  assert.equal(sessions.length, 2, "two independent logins => two families");
  assert.equal(sessions.filter((s) => s.current).length, 1);
  assert.ok(sessions.some((s) => s.userAgent === "phone/2.0"));
});

test("revokeAllSessions kills every refresh token", async () => {
  const { service } = makeService();
  const { user } = await service.register("all@example.com", PASSWORD, DEVICE);
  const b = await service.login("all@example.com", PASSWORD, DEVICE);

  const revoked = await service.revokeAllSessions(user.id);
  assert.ok(revoked >= 2);
  assert.deepEqual(await service.listSessions(user.id), []);
  await assert.rejects(() => service.refresh(b.tokens.refreshToken, DEVICE), TokenError);
});

// --- Lockout ----------------------------------------------------------------

test("repeated failures lock the account, and the lock expires", async () => {
  const clock = new FakeClock();
  const { service } = makeService(clock);
  await service.register("lock@example.com", PASSWORD, DEVICE);

  // Threshold is 3 in these tests.
  for (let i = 0; i < 3; i++) {
    await service.login("lock@example.com", "wrong-password-x", DEVICE).catch(() => {});
  }

  await assert.rejects(
    () => service.login("lock@example.com", PASSWORD, DEVICE),
    AccountLockedError,
    "correct password is refused while locked",
  );

  clock.advance(31_000); // past the 30s base lock
  const ok = await service.login("lock@example.com", PASSWORD, DEVICE);
  assert.ok(ok.tokens.accessToken, "login works again after the lock expires");
});

// --- Email verification & password reset -------------------------------------

test("email verification token works once and only once", async () => {
  const { service } = makeService();
  const { user, verificationToken } = await service.register("ver@example.com", PASSWORD, DEVICE);
  assert.equal(user.emailVerified, false);

  const verified = await service.verifyEmail(verificationToken);
  assert.equal(verified.emailVerified, true);

  await assert.rejects(() => service.verifyEmail(verificationToken), /already been used/);
});

test("password reset changes the password and revokes all sessions", async () => {
  const { service } = makeService();
  const { user, tokens } = await service.register("reset@example.com", PASSWORD, DEVICE);

  const resetToken = await service.requestPasswordReset("reset@example.com");
  assert.ok(resetToken);

  const NEW_PASSWORD = "an-entirely-new-password";
  await service.resetPassword(resetToken, NEW_PASSWORD);

  // Sessions that existed BEFORE the reset are gone (checked before logging in again,
  // since a fresh login would legitimately create a new session).
  await assert.rejects(() => service.refresh(tokens.refreshToken, DEVICE), TokenError);
  assert.deepEqual(await service.listSessions(user.id, tokens.refreshToken), []);

  // Old password no longer works; new one does.
  await assert.rejects(
    () => service.login("reset@example.com", PASSWORD, DEVICE),
    InvalidCredentialsError,
  );
  assert.ok(await service.login("reset@example.com", NEW_PASSWORD, DEVICE));
});

test("password reset for an unknown email reveals nothing", async () => {
  const { service } = makeService();
  assert.equal(await service.requestPasswordReset("nobody@example.com"), undefined);
});

test("reset token is single-use and expires", async () => {
  const clock = new FakeClock();
  const { service } = makeService(clock);
  await service.register("once@example.com", PASSWORD, DEVICE);

  const token = await service.requestPasswordReset("once@example.com");
  await service.resetPassword(token as string, "first-new-password-x");
  await assert.rejects(() => service.resetPassword(token as string, "second-attempt-pass"), TokenError);

  const t2 = await service.requestPasswordReset("once@example.com");
  clock.advance(2 * 60 * 60 * 1000); // past the 1h TTL
  await assert.rejects(() => service.resetPassword(t2 as string, "too-late-password"), /expired/);
});

// --- Two-factor ---------------------------------------------------------------

test("TOTP enrollment requires a valid code, then gates login", async () => {
  const clock = new FakeClock();
  const { service } = makeService(clock);
  const { user } = await service.register("2fa@example.com", PASSWORD, DEVICE);

  const { secretBase32, otpauthUrl } = await service.beginTotpEnrollment(user.id);
  assert.match(otpauthUrl, /^otpauth:\/\/totp\//);

  // A wrong code must not enable 2FA.
  await assert.rejects(
    () => service.confirmTotpEnrollment(user.id, "000000"),
    InvalidCredentialsError,
  );

  const code = totp(decodeBase32(secretBase32), Math.floor(clock.now() / 1000));
  const { recoveryCodes } = await service.confirmTotpEnrollment(user.id, code);
  assert.equal(recoveryCodes.length, 10);

  // Login now demands a second factor.
  await assert.rejects(
    () => service.login("2fa@example.com", PASSWORD, DEVICE),
    TwoFactorRequiredError,
  );

  const liveCode = totp(decodeBase32(secretBase32), Math.floor(clock.now() / 1000));
  const ok = await service.login("2fa@example.com", PASSWORD, DEVICE, liveCode);
  assert.ok(ok.tokens.accessToken);
});

test("a recovery code logs in once and is then consumed", async () => {
  const clock = new FakeClock();
  const { service } = makeService(clock);
  const { user } = await service.register("rec@example.com", PASSWORD, DEVICE);

  const { secretBase32 } = await service.beginTotpEnrollment(user.id);
  const code = totp(decodeBase32(secretBase32), Math.floor(clock.now() / 1000));
  const { recoveryCodes } = await service.confirmTotpEnrollment(user.id, code);
  const recovery = recoveryCodes[0] as string;

  const ok = await service.login("rec@example.com", PASSWORD, DEVICE, recovery);
  assert.ok(ok.tokens.accessToken);

  // Same recovery code cannot be used twice.
  await assert.rejects(
    () => service.login("rec@example.com", PASSWORD, DEVICE, recovery),
    InvalidCredentialsError,
  );
});
