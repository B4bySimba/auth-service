import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { loadConfig } from "../src/config.js";
import { createApp, type App } from "../src/http/server.js";
import { makeLogger } from "../src/logger.js";
import { AuthService } from "../src/services/auth.js";
import { MemoryStore } from "../src/store.js";
import { decodeBase32, totp } from "../src/crypto/totp.js";

let app: App;
let base: string;

const PASSWORD = "a-sufficiently-long-password";

before(async () => {
  const service = new AuthService(new MemoryStore(), { scryptParams: { N: 1024, r: 8, p: 1 } });
  // High rate limit: this suite shares one IP, and per-IP throttling is exercised by its
  // own test below rather than interfering with every other case.
  const config = loadConfig({
    port: 0,
    host: "127.0.0.1",
    logLevel: "silent",
    rateLimitMax: 10_000,
  });
  app = createApp(service, config, makeLogger("silent"));
  const port = await app.listen();
  base = `http://127.0.0.1:${port}`;
});

after(async () => await app.close());

const post = (path: string, body: unknown, token?: string) =>
  fetch(`${base}${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify(body),
  });

test("health check responds", async () => {
  const res = await fetch(`${base}/health`);
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { status: "ok" });
});

test("register -> login -> refresh over HTTP", async () => {
  const email = `http-${Date.now()}@example.com`;

  const reg = await post("/auth/register", { email, password: PASSWORD });
  assert.equal(reg.status, 201);
  const registered = (await reg.json()) as { tokens: { refreshToken: string } };
  assert.ok(registered.tokens.refreshToken);

  const login = await post("/auth/login", { email, password: PASSWORD });
  assert.equal(login.status, 200);
  const loggedIn = (await login.json()) as { tokens: { accessToken: string; refreshToken: string } };

  const refreshed = await post("/auth/refresh", { refreshToken: loggedIn.tokens.refreshToken });
  assert.equal(refreshed.status, 200);
  const pair = (await refreshed.json()) as { accessToken: string; refreshToken: string };
  assert.notEqual(pair.refreshToken, loggedIn.tokens.refreshToken, "rotated");
});

test("auth responses are marked no-store", async () => {
  const res = await post("/auth/login", { email: "x@y.com", password: "bad-password-here" });
  assert.equal(res.headers.get("cache-control"), "no-store");
});

test("bad credentials return 401 without revealing which field was wrong", async () => {
  const email = `bad-${Date.now()}@example.com`;
  await post("/auth/register", { email, password: PASSWORD });

  const wrongPass = await post("/auth/login", { email, password: "wrong-password-here" });
  const noUser = await post("/auth/login", { email: "ghost@example.com", password: PASSWORD });

  assert.equal(wrongPass.status, 401);
  assert.equal(noUser.status, 401);
  assert.deepEqual(await wrongPass.json(), await noUser.json());
});

test("missing fields produce a 400 with the field name", async () => {
  const res = await post("/auth/register", { email: "only@example.com" });
  assert.equal(res.status, 400);
  const body = (await res.json()) as { error: { code: string; fields?: { field: string }[] } };
  assert.equal(body.error.code, "VALIDATION_ERROR");
  assert.equal(body.error.fields?.[0]?.field, "password");
});

test("protected routes require a Bearer token", async () => {
  const noAuth = await fetch(`${base}/auth/sessions`);
  assert.equal(noAuth.status, 401);

  const badToken = await fetch(`${base}/auth/sessions`, {
    headers: { authorization: "Bearer not-a-real-token" },
  });
  assert.equal(badToken.status, 401);
});

test("sessions list and revoke-all work with a real token", async () => {
  const email = `sess-${Date.now()}@example.com`;
  const reg = await post("/auth/register", { email, password: PASSWORD });
  const { tokens } = (await reg.json()) as { tokens: { accessToken: string } };

  await post("/auth/login", { email, password: PASSWORD });

  const list = await fetch(`${base}/auth/sessions`, {
    headers: { authorization: `Bearer ${tokens.accessToken}` },
  });
  assert.equal(list.status, 200);
  const { sessions } = (await list.json()) as { sessions: unknown[] };
  assert.ok(sessions.length >= 2);

  const revoked = await post("/auth/sessions/revoke-all", {}, tokens.accessToken);
  assert.equal(revoked.status, 200);
  assert.ok(((await revoked.json()) as { revoked: number }).revoked >= 2);
});

test("full 2FA enrollment and gated login over HTTP", async () => {
  const email = `2fa-${Date.now()}@example.com`;
  const reg = await post("/auth/register", { email, password: PASSWORD });
  const { tokens } = (await reg.json()) as { tokens: { accessToken: string } };

  const begin = await post("/auth/2fa/begin", {}, tokens.accessToken);
  const { secretBase32 } = (await begin.json()) as { secretBase32: string };

  const code = totp(decodeBase32(secretBase32), Math.floor(Date.now() / 1000));
  const confirm = await post("/auth/2fa/confirm", { code }, tokens.accessToken);
  assert.equal(confirm.status, 200);
  assert.equal(((await confirm.json()) as { recoveryCodes: string[] }).recoveryCodes.length, 10);

  // Login without a code is refused...
  const noCode = await post("/auth/login", { email, password: PASSWORD });
  assert.equal(noCode.status, 401);
  assert.equal(((await noCode.json()) as { error: { code: string } }).error.code, "2FA_REQUIRED");

  // ...and succeeds with one.
  const liveCode = totp(decodeBase32(secretBase32), Math.floor(Date.now() / 1000));
  const withCode = await post("/auth/login", { email, password: PASSWORD, totpCode: liveCode });
  assert.equal(withCode.status, 200);
});

test("email verification round-trips over HTTP", async () => {
  const email = `verify-${Date.now()}@example.com`;
  const reg = await post("/auth/register", { email, password: PASSWORD });
  const { verificationToken } = (await reg.json()) as { verificationToken: string };

  const verified = await post("/auth/verify-email", { token: verificationToken });
  assert.equal(verified.status, 200);
  assert.equal(((await verified.json()) as { user: { emailVerified: boolean } }).user.emailVerified, true);
});

test("password reset request responds identically for unknown accounts", async () => {
  const known = `known-${Date.now()}@example.com`;
  await post("/auth/register", { email: known, password: PASSWORD });

  const a = await post("/auth/password-reset/request", { email: known });
  const b = await post("/auth/password-reset/request", { email: "nobody@example.com" });

  assert.equal(a.status, 202);
  assert.equal(b.status, 202);
  const aBody = (await a.json()) as { message: string };
  const bBody = (await b.json()) as { message: string };
  assert.equal(aBody.message, bBody.message, "same message either way");
});

test("unknown routes return 404 json", async () => {
  const res = await fetch(`${base}/nope`);
  assert.equal(res.status, 404);
});

test("OAuth routes report not-configured when no credentials are set", async () => {
  const res = await fetch(`${base}/oauth/github/start`, { redirect: "manual" });
  assert.equal(res.status, 501);
});

test("per-IP rate limiting returns 429 with Retry-After", async () => {
  // A separate server with a deliberately tiny budget.
  const service = new AuthService(new MemoryStore(), { scryptParams: { N: 1024, r: 8, p: 1 } });
  const limited = createApp(
    service,
    loadConfig({ port: 0, host: "127.0.0.1", logLevel: "silent", rateLimitMax: 3 }),
    makeLogger("silent"),
  );
  const port = await limited.listen();
  const url = `http://127.0.0.1:${port}/auth/login`;

  const attempt = () =>
    fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: "someone@example.com", password: "a-long-password-x" }),
    });

  for (let i = 0; i < 3; i++) {
    assert.notEqual((await attempt()).status, 429, `attempt ${i + 1} should be within budget`);
  }

  const blocked = await attempt();
  assert.equal(blocked.status, 429);
  assert.ok(Number(blocked.headers.get("retry-after")) > 0, "Retry-After tells the client when");

  await limited.close();
});
