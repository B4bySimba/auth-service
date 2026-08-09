/**
 * End-to-end demo of every major flow, offline and with no API keys:
 *   registration -> login -> refresh rotation -> reuse detection -> 2FA -> reset -> OAuth
 *
 * Run: pnpm run example
 */

import { AuthService } from "../src/services/auth.js";
import { MemoryStore } from "../src/store.js";
import { decodeBase32, totp } from "../src/crypto/totp.js";
import { OAuthClient } from "../src/oauth/client.js";
import { MockOAuthProvider } from "../src/oauth/mock-provider.js";
import { decodeUnsafe } from "../src/crypto/jwt.js";

const DEVICE = { userAgent: "demo-cli/1.0", ip: "203.0.113.5" };
const PASSWORD = "correct-horse-battery-staple";

const out = (s: string) => process.stdout.write(s + "\n");
const section = (title: string) => out(`\n${"─".repeat(70)}\n${title}\n${"─".repeat(70)}`);

async function main(): Promise<void> {
  // Low scrypt cost so the demo is snappy; production uses N=32768.
  const service = new AuthService(new MemoryStore(), { scryptParams: { N: 4096, r: 8, p: 1 } });

  section("1. Registration");
  const reg = await service.register("ada@example.com", PASSWORD, DEVICE);
  out(`user:          ${reg.user.id}`);
  out(`email:         ${reg.user.email} (verified: ${reg.user.emailVerified})`);
  out(`access token:  ${reg.tokens.accessToken.slice(0, 48)}...`);
  out(`decoded claims: ${JSON.stringify(decodeUnsafe(reg.tokens.accessToken).claims)}`);

  section("2. Email verification (single-use token)");
  const verified = await service.verifyEmail(reg.verificationToken);
  out(`verified:      ${verified.emailVerified}`);
  await service
    .verifyEmail(reg.verificationToken)
    .catch((e: Error) => out(`replay refused: ${e.message}`));

  section("3. Login and access-token verification");
  const login = await service.login("ada@example.com", PASSWORD, DEVICE);
  const claims = service.verifyAccessToken(login.tokens.accessToken);
  out(`verified sub:  ${String(claims["sub"])}`);
  out(`expires in:    ${login.tokens.expiresIn}s`);

  section("4. Refresh token ROTATION");
  const r2 = await service.refresh(login.tokens.refreshToken, DEVICE);
  out(`R1 -> R2       ${login.tokens.refreshToken.slice(0, 12)}... -> ${r2.refreshToken.slice(0, 12)}...`);
  const r3 = await service.refresh(r2.refreshToken, DEVICE);
  out(`R2 -> R3       ${r2.refreshToken.slice(0, 12)}... -> ${r3.refreshToken.slice(0, 12)}...`);

  section("5. REUSE DETECTION - replaying R1 revokes the whole family");
  await service
    .refresh(login.tokens.refreshToken, DEVICE)
    .catch((e: Error) => out(`replay of R1:  ${e.message}`));
  await service
    .refresh(r3.refreshToken, DEVICE)
    .catch((e: Error) => out(`R3 now dead:   ${e.message}`));
  out("(both the attacker and the victim are logged out - the victim re-authenticates)");

  section("6. Session listing across devices");
  await service.login("ada@example.com", PASSWORD, { userAgent: "iPhone/17", ip: "198.51.100.9" });
  const phone = await service.login("ada@example.com", PASSWORD, {
    userAgent: "Firefox/130",
    ip: "192.0.2.44",
  });
  for (const s of await service.listSessions(reg.user.id, phone.tokens.refreshToken)) {
    out(`  ${s.current ? "*" : " "} ${s.userAgent.padEnd(14)} ${s.ip.padEnd(14)} ${s.createdAt}`);
  }

  section("7. TOTP two-factor enrollment (RFC 6238)");
  const enroll = await service.beginTotpEnrollment(reg.user.id);
  out(`secret:        ${enroll.secretBase32}`);
  out(`QR URL:        ${enroll.otpauthUrl}`);
  const code = totp(decodeBase32(enroll.secretBase32), Math.floor(Date.now() / 1000));
  const { recoveryCodes } = await service.confirmTotpEnrollment(reg.user.id, code);
  out(`current code:  ${code}`);
  out(`recovery:      ${recoveryCodes.slice(0, 3).join(", ")} ... (${recoveryCodes.length} total)`);

  await service
    .login("ada@example.com", PASSWORD, DEVICE)
    .catch((e: Error) => out(`login w/o 2FA: ${e.message}`));
  const live = totp(decodeBase32(enroll.secretBase32), Math.floor(Date.now() / 1000));
  const with2fa = await service.login("ada@example.com", PASSWORD, DEVICE, live);
  out(`login w/ 2FA:  success (${with2fa.user.email})`);

  const withRecovery = await service.login(
    "ada@example.com", PASSWORD, DEVICE, recoveryCodes[0] as string,
  );
  out(`recovery code: success (${withRecovery.user.email}) - that code is now consumed`);

  section("8. Password reset (revokes every session)");
  const resetToken = await service.requestPasswordReset("ada@example.com");
  await service.resetPassword(resetToken as string, "an-entirely-different-passphrase");
  out(`sessions left: ${(await service.listSessions(reg.user.id)).length}`);
  out(`unknown email: ${String(await service.requestPasswordReset("nobody@example.com"))} (no enumeration)`);

  section("9. Account lockout after repeated failures");
  for (let i = 1; i <= 6; i++) {
    const err = await service
      .login("ada@example.com", "wrong-password-attempt", DEVICE)
      .then(() => null)
      .catch((e: Error) => e);
    if (i >= 5) out(`attempt ${i}:     ${err?.message}`);
  }

  section("10. OAuth 2.0 Authorization Code + PKCE (mock provider, offline)");
  const mock = new MockOAuthProvider();
  const client = new OAuthClient(mock.config, mock.fetch);
  const { url } = client.begin();
  out(`authorize URL: ${url.slice(0, 96)}...`);
  const { code: authCode, state } = mock.authorize(url, {
    id: "9001",
    email: "ada@github.example",
    name: "Ada",
  });
  const profile = await client.complete(authCode, state);
  out(`profile:       ${profile.email} (subject ${profile.subject})`);
  const oauthLogin = await service.upsertOAuthUser("mock", profile.subject, profile.email, DEVICE);
  out(`local user:    ${oauthLogin.user.id} (created: ${oauthLogin.created}, verified: ${oauthLogin.user.emailVerified})`);
  await client
    .complete(authCode, state)
    .catch((e: Error) => out(`replayed state: ${e.message}`));

  out("\nDemo complete - no network calls, no API keys, no secrets.\n");
}

main().catch((err: unknown) => {
  process.stderr.write(`Demo failed: ${String(err)}\n`);
  process.exit(1);
});
