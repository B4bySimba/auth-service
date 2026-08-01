import assert from "node:assert/strict";
import { test } from "node:test";
import { OAuthClient, githubProvider } from "../src/oauth/client.js";
import { MockOAuthProvider } from "../src/oauth/mock-provider.js";
import { challengeFor, createPkcePair, verifyChallenge } from "../src/oauth/pkce.js";
import { AuthService } from "../src/services/auth.js";
import { MemoryStore } from "../src/store.js";
import { OAuthError } from "../src/errors.js";
import type { Clock } from "../src/services/rate-limit.js";

const DEVICE = { userAgent: "test-agent/1.0", ip: "203.0.113.10" };
const MOCK_USER = { id: "9001", email: "octocat@example.com", name: "The Octocat" };

class FakeClock implements Clock {
  constructor(private t = 1_700_000_000_000) {}
  now(): number {
    return this.t;
  }
  advance(ms: number): void {
    this.t += ms;
  }
}

test("PKCE: challenge is the S256 hash of the verifier", () => {
  const pair = createPkcePair();
  assert.equal(pair.method, "S256");
  // RFC 7636 requires 43-128 chars for the verifier.
  assert.ok(pair.verifier.length >= 43 && pair.verifier.length <= 128);
  assert.equal(pair.challenge, challengeFor(pair.verifier));
  assert.ok(verifyChallenge(pair.verifier, pair.challenge));
  assert.equal(verifyChallenge("some-other-verifier", pair.challenge), false);
});

test("PKCE verifiers are unique per flow", () => {
  const a = createPkcePair();
  const b = createPkcePair();
  assert.notEqual(a.verifier, b.verifier);
  assert.notEqual(a.challenge, b.challenge);
});

test("authorization URL carries all required OAuth2 + PKCE parameters", () => {
  const mock = new MockOAuthProvider();
  const client = new OAuthClient(mock.config, mock.fetch);
  const { url, state } = client.begin();

  const parsed = new URL(url);
  assert.equal(parsed.origin + parsed.pathname, mock.config.authorizationEndpoint);
  assert.equal(parsed.searchParams.get("response_type"), "code");
  assert.equal(parsed.searchParams.get("client_id"), mock.config.clientId);
  assert.equal(parsed.searchParams.get("redirect_uri"), mock.config.redirectUri);
  assert.equal(parsed.searchParams.get("code_challenge_method"), "S256");
  assert.ok(parsed.searchParams.get("code_challenge"));
  assert.equal(parsed.searchParams.get("state"), state);
});

test("full authorization-code + PKCE flow against the mock provider", async () => {
  const mock = new MockOAuthProvider();
  const client = new OAuthClient(mock.config, mock.fetch);

  const { url } = client.begin();
  const { code, state } = mock.authorize(url, MOCK_USER);
  const profile = await client.complete(code, state);

  assert.equal(profile.subject, "9001");
  assert.equal(profile.email, "octocat@example.com");
  assert.equal(profile.name, "The Octocat");
});

test("a forged state is rejected (CSRF defense)", async () => {
  const mock = new MockOAuthProvider();
  const client = new OAuthClient(mock.config, mock.fetch);
  const { url } = client.begin();
  const { code } = mock.authorize(url, MOCK_USER);

  await assert.rejects(() => client.complete(code, "state-we-never-issued"), OAuthError);
});

test("state is single-use: replaying the callback fails", async () => {
  const mock = new MockOAuthProvider();
  const client = new OAuthClient(mock.config, mock.fetch);
  const { url } = client.begin();
  const { code, state } = mock.authorize(url, MOCK_USER);

  await client.complete(code, state);
  await assert.rejects(() => client.complete(code, state), OAuthError);
});

test("an expired flow is rejected", async () => {
  const clock = new FakeClock();
  const mock = new MockOAuthProvider();
  const client = new OAuthClient(mock.config, mock.fetch, clock);

  const { url } = client.begin();
  const { code, state } = mock.authorize(url, MOCK_USER);

  clock.advance(11 * 60 * 1000); // past the 10-minute flow TTL
  await assert.rejects(() => client.complete(code, state), /expired/);
});

test("the provider rejects a code redeemed with the wrong verifier", async () => {
  const mock = new MockOAuthProvider();
  // Two independent clients: client B's verifier will not match client A's challenge.
  const clientA = new OAuthClient(mock.config, mock.fetch);
  const clientB = new OAuthClient(mock.config, mock.fetch);

  const { url } = clientA.begin();
  const { code } = mock.authorize(url, MOCK_USER);

  // B starts its own flow, then tries to redeem A's stolen code with B's state/verifier.
  const begunB = clientB.begin();
  await assert.rejects(() => clientB.complete(code, begunB.state), OAuthError);
});

test("an authorization code cannot be redeemed twice", async () => {
  const mock = new MockOAuthProvider();
  const client = new OAuthClient(mock.config, mock.fetch);

  const first = client.begin();
  const { code } = mock.authorize(first.url, MOCK_USER);
  await client.complete(code, first.state);

  // A second flow trying to reuse the same provider code.
  const second = client.begin();
  await assert.rejects(() => client.complete(code, second.state), OAuthError);
});

test("OAuth login creates a local user, and logging in again reuses it", async () => {
  const mock = new MockOAuthProvider();
  const client = new OAuthClient(mock.config, mock.fetch);
  const service = new AuthService(new MemoryStore(), { scryptParams: { N: 1024, r: 8, p: 1 } });

  const run = async () => {
    const { url } = client.begin();
    const { code, state } = mock.authorize(url, MOCK_USER);
    const profile = await client.complete(code, state);
    return service.upsertOAuthUser("mock", profile.subject, profile.email, DEVICE);
  };

  const first = await run();
  assert.equal(first.created, true);
  assert.equal(first.user.email, "octocat@example.com");
  assert.equal(first.user.emailVerified, true, "provider asserted the address");
  assert.ok(service.verifyAccessToken(first.tokens.accessToken));

  const second = await run();
  assert.equal(second.created, false, "same provider subject => same local user");
  assert.equal(second.user.id, first.user.id);
});

test("OAuth links to an existing local account with the same email", async () => {
  const mock = new MockOAuthProvider();
  const client = new OAuthClient(mock.config, mock.fetch);
  const service = new AuthService(new MemoryStore(), { scryptParams: { N: 1024, r: 8, p: 1 } });

  const local = await service.register("octocat@example.com", "a-long-local-password", DEVICE);

  const { url } = client.begin();
  const { code, state } = mock.authorize(url, MOCK_USER);
  const profile = await client.complete(code, state);
  const linked = await service.upsertOAuthUser("mock", profile.subject, profile.email, DEVICE);

  assert.equal(linked.created, false);
  assert.equal(linked.user.id, local.user.id, "linked, not duplicated");
});

test("githubProvider points at GitHub's real endpoints", () => {
  const provider = githubProvider({
    clientId: "id",
    clientSecret: "secret",
    redirectUri: "https://app.test/cb",
  });
  assert.equal(provider.authorizationEndpoint, "https://github.com/login/oauth/authorize");
  assert.equal(provider.tokenEndpoint, "https://github.com/login/oauth/access_token");
  assert.equal(provider.userInfoEndpoint, "https://api.github.com/user");
});

test("a failing token endpoint surfaces as OAuthError, not a crash", async () => {
  const mock = new MockOAuthProvider();
  const brokenFetch = async () => new Response("nope", { status: 500 });
  const client = new OAuthClient(mock.config, brokenFetch);

  const { url } = client.begin();
  const { code, state } = mock.authorize(url, MOCK_USER);
  await assert.rejects(() => client.complete(code, state), OAuthError);
});
