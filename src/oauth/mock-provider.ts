/**
 * A mock OAuth provider: a fake `fetch` that implements a real-enough token endpoint and
 * user-info endpoint, including **server-side PKCE verification**. Because it checks the
 * code_verifier against the stored challenge, the tests genuinely exercise PKCE rather than
 * just asserting that we sent the right parameters.
 *
 * This is what lets the whole OAuth suite run offline with no client id, no secret, and no
 * network access.
 */

import { randomUUID } from "node:crypto";
import { verifyChallenge } from "./pkce.js";
import type { FetchLike, ProviderConfig } from "./client.js";

export interface MockUser {
  id: string;
  email: string;
  name?: string;
}

interface IssuedCode {
  challenge: string;
  user: MockUser;
  redeemed: boolean;
}

export class MockOAuthProvider {
  private codes = new Map<string, IssuedCode>();
  private accessTokens = new Map<string, MockUser>();

  readonly config: ProviderConfig = {
    name: "mock",
    authorizationEndpoint: "https://mock.test/authorize",
    tokenEndpoint: "https://mock.test/token",
    userInfoEndpoint: "https://mock.test/userinfo",
    clientId: "mock-client-id",
    clientSecret: "mock-client-secret",
    redirectUri: "https://app.test/callback",
    scope: "read:user",
  };

  /**
   * Simulate the user approving the consent screen. Takes the challenge out of the
   * authorization URL exactly as a real provider would, and returns the `code` the provider
   * would put on the redirect.
   */
  authorize(authorizationUrl: string, user: MockUser): { code: string; state: string } {
    const url = new URL(authorizationUrl);
    const challenge = url.searchParams.get("code_challenge");
    const method = url.searchParams.get("code_challenge_method");
    const state = url.searchParams.get("state");
    if (!challenge || method !== "S256") throw new Error("mock provider requires an S256 PKCE challenge");
    if (!state) throw new Error("mock provider requires a state parameter");

    const code = randomUUID();
    this.codes.set(code, { challenge, user, redeemed: false });
    return { code, state };
  }

  /** A `fetch` implementation to hand to OAuthClient. */
  fetch: FetchLike = async (url, init) => {
    if (url === this.config.tokenEndpoint) return this.handleToken(init);
    if (url === this.config.userInfoEndpoint) return this.handleUserInfo(init);
    return json({ error: "not_found" }, 404);
  };

  private async handleToken(init?: RequestInit): Promise<Response> {
    const params = new URLSearchParams(String(init?.body ?? ""));
    const code = params.get("code") ?? "";
    const verifier = params.get("code_verifier") ?? "";

    const issued = this.codes.get(code);
    if (!issued) return json({ error: "invalid_grant" }, 400);
    // Authorization codes are single-use - replay must fail.
    if (issued.redeemed) return json({ error: "invalid_grant" }, 400);
    if (params.get("client_id") !== this.config.clientId) return json({ error: "invalid_client" }, 401);

    // The actual PKCE check.
    if (!verifier || !verifyChallenge(verifier, issued.challenge)) {
      return json({ error: "invalid_grant" }, 400);
    }

    issued.redeemed = true;
    const accessToken = randomUUID();
    this.accessTokens.set(accessToken, issued.user);
    return json({ access_token: accessToken, token_type: "bearer", scope: this.config.scope });
  }

  private async handleUserInfo(init?: RequestInit): Promise<Response> {
    const auth = new Headers(init?.headers).get("authorization") ?? "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
    const user = this.accessTokens.get(token);
    if (!user) return json({ error: "unauthorized" }, 401);
    return json(user);
  }
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}
