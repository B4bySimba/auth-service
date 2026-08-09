/**
 * OAuth 2.0 Authorization Code + PKCE, implemented as a *client*.
 *
 * Flow:
 *
 *   begin()  ─► store {state, nonce, verifier} server-side, redirect user to provider
 *                  ?response_type=code&client_id&redirect_uri&scope&state
 *                  &code_challenge&code_challenge_method=S256
 *
 *   provider redirects back ─► /callback?code=...&state=...
 *
 *   complete() ─► 1. look up the pending flow BY STATE; unknown/expired state ⇒ reject
 *                    (this is the CSRF check - an attacker cannot forge a state we issued)
 *                 2. POST code + code_verifier to the token endpoint
 *                 3. GET the user profile with the access token
 *
 * `fetchImpl` is injectable, which is how the test suite runs the entire flow against a mock
 * provider with no network and no credentials.
 */

import { OAuthError } from "../errors.js";
import { createNonce, createPkcePair, createState } from "./pkce.js";
import type { Clock } from "../services/rate-limit.js";
import { systemClock } from "../services/rate-limit.js";

export interface ProviderConfig {
  name: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  userInfoEndpoint: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  scope: string;
}

export interface OAuthProfile {
  subject: string;
  email: string;
  name?: string;
}

interface PendingFlow {
  state: string;
  nonce: string;
  verifier: string;
  createdAt: number;
  redirectAfterLogin?: string;
}

export type FetchLike = (url: string, init?: RequestInit) => Promise<Response>;

/** GitHub's real endpoints. Credentials come from env; nothing is committed. */
export function githubProvider(config: {
  clientId: string;
  clientSecret: string;
  redirectUri: string;
}): ProviderConfig {
  return {
    name: "github",
    authorizationEndpoint: "https://github.com/login/oauth/authorize",
    tokenEndpoint: "https://github.com/login/oauth/access_token",
    userInfoEndpoint: "https://api.github.com/user",
    scope: "read:user user:email",
    ...config,
  };
}

const FLOW_TTL_MS = 10 * 60 * 1000; // an auth redirect should not take 10 minutes

export class OAuthClient {
  private pending = new Map<string, PendingFlow>();

  constructor(
    private readonly provider: ProviderConfig,
    private readonly fetchImpl: FetchLike = fetch,
    private readonly clock: Clock = systemClock,
  ) {}

  /** Step 1: build the authorization URL and remember the flow. */
  begin(redirectAfterLogin?: string): { url: string; state: string } {
    const pkce = createPkcePair();
    const state = createState();
    const flow: PendingFlow = {
      state,
      nonce: createNonce(),
      verifier: pkce.verifier,
      createdAt: this.clock.now(),
    };
    if (redirectAfterLogin !== undefined) flow.redirectAfterLogin = redirectAfterLogin;
    this.pending.set(state, flow);

    const params = new URLSearchParams({
      response_type: "code",
      client_id: this.provider.clientId,
      redirect_uri: this.provider.redirectUri,
      scope: this.provider.scope,
      state,
      nonce: flow.nonce,
      code_challenge: pkce.challenge,
      code_challenge_method: pkce.method,
    });
    return { url: `${this.provider.authorizationEndpoint}?${params.toString()}`, state };
  }

  /** Step 2: validate state, exchange the code, and fetch the profile. */
  async complete(code: string, state: string): Promise<OAuthProfile> {
    const flow = this.pending.get(state);
    // Consume immediately: a state is single-use, so a replayed callback fails.
    this.pending.delete(state);

    if (!flow) throw new OAuthError("Unknown or already-used state parameter");
    if (this.clock.now() - flow.createdAt > FLOW_TTL_MS) {
      throw new OAuthError("Authorization flow expired");
    }

    const accessToken = await this.exchangeCode(code, flow.verifier);
    return this.fetchProfile(accessToken);
  }

  private async exchangeCode(code: string, verifier: string): Promise<string> {
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: this.provider.redirectUri,
      client_id: this.provider.clientId,
      client_secret: this.provider.clientSecret,
      code_verifier: verifier,
    });

    const res = await this.fetchImpl(this.provider.tokenEndpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
      body: body.toString(),
    });

    if (!res.ok) throw new OAuthError(`Token endpoint returned ${res.status}`);

    const payload = (await res.json()) as { access_token?: string; error?: string };
    if (payload.error) throw new OAuthError(`Token exchange failed: ${payload.error}`);
    if (!payload.access_token) throw new OAuthError("Token response contained no access_token");
    return payload.access_token;
  }

  private async fetchProfile(accessToken: string): Promise<OAuthProfile> {
    const res = await this.fetchImpl(this.provider.userInfoEndpoint, {
      headers: { Authorization: `Bearer ${accessToken}`, Accept: "application/json" },
    });
    if (!res.ok) throw new OAuthError(`User info endpoint returned ${res.status}`);

    const profile = (await res.json()) as { id?: unknown; email?: unknown; name?: unknown };
    if (profile.id === undefined || profile.id === null) {
      throw new OAuthError("Profile response contained no subject id");
    }
    if (typeof profile.email !== "string" || profile.email === "") {
      throw new OAuthError("Profile response contained no email address");
    }
    const out: OAuthProfile = { subject: String(profile.id), email: profile.email };
    if (typeof profile.name === "string") out.name = profile.name;
    return out;
  }
}
