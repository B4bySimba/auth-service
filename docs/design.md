# Design notes — Authentication Service

## Goal

Build the authentication primitives that teams normally import — JWT, password hashing,
TOTP, OAuth+PKCE — from the standard library only, so the security properties are visible
rather than assumed. Correctness here is checkable, not a matter of taste: the TOTP and HOTP
implementations are tested against the **official RFC 4226 and RFC 6238 test vectors**.

## Threat model

What an attacker is assumed to be able to do, and what stops them.

| Threat | Mitigation | Where |
|---|---|---|
| Offline cracking after a DB dump | scrypt (memory-hard), per-user 16-byte salt, tunable cost, `needsRehash` upgrade path | `crypto/password.ts` |
| Rainbow tables | Per-user random salt — identical passwords hash differently | `crypto/password.ts` |
| Token forgery | HMAC/RSA signature over the encoded header+payload; verification re-derives the signing input from raw segments | `crypto/jwt.ts` |
| **`alg: none` / algorithm confusion** | The caller declares the expected algorithm; `header.alg` is never used to *select* the verifier | `crypto/jwt.ts` |
| Timing side channels | `timingSafeEqual` for HMACs, TOTP codes, and token digests; login always runs a KDF even for unknown users | throughout |
| Account enumeration | Identical error + identical timing for unknown-email vs wrong-password; password-reset responds the same either way | `services/auth.ts` |
| **Stolen refresh token** | Rotation + reuse detection: a replayed token revokes the entire family | `services/auth.ts` |
| Stolen DB tokens | Refresh/reset/verification tokens stored as SHA-256 hashes; the plaintext exists only in transit | `crypto/tokens.ts` |
| Credential stuffing | Per-account lockout with exponential backoff (survives IP rotation) | `services/rate-limit.ts` |
| Request floods | Per-IP sliding-window rate limit | `services/rate-limit.ts` |
| Authorization-code interception | PKCE S256 — a stolen code is useless without the verifier | `oauth/pkce.ts` |
| OAuth CSRF | Single-use `state`, generated server-side, consumed on callback | `oauth/client.ts` |
| Phishing a session after reset | A password reset revokes every session | `services/auth.ts` |
| Shared-proxy caching of tokens | `Cache-Control: no-store` on every auth response | `http/server.ts` |

### What is explicitly **not** mitigated

- **A compromised host.** Anything that can read process memory sees plaintext passwords
  during verification and secrets in the JWT signing key. No user-space design fixes this.
- **Real-time phishing / MITM proxies.** TOTP is a shared secret; a proxy that relays codes
  in real time defeats it. WebAuthn/passkeys are the answer, and are the single biggest
  upgrade a production version would make.
- **Compromised OAuth provider.** We trust GitHub's assertion of identity by construction.
- **XSS in a consuming app.** If the client stores tokens where injected script can read
  them, no server-side measure helps. (Recommendation: `httpOnly` cookies for refresh
  tokens, memory-only for access tokens.)
- **Denial of service.** The rate limiter is per-process and in-memory; a distributed flood
  needs infrastructure-layer defense.
- **SIM-swap / email account takeover** — password reset is only as strong as the mailbox.

## The interesting mechanisms

### Refresh token rotation with reuse detection

The problem: access tokens are stateless, so they cannot be revoked — hence they are short
lived (15 min) and a long-lived refresh token exists to mint new ones. But that makes the
refresh token the crown jewel. If it's stolen, the attacker has an indefinite session.

The solution is to make **theft detectable**:

```
login ──► R1 (family F)
   refresh(R1) ─► R1.usedAt = now, issue R2 (family F)
   refresh(R2) ─► R2.usedAt = now, issue R3 (family F)

   refresh(R1) ─► R1.usedAt is ALREADY SET
                  ⇒ two parties hold tokens from this chain
                  ⇒ revoke EVERY token in family F
```

We cannot distinguish the attacker from the victim, and we don't need to: revoking the
family logs out both. The victim re-authenticates (mild friction); the attacker gets
nothing and the theft is now *observable*, which a silent stolen token never is.

This is why refresh tokens are stored server-side at all — hashed, so a database leak yields
nothing usable.

### JWT: the algorithm-confusion trap

The single most exploited JWT flaw is trusting `header.alg`. Two variants:

1. `{"alg":"none"}` with an empty signature — naive verifiers accept it.
2. An RS256-verifying server handed an **HS256** token signed with the *public key* as the
   HMAC secret. The public key isn't secret, so the attacker can sign arbitrary claims.

Both die at the same line: the caller passes the algorithm it *requires*, and a token
declaring anything else is rejected before signature checking. Tests cover both directions.

### TOTP: dynamic truncation

The non-obvious step in RFC 4226. Instead of a fixed slice of the HMAC:

```
digest = HMAC-SHA1(key, counter)        // 20 bytes
offset = digest[19] & 0x0F              // key-dependent position, 0..15
value  = (digest[offset..offset+3]) & 0x7FFFFFFF
code   = value % 10^digits
```

The offset depends on the key, so an attacker cannot target a fixed region of the digest;
the `& 0x7F` masks the sign bit so implementations in languages with signed 32-bit ints
agree. Verified against the RFC's published vectors.

### PKCE

Binds an authorization code to the client that requested it:

```
client:   verifier = random(32 bytes)
          challenge = BASE64URL(SHA256(verifier))
   ──►    /authorize?...&code_challenge=<challenge>&code_challenge_method=S256
   ◄──    /callback?code=<code>&state=<state>
   ──►    /token  { code, code_verifier: <verifier> }
provider: SHA256(verifier) == stored challenge ?
```

An interceptor who steals the code never saw the verifier, so redemption fails. We implement
**S256 only** — the `plain` method offers no protection against an attacker who can see the
initial request. The mock provider performs the real server-side check, so the tests
exercise PKCE rather than merely asserting we sent the parameters.

## Design decisions

- **scrypt over PBKDF2 or Argon2id.** Argon2id is the modern first choice but requires a
  native dependency, which would defeat the project. PBKDF2 is only CPU-hard — cheap to
  parallelize on GPUs. scrypt is memory-hard *and* in the standard library.
- **Fast hashing (SHA-256) for opaque tokens.** Slow KDFs compensate for low-entropy human
  passwords. A 256-bit random token has no entropy problem, so a slow hash would add latency
  and nothing else.
- **Two independent throttles.** Per-IP rate limiting stops floods; per-account lockout stops
  credential stuffing (which rotates IPs and so is invisible to IP limits). Neither replaces
  the other.
- **Sliding-window rate limiting** rather than fixed-window: a fixed window lets ~2× the
  limit through around the reset boundary.
- **Registration does reveal whether an email is taken.** This is a genuine, accepted
  tradeoff — the alternative (always claim success, send a "someone tried to register"
  email) is better practice but requires a mail transport this project doesn't have. Login
  and password-reset, where enumeration matters most, are both non-revealing.
- **Injectable clocks everywhere.** Every time-dependent behavior (expiry, lockout backoff,
  TOTP windows, OAuth flow TTL) is tested by advancing a fake clock — no `setTimeout`, no
  flaky sleeps.

## What I skipped, and why

- ⬜ **WebAuthn / passkeys** — the correct modern answer to phishing, but a large protocol
  (CTAP2, attestation, COSE key parsing) that would dwarf the rest of this project.
- ⬜ **Full OIDC** (`id_token` validation, discovery, JWKS rotation) — we do OAuth 2.0 as a
  client; OIDC is a further layer.
- ⬜ **A real mail transport.** Verification and reset tokens are returned in the API
  response so the flows are demonstrable. A production build sends them by email and returns
  nothing. This is called out in the README as a deliberate demo affordance.
- ⬜ **Durable storage.** `MemoryStore` implements the `AuthStore` interface; swapping in
  SQLite/Postgres touches nothing else. Storage isn't what this project teaches.

## What production would add

Passkeys as the primary factor; a real mail/SMS transport; distributed rate limiting (Redis)
so limits hold across instances; key rotation with a JWKS endpoint and `kid`-based lookup;
audit logging of every security-relevant event; device fingerprinting and impossible-travel
detection; and a background job to purge expired tokens (this implementation keeps them
until revoked or overwritten).
