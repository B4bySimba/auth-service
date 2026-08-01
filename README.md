# 03 — Authentication Service

A complete authentication service with **every cryptographic primitive implemented from
scratch** on `node:crypto`: JWT (HS256 *and* RS256), scrypt password hashing, TOTP two-factor
(RFC 6238), and OAuth 2.0 Authorization Code + PKCE. It replaces `jsonwebtoken`, `bcrypt`,
`otplib`, and `passport` — and explains what each of them is actually doing.

The TOTP/HOTP implementation is verified against the **official RFC 4226 and RFC 6238 test
vectors**. Zero runtime dependencies. The whole test suite runs offline with no API keys.

## Quick start

```bash
pnpm install
pnpm test          # 76 tests
pnpm run example   # every flow end-to-end, offline
pnpm start         # HTTP service on :3003
```

Real output from `pnpm run example`:

```
4. Refresh token ROTATION
R1 -> R2       v8ERMMVTVpy2... -> tiuQH07jvOAi...
R2 -> R3       tiuQH07jvOAi... -> a1u9VaM8HoOm...

5. REUSE DETECTION — replaying R1 revokes the whole family
replay of R1:  Refresh token reuse detected; all sessions in this family were revoked
R3 now dead:   Refresh token has been revoked

7. TOTP two-factor enrollment (RFC 6238)
QR URL:        otpauth://totp/auth-service%3Aada%40example.com?secret=UGCZ...&digits=6&period=30
login w/o 2FA: Two-factor authentication code required
login w/ 2FA:  success (ada@example.com)

10. OAuth 2.0 Authorization Code + PKCE (mock provider, offline)
profile:       ada@github.example (subject 9001)
replayed state: Unknown or already-used state parameter
```

```ts
import { AuthService, MemoryStore } from "auth-service";

const auth = new AuthService(new MemoryStore());
const { user, tokens } = await auth.register("ada@example.com", "a-long-password", device);
const claims = auth.verifyAccessToken(tokens.accessToken);
```

## Feature checklist

- ✅ Registration + login; scrypt KDF, per-user salt, tunable cost, timing-safe comparison
- ✅ `needsRehash` — silently upgrades hashes when cost parameters rise
- ✅ **JWT from scratch**: base64url, HS256 + RS256 sign/verify, no jwt library
- ✅ Claim validation: `exp`, `nbf`, `iat`, `iss`, `aud`, configurable clock tolerance
- ✅ `alg: none` and algorithm-confusion attacks rejected (tested both directions)
- ✅ Access (short TTL) + refresh tokens, **rotation with reuse detection and family revocation**
- ✅ Refresh tokens stored hashed, never in plaintext
- ✅ Session/device listing and revoke-all
- ✅ OAuth 2.0 Authorization Code + **PKCE (S256)** as a client, against GitHub
- ✅ Mock OAuth provider that performs real server-side PKCE verification
- ✅ `state` validation — single-use, CSRF-safe; expiring flows
- ✅ Email verification + password reset: single-use, expiring, hashed tokens
- ✅ Per-IP rate limiting (sliding window) + per-account lockout with exponential backoff
- ✅ **TOTP 2FA (RFC 6238) from scratch** + single-use recovery codes
- ✅ Verified against official RFC 4226 / RFC 6238 test vectors
- ✅ Threat model in [docs/design.md](docs/design.md)
- ✅ Graceful shutdown, structured logging, env config, `.env.example`
- ⬜ WebAuthn / passkeys — see design.md (the biggest production upgrade)
- ⬜ Full OpenID Connect (`id_token`, discovery, JWKS) — OAuth 2.0 client only
- ⬜ Real mail transport — verification/reset tokens are returned in the API response so the
  flows are demonstrable; production would email them and return nothing
- ⬜ Durable storage — `MemoryStore` implements the `AuthStore` interface; swap freely

## API reference

### Library

| Call | Description |
|---|---|
| `new AuthService(store, opts)` | `opts`: `config`, `clock`, `lockout`, `scryptParams` |
| `register(email, password, device)` | → `{ user, tokens, verificationToken }` |
| `login(email, password, device, totpCode?)` | → `{ user, tokens }`; throws `TwoFactorRequiredError` |
| `verifyAccessToken(token)` | → claims; throws on invalid/expired |
| `refresh(refreshToken, device)` | → new `TokenPair`; throws `TokenReuseError` on replay |
| `listSessions(userId, currentToken?)` / `revokeSession(userId, familyId)` / `revokeAllSessions(userId)` | Device management |
| `verifyEmail(token)` / `requestPasswordReset(email)` / `resetPassword(token, pw)` | Single-use token flows |
| `beginTotpEnrollment(userId)` / `confirmTotpEnrollment(userId, code)` / `disableTotp(userId)` | 2FA |
| `upsertOAuthUser(provider, subject, email, device)` | Find-or-create-or-link |

**Primitives** — `sign`/`verify`/`decodeUnsafe` (JWT), `hashPassword`/`verifyPassword`/`needsRehash`,
`hotp`/`totp`/`verifyTotp`/`generateSecret`/`otpauthUrl`, `generateToken`/`hashToken`,
`createPkcePair`/`verifyChallenge`, `RateLimiter`/`LockoutTracker`.

### HTTP

`POST /auth/register` · `POST /auth/login` · `POST /auth/refresh` · `POST /auth/verify-email` ·
`POST /auth/password-reset/request` · `POST /auth/password-reset/confirm` ·
`GET /auth/sessions` · `POST /auth/sessions/revoke-all` ·
`POST /auth/2fa/begin|confirm|disable` · `GET /oauth/github/start|callback` · `GET /health`

Protected routes take `Authorization: Bearer <accessToken>`. All auth responses send
`Cache-Control: no-store`.

## How it works

### Refresh rotation + reuse detection — the centerpiece

```
login ──────────────────► R1  (family F)
  refresh(R1) ──► mark R1 used, issue R2  (family F)
  refresh(R2) ──► mark R2 used, issue R3  (family F)

  refresh(R1) ──► R1 already used
                  ⇒ two parties hold this chain ⇒ REVOKE ALL OF FAMILY F
                     attacker gets nothing; victim re-authenticates; theft is now visible
```

### JWT

```
base64url(header) . base64url(payload) . base64url(signature)
└──────────── the signing input ─────┘
```

Verification re-derives the signing input from the **raw segments** (re-serializing the
decoded JSON would reorder keys and break the signature), and the caller — never
`header.alg` — chooses the verification algorithm.

### TOTP

```
counter = floor(now / 30)
digest  = HMAC-SHA1(secret, counter)
offset  = digest[19] & 0x0F              ← key-dependent, the clever part
code    = (digest[offset..+3] & 0x7FFFFFFF) % 10^6
```

Full explanations — including PKCE, the two throttling layers, and why each choice was made —
are in [docs/design.md](docs/design.md).

## Design decisions & tradeoffs

- **scrypt, not PBKDF2 or Argon2id.** Memory-hard (defeats GPU rigs) and in the standard
  library; Argon2id would require a native dependency.
- **Fast SHA-256 for opaque tokens, slow scrypt for passwords.** Slow KDFs exist to
  compensate for low-entropy human input; a 256-bit random token doesn't need one.
- **Two independent throttles** — per-IP for floods, per-account for credential stuffing
  (which rotates IPs and is invisible to IP limits).
- **Injectable clocks everywhere** — expiry, backoff, TOTP windows, and OAuth TTLs are all
  tested by advancing a fake clock. No sleeps, no flaky tests.
- **Registration reveals whether an email is taken** — an accepted tradeoff, discussed in
  design.md. Login and password reset are both non-revealing.

## Benchmarks

The one number that matters is the password KDF cost, since it is a deliberate
speed/security tradeoff:

| scrypt params | Memory | Approx. time | Used for |
|---|---|---|---|
| `N=32768, r=8, p=1` (default) | ~32 MB | ~100 ms | Production |
| `N=4096, r=8, p=1` | ~4 MB | ~15 ms | The demo |
| `N=1024, r=8, p=1` | ~1 MB | ~4 ms | Tests only |

Slower is better here, bounded by acceptable login latency — it multiplies an attacker's
offline cracking cost by the same factor.

## Known limitations

No WebAuthn, no OIDC, no mail transport, in-memory storage, and per-process rate limiting.
The full threat model — including **what this explicitly does not protect against**
(compromised host, real-time phishing, XSS in a consuming app, distributed DoS) — is in
[docs/design.md](docs/design.md).

## Dependency justification

**Zero runtime dependencies.** JWT, base64url, scrypt hashing, HOTP/TOTP, base32, PKCE,
token generation, rate limiting, and the HTTP layer are all hand-written on `node:crypto`,
`node:http`, and `node:util`. Dev-only: `typescript`, `tsx`, `@types/node`. Deliberately
**not** used: `jsonwebtoken`, `jose`, `bcrypt`, `argon2`, `otplib`, `speakeasy`, `passport`,
`express-rate-limit`.

No secrets are committed. `JWT_SECRET` has a development default that the app **refuses to
start with** when `NODE_ENV=production`.
