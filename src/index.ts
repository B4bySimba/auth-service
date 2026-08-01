/**
 * Public API surface for the auth service. Everything here is usable as a library; the HTTP
 * server in http/ is one consumer of it.
 */

// Crypto primitives, all hand-implemented.
export { encodeBase64Url, decodeBase64Url } from "./crypto/base64url.js";
export { sign, verify, decodeUnsafe, type JwtClaims, type Algorithm } from "./crypto/jwt.js";
export {
  hashPassword,
  verifyPassword,
  needsRehash,
  validatePasswordStrength,
  DEFAULT_PARAMS,
  type ScryptParams,
} from "./crypto/password.js";
export {
  hotp,
  totp,
  verifyTotp,
  generateSecret,
  otpauthUrl,
  encodeBase32,
  decodeBase32,
} from "./crypto/totp.js";
export { generateToken, hashToken, generateRecoveryCodes } from "./crypto/tokens.js";

// Services.
export {
  AuthService,
  DEFAULT_AUTH_CONFIG,
  type AuthConfig,
  type TokenPair,
  type PublicUser,
  type SessionInfo,
  type DeviceInfo,
} from "./services/auth.js";
export { RateLimiter, LockoutTracker, systemClock, type Clock } from "./services/rate-limit.js";

// Storage.
export { MemoryStore, type AuthStore, type User } from "./store.js";

// OAuth.
export { OAuthClient, githubProvider, type ProviderConfig, type OAuthProfile } from "./oauth/client.js";
export { MockOAuthProvider } from "./oauth/mock-provider.js";
export { createPkcePair, challengeFor, verifyChallenge } from "./oauth/pkce.js";

// Errors.
export * as errors from "./errors.js";
