/**
 * The authentication service: registration, login, token issuance, refresh rotation,
 * session management, 2FA, email verification, and password reset.
 *
 * The centerpiece is **refresh token rotation with reuse detection**:
 *
 *   login ──► issues access(short) + refresh R1, family F
 *   refresh(R1) ──► marks R1 used, issues R2 (same family F)
 *   refresh(R2) ──► marks R2 used, issues R3 ...
 *
 *   refresh(R1) again ──► R1 is already used ⇒ someone replayed a stolen token.
 *                         We cannot tell attacker from victim, so we revoke the ENTIRE
 *                         family F. Both parties are logged out; the legitimate user
 *                         re-authenticates, the attacker gains nothing.
 *
 * That is the whole reason refresh tokens are stored at all (hashed): a stateless JWT
 * refresh token cannot be revoked, so a stolen one is valid until it expires.
 */

import { randomUUID } from "node:crypto";
import {
  AccountLockedError,
  ConflictError,
  InvalidCredentialsError,
  NotFoundError,
  TokenError,
  TokenReuseError,
  TwoFactorRequiredError,
  ValidationError,
} from "../errors.js";
import { sign, verify, type JwtClaims } from "../crypto/jwt.js";
import { hashPassword, needsRehash, validatePasswordStrength, verifyPassword } from "../crypto/password.js";
import { generateRecoveryCodes, generateToken, hashToken } from "../crypto/tokens.js";
import { decodeBase32, generateSecret, otpauthUrl, verifyTotp } from "../crypto/totp.js";
import type { AuthStore, PurposeToken, RefreshToken, User } from "../store.js";
import { LockoutTracker, systemClock, type Clock } from "./rate-limit.js";

export interface AuthConfig {
  jwtSecret: string;
  issuer: string;
  audience: string;
  accessTokenTtlSeconds: number;
  refreshTokenTtlSeconds: number;
  oneTimeTokenTtlSeconds: number;
}

export const DEFAULT_AUTH_CONFIG: AuthConfig = {
  jwtSecret: "dev-only-insecure-secret-change-me",
  issuer: "auth-service",
  audience: "auth-service-clients",
  accessTokenTtlSeconds: 900, // 15 minutes - short, because it cannot be revoked
  refreshTokenTtlSeconds: 60 * 60 * 24 * 30, // 30 days
  oneTimeTokenTtlSeconds: 60 * 60, // 1 hour
};

export interface DeviceInfo {
  userAgent: string;
  ip: string;
}

export interface TokenPair {
  accessToken: string;
  refreshToken: string;
  expiresIn: number;
  tokenType: "Bearer";
}

export interface PublicUser {
  id: string;
  email: string;
  emailVerified: boolean;
  totpEnabled: boolean;
  createdAt: string;
}

export interface SessionInfo {
  familyId: string;
  userAgent: string;
  ip: string;
  createdAt: string;
  current: boolean;
}

/** Weak scrypt params for tests, so a suite isn't 30 seconds of KDF. Never use in prod. */
export interface AuthServiceOptions {
  config?: Partial<AuthConfig>;
  clock?: Clock;
  lockout?: LockoutTracker;
  scryptParams?: { N: number; r: number; p: number };
}

export class AuthService {
  private readonly config: AuthConfig;
  private readonly clock: Clock;
  private readonly lockout: LockoutTracker;
  private readonly scryptParams: { N: number; r: number; p: number } | undefined;

  constructor(
    private readonly store: AuthStore,
    options: AuthServiceOptions = {},
  ) {
    this.config = { ...DEFAULT_AUTH_CONFIG, ...options.config };
    this.clock = options.clock ?? systemClock;
    this.lockout = options.lockout ?? new LockoutTracker(5, 30_000, 3_600_000, this.clock);
    this.scryptParams = options.scryptParams;
  }

  // --- Registration & login ------------------------------------------------

  async register(email: string, password: string, device: DeviceInfo): Promise<{
    user: PublicUser;
    tokens: TokenPair;
    verificationToken: string;
  }> {
    const normalized = normalizeEmail(email);
    const problems: Array<{ field: string; message: string }> = [];
    if (!isValidEmail(normalized)) problems.push({ field: "email", message: "must be a valid email address" });
    for (const p of validatePasswordStrength(password)) problems.push({ field: "password", message: p });
    if (problems.length > 0) throw new ValidationError("Validation failed", problems);

    if (await this.store.findUserByEmail(normalized)) {
      // Registration is one place enumeration is hard to avoid entirely; see design.md.
      throw new ConflictError("An account with that email already exists");
    }

    const user: User = {
      id: randomUUID(),
      email: normalized,
      passwordHash: await this.hash(password),
      emailVerified: false,
      totpEnabled: false,
      recoveryCodeHashes: [],
      createdAt: new Date(this.clock.now()).toISOString(),
    };
    await this.store.createUser(user);

    const verificationToken = await this.issueOneTimeToken(user.id, "email_verify");
    const tokens = await this.issueTokenPair(user, randomUUID(), device);
    return { user: toPublicUser(user), tokens, verificationToken };
  }

  /**
   * Log in. Throws the SAME error for unknown-email and wrong-password, and always performs
   * a KDF (against a dummy hash when the user doesn't exist) so response timing doesn't
   * reveal whether an account exists.
   */
  async login(
    email: string,
    password: string,
    device: DeviceInfo,
    totpCode?: string,
  ): Promise<{ user: PublicUser; tokens: TokenPair }> {
    const normalized = normalizeEmail(email);

    const lockedFor = this.lockout.isLocked(normalized);
    if (lockedFor !== null) throw new AccountLockedError(lockedFor);

    const user = await this.store.findUserByEmail(normalized);
    const passwordOk = user
      ? await verifyPassword(password, user.passwordHash)
      : await this.burnTime(password);

    if (!user || !passwordOk) {
      this.lockout.recordFailure(normalized);
      throw new InvalidCredentialsError();
    }

    if (user.totpEnabled) {
      if (!totpCode) throw new TwoFactorRequiredError();
      if (!(await this.checkSecondFactor(user, totpCode))) {
        this.lockout.recordFailure(normalized);
        throw new InvalidCredentialsError();
      }
    }

    this.lockout.recordSuccess(normalized);

    // Opportunistic upgrade if our cost parameters have since increased.
    if (needsRehash(user.passwordHash)) {
      user.passwordHash = await this.hash(password);
      await this.store.updateUser(user);
    }

    const tokens = await this.issueTokenPair(user, randomUUID(), device);
    return { user: toPublicUser(user), tokens };
  }

  // --- Access / refresh tokens ---------------------------------------------

  /** Verify an access token and return its claims. */
  verifyAccessToken(token: string): JwtClaims {
    return verify(token, {
      algorithm: "HS256",
      key: this.config.jwtSecret,
      issuer: this.config.issuer,
      audience: this.config.audience,
      now: () => Math.floor(this.clock.now() / 1000),
    });
  }

  /**
   * Exchange a refresh token for a new pair. Detects replay and revokes the family.
   */
  async refresh(refreshToken: string, device: DeviceInfo): Promise<TokenPair> {
    const tokenHash = hashToken(refreshToken);
    const record = await this.store.findRefreshToken(tokenHash);
    if (!record) throw new TokenError("Unknown refresh token");

    const now = this.clock.now();

    // THE reuse check: a token that was already exchanged is being replayed.
    if (record.usedAt !== undefined) {
      await this.store.revokeFamily(record.familyId, now);
      throw new TokenReuseError();
    }
    if (record.revokedAt !== undefined) throw new TokenError("Refresh token has been revoked");
    if (record.expiresAt <= now) throw new TokenError("Refresh token has expired");

    const user = await this.store.findUserById(record.userId);
    if (!user) throw new TokenError("User no longer exists");

    record.usedAt = now;
    await this.store.updateRefreshToken(record);

    // Same family: the new token continues this login's chain.
    return this.issueTokenPair(user, record.familyId, device);
  }

  /** List active sessions (one per family), newest first. */
  async listSessions(userId: string, currentRefreshToken?: string): Promise<SessionInfo[]> {
    const tokens = await this.store.listRefreshTokensByUser(userId);
    const currentHash = currentRefreshToken ? hashToken(currentRefreshToken) : undefined;
    const now = this.clock.now();

    const byFamily = new Map<string, RefreshToken>();
    let currentFamily: string | undefined;
    for (const token of tokens) {
      if (token.revokedAt !== undefined || token.expiresAt <= now) continue;
      if (token.tokenHash === currentHash) currentFamily = token.familyId;
      const existing = byFamily.get(token.familyId);
      if (!existing || token.createdAt > existing.createdAt) byFamily.set(token.familyId, token);
    }

    return [...byFamily.values()]
      .sort((a, b) => b.createdAt - a.createdAt)
      .map((t) => ({
        familyId: t.familyId,
        userAgent: t.userAgent,
        ip: t.ip,
        createdAt: new Date(t.createdAt).toISOString(),
        current: t.familyId === currentFamily,
      }));
  }

  async revokeSession(userId: string, familyId: string): Promise<number> {
    const tokens = await this.store.listRefreshTokensByUser(userId);
    if (!tokens.some((t) => t.familyId === familyId)) {
      throw new NotFoundError("Session not found");
    }
    return this.store.revokeFamily(familyId, this.clock.now());
  }

  async revokeAllSessions(userId: string): Promise<number> {
    return this.store.revokeAllForUser(userId, this.clock.now());
  }

  // --- Email verification & password reset ---------------------------------

  async issueOneTimeToken(userId: string, purpose: PurposeToken): Promise<string> {
    const token = generateToken();
    await this.store.saveOneTimeToken({
      tokenHash: hashToken(token),
      userId,
      purpose,
      expiresAt: this.clock.now() + this.config.oneTimeTokenTtlSeconds * 1000,
    });
    return token;
  }

  private async consumeOneTimeToken(token: string, purpose: PurposeToken): Promise<User> {
    const record = await this.store.findOneTimeToken(hashToken(token));
    if (!record || record.purpose !== purpose) throw new TokenError("Invalid or unknown token");
    if (record.usedAt !== undefined) throw new TokenError("Token has already been used");
    if (record.expiresAt <= this.clock.now()) throw new TokenError("Token has expired");

    const user = await this.store.findUserById(record.userId);
    if (!user) throw new TokenError("User no longer exists");

    record.usedAt = this.clock.now();
    await this.store.updateOneTimeToken(record);
    return user;
  }

  async verifyEmail(token: string): Promise<PublicUser> {
    const user = await this.consumeOneTimeToken(token, "email_verify");
    user.emailVerified = true;
    await this.store.updateUser(user);
    return toPublicUser(user);
  }

  /**
   * Begin a password reset. Returns the token when the account exists, and `undefined`
   * otherwise - callers must send mail either way and respond identically, so this endpoint
   * cannot be used to enumerate accounts.
   */
  async requestPasswordReset(email: string): Promise<string | undefined> {
    const user = await this.store.findUserByEmail(normalizeEmail(email));
    if (!user) return undefined;
    return this.issueOneTimeToken(user.id, "password_reset");
  }

  /** Complete a reset. Revokes every session - a reset implies possible compromise. */
  async resetPassword(token: string, newPassword: string): Promise<void> {
    const problems = validatePasswordStrength(newPassword);
    if (problems.length > 0) {
      throw new ValidationError(
        "Validation failed",
        problems.map((p) => ({ field: "password", message: p })),
      );
    }
    const user = await this.consumeOneTimeToken(token, "password_reset");
    user.passwordHash = await this.hash(newPassword);
    await this.store.updateUser(user);
    await this.store.deleteOneTimeTokens(user.id, "password_reset");
    await this.store.revokeAllForUser(user.id, this.clock.now());
  }

  // --- Two-factor authentication -------------------------------------------

  /** Step 1: generate a secret and the QR URL. Not enabled until confirmed. */
  async beginTotpEnrollment(userId: string): Promise<{ secretBase32: string; otpauthUrl: string }> {
    const user = await this.requireUser(userId);
    const secret = generateSecret();
    user.totpSecret = secret.base32;
    user.totpEnabled = false;
    await this.store.updateUser(user);
    return {
      secretBase32: secret.base32,
      otpauthUrl: otpauthUrl({
        secretBase32: secret.base32,
        accountName: user.email,
        issuer: this.config.issuer,
      }),
    };
  }

  /** Step 2: prove possession with a live code; only then enable and issue recovery codes. */
  async confirmTotpEnrollment(userId: string, code: string): Promise<{ recoveryCodes: string[] }> {
    const user = await this.requireUser(userId);
    if (!user.totpSecret) throw new ValidationError("TOTP enrollment has not been started");
    if (!verifyTotp(decodeBase32(user.totpSecret), code, Math.floor(this.clock.now() / 1000))) {
      throw new InvalidCredentialsError();
    }
    const recoveryCodes = generateRecoveryCodes();
    user.totpEnabled = true;
    user.recoveryCodeHashes = recoveryCodes.map(hashToken);
    await this.store.updateUser(user);
    return { recoveryCodes };
  }

  async disableTotp(userId: string): Promise<void> {
    const user = await this.requireUser(userId);
    delete user.totpSecret;
    user.totpEnabled = false;
    user.recoveryCodeHashes = [];
    await this.store.updateUser(user);
  }

  /** A TOTP code, or a recovery code (which is consumed on use). */
  private async checkSecondFactor(user: User, code: string): Promise<boolean> {
    if (user.totpSecret) {
      const seconds = Math.floor(this.clock.now() / 1000);
      if (verifyTotp(decodeBase32(user.totpSecret), code, seconds)) return true;
    }
    const codeHash = hashToken(code.trim().toUpperCase());
    const index = user.recoveryCodeHashes.indexOf(codeHash);
    if (index === -1) return false;
    user.recoveryCodeHashes.splice(index, 1); // single use
    await this.store.updateUser(user);
    return true;
  }

  // --- OAuth account linking ------------------------------------------------

  /** Find-or-create a local user for a verified OAuth identity. */
  async upsertOAuthUser(
    provider: string,
    subject: string,
    email: string,
    device: DeviceInfo,
  ): Promise<{ user: PublicUser; tokens: TokenPair; created: boolean }> {
    let user = await this.store.findUserByOAuth(provider, subject);
    let created = false;

    if (!user) {
      const normalized = normalizeEmail(email);
      const existing = await this.store.findUserByEmail(normalized);
      if (existing) {
        // Link the provider to the existing local account.
        existing.oauthProvider = provider;
        existing.oauthSubject = subject;
        user = await this.store.updateUser(existing);
      } else {
        user = await this.store.createUser({
          id: randomUUID(),
          email: normalized,
          // No local password: a random unusable hash keeps the field non-null.
          passwordHash: await this.hash(generateToken(32)),
          emailVerified: true, // the provider asserted it
          totpEnabled: false,
          recoveryCodeHashes: [],
          createdAt: new Date(this.clock.now()).toISOString(),
          oauthProvider: provider,
          oauthSubject: subject,
        });
        created = true;
      }
    }

    const tokens = await this.issueTokenPair(user, randomUUID(), device);
    return { user: toPublicUser(user), tokens, created };
  }

  // --- Internals -------------------------------------------------------------

  private async issueTokenPair(
    user: User,
    familyId: string,
    device: DeviceInfo,
  ): Promise<TokenPair> {
    const nowSec = Math.floor(this.clock.now() / 1000);
    const accessToken = sign(
      { sub: user.id, email: user.email, email_verified: user.emailVerified },
      {
        algorithm: "HS256",
        key: this.config.jwtSecret,
        expiresInSeconds: this.config.accessTokenTtlSeconds,
        issuer: this.config.issuer,
        audience: this.config.audience,
        now: () => nowSec,
      },
    );

    const refreshToken = generateToken();
    await this.store.saveRefreshToken({
      tokenHash: hashToken(refreshToken),
      userId: user.id,
      familyId,
      createdAt: this.clock.now(),
      expiresAt: this.clock.now() + this.config.refreshTokenTtlSeconds * 1000,
      userAgent: device.userAgent,
      ip: device.ip,
    });

    return {
      accessToken,
      refreshToken,
      expiresIn: this.config.accessTokenTtlSeconds,
      tokenType: "Bearer",
    };
  }

  private hash(password: string): Promise<string> {
    return this.scryptParams ? hashPassword(password, this.scryptParams) : hashPassword(password);
  }

  /**
   * Spend comparable time to a real verification when the account doesn't exist, so an
   * attacker cannot distinguish "no such user" from "wrong password" by response time.
   */
  private async burnTime(password: string): Promise<false> {
    await this.hash(password);
    return false;
  }

  private async requireUser(userId: string): Promise<User> {
    const user = await this.store.findUserById(userId);
    if (!user) throw new NotFoundError("User not found");
    return user;
  }
}

function toPublicUser(user: User): PublicUser {
  return {
    id: user.id,
    email: user.email,
    emailVerified: user.emailVerified,
    totpEnabled: user.totpEnabled,
    createdAt: user.createdAt,
  };
}

function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

function isValidEmail(email: string): boolean {
  // Deliberately permissive: the only real proof an address works is sending mail to it.
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 254;
}
