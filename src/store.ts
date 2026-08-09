/**
 * In-memory persistence. Every secret that lands here is already hashed by the caller -
 * the store never sees a plaintext password, refresh token, or reset token.
 *
 * Interfaces first, implementation second: swapping in SQLite/Postgres means implementing
 * these interfaces, nothing else changes. (Storage is not what this project teaches; the
 * cryptography and the token lifecycle are.)
 */

export interface User {
  id: string;
  email: string;
  passwordHash: string;
  emailVerified: boolean;
  createdAt: string;
  /** base32 TOTP secret, present once 2FA is enrolled. */
  totpSecret?: string;
  totpEnabled: boolean;
  /** Hashed, single-use recovery codes. */
  recoveryCodeHashes: string[];
  /** Set when this account was created via an OAuth provider. */
  oauthProvider?: string;
  oauthSubject?: string;
}

/**
 * One refresh token. `familyId` links every token descended from a single login, which is
 * what makes reuse detection able to revoke a whole compromised chain.
 */
export interface RefreshToken {
  tokenHash: string;
  userId: string;
  familyId: string;
  expiresAt: number; // ms epoch
  createdAt: number;
  /** Set when this token has been exchanged; a second use is a replay. */
  usedAt?: number;
  revokedAt?: number;
  /** Device metadata for the session list. */
  userAgent: string;
  ip: string;
}

export type PurposeToken = "email_verify" | "password_reset";

export interface OneTimeToken {
  tokenHash: string;
  userId: string;
  purpose: PurposeToken;
  expiresAt: number;
  usedAt?: number;
}

export interface AuthStore {
  createUser(user: User): Promise<User>;
  findUserById(id: string): Promise<User | undefined>;
  findUserByEmail(email: string): Promise<User | undefined>;
  findUserByOAuth(provider: string, subject: string): Promise<User | undefined>;
  updateUser(user: User): Promise<User>;

  saveRefreshToken(token: RefreshToken): Promise<void>;
  findRefreshToken(tokenHash: string): Promise<RefreshToken | undefined>;
  updateRefreshToken(token: RefreshToken): Promise<void>;
  listRefreshTokensByUser(userId: string): Promise<RefreshToken[]>;
  /** Revoke every token in a family - the reuse-detection hammer. */
  revokeFamily(familyId: string, at: number): Promise<number>;
  revokeAllForUser(userId: string, at: number): Promise<number>;

  saveOneTimeToken(token: OneTimeToken): Promise<void>;
  findOneTimeToken(tokenHash: string): Promise<OneTimeToken | undefined>;
  updateOneTimeToken(token: OneTimeToken): Promise<void>;
  /** Invalidate outstanding tokens of a purpose (e.g. after a successful reset). */
  deleteOneTimeTokens(userId: string, purpose: PurposeToken): Promise<void>;
}

export class MemoryStore implements AuthStore {
  private users = new Map<string, User>();
  private emailIndex = new Map<string, string>(); // lowercased email -> id
  private refreshTokens = new Map<string, RefreshToken>();
  private oneTimeTokens = new Map<string, OneTimeToken>();

  async createUser(user: User): Promise<User> {
    this.users.set(user.id, user);
    this.emailIndex.set(user.email.toLowerCase(), user.id);
    return user;
  }

  async findUserById(id: string): Promise<User | undefined> {
    return this.users.get(id);
  }

  async findUserByEmail(email: string): Promise<User | undefined> {
    const id = this.emailIndex.get(email.toLowerCase());
    return id ? this.users.get(id) : undefined;
  }

  async findUserByOAuth(provider: string, subject: string): Promise<User | undefined> {
    for (const user of this.users.values()) {
      if (user.oauthProvider === provider && user.oauthSubject === subject) return user;
    }
    return undefined;
  }

  async updateUser(user: User): Promise<User> {
    this.users.set(user.id, user);
    this.emailIndex.set(user.email.toLowerCase(), user.id);
    return user;
  }

  async saveRefreshToken(token: RefreshToken): Promise<void> {
    this.refreshTokens.set(token.tokenHash, token);
  }

  async findRefreshToken(tokenHash: string): Promise<RefreshToken | undefined> {
    return this.refreshTokens.get(tokenHash);
  }

  async updateRefreshToken(token: RefreshToken): Promise<void> {
    this.refreshTokens.set(token.tokenHash, token);
  }

  async listRefreshTokensByUser(userId: string): Promise<RefreshToken[]> {
    return [...this.refreshTokens.values()].filter((t) => t.userId === userId);
  }

  async revokeFamily(familyId: string, at: number): Promise<number> {
    let count = 0;
    for (const token of this.refreshTokens.values()) {
      if (token.familyId === familyId && token.revokedAt === undefined) {
        token.revokedAt = at;
        count++;
      }
    }
    return count;
  }

  async revokeAllForUser(userId: string, at: number): Promise<number> {
    let count = 0;
    for (const token of this.refreshTokens.values()) {
      if (token.userId === userId && token.revokedAt === undefined) {
        token.revokedAt = at;
        count++;
      }
    }
    return count;
  }

  async saveOneTimeToken(token: OneTimeToken): Promise<void> {
    this.oneTimeTokens.set(token.tokenHash, token);
  }

  async findOneTimeToken(tokenHash: string): Promise<OneTimeToken | undefined> {
    return this.oneTimeTokens.get(tokenHash);
  }

  async updateOneTimeToken(token: OneTimeToken): Promise<void> {
    this.oneTimeTokens.set(token.tokenHash, token);
  }

  async deleteOneTimeTokens(userId: string, purpose: PurposeToken): Promise<void> {
    for (const [hash, token] of this.oneTimeTokens) {
      if (token.userId === userId && token.purpose === purpose) this.oneTimeTokens.delete(hash);
    }
  }
}
