/**
 * Typed errors. Auth code must never leak *why* a credential failed to the client (that
 * turns login into an account-enumeration oracle), so each error carries both a precise
 * `code` for logs and a deliberately vague public `message` where appropriate.
 */

export abstract class AuthError extends Error {
  abstract readonly status: number;
  abstract readonly code: string;

  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }

  toJSON(): Record<string, unknown> {
    return { error: { code: this.code, message: this.message } };
  }
}

/** Deliberately identical for "no such user" and "wrong password" — see docs/design.md. */
export class InvalidCredentialsError extends AuthError {
  readonly status = 401;
  readonly code = "INVALID_CREDENTIALS";
  constructor() {
    super("Invalid email or password");
  }
}

export class TokenError extends AuthError {
  readonly status = 401;
  readonly code = "INVALID_TOKEN";
}

export class TokenExpiredError extends AuthError {
  readonly status = 401;
  readonly code = "TOKEN_EXPIRED";
}

/** Raised when a refresh token is replayed — the whole family is revoked. */
export class TokenReuseError extends AuthError {
  readonly status = 401;
  readonly code = "TOKEN_REUSE_DETECTED";
  constructor() {
    super("Refresh token reuse detected; all sessions in this family were revoked");
  }
}

export class ValidationError extends AuthError {
  readonly status = 400;
  readonly code = "VALIDATION_ERROR";
  constructor(
    message: string,
    readonly fields: Array<{ field: string; message: string }> = [],
  ) {
    super(message);
  }
  override toJSON(): Record<string, unknown> {
    return { error: { code: this.code, message: this.message, fields: this.fields } };
  }
}

export class ConflictError extends AuthError {
  readonly status = 409;
  readonly code = "CONFLICT";
}

export class NotFoundError extends AuthError {
  readonly status = 404;
  readonly code = "NOT_FOUND";
}

export class RateLimitedError extends AuthError {
  readonly status = 429;
  readonly code = "RATE_LIMITED";
  constructor(readonly retryAfterSeconds: number) {
    super(`Too many attempts. Retry in ${retryAfterSeconds}s`);
  }
}

export class AccountLockedError extends AuthError {
  readonly status = 423;
  readonly code = "ACCOUNT_LOCKED";
  constructor(readonly retryAfterSeconds: number) {
    super(`Account temporarily locked. Retry in ${retryAfterSeconds}s`);
  }
}

export class TwoFactorRequiredError extends AuthError {
  readonly status = 401;
  readonly code = "2FA_REQUIRED";
  constructor() {
    super("Two-factor authentication code required");
  }
}

export class OAuthError extends AuthError {
  readonly status = 400;
  readonly code = "OAUTH_ERROR";
}
