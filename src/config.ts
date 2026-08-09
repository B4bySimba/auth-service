/**
 * Environment configuration. Secrets come from the environment only - nothing sensitive is
 * ever committed, and `.env.example` documents the shape without real values.
 *
 * `JWT_SECRET` deliberately refuses to fall back to a default when NODE_ENV=production: a
 * development placeholder silently reaching production is a real and common breach cause.
 */

import type { LogLevel } from "./logger.js";

export interface Config {
  host: string;
  port: number;
  logLevel: LogLevel;
  jwtSecret: string;
  issuer: string;
  audience: string;
  accessTokenTtlSeconds: number;
  refreshTokenTtlSeconds: number;
  oneTimeTokenTtlSeconds: number;
  /** Per-IP budget for state-changing auth requests. */
  rateLimitMax: number;
  rateLimitWindowMs: number;
  /** OAuth is optional; when unset the OAuth routes report that it is not configured. */
  github?: { clientId: string; clientSecret: string; redirectUri: string };
}

const DEV_SECRET = "dev-only-insecure-secret-change-me";

function intFromEnv(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === "") return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n <= 0) throw new Error(`Invalid ${name}: expected a positive integer`);
  return n;
}

export function loadConfig(overrides: Partial<Config> = {}): Config {
  const isProduction = process.env["NODE_ENV"] === "production";
  const jwtSecret = process.env["JWT_SECRET"] ?? "";

  if (isProduction && (jwtSecret === "" || jwtSecret === DEV_SECRET)) {
    throw new Error("JWT_SECRET must be set to a strong unique value when NODE_ENV=production");
  }

  const config: Config = {
    host: process.env["HOST"] ?? "127.0.0.1",
    port: intFromEnv("PORT", 3003),
    logLevel: (process.env["LOG_LEVEL"] as LogLevel | undefined) ?? "info",
    jwtSecret: jwtSecret === "" ? DEV_SECRET : jwtSecret,
    issuer: process.env["JWT_ISSUER"] ?? "auth-service",
    audience: process.env["JWT_AUDIENCE"] ?? "auth-service-clients",
    accessTokenTtlSeconds: intFromEnv("ACCESS_TOKEN_TTL", 900),
    refreshTokenTtlSeconds: intFromEnv("REFRESH_TOKEN_TTL", 60 * 60 * 24 * 30),
    oneTimeTokenTtlSeconds: intFromEnv("ONE_TIME_TOKEN_TTL", 3600),
    rateLimitMax: intFromEnv("RATE_LIMIT_MAX", 20),
    rateLimitWindowMs: intFromEnv("RATE_LIMIT_WINDOW_MS", 15 * 60 * 1000),
    ...overrides,
  };

  const clientId = process.env["GITHUB_CLIENT_ID"];
  const clientSecret = process.env["GITHUB_CLIENT_SECRET"];
  if (clientId && clientSecret) {
    config.github = {
      clientId,
      clientSecret,
      redirectUri: process.env["GITHUB_REDIRECT_URI"] ?? "http://localhost:3003/oauth/github/callback",
    };
  }

  return config;
}
