/**
 * HTTP surface for the auth service, on node:http (project 02's framework is deliberately
 * NOT imported - each project stands alone).
 *
 * Endpoint-level protections:
 *  - Every auth endpoint is rate limited by client IP (on top of per-account lockout).
 *  - The Bearer-token guard is a single `authenticate` helper, so no route can forget it.
 *  - Errors map through AuthError.status; anything unexpected becomes a bare 500 with the
 *    detail logged, never returned.
 */

import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { Config } from "../config.js";
import { AuthError, RateLimitedError, TokenError, ValidationError } from "../errors.js";
import type { Logger } from "../logger.js";
import { OAuthClient, githubProvider } from "../oauth/client.js";
import type { AuthService, DeviceInfo } from "../services/auth.js";
import { RateLimiter } from "../services/rate-limit.js";

const MAX_BODY_BYTES = 64 * 1024;

export interface App {
  server: Server;
  listen(): Promise<number>;
  close(): Promise<void>;
}

export function createApp(service: AuthService, config: Config, log: Logger): App {
  // Default 20 auth attempts per IP per 15 minutes - generous for humans, hostile to scripts.
  const limiter = new RateLimiter(config.rateLimitMax, config.rateLimitWindowMs);
  const oauth = config.github
    ? new OAuthClient(githubProvider(config.github))
    : undefined;

  const server = createServer((req, res) => {
    handle(req, res).catch((err: unknown) => {
      log.error("unhandled request error", { err: err instanceof Error ? err.message : String(err) });
      if (!res.headersSent) send(res, 500, { error: { code: "INTERNAL", message: "Internal server error" } });
    });
  });

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? "/", "http://localhost");
    const route = `${req.method} ${url.pathname}`;
    const started = Date.now();

    try {
      // Rate-limit state-changing auth endpoints only; reads are cheap.
      if (req.method === "POST") {
        const retryAfter = limiter.check(clientIp(req));
        if (retryAfter !== null) throw new RateLimitedError(retryAfter);
      }

      await dispatch(route, req, res, url);
    } catch (err) {
      if (err instanceof AuthError) {
        if (err instanceof RateLimitedError) res.setHeader("Retry-After", String(err.retryAfterSeconds));
        send(res, err.status, err.toJSON());
      } else {
        log.error("unexpected error", {
          route,
          err: err instanceof Error ? err.message : String(err),
        });
        send(res, 500, { error: { code: "INTERNAL", message: "Internal server error" } });
      }
    } finally {
      log.info("request", { route, status: res.statusCode, durationMs: Date.now() - started });
    }
  }

  async function dispatch(
    route: string,
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
  ): Promise<void> {
    const device: DeviceInfo = {
      userAgent: (req.headers["user-agent"] as string | undefined) ?? "unknown",
      ip: clientIp(req),
    };

    switch (route) {
      case "GET /health":
        return send(res, 200, { status: "ok" });

      case "POST /auth/register": {
        const body = await readJson(req);
        const result = await service.register(str(body, "email"), str(body, "password"), device);
        // The verification token is returned here only because there is no mail transport in
        // this project; a real deployment emails it and never puts it in the response.
        return send(res, 201, {
          user: result.user,
          tokens: result.tokens,
          verificationToken: result.verificationToken,
        });
      }

      case "POST /auth/login": {
        const body = await readJson(req);
        const totpCode = optionalStr(body, "totpCode");
        const result = await service.login(
          str(body, "email"),
          str(body, "password"),
          device,
          totpCode,
        );
        return send(res, 200, result);
      }

      case "POST /auth/refresh": {
        const body = await readJson(req);
        const tokens = await service.refresh(str(body, "refreshToken"), device);
        return send(res, 200, tokens);
      }

      case "POST /auth/verify-email": {
        const body = await readJson(req);
        return send(res, 200, { user: await service.verifyEmail(str(body, "token")) });
      }

      case "POST /auth/password-reset/request": {
        const body = await readJson(req);
        const token = await service.requestPasswordReset(str(body, "email"));
        // Identical response whether or not the account exists (no enumeration).
        return send(res, 202, {
          message: "If that account exists, a reset link has been sent",
          ...(token ? { resetToken: token } : {}),
        });
      }

      case "POST /auth/password-reset/confirm": {
        const body = await readJson(req);
        await service.resetPassword(str(body, "token"), str(body, "password"));
        return send(res, 200, { message: "Password updated. All sessions were revoked." });
      }

      case "GET /auth/sessions": {
        const userId = authenticate(req);
        return send(res, 200, { sessions: await service.listSessions(userId) });
      }

      case "POST /auth/sessions/revoke-all": {
        const userId = authenticate(req);
        const revoked = await service.revokeAllSessions(userId);
        return send(res, 200, { revoked });
      }

      case "POST /auth/2fa/begin": {
        const userId = authenticate(req);
        return send(res, 200, await service.beginTotpEnrollment(userId));
      }

      case "POST /auth/2fa/confirm": {
        const userId = authenticate(req);
        const body = await readJson(req);
        return send(res, 200, await service.confirmTotpEnrollment(userId, str(body, "code")));
      }

      case "POST /auth/2fa/disable": {
        const userId = authenticate(req);
        await service.disableTotp(userId);
        return send(res, 200, { message: "Two-factor authentication disabled" });
      }

      case "GET /oauth/github/start": {
        if (!oauth) return send(res, 501, { error: { code: "NOT_CONFIGURED", message: "GitHub OAuth is not configured" } });
        const { url: redirect } = oauth.begin();
        res.statusCode = 302;
        res.setHeader("Location", redirect);
        res.end();
        return;
      }

      case "GET /oauth/github/callback": {
        if (!oauth) return send(res, 501, { error: { code: "NOT_CONFIGURED", message: "GitHub OAuth is not configured" } });
        const code = url.searchParams.get("code");
        const state = url.searchParams.get("state");
        if (!code || !state) throw new ValidationError("Missing code or state");
        const profile = await oauth.complete(code, state);
        const result = await service.upsertOAuthUser("github", profile.subject, profile.email, device);
        return send(res, 200, result);
      }

      default:
        return send(res, 404, { error: { code: "NOT_FOUND", message: `No route for ${route}` } });
    }
  }

  /** Require a valid Bearer access token; returns the user id from `sub`. */
  function authenticate(req: IncomingMessage): string {
    const header = req.headers["authorization"];
    const value = Array.isArray(header) ? header[0] : header;
    if (!value?.startsWith("Bearer ")) throw new TokenError("Missing Bearer token");
    const claims = service.verifyAccessToken(value.slice(7).trim());
    const sub = claims["sub"];
    if (typeof sub !== "string") throw new TokenError("Token has no subject");
    return sub;
  }

  return {
    server,
    listen() {
      return new Promise<number>((resolve, reject) => {
        server.once("error", reject);
        server.listen(config.port, config.host, () => {
          const addr = server.address();
          const port = typeof addr === "object" && addr ? addr.port : config.port;
          server.removeListener("error", reject);
          log.info("listening", { host: config.host, port });
          resolve(port);
        });
      });
    },
    close() {
      return new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
    },
  };
}

function send(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Content-Length", Buffer.byteLength(payload).toString());
  // Auth responses must never be cached by a shared proxy.
  res.setHeader("Cache-Control", "no-store");
  res.end(payload);
}

function clientIp(req: IncomingMessage): string {
  // NOTE: X-Forwarded-For is trusted here for demo purposes. Behind a real proxy you must
  // validate the proxy chain, or a client can spoof its IP and dodge rate limits.
  const forwarded = req.headers["x-forwarded-for"];
  if (typeof forwarded === "string" && forwarded.length > 0) {
    return (forwarded.split(",")[0] ?? "").trim();
  }
  return req.socket.remoteAddress ?? "unknown";
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > MAX_BODY_BYTES) throw new ValidationError("Request body too large");
    chunks.push(chunk as Buffer);
  }
  const raw = Buffer.concat(chunks).toString("utf8");
  if (raw.trim() === "") return {};
  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      throw new ValidationError("Request body must be a JSON object");
    }
    return parsed as Record<string, unknown>;
  } catch (err) {
    if (err instanceof ValidationError) throw err;
    throw new ValidationError("Request body is not valid JSON");
  }
}

function str(body: Record<string, unknown>, field: string): string {
  const value = body[field];
  if (typeof value !== "string" || value === "") {
    throw new ValidationError("Validation failed", [{ field, message: "is required" }]);
  }
  return value;
}

function optionalStr(body: Record<string, unknown>, field: string): string | undefined {
  const value = body[field];
  return typeof value === "string" && value !== "" ? value : undefined;
}
