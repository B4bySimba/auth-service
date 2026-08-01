/**
 * Executable entry point: boots the HTTP auth service with graceful shutdown.
 */

import { loadConfig } from "./config.js";
import { createApp } from "./http/server.js";
import { makeLogger } from "./logger.js";
import { AuthService } from "./services/auth.js";
import { MemoryStore } from "./store.js";

const log = makeLogger();

async function main(): Promise<void> {
  const config = loadConfig();
  const service = new AuthService(new MemoryStore(), {
    config: {
      jwtSecret: config.jwtSecret,
      issuer: config.issuer,
      audience: config.audience,
      accessTokenTtlSeconds: config.accessTokenTtlSeconds,
      refreshTokenTtlSeconds: config.refreshTokenTtlSeconds,
      oneTimeTokenTtlSeconds: config.oneTimeTokenTtlSeconds,
    },
  });

  const app = createApp(service, config, log);
  await app.listen();

  let shuttingDown = false;
  for (const signal of ["SIGINT", "SIGTERM"] as const) {
    process.on(signal, () => {
      if (shuttingDown) {
        log.warn("second signal, forcing exit", { signal });
        process.exit(1);
      }
      shuttingDown = true;
      log.info("shutting down", { signal });
      app
        .close()
        .then(() => {
          log.info("closed cleanly");
          process.exit(0);
        })
        .catch((err: unknown) => {
          log.error("shutdown failed", { err: String(err) });
          process.exit(1);
        });
    });
  }
}

main().catch((err: unknown) => {
  log.error("failed to start", { err: err instanceof Error ? err.message : String(err) });
  process.exit(1);
});
