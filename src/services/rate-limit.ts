/**
 * Two related defenses, deliberately kept separate:
 *
 *  - RateLimiter - a sliding-window counter keyed by IP (or any key). Blunt protection
 *    against request floods against an endpoint.
 *  - LockoutTracker - per-ACCOUNT failed-login tracking with exponential backoff. This is
 *    what stops credential stuffing against one user, which IP limits miss entirely because
 *    an attacker rotates IPs.
 *
 * Both take an injectable clock so tests don't sleep.
 *
 * Sliding window: we keep the raw timestamps of recent hits and drop anything older than
 * the window. More memory than a fixed-window counter, but no burst hole at the boundary
 * (a fixed window lets 2x the limit through around the reset instant).
 */

export interface Clock {
  now(): number; // ms epoch
}

export const systemClock: Clock = { now: () => Date.now() };

export class RateLimiter {
  private hits = new Map<string, number[]>();

  constructor(
    private readonly limit: number,
    private readonly windowMs: number,
    private readonly clock: Clock = systemClock,
  ) {}

  /** Record an attempt. Returns null if allowed, or seconds to wait if over the limit. */
  check(key: string): number | null {
    const now = this.clock.now();
    const cutoff = now - this.windowMs;
    const recent = (this.hits.get(key) ?? []).filter((t) => t > cutoff);

    if (recent.length >= this.limit) {
      this.hits.set(key, recent);
      const oldest = recent[0] as number;
      return Math.max(1, Math.ceil((oldest + this.windowMs - now) / 1000));
    }

    recent.push(now);
    this.hits.set(key, recent);
    return null;
  }

  reset(key: string): void {
    this.hits.delete(key);
  }
}

interface LockoutState {
  failures: number;
  lockedUntil: number;
}

export class LockoutTracker {
  private state = new Map<string, LockoutState>();

  constructor(
    /** Failures tolerated before the first lock. */
    private readonly threshold = 5,
    /** First lock duration; doubles with each subsequent failure. */
    private readonly baseLockMs = 30_000,
    private readonly maxLockMs = 3_600_000,
    private readonly clock: Clock = systemClock,
  ) {}

  /** Seconds remaining if locked, else null. */
  isLocked(key: string): number | null {
    const entry = this.state.get(key);
    if (!entry) return null;
    const remaining = entry.lockedUntil - this.clock.now();
    return remaining > 0 ? Math.ceil(remaining / 1000) : null;
  }

  /** Record a failed attempt; locks with exponential backoff once past the threshold. */
  recordFailure(key: string): void {
    const entry = this.state.get(key) ?? { failures: 0, lockedUntil: 0 };
    entry.failures++;
    if (entry.failures >= this.threshold) {
      // 1st lock = base, then base*2, base*4, ... capped.
      const overage = entry.failures - this.threshold;
      const duration = Math.min(this.baseLockMs * 2 ** overage, this.maxLockMs);
      entry.lockedUntil = this.clock.now() + duration;
    }
    this.state.set(key, entry);
  }

  /** A successful login clears the record entirely. */
  recordSuccess(key: string): void {
    this.state.delete(key);
  }
}
