import assert from "node:assert/strict";
import { test } from "node:test";
import { LockoutTracker, RateLimiter, type Clock } from "../src/services/rate-limit.js";

class FakeClock implements Clock {
  constructor(private t = 1_000_000) {}
  now(): number {
    return this.t;
  }
  advance(ms: number): void {
    this.t += ms;
  }
}

test("rate limiter allows up to the limit then blocks", () => {
  const clock = new FakeClock();
  const limiter = new RateLimiter(3, 60_000, clock);

  assert.equal(limiter.check("ip"), null);
  assert.equal(limiter.check("ip"), null);
  assert.equal(limiter.check("ip"), null);

  const retryAfter = limiter.check("ip");
  assert.ok(typeof retryAfter === "number" && retryAfter > 0, "4th attempt is blocked");
});

test("rate limiter keys are independent", () => {
  const limiter = new RateLimiter(1, 60_000, new FakeClock());
  assert.equal(limiter.check("a"), null);
  assert.ok(limiter.check("a") !== null);
  assert.equal(limiter.check("b"), null, "different key has its own budget");
});

test("the window slides: old hits fall out", () => {
  const clock = new FakeClock();
  const limiter = new RateLimiter(2, 10_000, clock);

  assert.equal(limiter.check("k"), null);
  assert.equal(limiter.check("k"), null);
  assert.ok(limiter.check("k") !== null, "blocked at the limit");

  clock.advance(10_001); // every recorded hit is now outside the window
  assert.equal(limiter.check("k"), null, "allowed again once the window slides past");
});

test("reset clears a key immediately", () => {
  const limiter = new RateLimiter(1, 60_000, new FakeClock());
  limiter.check("k");
  assert.ok(limiter.check("k") !== null);
  limiter.reset("k");
  assert.equal(limiter.check("k"), null);
});

test("lockout triggers at the threshold and backs off exponentially", () => {
  const clock = new FakeClock();
  const tracker = new LockoutTracker(3, 1_000, 60_000, clock);

  tracker.recordFailure("user");
  tracker.recordFailure("user");
  assert.equal(tracker.isLocked("user"), null, "below threshold: not locked");

  tracker.recordFailure("user"); // 3rd => first lock, 1s
  assert.ok(tracker.isLocked("user") !== null);

  clock.advance(1_001);
  assert.equal(tracker.isLocked("user"), null, "first lock expired");

  tracker.recordFailure("user"); // 4th => 2s
  clock.advance(1_001);
  assert.ok(tracker.isLocked("user") !== null, "second lock is longer than the first");
  clock.advance(1_001);
  assert.equal(tracker.isLocked("user"), null);
});

test("lockout duration is capped", () => {
  const clock = new FakeClock();
  const tracker = new LockoutTracker(1, 1_000, 5_000, clock);
  for (let i = 0; i < 20; i++) tracker.recordFailure("user");
  const remaining = tracker.isLocked("user");
  assert.ok(remaining !== null && remaining <= 5, "never exceeds the max lock");
});

test("a success clears the failure record", () => {
  const clock = new FakeClock();
  const tracker = new LockoutTracker(2, 1_000, 60_000, clock);
  tracker.recordFailure("user");
  tracker.recordSuccess("user");
  tracker.recordFailure("user");
  assert.equal(tracker.isLocked("user"), null, "counter restarted after the success");
});
