import { describe, expect, it } from "vitest";
import { FakeClock } from "../testing/index.js";
import { BudgetExceededError, RateLimiter, RequestBudget } from "./budget.js";

describe("RequestBudget", () => {
  it("allows exactly `limit` requests, then throws", () => {
    const budget = new RequestBudget(3, "check");
    budget.take();
    budget.take();
    budget.take();
    expect(budget.exhausted).toBe(true);
    expect(() => {
      budget.take();
    }).toThrow(BudgetExceededError);
    expect(budget.used).toBe(3);
  });

  it("reports which budget ran out", () => {
    const budget = new RequestBudget(0, "scan");
    expect(() => {
      budget.take();
    }).toThrow(expect.objectContaining({ scope: "scan", limit: 0 }) as Error);
  });

  it.each([-1, 1.5, Number.NaN])("rejects an invalid limit %d", (limit) => {
    expect(() => new RequestBudget(limit, "scan")).toThrow(RangeError);
  });
});

describe("RateLimiter", () => {
  it("spaces sequential requests 200 ms apart at 5 rps", async () => {
    const clock = new FakeClock();
    const limiter = new RateLimiter(5, clock);
    for (let i = 0; i < 4; i++) await limiter.acquire();
    expect(clock.sleeps).toEqual([0, 200, 200, 200]);
    expect(clock.now()).toBe(600);
  });

  it("never gives two concurrent callers the same slot", async () => {
    const clock = new FakeClock();
    const limiter = new RateLimiter(5, clock);
    await Promise.all([limiter.acquire(), limiter.acquire(), limiter.acquire()]);
    // Each caller is due at a distinct slot, 200 ms apart.
    expect(clock.wakeups).toEqual([0, 200, 400]);
  });

  it("does not wait if enough time has already passed", async () => {
    const clock = new FakeClock();
    const limiter = new RateLimiter(5, clock);
    await limiter.acquire();
    clock.advance(1_000);
    await limiter.acquire();
    expect(clock.sleeps).toEqual([0, 0]);
  });

  it("stops waiting when aborted", async () => {
    const limiter = new RateLimiter(5, new FakeClock());
    const controller = new AbortController();
    controller.abort(new Error("killed"));
    await expect(limiter.acquire(controller.signal)).rejects.toThrow("killed");
  });

  it.each([0, -5])("rejects a rate of %d", (rps) => {
    expect(() => new RateLimiter(rps, new FakeClock())).toThrow(RangeError);
  });
});
