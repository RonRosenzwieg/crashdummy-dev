import type { Clock } from "../clock.js";

export class BudgetExceededError extends Error {
  override readonly name = "BudgetExceededError";
  constructor(
    readonly scope: "scan" | "check",
    readonly limit: number,
  ) {
    super(`Request budget exhausted (${scope} limit: ${limit} requests)`);
  }
}

/** A hard request cap. `take()` throws once the cap is reached; it never lets one more through. */
export class RequestBudget {
  #used = 0;

  constructor(
    readonly limit: number,
    readonly scope: "scan" | "check",
  ) {
    if (!Number.isInteger(limit) || limit < 0)
      throw new RangeError(`invalid request limit: ${limit}`);
  }

  get used(): number {
    return this.#used;
  }

  get remaining(): number {
    return this.limit - this.#used;
  }

  get exhausted(): boolean {
    return this.#used >= this.limit;
  }

  take(): void {
    if (this.exhausted) throw new BudgetExceededError(this.scope, this.limit);
    this.#used++;
  }
}

/**
 * Spaces requests at least `1000 / rps` ms apart, across all checks of a scan. Slots are reserved
 * synchronously, so concurrent callers can never share one.
 */
export class RateLimiter {
  readonly #intervalMs: number;
  #nextSlot = Number.NEGATIVE_INFINITY;

  constructor(
    readonly requestsPerSecond: number,
    private readonly clock: Clock,
  ) {
    if (!(requestsPerSecond > 0)) throw new RangeError(`invalid rate: ${requestsPerSecond}`);
    this.#intervalMs = 1000 / requestsPerSecond;
  }

  async acquire(signal?: AbortSignal): Promise<void> {
    const now = this.clock.now();
    const slot = Math.max(now, this.#nextSlot);
    this.#nextSlot = slot + this.#intervalMs;
    await this.clock.sleep(slot - now, signal);
  }
}
