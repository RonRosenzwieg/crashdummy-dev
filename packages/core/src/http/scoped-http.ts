import type { Clock } from "../clock.js";
import type { HttpMethod } from "../schemas/evidence.js";
import type { AuditLog } from "../safety/audit.js";
import { BudgetExceededError, type RateLimiter, type RequestBudget } from "../safety/budget.js";
import { ScanKilledError, type KillSwitch } from "../safety/kill-switch.js";
import { ScopeViolationError, type ScopeGuard } from "../safety/scope.js";
import { transportErrorCode, type Transport } from "./transport.js";

export interface HttpRequest {
  method?: HttpMethod;
  url: string | URL;
  headers?: Record<string, string>;
  body?: string;
  /** Default 5 MB. */
  maxBodyBytes?: number;
  /** Default true. Each hop is checked by the scope guard and counts against the budget. */
  followRedirects?: boolean;
}

export interface HttpResponse {
  method: HttpMethod;
  /** Final URL after redirects. */
  url: string;
  status: number;
  headers: Headers;
  /** Lives in memory only, while the check runs. Never persisted (DESIGN §2). */
  body: string;
  truncated: boolean;
  redirected: boolean;
}

export const DEFAULT_MAX_BODY_BYTES = 5 * 1024 * 1024;
export const MAX_REDIRECTS = 5;

export interface ScopedHttpDeps {
  guard: ScopeGuard;
  audit: AuditLog;
  scanBudget: RequestBudget;
  limiter: RateLimiter;
  kill: KillSwitch;
  transport: Transport;
  clock: Clock;
}

/**
 * The only HTTP client checks get. Each hop runs through, in order:
 * kill switch → scope guard → request budgets → rate limiter → transport → audit log.
 * Blocked, over-budget and failed requests are audited too.
 */
export class ScopedHttp {
  constructor(
    private readonly deps: ScopedHttpDeps,
    readonly checkId: string,
    private readonly checkBudget?: RequestBudget,
    private readonly signal?: AbortSignal,
  ) {}

  /** A client bound to one check, with its own optional request cap and abort signal. */
  forCheck(
    checkId: string,
    options: { budget?: RequestBudget; signal?: AbortSignal } = {},
  ): ScopedHttp {
    return new ScopedHttp(this.deps, checkId, options.budget, options.signal);
  }

  /** Requests this client's check has sent (or tried to). */
  get requestsUsed(): number {
    return this.checkBudget?.used ?? 0;
  }

  /** Why a URL is out of scope, or undefined if it's in scope. Sends nothing, records nothing. */
  scopeViolation(url: string | URL): string | undefined {
    return this.deps.guard.check(url);
  }

  /** Requests this client may still send: the smaller of its check's and the scan's remainder. */
  get requestsLeft(): number {
    return Math.min(this.deps.scanBudget.remaining, this.checkBudget?.remaining ?? Infinity);
  }

  /**
   * Records a request this client refused to send (an app write while browsing, DESIGN §2.2.2),
   * so the audit shows what was held back as well as what went out. Nothing is sent.
   */
  recordRefused(method: HttpMethod, url: string, reason: string): void {
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      return;
    }
    this.deps.audit.record({
      checkId: this.checkId,
      method,
      url: parsed,
      outcome: "blocked",
      reason,
    });
  }

  async request(request: HttpRequest): Promise<HttpResponse> {
    const method = request.method ?? "GET";
    const follow = request.followRedirects ?? true;
    let url = new URL(request.url);
    let redirected = false;

    for (let hop = 0; ; hop++) {
      const response = await this.#send(method, url, request);
      const location = response.headers.get("location");
      if (!follow || !isRedirect(response.status) || location === null) {
        return { ...response, method, url: url.toString(), redirected };
      }
      if (hop >= MAX_REDIRECTS) {
        throw new Error(
          `Too many redirects (>${MAX_REDIRECTS}) starting at ${String(request.url)}`,
        );
      }
      url = new URL(location, url);
      redirected = true;
    }
  }

  async #send(
    method: HttpMethod,
    url: URL,
    request: HttpRequest,
  ): Promise<Omit<HttpResponse, "method" | "url" | "redirected">> {
    const { guard, audit, scanBudget, limiter, kill, transport, clock } = this.deps;
    const base = { checkId: this.checkId, method, url };

    if (kill.killed) {
      audit.record({ ...base, outcome: "killed", reason: kill.reason ?? "killed" });
      throw new ScanKilledError(kill.reason ?? "killed");
    }

    const violation = guard.check(url);
    if (violation !== undefined) {
      audit.record({ ...base, outcome: "blocked", reason: violation });
      throw new ScopeViolationError(url.toString(), violation);
    }

    try {
      scanBudget.take();
      this.checkBudget?.take();
    } catch (err) {
      if (err instanceof BudgetExceededError) {
        audit.record({ ...base, outcome: "budget", reason: err.message });
      }
      throw err;
    }

    const signal =
      this.signal === undefined ? kill.signal : AbortSignal.any([kill.signal, this.signal]);
    const started = clock.now();
    try {
      await limiter.acquire(signal);
      const response = await transport({
        method,
        url,
        headers: request.headers ?? {},
        ...(request.body === undefined ? {} : { body: request.body }),
        signal,
        maxBodyBytes: request.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES,
      });
      audit.record({
        ...base,
        outcome: "sent",
        status: response.status,
        durationMs: clock.now() - started,
      });
      return response;
    } catch (err) {
      const killed = kill.signal.aborted;
      audit.record({
        ...base,
        outcome: killed ? "killed" : "error",
        durationMs: clock.now() - started,
        reason: killed ? "killed" : transportErrorCode(err),
      });
      if (killed) throw new ScanKilledError(kill.reason ?? "killed");
      throw err;
    }
  }
}

function isRedirect(status: number): boolean {
  return status === 301 || status === 302 || status === 303 || status === 307 || status === 308;
}
