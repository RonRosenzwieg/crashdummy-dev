/**
 * Builders for valid schema objects, for tests in this and other packages.
 * Exported as `@crashdummy/core/testing`. Never import this from production code.
 */
import { findingId } from "../hashing.js";
import { ScopedHttp } from "../http/scoped-http.js";
import { nodeTransport, type Transport } from "../http/transport.js";
import { AuditLog, MemoryAuditSink } from "../safety/audit.js";
import { RateLimiter, RequestBudget } from "../safety/budget.js";
import { KillSwitch } from "../safety/kill-switch.js";
import { ScopeGuard } from "../safety/scope.js";
import {
  issueChallenge,
  MemoryChallengeStore,
  verifyOwnership,
  WELL_KNOWN_PATH,
  type VerifiedTarget,
} from "../safety/ownership.js";
import type { Clock } from "../clock.js";
import type { CheckContext, ReconContext, ReconData } from "../check.js";
import { TimelineRecorder } from "../timeline.js";
import { parseTarget } from "../schemas/target.js";
import type { TimelineEvent } from "../schemas/evidence.js";
import type { Finding } from "../schemas/finding.js";

export function makeEvent(overrides: Partial<TimelineEvent> = {}): TimelineEvent {
  return {
    seq: 0,
    t: 0,
    actor: "anonymous",
    checkId: "test.check",
    action: {
      kind: "request",
      method: "GET",
      origin: "http://127.0.0.1:4101",
      pathTemplate: "/",
      params: {},
    },
    result: { ok: true, status: 200 },
    label: "loads the app",
    ...overrides,
  };
}

export function makeFinding(overrides: Partial<Finding> = {}): Finding {
  const checkId = overrides.checkId ?? "test.check";
  return {
    id: findingId(checkId, overrides.location ?? "somewhere"),
    checkId,
    severity: "dent",
    confidence: "confirmed",
    title: "Something dented",
    plainEnglish: "A plain-English explanation.",
    location: "somewhere",
    evidence: { events: [makeEvent({ checkId, impact: true, label: "the dent happens" })] },
    fix: { generic: "Fix it.", prompts: {}, changes: [], verify: [] },
    ...overrides,
  };
}

/**
 * Deterministic clock. `sleep()` advances time instantly and records the requested duration,
 * so rate-limit tests run in microseconds and assert exact spacing.
 */
export class FakeClock {
  #now: number;
  #wall: number;
  readonly sleeps: number[] = [];
  /** The time at which each sleep was due to end, measured when it started. */
  readonly wakeups: number[] = [];

  constructor(start = 0, wallStart = Date.UTC(2026, 10, 15, 9, 0, 0)) {
    this.#now = start;
    this.#wall = wallStart;
  }

  now(): number {
    return this.#now;
  }

  wallTime(): Date {
    return new Date(this.#wall + this.#now);
  }

  advance(ms: number): void {
    this.#now += ms;
  }

  sleep(ms: number, signal?: AbortSignal): Promise<void> {
    if (signal?.aborted)
      return Promise.reject(signal.reason instanceof Error ? signal.reason : new Error("aborted"));
    this.sleeps.push(ms);
    this.wakeups.push(this.#now + Math.max(0, ms));
    if (ms > 0) this.#now += ms;
    return Promise.resolve();
  }
}

export interface HttpHarnessOptions {
  target?: string;
  transport?: Transport;
  maxRequests?: number;
  requestsPerSecond?: number;
  checkId?: string;
}

/** A fully wired ScopedHttp for tests, with an in-memory audit log and a fake clock. */
export function createHttpHarness(options: HttpHarnessOptions = {}) {
  const target = parseTarget(options.target ?? "http://127.0.0.1:4101");
  const clock = new FakeClock();
  const sink = new MemoryAuditSink();
  const audit = new AuditLog("test-scan", [sink], clock);
  const guard = new ScopeGuard(target);
  const kill = new KillSwitch();
  const scanBudget = new RequestBudget(options.maxRequests ?? 100, "scan");
  const limiter = new RateLimiter(options.requestsPerSecond ?? 5, clock);
  const transport = options.transport ?? nodeTransport;
  const root = new ScopedHttp(
    { guard, audit, scanBudget, limiter, kill, transport, clock },
    "harness",
  );
  const http = root.forCheck(options.checkId ?? "test.check");
  return { target, clock, sink, audit, guard, kill, scanBudget, limiter, http, root };
}

/** A transport that answers from a route table, keyed by `METHOD url`. Unknown routes return 404. */
export function fakeTransport(
  routes: Record<string, { status?: number; headers?: Record<string, string>; body?: string }>,
): Transport & { calls: string[] } {
  const calls: string[] = [];
  const transport = (request: Parameters<Transport>[0]) => {
    const key = `${request.method} ${request.url.toString()}`;
    calls.push(key);
    const route = routes[key];
    return Promise.resolve({
      status: route?.status ?? 404,
      headers: new Headers(route?.headers ?? {}),
      body: route?.body ?? "",
      truncated: false,
    });
  };
  return Object.assign(transport, { calls });
}

/**
 * Mints a genuine VerifiedTarget for tests by running the real verifier against a fake
 * transport that serves the well-known file. There is no back door around the gate.
 */
export async function verifiedFor(
  origin: string,
  clock: Clock = new FakeClock(),
): Promise<VerifiedTarget> {
  const target = parseTarget(origin);
  const store = new MemoryChallengeStore();
  const challenge = await issueChallenge(target, store, clock);
  return verifyOwnership(target, {
    store,
    clock,
    methods: ["well-known"],
    transport: fakeTransport({
      [`GET ${target.origin}${WELL_KNOWN_PATH}`]: { status: 200, body: challenge.token },
    }),
  });
}

/**
 * A ReconContext / CheckContext wired to the real ScopedHttp, ScopeGuard and TimelineRecorder,
 * with a fake transport. Checks and recon are unit-tested through the same safety path as in a scan.
 */
export function createCheckHarness(
  options: HttpHarnessOptions & { mode?: "passive" | "full" } = {},
) {
  const harness = createHttpHarness(options);
  const recorder = new TimelineRecorder(harness.clock, 0);
  const checkId = options.checkId ?? "test.check";
  const base = {
    scanId: "00000000-0000-4000-8000-000000000000",
    mode: options.mode ?? "passive",
    target: harness.target,
    http: harness.http,
    timeline: recorder.forCheck(checkId),
    signal: harness.kill.signal,
    clock: harness.clock,
  } as const;
  const reconContext: ReconContext = {
    ...base,
    admitBackend: (kind, origin) => harness.guard.admitBackend(kind, origin),
  };
  /** What checks reported as couldn't-be-judged, in order. */
  const inconclusive: string[] = [];
  /** What checks re-verified (`verified`, `verifiedAll` as "*"), in order. */
  const verified: { findingId: string; observed: string; events: number; inputs: string[] }[] = [];
  /** The inputs each `found` finding was proven on, by finding id. */
  const foundInputs = new Map<string, string[]>();
  /** What checks recorded with `found`, in order. */
  const found: Finding[] = [];
  const checkContext = (recon: ReconData): CheckContext => ({
    ...base,
    recon,
    inconclusive: (reason) => {
      inconclusive.push(reason);
    },
    found: (finding, inputs = []) => {
      found.push(finding);
      foundInputs.set(finding.id, [...inputs]);
    },
    verified: (findingId, proof) => {
      verified.push({
        findingId,
        observed: proof.observed,
        events: proof.events.length,
        inputs: [...proof.inputs],
      });
    },
    verifiedAll: (proof) => {
      verified.push({
        findingId: "*",
        observed: proof.observed,
        events: proof.events.length,
        inputs: [...proof.inputs],
      });
    },
  });
  return {
    ...harness,
    recorder,
    reconContext,
    checkContext,
    inconclusive,
    found,
    verified,
    foundInputs,
  };
}
