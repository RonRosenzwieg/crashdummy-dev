import {
  BudgetExceededError,
  observe,
  ScanKilledError,
  ScopeViolationError,
  transportErrorCode,
  type CheckContext,
  type DummyActor,
  type HttpRequest,
  type HttpResponse,
  type Observation,
  type TimelineEvent,
} from "@crashdummy/core";

/** One retry, after this pause, before a request counts as couldn't-be-judged. */
export const RETRY_DELAY_MS = 1_000;

/**
 * Extra requests a check reserves for retries, on top of its normal cap. Retries never spend more
 * than this, so they can't take a slot a first probe needs (PR #35 review).
 */
export const RETRY_ALLOWANCE = 6;

const retriesUsed = new WeakMap<CheckContext, number>();

export interface Judged {
  /** Absent when no response came back (a network error or a timeout). */
  response?: HttpResponse;
  observation: Observation;
  /** "503", "429", "transport.timeout"…: why it couldn't be judged, for the replay and the run. */
  reason: string;
}

export interface JudgeOptions {
  /** A check's own evidence about a response (e.g. a control), overriding `observe` when set. */
  accept?: (response: HttpResponse) => Observation | undefined;
  /**
   * What the check would report from this response (a leaked marker, a reflected origin). Such a
   * response is never retried away nor discarded for being an error or truncated: evidence
   * already seen stays seen (PR #35 review 3, monotonic evidence).
   */
  evidence?: (response: HttpResponse) => boolean;
  /** The check reads only status and headers, so a truncated body changes nothing. */
  ignoresBody?: boolean;
  /**
   * Called for every attempt that couldn't be judged (5xx, 429, no answer, cut short), even one
   * a retry then answered or one that held evidence: a check that treats any failed attempt as a
   * gap (the by-id probe, PR #44 review) marks it here.
   */
  onFailedAttempt?: (reason: string) => void;
}

/**
 * Sends a read and says what it lets the check conclude (`observe`, DESIGN §3.2). A response that
 * can't be judged (5xx, 429, no response) is retried once, after a short pause, within the check's
 * retry allowance; if it still can't be judged, it's `inconclusive`. A truncated body is never
 * read as absence: an answered response cut short is `inconclusive` ("truncated") unless it
 * already holds the evidence. The engine's own stops (kill switch, budget, scope guard) are not
 * the app's answer: they propagate, and the runner keeps what was found (`ctx.found`).
 */
export async function judgedRequest(
  ctx: CheckContext,
  request: HttpRequest,
  options: JudgeOptions = {},
): Promise<Judged> {
  for (let attempt = 0; ; attempt++) {
    let judged: Judged;
    try {
      const response = await ctx.http.request(request);
      const evident = options.evidence?.(response) === true;
      let observation = options.accept?.(response) ?? observe(response);
      let reason = String(response.status);
      if (observation === "answered" && response.truncated && !evident && !options.ignoresBody) {
        observation = "inconclusive";
        reason = "truncated";
      }
      judged = { response, observation, reason };
      if (observation === "inconclusive") options.onFailedAttempt?.(reason);
      // Seen evidence is final: a retry could only replace it with something weaker.
      if (evident) return judged;
    } catch (err) {
      if (
        err instanceof ScanKilledError ||
        err instanceof BudgetExceededError ||
        err instanceof ScopeViolationError
      ) {
        throw err;
      }
      judged = { observation: "inconclusive", reason: transportErrorCode(err) };
      options.onFailedAttempt?.(judged.reason);
    }
    if (judged.observation !== "inconclusive" || attempt >= 1) return judged;
    // The same request is cut at the same size: retrying a truncation can't help.
    if (judged.reason === "truncated") return judged;
    // Retry only from the check's own retry allowance, and only while the budgets have room: a
    // retry must never be the request that exhausts them and stops the check (PR #35 review).
    const used = retriesUsed.get(ctx) ?? 0;
    if (used >= RETRY_ALLOWANCE || ctx.http.requestsLeft < 1) return judged;
    retriesUsed.set(ctx, used + 1);
    await ctx.clock.sleep(RETRY_DELAY_MS, ctx.signal);
  }
}

/**
 * The first `max` items, the one way a check caps its inputs. Inputs past the cap aren't tested,
 * so the run is marked inconclusive ("sampling cap") and the rating incomplete: a re-crash never
 * calls something fixed that it didn't look at (PR #35 review 3).
 */
export function sample<T>(ctx: CheckContext, items: readonly T[], max: number, what: string): T[] {
  if (items.length > max) {
    ctx.inconclusive(`sampling cap: ${String(max)} of ${String(items.length)} ${what}`);
  }
  return items.slice(0, max);
}

/**
 * Records a request that couldn't be judged: a replay frame that says so (never "denied"), and
 * the run's inconclusive mark, which makes the rating incomplete.
 */
export function recordInconclusive(
  ctx: CheckContext,
  actor: DummyActor | "anonymous",
  judged: Judged,
  what: string,
  /** Strips what must never reach the evidence (a storage object's path) from the response. */
  redact: (response: HttpResponse) => HttpResponse = (r) => r,
): TimelineEvent {
  ctx.inconclusive(judged.reason);
  const label = `can't tell whether ${what}: ${describeReason(judged.reason)}`;
  return judged.response === undefined
    ? ctx.timeline.step(actor, "can't tell", { label, ok: false })
    : ctx.timeline.request(actor, redact(judged.response), {
        label,
        ok: false,
        note: "not counted as denied: the server didn't give a real answer",
      });
}

function describeReason(reason: string): string {
  if (reason === "429") return "the server was rate-limiting (429)";
  if (/^5\d\d$/.test(reason)) return `the server failed (${reason})`;
  if (reason.startsWith("transport.")) return `no answer (${reason.slice("transport.".length)})`;
  if (reason === "truncated") return "the answer was cut short (too large to read whole)";
  return `the server answered ${reason}`;
}
