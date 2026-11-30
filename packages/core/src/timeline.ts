import type { Clock } from "./clock.js";
import { responseHash } from "./hashing.js";
import type { HttpResponse } from "./http/scoped-http.js";
import { describeRequest, safeNote } from "./safety/redact.js";
import { ACTOR_LABELS, TimelineEvent, type Actor } from "./schemas/evidence.js";

export interface RequestEventOptions {
  /** Sentence for the replay, without the actor: "reads every task". */
  label: string;
  rowCount?: number;
  impact?: boolean;
  note?: string;
  /** Overrides `ok`. Defaults to a 2xx/3xx status. */
  ok?: boolean;
  /** Set false to skip the body hash (e.g. when the body is the owner's public bundle). */
  hashBody?: boolean;
}

export interface StepEventOptions {
  label: string;
  detail?: string;
  ok?: boolean;
  note?: string;
  impact?: boolean;
}

/**
 * Builds the scan-wide Crash Replay. Events are stamped (seq, t, checkId), redacted, and
 * validated against the schema when recorded, so a check cannot write an invalid event.
 */
export class TimelineRecorder {
  readonly #events: TimelineEvent[] = [];
  #lastT = 0;

  constructor(
    private readonly clock: Clock,
    private readonly startedAt: number,
  ) {}

  get events(): readonly TimelineEvent[] {
    return this.#events;
  }

  forCheck(checkId: string): CheckTimeline {
    return new CheckTimeline(this, checkId);
  }

  /** @internal */
  push(event: Omit<TimelineEvent, "seq" | "t">): TimelineEvent {
    // Monotonic clocks don't go back, but injected clocks might; the replay must never.
    const t = Math.max(this.#lastT, Math.round(this.clock.now() - this.startedAt));
    this.#lastT = t;
    const stamped = TimelineEvent.parse({ ...event, seq: this.#events.length, t });
    this.#events.push(stamped);
    return stamped;
  }
}

export class CheckTimeline {
  constructor(
    private readonly recorder: TimelineRecorder,
    readonly checkId: string,
  ) {}

  /** Records an HTTP exchange: request shape + status, row count and body hash. Never the body. */
  request(actor: Actor, response: HttpResponse, options: RequestEventOptions): TimelineEvent {
    const hash =
      (options.hashBody ?? true) && response.body.length > 0
        ? responseHash(response.body)
        : undefined;
    return this.recorder.push({
      actor,
      checkId: this.checkId,
      action: describeRequest(response.method, response.url),
      result: {
        ok: options.ok ?? (response.status >= 200 && response.status < 400),
        status: response.status,
        ...(options.rowCount === undefined ? {} : { rowCount: options.rowCount }),
        ...(hash === undefined ? {} : { responseHash: hash }),
        ...(options.note === undefined ? {} : { note: safeNote(options.note) }),
      },
      label: safeNote(options.label, 160),
      ...(options.impact === undefined ? {} : { impact: options.impact }),
    });
  }

  /** Records a non-HTTP step, e.g. "signs in" or "inspects the bundle". */
  step(actor: Actor, verb: string, options: StepEventOptions): TimelineEvent {
    return this.recorder.push({
      actor,
      checkId: this.checkId,
      action: {
        kind: "step",
        verb: safeNote(verb, 80),
        ...(options.detail === undefined ? {} : { detail: safeNote(options.detail) }),
      },
      result: {
        ok: options.ok ?? true,
        ...(options.note === undefined ? {} : { note: safeNote(options.note) }),
      },
      label: safeNote(options.label, 160),
      ...(options.impact === undefined ? {} : { impact: options.impact }),
    });
  }
}

/** "Dummy B read Dummy A's task" style sentence for renderers. */
export function narrate(event: TimelineEvent): string {
  return `${ACTOR_LABELS[event.actor]} ${event.label}`;
}
