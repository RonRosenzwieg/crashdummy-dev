import { z } from "zod";

/**
 * Evidence is a timeline of events, so every surface (HTML, CLI --slowmo, MCP) can render a
 * Crash Replay. See DESIGN §3.3.
 *
 * All objects are `.strict()`: an event that tries to smuggle in a response body or any other
 * unknown field fails validation. That is part of the data-minimization guarantee (DESIGN §2).
 */

export const ACTORS = ["dummyA", "dummyB", "anonymous"] as const;
export const Actor = z.enum(ACTORS);
export type Actor = z.infer<typeof Actor>;

export const ACTOR_LABELS: Readonly<Record<Actor, string>> = {
  dummyA: "Dummy A",
  dummyB: "Dummy B",
  anonymous: "Anonymous",
};

export const HTTP_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"] as const;
export const HttpMethod = z.enum(HTTP_METHODS);
export type HttpMethod = z.infer<typeof HttpMethod>;

/** Check IDs are dotted kebab-case: "supabase.anon-readable-tables". */
export const CheckId = z
  .string()
  .regex(/^[a-z][a-z0-9-]*(\.[a-z0-9-]+)*$/, "check IDs are dotted kebab-case");

/** `sha256:` followed by 64 lowercase hex characters. */
export const ResponseHash = z.string().regex(/^sha256:[0-9a-f]{64}$/, "expected sha256:<hex>");

const NOTE_MAX = 200;

/** The shape of an HTTP request: never its body, never raw identifiers. */
export const RequestAction = z
  .object({
    kind: z.literal("request"),
    method: HttpMethod,
    origin: z.string().min(1),
    /** Path with identifiers replaced by placeholders, e.g. `/rest/v1/tasks/:id`. */
    pathTemplate: z.string().startsWith("/"),
    /** Query params with identifiers, emails and tokens replaced. Sensitive keys are `[redacted]`. */
    params: z.record(z.string(), z.string().max(NOTE_MAX)),
  })
  .strict();
export type RequestAction = z.infer<typeof RequestAction>;

/** A non-HTTP step in the replay, e.g. "signs in" or "inspects the bundle". */
export const StepAction = z
  .object({
    kind: z.literal("step"),
    verb: z.string().min(1).max(80),
    detail: z.string().max(NOTE_MAX).optional(),
  })
  .strict();
export type StepAction = z.infer<typeof StepAction>;

export const EventAction = z.discriminatedUnion("kind", [RequestAction, StepAction]);
export type EventAction = z.infer<typeof EventAction>;

export const EventResult = z
  .object({
    ok: z.boolean(),
    status: z.int().min(100).max(599).optional(),
    rowCount: z.int().nonnegative().optional(),
    responseHash: ResponseHash.optional(),
    /** Short, already-redacted note, e.g. a masked secret `sk_live_ab12…`. */
    note: z.string().max(NOTE_MAX).optional(),
  })
  .strict();
export type EventResult = z.infer<typeof EventResult>;

export const TimelineEvent = z
  .object({
    /** Order within the scan, starting at 0. */
    seq: z.int().nonnegative(),
    /** Milliseconds since scan start. */
    t: z.number().nonnegative(),
    actor: Actor,
    checkId: CheckId,
    action: EventAction,
    result: EventResult,
    /** Predicate for the replay, without the actor: "read Dummy A's task". Renderers prefix the actor. */
    label: z.string().min(1).max(160),
    /** Marks the frame where the crash happens. */
    impact: z.boolean().optional(),
  })
  .strict();
export type TimelineEvent = z.infer<typeof TimelineEvent>;

/** Asserts that events are in replay order: strictly increasing `seq`, non-decreasing `t`. */
export const Timeline = z.array(TimelineEvent).superRefine((events, ctx) => {
  for (let i = 1; i < events.length; i++) {
    const prev = events[i - 1];
    const cur = events[i];
    if (prev === undefined || cur === undefined) continue;
    if (cur.seq <= prev.seq) {
      ctx.addIssue({
        code: "custom",
        message: "events must have increasing seq",
        path: [i, "seq"],
      });
    }
    if (cur.t < prev.t) {
      ctx.addIssue({ code: "custom", message: "events must not go back in time", path: [i, "t"] });
    }
  }
});

export const Evidence = z
  .object({
    events: Timeline.refine((events) => events.length > 0, "evidence needs at least one event"),
  })
  .strict();
export type Evidence = z.infer<typeof Evidence>;
