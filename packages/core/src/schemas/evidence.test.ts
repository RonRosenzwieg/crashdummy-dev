import { describe, expect, it } from "vitest";
import { makeEvent } from "../testing/index.js";
import { ACTOR_LABELS, Evidence, Timeline, TimelineEvent } from "./evidence.js";

const HASH = `sha256:${"a".repeat(64)}`;

describe("TimelineEvent", () => {
  it("accepts a request event with a full result", () => {
    const event = makeEvent({
      actor: "dummyB",
      action: {
        kind: "request",
        method: "GET",
        origin: "http://127.0.0.1:54321",
        pathTemplate: "/rest/v1/tasks",
        params: { id: "eq.:id", select: "*" },
      },
      result: { ok: true, status: 200, rowCount: 1, responseHash: HASH },
      label: "Dummy B read Dummy A's task",
      impact: true,
    });
    expect(TimelineEvent.parse(event)).toEqual(event);
  });

  it("accepts a step event", () => {
    const event = makeEvent({
      actor: "dummyA",
      action: { kind: "step", verb: "signs in" },
      label: "signs in",
    });
    expect(TimelineEvent.safeParse(event).success).toBe(true);
  });

  it("rejects unknown fields, so a response body cannot be smuggled into evidence", () => {
    const withBody = { ...makeEvent(), body: '{"email":"victim@example.test"}' };
    expect(TimelineEvent.safeParse(withBody).success).toBe(false);

    const withResultBody = { ...makeEvent(), result: { ok: true, status: 200, body: "rows" } };
    expect(TimelineEvent.safeParse(withResultBody).success).toBe(false);
  });

  it("only knows Dummy A, Dummy B and Anonymous", () => {
    expect(TimelineEvent.safeParse(makeEvent({ actor: "user1" as never })).success).toBe(false);
    expect(ACTOR_LABELS).toEqual({ dummyA: "Dummy A", dummyB: "Dummy B", anonymous: "Anonymous" });
  });

  it.each([
    ["a non-sha256 hash", { result: { ok: true, responseHash: "md5:abc" } }],
    ["an uppercase hash", { result: { ok: true, responseHash: `sha256:${"A".repeat(64)}` } }],
    ["a negative t", { t: -1 }],
    ["a fractional seq", { seq: 1.5 }],
    ["an invalid status", { result: { ok: true, status: 99 } }],
    [
      "a path template without a leading slash",
      { action: { kind: "request", method: "GET", origin: "o", pathTemplate: "x", params: {} } },
    ],
    [
      "an unknown method",
      { action: { kind: "request", method: "TRACE", origin: "o", pathTemplate: "/", params: {} } },
    ],
    ["a non-kebab check id", { checkId: "Supabase_Tables" }],
    ["an over-long note", { result: { ok: true, note: "x".repeat(201) } }],
  ])("rejects %s", (_name, overrides) => {
    expect(TimelineEvent.safeParse(makeEvent(overrides as never)).success).toBe(false);
  });
});

describe("Timeline", () => {
  it("accepts events in replay order, including events at the same instant", () => {
    const events = [
      makeEvent({ seq: 0, t: 0 }),
      makeEvent({ seq: 1, t: 10 }),
      makeEvent({ seq: 2, t: 10 }),
    ];
    expect(Timeline.safeParse(events).success).toBe(true);
  });

  it("rejects a repeated or decreasing seq", () => {
    const result = Timeline.safeParse([makeEvent({ seq: 1 }), makeEvent({ seq: 1 })]);
    expect(result.success).toBe(false);
    expect(result.error?.issues[0]?.path).toEqual([1, "seq"]);
  });

  it("rejects time going backwards", () => {
    const result = Timeline.safeParse([makeEvent({ seq: 0, t: 50 }), makeEvent({ seq: 1, t: 49 })]);
    expect(result.success).toBe(false);
    expect(result.error?.issues[0]?.path).toEqual([1, "t"]);
  });
});

describe("Evidence", () => {
  it("requires at least one event", () => {
    expect(Evidence.safeParse({ events: [] }).success).toBe(false);
    expect(Evidence.safeParse({ events: [makeEvent()] }).success).toBe(true);
  });
});
