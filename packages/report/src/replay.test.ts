import { makeEvent } from "@crashdummy/core/testing";
import { describe, expect, it } from "vitest";
import { formatReplay, formatReplayLines, formatStars, formatTimecode } from "./replay.js";

describe("formatTimecode", () => {
  it.each([
    [0, "T+00.000s"],
    [212, "T+00.212s"],
    [2117, "T+02.117s"],
    [61_005, "T+61.005s"],
    [123_456, "T+123.456s"],
    [-5, "T+00.000s"],
  ])("%d ms → %s", (ms, expected) => {
    expect(formatTimecode(ms)).toBe(expected);
  });
});

describe("formatReplayLines", () => {
  const request = makeEvent({
    t: 2117,
    actor: "dummyB",
    action: {
      kind: "request",
      method: "GET",
      origin: "http://x",
      pathTemplate: "/rest/v1/tasks",
      params: { id: "eq.:id" },
    },
    result: { ok: true, status: 200, rowCount: 1 },
    label: "read Dummy A's task",
  });

  it("renders a request line with the dummy's name and the result", () => {
    expect(formatReplayLines(request)).toEqual([
      "T+02.117s  Dummy B    GET /rest/v1/tasks?id=eq.:id  → 200 · 1 row",
    ]);
  });

  it("adds an impact line with the severity on the crash frame", () => {
    expect(formatReplayLines({ ...request, impact: true }, "totaled")).toEqual([
      "T+02.117s  Dummy B    GET /rest/v1/tasks?id=eq.:id  → 200 · 1 row",
      "T+02.117s  ███ IMPACT ███  Dummy B read Dummy A's task  TOTALED",
    ]);
  });

  it("renders steps with their detail, and results without a status as ✓ or ✗", () => {
    const step = makeEvent({
      actor: "dummyA",
      action: { kind: "step", verb: "signs in", detail: "email + password" },
      result: { ok: true },
      label: "signs in",
    });
    expect(formatReplayLines(step)).toEqual([
      "T+00.000s  Dummy A    signs in · email + password  ✓",
    ]);
    expect(formatReplayLines({ ...step, result: { ok: false } })[0]).toMatch(/✗$/);
  });

  it("pluralizes rows and shows notes", () => {
    const event = makeEvent({
      result: { ok: true, status: 200, rowCount: 3, note: "sk_live_ab12…" },
    });
    expect(formatReplay([event])).toEqual([
      "T+00.000s  Anonymous  GET /  → 200 · 3 rows · sk_live_ab12…",
    ]);
  });
});

describe("formatStars", () => {
  it.each([
    [5, "★★★★★"],
    [4.5, "★★★★⯪"],
    [2, "★★☆☆☆"],
    [1, "★☆☆☆☆"],
  ])("%d → %s", (stars, expected) => {
    expect(formatStars(stars)).toBe(expected);
  });
});
