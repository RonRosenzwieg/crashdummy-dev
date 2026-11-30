import type { TimelineEvent } from "@crashdummy/core";
import { makeEvent, makeFinding } from "@crashdummy/core/testing";
import { describe, expect, it } from "vitest";
import { IMPACT_MARK } from "./replay.js";
import { DEFAULT_SLOWMO_FACTOR, planSlowmo, slowmoDuration } from "./slowmo.js";

const load = makeEvent({ seq: 0, t: 0, label: "loads the app" });
const bundle = makeEvent({
  seq: 1,
  t: 40,
  action: { kind: "step", verb: "collects the bundle" },
  label: "collects 3 script files",
});
const crash = makeEvent({
  seq: 2,
  t: 45,
  checkId: "secrets.leaked-keys",
  action: { kind: "step", verb: "inspects the bundle", detail: "/assets/admin-X.js" },
  result: { ok: true, note: "eyJhbGc…" },
  label: "finds a Supabase service_role key in the app's JavaScript",
  impact: true,
});

function report(timeline: TimelineEvent[], findings = [] as ReturnType<typeof makeFinding>[]) {
  return {
    target: { url: "http://127.0.0.1:4101/", origin: "http://127.0.0.1:4101" },
    mode: "passive" as const,
    timeline,
    findings,
    rating: {
      stars: findings.length > 0 ? 1 : 5,
      cappedBy: null,
      confirmedFindings: findings.length,
    },
  };
}

const totaled = makeFinding({
  checkId: "secrets.leaked-keys",
  severity: "totaled",
  evidence: { events: [crash] },
});

describe("planSlowmo", () => {
  it("opens with a title, plays every event, and ends on the Safety Rating", () => {
    const frames = planSlowmo(report([load, bundle, crash], [totaled]));
    expect(frames[0]).toEqual({
      delayMs: 0,
      lines: ["CRASH REPLAY · http://127.0.0.1:4101 · passive", ""],
    });
    const body = frames.slice(1, -1).flatMap((f) => f.lines);
    expect(body).toHaveLength(4); // three action lines + one impact line
    expect(body[0]).toMatch(/^T\+00\.000s {2}Anonymous {2}GET \/ {2}→ 200$/);
    expect(frames.at(-1)?.lines).toEqual(["", "Safety Rating ★☆☆☆☆ 1/5 · 1 finding · 1 impact"]);
  });

  it("stamps the impact line with the severity of the finding that owns the event", () => {
    const lines = planSlowmo(report([crash], [totaled])).flatMap((f) => f.lines);
    expect(lines).toContain(
      `T+00.045s  ${IMPACT_MARK}  Anonymous finds a Supabase service_role key in the app's JavaScript  TOTALED`,
    );
  });

  it("uses the most severe finding when two share an impact event", () => {
    const scratch = makeFinding({
      checkId: "secrets.leaked-keys",
      severity: "scratch",
      location: "b",
      evidence: { events: [crash] },
    });
    const lines = planSlowmo(report([crash], [scratch, totaled])).flatMap((f) => f.lines);
    expect(lines.some((l) => l.endsWith("TOTALED"))).toBe(true);
    expect(lines.some((l) => l.endsWith("SCRATCH"))).toBe(false);
  });

  it(`slows real gaps down ${String(DEFAULT_SLOWMO_FACTOR)}x, within a floor and a ceiling`, () => {
    const slow = makeEvent({ seq: 3, t: 5045, label: "waits" });
    const frames = planSlowmo(report([load, bundle, crash, slow]), { impactPauseMs: 900 });
    // load 0, bundle +40 ms ×10 = 400, crash +5 ms ×10 = 50 → floor 150, impact beat 900,
    // slow +5000 ms ×10 → ceiling 1500, closing beat after an impact 900.
    expect(frames.map((f) => f.delayMs)).toEqual([0, 150, 400, 150, 900, 1500, 900]);
  });

  it("honours a custom factor", () => {
    const frames = planSlowmo(report([load, bundle]), { factor: 25 });
    expect(frames[2]?.delayMs).toBe(1000);
  });

  it("colours impact lines only when asked", () => {
    const plain = planSlowmo(report([crash], [totaled])).flatMap((f) => f.lines);
    const colored = planSlowmo(report([crash], [totaled]), { color: true }).flatMap((f) => f.lines);
    expect(plain.join("\n")).not.toContain("\x1b[");
    const impact = colored.find((l) => l.includes(IMPACT_MARK));
    expect(impact?.startsWith("\x1b[1;97;41m")).toBe(true);
    expect(impact?.endsWith("\x1b[0m")).toBe(true);
    // Action lines stay plain, so logs and copy-paste stay clean.
    expect(colored.filter((l) => l.includes("\x1b[")).length).toBe(1);
  });

  it("ends on the gap when the rating is incomplete, so a replay never oversells a run", () => {
    const partial = report([load]);
    const frames = planSlowmo({
      ...partial,
      rating: {
        ...partial.rating,
        incomplete: [
          { checkId: "authz.cross-account", reason: "needs Dummy A and Dummy B signed in" },
        ],
      },
    });
    expect(frames.at(-1)?.lines).toEqual([
      "",
      "Safety Rating ★★★★★ 5/5 · 0 findings · 0 impacts",
      "Incomplete: authz.cross-account didn't run (needs Dummy A and Dummy B signed in)",
    ]);
  });

  it("plays a clean scan without impact frames", () => {
    const frames = planSlowmo(report([load, bundle]));
    expect(frames.flatMap((f) => f.lines).join("\n")).not.toContain(IMPACT_MARK);
    expect(frames.at(-1)?.lines.at(-1)).toBe("Safety Rating ★★★★★ 5/5 · 0 findings · 0 impacts");
  });

  it("keeps a long scan bounded: each frame waits at most the ceiling", () => {
    const events = Array.from({ length: 50 }, (_, i) => makeEvent({ seq: i, t: i * 10_000 }));
    const frames = planSlowmo(report(events), { maxGapMs: 1500 });
    expect(Math.max(...frames.map((f) => f.delayMs))).toBe(1500);
    expect(slowmoDuration(frames)).toBeLessThanOrEqual(51 * 1500);
  });

  it.each([0, -1, Number.NaN])("rejects factor %d", (factor) => {
    expect(() => planSlowmo(report([load]), { factor })).toThrow(RangeError);
  });
});
