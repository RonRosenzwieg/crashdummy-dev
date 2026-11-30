import { describe, expect, it } from "vitest";
import { computeSafetyRating, describeNotRun } from "./rating.js";
import { SafetyRating } from "./schemas/report.js";
import type { Confidence, Severity } from "./schemas/severity.js";

const f = (severity: Severity, confidence: Confidence = "confirmed") => ({ severity, confidence });
const many = (n: number, severity: Severity) => Array.from({ length: n }, () => f(severity));

describe("computeSafetyRating", () => {
  it.each<[string, ReturnType<typeof f>[], number, Severity | null]>([
    ["no findings", [], 5, null],
    ["one scratch", many(1, "scratch"), 4.5, "scratch"],
    ["two scratches", many(2, "scratch"), 4, "scratch"],
    ["scratches cost at most one star", many(7, "scratch"), 4, "scratch"],
    ["one dent", many(1, "dent"), 4, "dent"],
    ["one dent and one scratch", [f("dent"), f("scratch")], 3.5, "dent"],
    ["two dents", many(2, "dent"), 3, "dent"],
    ["five dents", many(5, "dent"), 3, "dent"],
    ["one crash", many(1, "crash"), 2, "crash"],
    ["a crash beats dents", [f("crash"), ...many(3, "dent")], 2, "crash"],
    ["a crash and scratches", [f("crash"), ...many(3, "scratch")], 1, "crash"],
    ["one totaled", many(1, "totaled"), 1, "totaled"],
    [
      "totaled with everything else",
      [f("totaled"), f("crash"), f("dent"), f("scratch")],
      1,
      "totaled",
    ],
  ])("%s → %d stars", (_name, findings, stars, cappedBy) => {
    expect(computeSafetyRating(findings)).toMatchObject({ stars, cappedBy });
  });

  it("ignores findings that are only likely", () => {
    const rating = computeSafetyRating([
      f("totaled", "likely"),
      f("crash", "likely"),
      f("scratch"),
    ]);
    expect(rating).toEqual({ stars: 4.5, cappedBy: "scratch", confirmedFindings: 1 });
  });

  it("never goes below 1 star", () => {
    expect(computeSafetyRating([f("totaled"), ...many(10, "scratch")]).stars).toBe(1);
  });
});

describe("incomplete ratings", () => {
  const AUTHZ = {
    checkId: "authz.cross-account",
    reason: "needs Dummy A and Dummy B signed in (Dummy A: found no sign-in form)",
  };

  it("keeps the stars the tested part earned, and marks what didn't run", () => {
    // Lab #1's first run: one Scratch, and authz never ran.
    expect(computeSafetyRating([f("scratch")], [AUTHZ])).toEqual({
      stars: 4.5,
      cappedBy: "scratch",
      confirmedFindings: 1,
      incomplete: [AUTHZ],
    });
  });

  it("has no incomplete field when everything ran", () => {
    expect(computeSafetyRating([f("scratch")], [])).not.toHaveProperty("incomplete");
  });

  it("validates against the report schema both ways", () => {
    expect(SafetyRating.parse(computeSafetyRating([], [AUTHZ])).incomplete).toEqual([AUTHZ]);
    expect(() =>
      SafetyRating.parse({ stars: 5, cappedBy: null, confirmedFindings: 0, incomplete: [] }),
    ).toThrow();
  });

  it("says a check that ran only in part did so, not that it didn't run (PR #35 nit)", () => {
    expect(
      describeNotRun([
        {
          checkId: "authz.cross-account",
          reason: "inconclusive: 1 request couldn't be judged: 503 (×1)",
        },
      ]),
    ).toBe("authz.cross-account ran only in part (1 request couldn't be judged: 503 (×1))");
  });

  it("describes what didn't run in one line", () => {
    expect(describeNotRun([AUTHZ, { checkId: "recon", reason: "timed out after 30000 ms" }])).toBe(
      "authz.cross-account didn't run (needs Dummy A and Dummy B signed in (Dummy A: found no sign-in form)); recon didn't run (timed out after 30000 ms)",
    );
  });
});
