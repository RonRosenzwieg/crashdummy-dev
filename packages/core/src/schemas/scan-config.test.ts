import { describe, expect, it } from "vitest";
import { Accounts, BUDGET_LIMITS, normalizeFormWaitMs, ScanConfig } from "./scan-config.js";

describe("ScanConfig", () => {
  it("applies the safety defaults from DESIGN §2", () => {
    const config = ScanConfig.parse({ target: "https://app.example.test", mode: "passive" });
    expect(config.budget).toEqual({
      requestsPerSecond: 5,
      maxRequests: 500,
      checkTimeoutMs: 30_000,
      scanTimeoutMs: 600_000,
    });
    expect(config.checks).toEqual({});
  });

  it.each([
    ["requestsPerSecond", BUDGET_LIMITS.requestsPerSecond + 1],
    ["maxRequests", BUDGET_LIMITS.maxRequests + 1],
    ["checkTimeoutMs", BUDGET_LIMITS.checkTimeoutMs + 1],
    ["scanTimeoutMs", BUDGET_LIMITS.scanTimeoutMs + 1],
    ["requestsPerSecond", 0],
  ])("refuses a budget with %s = %d", (key, value) => {
    const result = ScanConfig.safeParse({
      target: "https://a.test",
      mode: "passive",
      budget: { [key]: value },
    });
    expect(result.success).toBe(false);
  });

  it("rejects non-http targets and unknown modes", () => {
    expect(ScanConfig.safeParse({ target: "ftp://a.test", mode: "passive" }).success).toBe(false);
    expect(ScanConfig.safeParse({ target: "https://a.test", mode: "aggressive" }).success).toBe(
      false,
    );
  });

  it("rejects unknown top-level keys", () => {
    expect(
      ScanConfig.safeParse({ target: "https://a.test", mode: "passive", skipVerification: true })
        .success,
    ).toBe(false);
  });
});

describe("Accounts", () => {
  const dummyA = { email: "dummy-a@crashtrack.test", password: "pw-a" };

  it("accepts two distinct test accounts", () => {
    expect(
      Accounts.safeParse({ dummyA, dummyB: { email: "dummy-b@crashtrack.test", password: "pw-b" } })
        .success,
    ).toBe(true);
  });

  it("refuses the same account for Dummy A and Dummy B, ignoring case", () => {
    const result = Accounts.safeParse({
      dummyA,
      dummyB: { email: "Dummy-A@CrashTrack.test", password: "pw" },
    });
    expect(result.success).toBe(false);
    expect(result.error?.issues[0]?.path).toEqual(["dummyB", "email"]);
  });

  it("requires both dummies", () => {
    expect(Accounts.safeParse({ dummyA }).success).toBe(false);
  });

  describe("shared (DESIGN §3.1.2)", () => {
    const dummyB = { email: "dummy-b@crashtrack.test", password: "pw-b" };

    it("accepts what Dummy A shares with Dummy B and with anyone, trimmed", () => {
      const result = Accounts.safeParse({
        dummyA: {
          ...dummyA,
          markers: ["Dummy A: renew passport"],
          shared: { dummyB: ["  Dummy A shared task "], anyone: ["Dummy A public task"] },
        },
        dummyB,
      });
      expect(result.data?.dummyA.shared).toEqual({
        dummyB: ["Dummy A shared task"],
        anyone: ["Dummy A public task"],
      });
    });

    it("refuses shared on Dummy B: only Dummy A's data is tested", () => {
      const result = Accounts.safeParse({
        dummyA,
        dummyB: { ...dummyB, shared: { dummyB: ["x task"] } },
      });
      expect(result.error?.issues[0]?.path).toEqual(["dummyB", "shared"]);
    });

    it.each([
      ["the same text", "Dummy A: renew passport", "Dummy A: renew passport"],
      ["a marker inside a shared text", "renew passport", "Shared: renew passport"],
      ["a shared text inside a marker", "Dummy A: renew passport (shared)", "renew passport"],
    ])("refuses %s as both private marker and shared", (_name, marker, shared) => {
      const result = Accounts.safeParse({
        dummyA: { ...dummyA, markers: [marker], shared: { dummyB: [shared] } },
        dummyB,
      });
      expect(result.success).toBe(false);
      expect(result.error?.issues[0]?.message).toMatch(/can't also be shared/);
    });

    it("refuses unknown audiences and too-short texts", () => {
      expect(
        Accounts.safeParse({ dummyA: { ...dummyA, shared: { team: ["x task"] } }, dummyB }).success,
      ).toBe(false);
      expect(
        Accounts.safeParse({ dummyA: { ...dummyA, shared: { dummyB: ["ab"] } }, dummyB }).success,
      ).toBe(false);
    });
  });
});

describe("PR #41 blocker 2: formWaitMs can't turn the sign-in timeout off", () => {
  it("rejects 0, negatives and NaN, clamps to 1–60 s, in the one rule every surface uses", () => {
    for (const bad of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => normalizeFormWaitMs(bad)).toThrow(RangeError);
      expect(
        ScanConfig.safeParse({
          target: "https://app.test",
          mode: "passive",
          budget: { formWaitMs: bad },
        }).success,
      ).toBe(false);
    }
    expect(normalizeFormWaitMs(1)).toBe(1_000);
    expect(normalizeFormWaitMs(15_000)).toBe(15_000);
    expect(normalizeFormWaitMs(120_000)).toBe(60_000);
    expect(
      ScanConfig.parse({
        target: "https://app.test",
        mode: "passive",
        budget: { formWaitMs: 999_999 },
      }).budget.formWaitMs,
    ).toBe(60_000);
  });
});
