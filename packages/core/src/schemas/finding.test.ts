import { describe, expect, it } from "vitest";
import { findingId } from "../hashing.js";
import { makeEvent, makeFinding } from "../testing/index.js";
import { Finding } from "./finding.js";

describe("Finding", () => {
  it("accepts a well-formed finding", () => {
    const finding = makeFinding({
      fix: {
        generic: "Enable RLS.",
        prompts: { lovable: "Enable RLS on tasks." },
        changes: [{ kind: "table", name: "public.tasks", hint: "enable RLS" }],
        verify: ["anon gets 0 rows"],
      },
    });
    expect(Finding.parse(finding)).toEqual(finding);
  });

  it("requires the id to belong to the check", () => {
    const finding = makeFinding({
      checkId: "secrets.leaked-keys",
      id: findingId("other.check", "x"),
    });
    const result = Finding.safeParse(finding);
    expect(result.success).toBe(false);
    expect(result.error?.issues.map((i) => i.path.join("."))).toContain("id");
  });

  it("requires an impact frame in the evidence, so every finding can be replayed to the crash", () => {
    const finding = makeFinding({ evidence: { events: [makeEvent({ checkId: "test.check" })] } });
    const result = Finding.safeParse(finding);
    expect(result.success).toBe(false);
    expect(result.error?.issues[0]?.message).toMatch(/impact/);
  });

  it("only accepts repair prompts for known builders", () => {
    const finding = makeFinding({
      fix: { generic: "x", prompts: { wordpress: "x" } as never, changes: [], verify: [] },
    });
    expect(Finding.safeParse(finding).success).toBe(false);
  });

  it("rejects unknown change-target kinds", () => {
    const finding = makeFinding({
      fix: {
        generic: "x",
        prompts: {},
        changes: [{ kind: "vibes" as never, name: "x" }],
        verify: [],
      },
    });
    expect(Finding.safeParse(finding).success).toBe(false);
  });

  it.each([
    ["an unknown severity", { severity: "critical" }],
    ["an unknown confidence", { confidence: "maybe" }],
    ["an empty title", { title: "" }],
    ["an unknown field", { rawResponse: "..." }],
  ])("rejects %s", (_name, overrides) => {
    expect(Finding.safeParse({ ...makeFinding(), ...overrides }).success).toBe(false);
  });
});
