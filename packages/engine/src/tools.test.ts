import { describe, expect, it } from "vitest";
import {
  CrashTestOutput,
  GetFixPlanOutput,
  RecrashOutput,
  VerifyOwnershipOutput,
} from "./contracts.js";
import { APP, makeEngine } from "./test-helpers.js";
import { callTool, TOOLS } from "./tools.js";

describe("TOOLS (the MCP surface)", () => {
  it("exposes exactly the agent tools from DESIGN §3.7", () => {
    expect(TOOLS.map((t) => t.name)).toEqual([
      "verify_ownership",
      "crash_test",
      "get_status",
      "get_fix_plan",
      "recrash",
    ]);
    for (const tool of TOOLS) expect(tool.description.length).toBeGreaterThan(40);
  });

  it("runs the full agent loop: crash_test → get_fix_plan → recrash", async () => {
    const { engine, site, verify } = makeEngine();

    const unverified = await callTool(engine, "crash_test", { url: APP });
    expect(unverified).toMatchObject({ ok: false, error: { code: "not-verified" } });
    if (unverified.ok) throw new Error("unreachable");
    expect(unverified.error.hint).toContain("crashdummy-verify");

    await verify();
    const crash = await callTool(engine, "crash_test", { url: APP, builder: "lovable" });
    if (!crash.ok) throw new Error(crash.error.message);
    const { scanId } = CrashTestOutput.parse(crash.result);

    const plan = await callTool(engine, "get_fix_plan", { scanId });
    if (!plan.ok) throw new Error(plan.error.message);
    expect(GetFixPlanOutput.parse(plan.result).plan.items[0]?.verification.recrash.mcp).toEqual({
      tool: "recrash",
      arguments: { scanId, only: ["test.leak"] },
    });

    site.state.leaky = false;
    const recrash = await callTool(engine, "recrash", { scanId, only: ["test.leak"] });
    if (!recrash.ok) throw new Error(recrash.error.message);
    const diff = RecrashOutput.parse(recrash.result).diff;
    // Fixed only with proof (#36): the re-crash saw /data refused.
    expect(diff?.fixed).toMatchObject([
      { checkId: "test.leak", proof: { observed: "signed out: 401" } },
    ]);
    expect(diff?.unverified).toEqual([]);
  });

  it("verify_ownership answers both states without throwing, and never scans", async () => {
    const { engine, site, verify } = makeEngine();
    const before = await callTool(engine, "verify_ownership", { url: `${APP}/dashboard` });
    if (!before.ok) throw new Error(before.error.message);
    const pending = VerifyOwnershipOutput.parse(before.result);
    expect(pending).toMatchObject({ origin: APP, verified: false });
    expect(pending.token).toMatch(/^cd-verify-[0-9a-f]{32}$/);
    expect(pending.instructions).toContain("crashdummy-verify");

    await verify();
    const after = await callTool(engine, "verify_ownership", { url: APP });
    expect(after).toMatchObject({ ok: true, result: { verified: true, method: "well-known" } });
    expect(site.state.calls.filter((c) => c.includes("/data"))).toEqual([]);
  });

  it("returns typed errors instead of throwing", async () => {
    const { engine } = makeEngine();
    expect(await callTool(engine, "delete_everything", {})).toMatchObject({
      ok: false,
      error: { code: "invalid-input" },
    });
    expect(await callTool(engine, "crash_test", { url: APP, mode: "aggressive" })).toMatchObject({
      ok: false,
      error: { code: "invalid-input", message: expect.stringContaining("mode") as string },
    });
    expect(await callTool(engine, "get_status", { scanId: "nope" })).toMatchObject({
      ok: false,
      error: { code: "invalid-input" },
    });
    expect(await callTool(engine, "crash_test", { url: APP, extra: true })).toMatchObject({
      ok: false,
    });
  });
});
