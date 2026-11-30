import { CLI_COMMAND } from "@crashdummy/core";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { CrashTestOutput, GetFixPlanOutput, RecrashOutput } from "@crashdummy/engine";
import { APP, makeEngine } from "@crashdummy/engine/testing";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";
import { EARLY_ACCESS } from "./policy.js";
import { createMcpServer, INSTRUCTIONS } from "./server.js";

/** A real MCP client connected to our server in memory. The client validates every structured
 * result against the tool's published output schema, so a schema mismatch fails the test. */
async function connect(engine = makeEngine()) {
  const server = createMcpServer(engine.engine);
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await server.connect(serverSide);
  const client = new Client({ name: "test-agent", version: "1.0.0" });
  await client.connect(clientSide);
  const call = async (name: string, args: Record<string, unknown>) => {
    const result = await client.callTool({ name, arguments: args });
    return {
      isError: result.isError === true,
      data: result.structuredContent,
      text: (result.content as { type: string; text: string }[])[0]?.text ?? "",
    };
  };
  return { ...engine, client, call };
}

describe("MCP server: what an agent sees", () => {
  it("lists the engine's agent tools, each with input and output schemas", async () => {
    const { client } = await connect();
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name)).toEqual([
      "verify_ownership",
      "crash_test",
      "get_status",
      "get_fix_plan",
      "recrash",
    ]);
    for (const tool of tools) {
      expect(tool.inputSchema.type).toBe("object");
      expect(tool.outputSchema?.type).toBe("object");
      expect(tool.description?.length).toBeGreaterThan(40);
    }
  });

  it("explains the loop and the early-access limits on connect", async () => {
    const { client } = await connect();
    expect(client.getInstructions()).toBe(INSTRUCTIONS);
    expect(INSTRUCTIONS).toContain(EARLY_ACCESS);
    expect(client.getServerVersion()).toMatchObject({ name: "crashdummy" });
  });

  it("offers passive mode only: no full mode, no accounts, no authorization", async () => {
    const { client } = await connect();
    const crashTest = (await client.listTools()).tools.find((t) => t.name === "crash_test");
    const props = crashTest?.inputSchema.properties as Record<string, { const?: string }>;
    expect(Object.keys(props)).not.toContain("accountsFile");
    expect(Object.keys(props)).not.toContain("authorization");
    expect(props.mode?.const).toBe("passive");
    expect(crashTest?.description).toContain("Early access: passive crash tests only");
  });
});

describe("MCP server: the agent loop, end to end", () => {
  it("verify_ownership → crash_test → get_fix_plan → recrash", async () => {
    const { call, site } = await connect();

    const pending = await call("verify_ownership", { url: APP });
    expect(pending).toMatchObject({ isError: false, data: { verified: false } });
    // The owner publishes the token, as the instructions say.
    site.state.token = (pending.data as { token: string }).token;
    expect(await call("verify_ownership", { url: APP })).toMatchObject({
      data: { verified: true, method: "well-known" },
    });

    const crash = await call("crash_test", { url: APP, builder: "lovable" });
    expect(crash.isError).toBe(false);
    const { scanId, summary } = CrashTestOutput.parse(crash.data);
    expect(summary?.rating.stars).toBe(1);
    expect(JSON.parse(crash.text)).toEqual(crash.data); // text mirrors the structured result

    const plan = await call("get_fix_plan", { scanId });
    expect(GetFixPlanOutput.parse(plan.data).markdown).toContain("## For the coding agent");

    site.state.leaky = false;
    const recrash = await call("recrash", { scanId });
    const diff = RecrashOutput.parse(recrash.data).diff;
    // Fixed only with proof (#36): the re-crash saw /data refused.
    expect(diff?.fixed).toMatchObject([
      { checkId: "test.leak", proof: { observed: "signed out: 401" } },
    ]);
    expect(diff?.unverified).toEqual([]);
  });
});

describe("MCP server: refusals come back as typed errors with a hint", () => {
  it("an unverified app gets the token and the steps, and no request to the app's data", async () => {
    const { call, site } = await connect();
    const result = await call("crash_test", { url: APP });
    expect(result.isError).toBe(true);
    expect(JSON.parse(result.text)).toMatchObject({
      code: "not-verified",
      hint: expect.stringContaining("crashdummy-verify") as string,
    });
    expect(site.state.calls.filter((c) => c.includes("/data"))).toEqual([]);
  });

  it("full mode is refused, with the early-access reason", async () => {
    const { call, verify } = await connect();
    await verify();
    const result = await call("crash_test", { url: APP, mode: "full" });
    expect(result.isError).toBe(true);
    expect(JSON.parse(result.text)).toMatchObject({
      code: "invalid-input",
      message: expect.stringContaining("mode") as string,
      hint: EARLY_ACCESS,
    });
  });

  it("accounts and authorizations are refused, not silently ignored", async () => {
    const { call, verify } = await connect();
    await verify();
    for (const extra of [{ accountsFile: "accounts.json" }, { authorization: {} }]) {
      const result = await call("crash_test", { url: APP, ...extra });
      expect(result.isError).toBe(true);
      expect(JSON.parse(result.text)).toMatchObject({ code: "invalid-input" });
    }
  });

  it("a full-mode scan made elsewhere can't be re-crashed over MCP", async () => {
    const engine = makeEngine();
    await engine.verify();
    // A full scan the owner ran with the CLI. The test engine has no sign-in provider, so it runs
    // without sessions, but it's recorded as full mode, which is all this guard looks at.
    writeFileSync(
      join(engine.cwd, "accounts.json"),
      JSON.stringify({
        dummyA: { email: "dummy-a@app.test", password: "a" },
        dummyB: { email: "dummy-b@app.test", password: "b" },
      }),
    );
    const full = await engine.engine.crashTest({
      url: APP,
      mode: "full",
      accountsFile: "accounts.json",
      authorization: {
        origin: APP,
        signedBy: "Owner",
        signedAt: "2026-11-20T09:00:00Z",
        statement: "I own this app.",
      },
    });
    expect(engine.engine.getStatus({ scanId: full.scanId }).mode).toBe("full");

    const { call, site } = await connect(engine);
    const before = site.state.calls.length;
    const result = await call("recrash", { scanId: full.scanId });
    expect(result.isError).toBe(true);
    expect(JSON.parse(result.text)).toMatchObject({
      code: "invalid-input",
      hint: expect.stringContaining(`${CLI_COMMAND} recrash`) as string,
    });
    expect(site.state.calls.length).toBe(before); // refused before any request
  });

  it("an unknown tool or a malformed scanId is a typed error", async () => {
    const { call } = await connect();
    expect(JSON.parse((await call("delete_everything", {})).text)).toMatchObject({
      code: "invalid-input",
    });
    expect(JSON.parse((await call("get_status", { scanId: "nope" })).text)).toMatchObject({
      code: "invalid-input",
    });
  });
});
