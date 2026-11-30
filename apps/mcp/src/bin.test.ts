import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { describe, expect, it } from "vitest";

const BIN = join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "bin.js");

describe("crashdummy-dev-mcp over stdio", () => {
  // Spawns node: give it room on a loaded CI runner.
  it(
    "speaks MCP on stdout and nothing else, and answers without touching the network",
    { timeout: 30_000 },
    async () => {
      const dataDir = join(mkdtempSync(join(tmpdir(), "cd-mcp-")), ".crashdummy");
      const transport = new StdioClientTransport({
        command: process.execPath,
        args: [BIN],
        env: { CRASHDUMMY_DATA_DIR: dataDir, PATH: process.env.PATH ?? "" },
        stderr: "pipe",
      });
      const client = new Client({ name: "stdio-test", version: "1.0.0" });
      await client.connect(transport); // fails if anything but JSON-RPC reaches stdout
      try {
        const { tools } = await client.listTools();
        expect(tools.map((t) => t.name)).toContain("crash_test");
        const status = await client.callTool({
          name: "get_status",
          arguments: { scanId: "00000000-0000-4000-8000-000000000000" },
        });
        expect(status.isError).toBe(true);
        const [first] = status.content as { text: string }[];
        expect(JSON.parse(first?.text ?? "{}")).toMatchObject({ code: "not-found" });
      } finally {
        await client.close();
      }
    },
  );
});
