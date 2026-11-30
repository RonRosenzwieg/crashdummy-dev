#!/usr/bin/env node
import { defaultChecks } from "@crashdummy/checks";
import { CLI_COMMAND } from "@crashdummy/core";
import { Engine } from "@crashdummy/engine";
import { httpRecon } from "@crashdummy/recon";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createMcpServer } from "./server.js";

// stdout carries the MCP protocol: nothing else may write to it. Diagnostics go to stderr.
// Early access runs the engine in this process, on the user's machine (passive scans need no
// browser). The hosted engine will replace only this constructor, never the tools.
const engine = new Engine({
  checks: defaultChecks(),
  recon: httpRecon(),
  cli: CLI_COMMAND,
  ...(process.env.CRASHDUMMY_DATA_DIR === undefined
    ? {}
    : { dataDir: process.env.CRASHDUMMY_DATA_DIR }),
});

const server = createMcpServer(engine);
await server.connect(new StdioServerTransport());
process.stderr.write("crashdummy MCP server ready on stdio\n");
