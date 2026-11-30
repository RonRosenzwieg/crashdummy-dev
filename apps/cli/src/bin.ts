#!/usr/bin/env node
import { run } from "./cli.js";

const controller = new AbortController();
process.once("SIGINT", () => {
  process.stderr.write("\nStopping the crash test (kill switch)…\n");
  controller.abort(new Error("Ctrl-C"));
});

const code = await run(process.argv.slice(2), {
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
  signal: controller.signal,
  color: process.stdout.isTTY && process.env.NO_COLOR === undefined,
});
process.exitCode = code;
