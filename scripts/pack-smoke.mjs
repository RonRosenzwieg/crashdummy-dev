// Packs the `@crashdummy-dev/cli` npm package and proves the tarball works on its own: installs it
// into an empty directory with npm, then runs `crashdummy-dev` against a local app it owns, and
// starts `crashdummy-dev-mcp` over stdio. Publishes nothing. Run after `pnpm turbo run build`.
//
//   node scripts/pack-smoke.mjs
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";

const repo = new URL("..", import.meta.url).pathname;
const work = mkdtempSync(join(tmpdir(), "crashdummy-pack-"));
const fail = (message) => {
  console.error(`✗ ${message}`);
  process.exit(1);
};
const ok = (message) => console.log(`✓ ${message}`);

try {
  // 1. Pack, exactly as `npm publish` would (without publishing).
  execFileSync("pnpm", ["--filter", "@crashdummy-dev/cli", "pack", "--pack-destination", work], {
    cwd: repo,
    stdio: ["ignore", "ignore", "inherit"],
  });
  const tarball = readdirSync(work).find((f) => f.endsWith(".tgz"));
  if (tarball === undefined) fail("pnpm pack produced no tarball");
  const tgz = join(work, tarball);

  // 2. Only the bundle, the manifest and the README ship: no sources, maps or workspace links.
  const files = execFileSync("tar", ["-tzf", tgz], { encoding: "utf8" }).trim().split("\n");
  const allowed =
    /^package\/(?:package\.json|README\.md|LICENSE|bundle\/(?:crashdummy-dev(?:-mcp)?\.js|LICENSE-ENGINE\.md|THIRD-PARTY-NOTICES\.md))$/;
  const extra = files.filter((f) => !allowed.test(f));
  if (extra.length > 0) fail(`unexpected files in the tarball: ${extra.join(", ")}`);
  const manifest = JSON.parse(
    execFileSync("tar", ["-xzOf", tgz, "package/package.json"], { encoding: "utf8" }),
  );
  if (JSON.stringify(manifest.dependencies ?? {}).includes("workspace:")) {
    fail("a runtime dependency points at the workspace");
  }
  if (Object.keys(manifest.dependencies ?? {}).some((d) => d.startsWith("@crashdummy/"))) {
    fail("a private @crashdummy package is a runtime dependency");
  }
  // The wrapper is MIT; the bundled engine is FSL-1.1-ALv2 (LICENSING.md). Both texts ship.
  if (manifest.license !== "MIT AND FSL-1.1-ALv2") fail(`license is ${String(manifest.license)}`);
  for (const file of [
    "package/LICENSE",
    "package/bundle/LICENSE-ENGINE.md",
    "package/bundle/THIRD-PARTY-NOTICES.md",
  ]) {
    if (!files.includes(file)) fail(`${file} is missing from the tarball`);
  }
  if (manifest.engines?.node === undefined) fail("no engines.node");
  // M1b: the license scope notice heads LICENSE, and each bundle names itself and its licenses.
  const license = execFileSync("tar", ["-xzOf", tgz, "package/LICENSE"], { encoding: "utf8" });
  if (!license.startsWith("LICENSE SCOPE NOTICE") || !license.includes("MIT License")) {
    fail("LICENSE lacks the scope notice or the MIT text");
  }
  for (const [file, what] of [
    ["package/bundle/crashdummy-dev.js", "Crash Dummy CLI"],
    ["package/bundle/crashdummy-dev-mcp.js", "Crash Dummy MCP server"],
  ]) {
    const head = execFileSync("tar", ["-xzOf", tgz, file], {
      encoding: "utf8",
      maxBuffer: 64 * 1024 * 1024,
    }).slice(0, 1000);
    if (!head.includes(`/*! ${what} (@crashdummy-dev/cli)`) || !head.includes("FSL-1.1-ALv2")) {
      fail(`${file} lacks its license banner`);
    }
  }
  ok(
    `${tarball}: ${String(files.length)} files, runtime deps ${JSON.stringify(manifest.dependencies)}`,
  );

  // 3. A clean directory, installed with plain npm, like a user would.
  const app = join(work, "user");
  execFileSync("mkdir", ["-p", app]);
  execFileSync("npm", ["init", "-y"], { cwd: app, stdio: "ignore" });
  execFileSync("npm", ["install", "--no-audit", "--no-fund", tgz], { cwd: app, stdio: "inherit" });
  const npx = (args, extra = {}) =>
    spawnSync("npx", ["--no-install", ...args], { cwd: app, encoding: "utf8", ...extra });

  if (manifest.name !== "@crashdummy-dev/cli") fail(`package name is ${String(manifest.name)}`);
  if (manifest.private === true) fail("the package is still private");
  if (manifest.publishConfig?.access !== "public" || manifest.publishConfig?.tag !== "alpha") {
    fail("publishConfig must be access public, tag alpha");
  }
  const version = npx(["crashdummy-dev", "--version"]);
  if (version.status !== 0 || !version.stdout.startsWith(manifest.version)) {
    fail(`crashdummy-dev --version: ${version.stdout}${version.stderr}`);
  }
  ok(`crashdummy-dev --version → ${version.stdout.trim()}`);

  // 4. A local app the test owns: it serves whatever token `verify init` issued.
  let token = "";
  const server = createServer((req, res) => {
    if (req.url === "/.well-known/crashdummy.txt") {
      res.writeHead(200, { "content-type": "text/plain" }).end(token);
      return;
    }
    if (req.url === "/") {
      res
        .writeHead(200, { "content-type": "text/html" })
        .end("<!doctype html><title>Smoke</title><p>ok</p>");
      return;
    }
    res.writeHead(404).end();
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${String(server.address().port)}`;
  const run = (args) =>
    new Promise((resolve) => {
      const child = spawn("npx", ["--no-install", ...args], { cwd: app });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (d) => (stdout += d));
      child.stderr.on("data", (d) => (stderr += d));
      child.on("close", (status) => resolve({ status, stdout, stderr }));
    });
  try {
    const init = await run(["crashdummy-dev", "verify", "init", url]);
    token = /cd-verify-[0-9a-f]{32}/.exec(init.stdout)?.[0] ?? "";
    if (token === "") fail(`verify init printed no token: ${init.stdout}${init.stderr}`);
    const scan = await run([
      "crashdummy-dev",
      "scan",
      url,
      "--json",
      "--fail-on-incomplete",
      "--markdown",
      join(app, "summary.md"),
    ]);
    if (scan.status !== 0) fail(`scan exited ${String(scan.status)}: ${scan.stdout}${scan.stderr}`);
    const out = JSON.parse(scan.stdout);
    if (out.state !== "finished") fail(`scan state ${String(out.state)}`);
    if (out.summary.rating.incomplete !== undefined) fail("the smoke scan's rating is incomplete");
    const summary = readFileSync(join(app, "summary.md"), "utf8");
    if (!summary.includes("## Crash Dummy") || !summary.includes("✅ **Passed**")) {
      fail(`unexpected summary:\n${summary}`);
    }
    ok(`crashdummy-dev scan → ${String(out.summary.rating.stars)}/5, complete, summary written`);
  } finally {
    server.close();
  }

  // 5. The MCP server answers `initialize` over stdio.
  const mcp = spawn("npx", ["--no-install", "crashdummy-dev-mcp"], { cwd: app });
  const reply = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("no MCP reply in 30 s")), 30_000);
    let buffer = "";
    mcp.stdout.on("data", (d) => {
      buffer += d;
      if (buffer.includes("\n")) {
        clearTimeout(timer);
        resolve(buffer.split("\n")[0]);
      }
    });
    mcp.stdin.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-06-18",
          capabilities: {},
          clientInfo: { name: "pack-smoke", version: "0" },
        },
      })}\n`,
    );
  }).finally(() => mcp.kill());
  const info = JSON.parse(reply).result?.serverInfo;
  if (info?.name !== "crashdummy") fail(`unexpected MCP reply: ${reply}`);
  ok(`crashdummy-dev-mcp → serverInfo ${info.name} ${info.version}`);
} finally {
  rmSync(work, { recursive: true, force: true });
}
