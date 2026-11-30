// Bundles the CLI and the MCP server into self-contained files for the npm package (M1a). The
// workspace packages are private, so they're compiled in; only playwright-core stays a runtime
// dependency (it manages its own browser downloads and must not be bundled).
//
// Licenses travel with the code: the CLI wrapper is MIT (LICENSE), the bundled engine is
// FSL-1.1-ALv2 (bundle/LICENSE-ENGINE.md), and every third-party package compiled in keeps its
// notice (bundle/THIRD-PARTY-NOTICES.md). See LICENSING.md at the repository root.
import { execFileSync } from "node:child_process";
import { build } from "esbuild";
import { copyFileSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));

/** The commit this bundle is built from, baked in (an installed bundle must never ask git). */
function buildInfo() {
  try {
    const git = (args) => execFileSync("git", ["-C", root, ...args], { encoding: "utf8" }).trim();
    const commit = git(["rev-parse", "HEAD"]).slice(0, 12).toLowerCase();
    const dirty = git(["status", "--porcelain", "--untracked-files=no"]) !== "";
    return { commit, ...(dirty ? { dirty: true } : {}) };
  } catch {
    return {};
  }
}

const common = {
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node24",
  external: Object.keys(pkg.dependencies ?? {}),
  // Some bundled CommonJS code calls require(): give ESM output a real one.
  banner: {
    js: [
      "import { createRequire as __cdRequire } from 'node:module';",
      "const require = __cdRequire(import.meta.url);",
    ].join("\n"),
  },
  define: { __CRASHDUMMY_BUNDLE_BUILD__: JSON.stringify(buildInfo()) },
  // Notices are collected whole into THIRD-PARTY-NOTICES.md below.
  legalComments: "none",
  metafile: true,
  logLevel: "warning",
};

/** Each bundle says what it is and under which licenses. */
const banner = (what) => ({
  js: `${common.banner.js}\n/*! Crash Dummy ${what} (@crashdummy-dev/cli). Wrapper code: MIT (LICENSE). Bundled Crash Dummy engine: FSL-1.1-ALv2 (bundle/LICENSE-ENGINE.md); this bundle as a whole is also subject to FSL-1.1-ALv2, including Competing Use. Third-party components keep their own licenses (bundle/THIRD-PARTY-NOTICES.md). */`,
});

// Start clean: a bundle from an older name or build must never linger next to the new ones.
rmSync(join(root, "bundle"), { recursive: true, force: true });

const results = [
  await build({
    ...common,
    banner: banner("CLI"),
    entryPoints: [join(root, "dist/bin.js")],
    outfile: join(root, "bundle/crashdummy-dev.js"),
  }),
  await build({
    ...common,
    banner: banner("MCP server"),
    entryPoints: [join(root, "node_modules/@crashdummy/mcp/dist/bin.js")],
    outfile: join(root, "bundle/crashdummy-dev-mcp.js"),
  }),
];

// The engine's license travels with the bundled engine code.
copyFileSync(join(root, "../../packages/core/LICENSE.md"), join(root, "bundle/LICENSE-ENGINE.md"));

// Every third-party package compiled into the bundles, keyed by name@version, with its license
// text and any NOTICE file: MIT, Apache and similar licenses require them to ship with every copy.
// A copyleft license (GPL, LGPL, AGPL, MPL) fails the build: it can't be bundled into this
// package under its licenses (M1b legal review).
const COPYLEFT = /\b(?:A?GPL|LGPL|MPL)\b|GNU (?:Affero |Lesser )?General Public|Mozilla Public/i;
const packages = new Map();
for (const { metafile } of results) {
  for (const input of Object.keys(metafile.inputs)) {
    const parts = input.split(/[\\/]/);
    const at = parts.lastIndexOf("node_modules");
    if (at < 0) continue;
    const scoped = parts[at + 1]?.startsWith("@");
    const name = scoped ? `${parts[at + 1]}/${parts[at + 2]}` : parts[at + 1];
    if (name === undefined || name.startsWith("@crashdummy/")) continue;
    const relDir = parts.slice(0, at + (scoped ? 3 : 2)).join("/");
    const dir = isAbsolute(relDir) ? relDir : join(process.cwd(), relDir);
    const meta = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
    packages.set(`${name}@${String(meta.version)}`, { dir, meta });
  }
}
const licenseOf = (meta) =>
  typeof meta.license === "string"
    ? meta.license
    : (meta.licenses ?? []).map((l) => l.type).join(" OR ") || "UNKNOWN";
const notices = [
  "# Third-party notices",
  "",
  "The bundles in this package include the following packages, under their own licenses.",
  "",
];
for (const [key, { dir, meta }] of [...packages].sort(([a], [b]) => a.localeCompare(b))) {
  const files = readdirSync(dir);
  const licenseFile = files.find((f) => /^(?:licen[cs]e|copying)(?:[.-]|$)/i.test(f));
  if (licenseFile === undefined) {
    throw new Error(`no license file in ${relative(root, dir)}: its notice can't ship`);
  }
  const license = licenseOf(meta);
  const text = readFileSync(join(dir, licenseFile), "utf8").trim();
  if (COPYLEFT.test(license) || COPYLEFT.test(text.slice(0, 400))) {
    throw new Error(`${key} is under a copyleft license (${license}): it can't be bundled`);
  }
  notices.push(`## ${key} (${license})`, "", "```", text, "```", "");
  for (const notice of files.filter((f) => /^notice(?:[.-]|$)/i.test(f))) {
    notices.push(
      `### ${key}: ${notice}`,
      "",
      "```",
      readFileSync(join(dir, notice), "utf8").trim(),
      "```",
      "",
    );
  }
}
writeFileSync(join(root, "bundle/THIRD-PARTY-NOTICES.md"), notices.join("\n"));
