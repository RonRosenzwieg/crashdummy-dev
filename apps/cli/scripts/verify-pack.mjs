// Runs before `npm pack` / `npm publish` (prepack, after the build): the tarball must never ship
// without its bins, the engine license or the third-party notices (PR #52 review: a pack from a
// pristine checkout shipped only LICENSE, README and package.json).
import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const REQUIRED = [
  "bundle/crashdummy-dev.js",
  "bundle/crashdummy-dev-mcp.js",
  "bundle/LICENSE-ENGINE.md",
  "bundle/THIRD-PARTY-NOTICES.md",
  "LICENSE",
  "README.md",
];

/** What's missing or wrong in the package dir `root`; empty when it can be packed. */
export function packProblems(root) {
  const problems = REQUIRED.filter(
    (f) => !existsSync(join(root, f)) || statSync(join(root, f)).size === 0,
  ).map((f) => `${f} is missing or empty`);
  const license = join(root, "LICENSE");
  if (existsSync(license) && !readFileSync(license, "utf8").startsWith("LICENSE SCOPE NOTICE")) {
    problems.push("LICENSE doesn't start with the LICENSE SCOPE NOTICE");
  }
  return problems;
}

const invoked = process.argv[1] === undefined ? undefined : realpathSync(resolve(process.argv[1]));
if (invoked === realpathSync(fileURLToPath(import.meta.url))) {
  const problems = packProblems(join(dirname(fileURLToPath(import.meta.url)), ".."));
  if (problems.length > 0) {
    console.error(`✗ refusing to pack @crashdummy-dev/cli:\n  ${problems.join("\n  ")}`);
    process.exit(1);
  }
}
