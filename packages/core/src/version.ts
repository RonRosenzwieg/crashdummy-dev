import { execFileSync } from "node:child_process";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";

export const ENGINE_NAME = "crashdummy";

/** How a user runs the published CLI: the npm package and its bin (M1b: `crashdummy` is taken on npm). */
export const NPM_PACKAGE = "@crashdummy-dev/cli";
export const CLI_COMMAND = `npx --package ${NPM_PACKAGE}@alpha crashdummy-dev`;

/** The fixed line every summary and fix plan carries (M1b legal review). */
export const SCOPE_DISCLAIMER =
  "Automated point-in-time checks only — not a security audit or guarantee.";

/** The first sentence of "Authorized use": in `scan --help` and the Action's description. */
export const AUTHORIZED_USE =
  "Scan only what you own or are explicitly authorized to test, including discovered backends and test accounts.";
/** Kept equal to the `crashdummy` package's version (a CLI test checks it). */
export const ENGINE_VERSION = "0.1.0-alpha.0";

/**
 * Set by the npm bundle (apps/cli/scripts/bundle.mjs) to the commit it was built from. An
 * installed package must never ask git: it would report the user's own repository's commit.
 */
declare const __CRASHDUMMY_BUNDLE_BUILD__: { commit?: string; dirty?: true } | undefined;

/** Which engine produced a report: semver plus the exact commit, so a lab result is reproducible. */
export interface EngineBuild {
  name: string;
  version: string;
  /** The commit the engine was built from, 12 hex characters. Absent when it can't be known. */
  commit?: string;
  /** Present when the engine ran with uncommitted changes: the commit alone doesn't reproduce it. */
  dirty?: true;
}

/** Set by the hosted engine and CI, where there's no git checkout: `CRASHDUMMY_BUILD_COMMIT=<sha>`. */
export const BUILD_COMMIT_ENV = "CRASHDUMMY_BUILD_COMMIT";

const COMMIT = /^[0-9a-f]{7,40}$/i;

type Git = (args: readonly string[]) => string;

/**
 * Resolves the engine build once per process. The environment wins (a deployed build); otherwise
 * the git checkout the engine runs from (local development), with `dirty` when tracked files
 * differ from the commit. Never throws: without either, the report just has no commit.
 */
export function resolveEngineBuild(
  env: Readonly<Record<string, string | undefined>> = process.env,
  git: Git = gitHere,
): EngineBuild {
  const base = { name: ENGINE_NAME, version: ENGINE_VERSION };
  if (typeof __CRASHDUMMY_BUNDLE_BUILD__ !== "undefined")
    return { ...base, ...__CRASHDUMMY_BUNDLE_BUILD__ };
  const fromEnv = env[BUILD_COMMIT_ENV]?.trim();
  if (fromEnv !== undefined && COMMIT.test(fromEnv)) {
    return { ...base, commit: fromEnv.slice(0, 12).toLowerCase() };
  }
  try {
    const head = git(["rev-parse", "HEAD"]).trim();
    if (!COMMIT.test(head)) return base;
    const dirty = git(["status", "--porcelain", "--untracked-files=no"]).trim() !== "";
    return { ...base, commit: head.slice(0, 12).toLowerCase(), ...(dirty ? { dirty: true } : {}) };
  } catch {
    return base;
  }
}

/** "0.0.0 (3f2a9c1b7d4e)", "0.0.0 (3f2a9c1b7d4e, dirty)" or "0.0.0". */
export function formatEngineBuild(build: EngineBuild): string {
  if (build.commit === undefined) return build.version;
  return `${build.version} (${build.commit}${build.dirty ? ", dirty" : ""})`;
}

let cached: EngineBuild | undefined;

export function engineBuild(): EngineBuild {
  cached ??= resolveEngineBuild();
  return cached;
}

function gitHere(args: readonly string[]): string {
  return execFileSync("git", ["-C", dirname(fileURLToPath(import.meta.url)), ...args], {
    encoding: "utf8",
    timeout: 2_000,
    stdio: ["ignore", "pipe", "ignore"],
  });
}
