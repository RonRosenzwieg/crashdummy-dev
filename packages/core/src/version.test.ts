import { describe, expect, it } from "vitest";
import {
  BUILD_COMMIT_ENV,
  ENGINE_NAME,
  ENGINE_VERSION,
  engineBuild,
  formatEngineBuild,
  resolveEngineBuild,
} from "./version.js";

const SHA = "3f2a9c1b7d4e8f60a1b2c3d4e5f60718293a4b5c";

/** A fake `git` that answers rev-parse and status, or throws like a missing checkout. */
const git =
  (head: string, status = "") =>
  (args: readonly string[]) => {
    if (args[0] === "rev-parse") return `${head}\n`;
    if (args[0] === "status") return status;
    throw new Error(`unexpected git ${args.join(" ")}`);
  };
const noGit = () => {
  throw new Error("not a git repository");
};

describe("engine identity", () => {
  it("exposes a stable name and a semver version", () => {
    expect(ENGINE_NAME).toBe("crashdummy");
    expect(ENGINE_VERSION).toMatch(/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/); // semver, prerelease allowed
  });
});

describe("resolveEngineBuild (Lab #1: reports said 0.0.0 and nothing else)", () => {
  it("prefers the commit a deployed build is given, shortened and lower-cased", () => {
    expect(resolveEngineBuild({ [BUILD_COMMIT_ENV]: SHA.toUpperCase() }, noGit)).toEqual({
      name: "crashdummy",
      version: ENGINE_VERSION,
      commit: SHA.slice(0, 12),
    });
  });

  it("ignores a malformed environment value and falls back to git", () => {
    expect(resolveEngineBuild({ [BUILD_COMMIT_ENV]: "main" }, git(SHA)).commit).toBe(
      SHA.slice(0, 12),
    );
  });

  it("reads the git checkout, clean", () => {
    expect(resolveEngineBuild({}, git(SHA))).toEqual({
      name: "crashdummy",
      version: ENGINE_VERSION,
      commit: SHA.slice(0, 12),
    });
  });

  it("marks a run with uncommitted changes as dirty", () => {
    expect(resolveEngineBuild({}, git(SHA, " M packages/core/src/runner.ts\n"))).toMatchObject({
      commit: SHA.slice(0, 12),
      dirty: true,
    });
  });

  it("has no commit, and doesn't throw, without git or with a strange answer", () => {
    expect(resolveEngineBuild({}, noGit)).toEqual({ name: "crashdummy", version: ENGINE_VERSION });
    expect(resolveEngineBuild({}, git("fatal: not a repo"))).not.toHaveProperty("commit");
  });

  it("resolves this checkout's commit for real", () => {
    expect(engineBuild().commit).toMatch(/^[0-9a-f]{12}$/);
  });
});

describe("formatEngineBuild", () => {
  it.each([
    [{ name: "crashdummy", version: "0.0.0" }, "0.0.0"],
    [{ name: "crashdummy", version: "0.0.0", commit: "3f2a9c1b7d4e" }, "0.0.0 (3f2a9c1b7d4e)"],
    [
      { name: "crashdummy", version: "0.0.0", commit: "3f2a9c1b7d4e", dirty: true as const },
      "0.0.0 (3f2a9c1b7d4e, dirty)",
    ],
  ])("%j → %s", (build, text) => {
    expect(formatEngineBuild(build)).toBe(text);
  });
});
