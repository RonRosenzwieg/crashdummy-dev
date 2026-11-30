import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["src/**/*.test.ts", "test/**/*.test.ts"],
    environment: "node",
    // The build commit, as a deployed build gets it: resolving it from git has a 2 s timeout that
    // a loaded runner can miss, which made --version tests flaky. Core tests cover the git path.
    env: { CRASHDUMMY_BUILD_COMMIT: "0123456789abcdef0123456789abcdef01234567" },
  },
});
