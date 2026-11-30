import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["src/**/*.test.ts"],
    environment: "node",
    // Real Chromium runs in the browser tests.
    testTimeout: 30_000,
    hookTimeout: 60_000,
  },
});
