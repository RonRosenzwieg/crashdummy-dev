import { describe, expect, it } from "vitest";
import { InvalidTargetError, isLoopbackHostname, parseTarget } from "./target.js";

describe("parseTarget", () => {
  it("normalizes a URL to its origin and drops the fragment", () => {
    expect(parseTarget("https://taskly.example/dashboard?x=1#top")).toEqual({
      url: "https://taskly.example/dashboard?x=1",
      origin: "https://taskly.example",
      hostname: "taskly.example",
      isLoopback: false,
    });
  });

  it("keeps non-default ports in the origin", () => {
    expect(parseTarget("http://127.0.0.1:4101").origin).toBe("http://127.0.0.1:4101");
  });

  it.each(["ftp://example.test", "file:///etc/passwd", "javascript:alert(1)", "not a url", ""])(
    "rejects %j",
    (input) => {
      expect(() => parseTarget(input)).toThrow(InvalidTargetError);
    },
  );

  it("rejects URLs with embedded credentials", () => {
    expect(() => parseTarget("https://user:pass@example.test")).toThrow(/credentials/);
  });
});

describe("isLoopbackHostname", () => {
  it.each(["localhost", "app.localhost", "127.0.0.1", "127.8.9.10", "[::1]", "::1", "LOCALHOST"])(
    "%s is loopback",
    (host) => {
      expect(isLoopbackHostname(host)).toBe(true);
    },
  );

  it.each(["10.0.0.1", "192.168.1.1", "example.test", "127.0.0.1.nip.io", "localhost.evil.test"])(
    "%s is not loopback",
    (host) => {
      expect(isLoopbackHostname(host)).toBe(false);
    },
  );
});
