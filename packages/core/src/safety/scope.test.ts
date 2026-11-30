import { describe, expect, it } from "vitest";
import { parseTarget } from "../schemas/target.js";
import { ScopeGuard, ScopeViolationError } from "./scope.js";

const publicTarget = parseTarget("https://taskly.example");
const localTarget = parseTarget("http://127.0.0.1:4101");

describe("ScopeGuard", () => {
  it("allows the verified origin and nothing else by default", () => {
    const guard = new ScopeGuard(publicTarget);
    expect(guard.check("https://taskly.example/assets/index.js")).toBeUndefined();
    expect(guard.check("https://evil.example.test/")).toMatch(/not in scope/);
    expect(guard.allowedOrigins).toEqual(["https://taskly.example"]);
  });

  it("treats a different scheme or port as a different origin", () => {
    const guard = new ScopeGuard(publicTarget);
    expect(guard.check("http://taskly.example/")).toMatch(/not in scope/);
    expect(guard.check("https://taskly.example:8443/")).toMatch(/not in scope/);
  });

  it("is not fooled by look-alike hosts", () => {
    const guard = new ScopeGuard(publicTarget);
    expect(guard.check("https://taskly.example.evil.test/")).toMatch(/not in scope/);
    expect(guard.check("https://evil.test/?u=https://taskly.example")).toMatch(/not in scope/);
  });

  it.each(["file:///etc/passwd", "ftp://taskly.example/", "not a url"])("rejects %s", (url) => {
    expect(new ScopeGuard(publicTarget).check(url)).toBeDefined();
  });

  it("rejects URLs with credentials even for the target origin", () => {
    expect(new ScopeGuard(publicTarget).check("https://a:b@taskly.example/")).toBe(
      "credentials in URL",
    );
  });

  it("assertAllowed throws a ScopeViolationError with the reason", () => {
    const guard = new ScopeGuard(publicTarget);
    expect(() => guard.assertAllowed("https://evil.example.test/")).toThrow(ScopeViolationError);
  });

  describe("admitBackend (the backend discovery rule)", () => {
    it("admits a Supabase project over https", () => {
      const guard = new ScopeGuard(publicTarget);
      expect(guard.admitBackend("supabase", "https://abcdefghijklmnopqrst.supabase.co")).toEqual({
        admitted: true,
        origin: "https://abcdefghijklmnopqrst.supabase.co",
      });
      expect(guard.check("https://abcdefghijklmnopqrst.supabase.co/rest/v1/")).toBeUndefined();
    });

    it("admits a Lovable Cloud project (Supabase run by Lovable) over https", () => {
      const guard = new ScopeGuard(publicTarget);
      const origin = "https://c--00000000-0000-0000-0000-000000000000-prod.lovable.cloud";
      expect(guard.admitBackend("supabase", origin)).toEqual({ admitted: true, origin });
      expect(guard.check(`${origin}/rest/v1/tasks`)).toBeUndefined();
    });

    it.each([
      [
        "a Lovable Cloud host over plain http",
        "http://c--00000000-0000-0000-0000-000000000000-prod.lovable.cloud",
      ],
      ["any other lovable.cloud host", "https://api.lovable.cloud"],
      ["a lovable.cloud host without the project UUID", "https://c--myapp-prod.lovable.cloud"],
      [
        "a lovable.cloud look-alike",
        "https://c--00000000-0000-0000-0000-000000000000-prod.lovable.cloud.evil.test",
      ],
      [
        "a nested subdomain",
        "https://x.c--00000000-0000-0000-0000-000000000000-prod.lovable.cloud",
      ],
      ["the app host itself pretending to be a backend", "https://lab-app.lovable.example"],
    ])("refuses %s", (_name, origin) => {
      const guard = new ScopeGuard(publicTarget);
      expect(guard.admitBackend("supabase", origin).admitted).toBe(false);
      expect(guard.check(`${origin}/rest/v1/`)).toBeDefined();
    });

    it.each([
      ["a non-Supabase host claiming to be Supabase", "https://api.evil.test"],
      ["a look-alike host", "https://abcdefgh.supabase.co.evil.test"],
      ["plain http to a hosted project", "http://abcdefghijklmnopqrst.supabase.co"],
      ["a loopback backend behind a public target", "http://127.0.0.1:54321"],
      ["localhost behind a public target", "http://localhost:54321"],
      ["a private network address", "http://10.0.0.5:8000"],
    ])("refuses %s", (_name, origin) => {
      const guard = new ScopeGuard(publicTarget);
      const admission = guard.admitBackend("supabase", origin);
      expect(admission.admitted).toBe(false);
      expect(guard.check(`${origin}/rest/v1/`)).toBeDefined();
    });

    it("admits a loopback backend only when the target is loopback too (local fixtures)", () => {
      const guard = new ScopeGuard(localTarget);
      expect(guard.admitBackend("supabase", "http://127.0.0.1:54321").admitted).toBe(true);
      expect(guard.check("http://127.0.0.1:54321/rest/v1/tasks")).toBeUndefined();
    });

    it("refuses hosted backends of kinds without a rule yet", () => {
      expect(
        new ScopeGuard(publicTarget).admitBackend("firebase", "https://x.firebaseio.com").admitted,
      ).toBe(false);
    });
  });
});
