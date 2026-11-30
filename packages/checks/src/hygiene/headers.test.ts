import { Finding } from "@crashdummy/core";
import { createCheckHarness } from "@crashdummy/core/testing";
import { describe, expect, it } from "vitest";
import { page, reconData } from "../test-helpers.js";
import { HEADERS_CHECK_ID, missingSecurityHeaders, securityHeadersCheck } from "./headers.js";

const SAFE = {
  "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
};

async function run(headers: Record<string, string>, body?: string, url?: string) {
  const harness = createCheckHarness({ checkId: HEADERS_CHECK_ID });
  const html = { ...page(headers, body), ...(url === undefined ? {} : { url }) };
  const findings = await securityHeadersCheck.run(harness.checkContext(reconData({ html })));
  for (const f of findings) Finding.parse(f);
  return { findings, harness };
}

const names = (headers: Record<string, string>, html = "", https = false) =>
  missingSecurityHeaders(new Headers(headers), html, https).map((m) => m.name);

describe("missingSecurityHeaders", () => {
  it("lists CSP, framing and nosniff when nothing is set", () => {
    expect(names({})).toEqual([
      "Content-Security-Policy",
      "X-Frame-Options",
      "X-Content-Type-Options",
    ]);
  });

  it("accepts frame-ancestors in the CSP header instead of X-Frame-Options", () => {
    expect(names(SAFE)).toEqual([]);
  });

  it("accepts X-Frame-Options DENY or SAMEORIGIN, in any case", () => {
    const base = {
      "content-security-policy": "default-src 'self'",
      "x-content-type-options": "nosniff",
    };
    expect(names({ ...base, "x-frame-options": "sameorigin" })).toEqual([]);
    expect(names({ ...base, "x-frame-options": "DENY" })).toEqual([]);
    // ALLOW-FROM is obsolete and ignored by browsers.
    expect(names({ ...base, "x-frame-options": "ALLOW-FROM https://a.example" })).toEqual([
      "X-Frame-Options",
    ]);
  });

  it("counts a <meta> CSP for CSP but not for framing (browsers ignore frame-ancestors there)", () => {
    const meta = `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; frame-ancestors 'none'">`;
    expect(names({ "x-content-type-options": "nosniff" }, meta)).toEqual(["X-Frame-Options"]);
  });

  it("does not count a report-only CSP", () => {
    expect(
      names({
        "content-security-policy-report-only": "default-src 'self'",
        "x-frame-options": "DENY",
        "x-content-type-options": "nosniff",
      }),
    ).toEqual(["Content-Security-Policy"]);
  });

  it("requires HSTS with a positive max-age only over https", () => {
    expect(names(SAFE, "", false)).toEqual([]);
    expect(names(SAFE, "", true)).toEqual(["Strict-Transport-Security"]);
    expect(names({ ...SAFE, "strict-transport-security": "max-age=0" }, "", true)).toEqual([
      "Strict-Transport-Security",
    ]);
    expect(names({ ...SAFE, "strict-transport-security": "max-age=31536000" }, "", true)).toEqual(
      [],
    );
  });
});

describe("hygiene.security-headers", () => {
  it("reports one confirmed Scratch for all missing headers, with a header change per header", async () => {
    const { findings, harness } = await run({});
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      checkId: HEADERS_CHECK_ID,
      severity: "scratch",
      confidence: "confirmed",
      location: "response headers of /",
    });
    expect(findings[0]?.fix.changes.map((c) => [c.kind, c.name])).toEqual([
      ["header", "Content-Security-Policy"],
      ["header", "X-Frame-Options"],
      ["header", "X-Content-Type-Options"],
    ]);
    expect(findings[0]?.evidence.events).toMatchObject([
      {
        actor: "anonymous",
        impact: true,
        result: { note: expect.stringContaining("X-Frame-Options") as string },
      },
    ]);
    // Reads the headers recon fetched: no request of its own.
    expect(harness.sink.entries).toHaveLength(0);
  });

  it("keeps the same finding id when the set of missing headers changes", async () => {
    const all = (await run({})).findings[0]?.id;
    const one = (await run({ "x-content-type-options": "nosniff", "x-frame-options": "DENY" }))
      .findings[0]?.id;
    expect(one).toBeDefined();
    expect(one).toBe(all);
  });

  it("reports nothing when the headers are in place", async () => {
    const { findings, harness } = await run(SAFE);
    expect(findings).toEqual([]);
    expect(harness.recorder.events).toMatchObject([
      { label: "finds the security headers in place" },
    ]);
  });

  it("asks for HSTS on an https app", async () => {
    const { findings } = await run(SAFE, undefined, "https://app.example/");
    expect(findings[0]?.fix.changes.map((c) => c.name)).toEqual(["Strict-Transport-Security"]);
  });

  it("reports nothing, and says why, when recon has no entry page", async () => {
    const harness = createCheckHarness({ checkId: HEADERS_CHECK_ID });
    expect(await securityHeadersCheck.run(harness.checkContext(reconData()))).toEqual([]);
    expect(harness.recorder.events).toMatchObject([{ result: { ok: false } }]);
  });
});
