import { Finding, type CollectedAsset } from "@crashdummy/core";
import { createCheckHarness } from "@crashdummy/core/testing";
import { describe, expect, it } from "vitest";
import { findSecrets, SECRETS_CHECK_ID, secretsCheck } from "./check.js";

// Every fake secret is assembled at runtime, so no secret-shaped literal lives in the repo.
const j = (...parts: string[]) => parts.join("");
const jwt = (payload: Record<string, unknown>) => {
  const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${enc({ alg: "HS256", typ: "JWT" })}.${enc(payload)}.${"s".repeat(43)}`;
};
const FUTURE = 1983812996;
const SERVICE_ROLE = jwt({ iss: "supabase-demo", role: "service_role", exp: FUTURE });
const ANON = jwt({ iss: "supabase-demo", role: "anon", exp: FUTURE });

const asset = (body: string, path = "/assets/index-AbC.js"): CollectedAsset => ({
  path,
  url: `http://127.0.0.1:4101${path}`,
  contentType: "text/javascript",
  body,
});

async function run(...assets: CollectedAsset[]) {
  const harness = createCheckHarness({ checkId: SECRETS_CHECK_ID });
  const ctx = harness.checkContext({
    stack: {
      backends: [],
      technologies: [],
      assets: [],
      hints: { tables: [], buckets: [], rpcs: [] },
    },
    assets,
    backends: [],
  });
  const findings = await secretsCheck.run(ctx);
  for (const f of findings) Finding.parse(f);
  return { findings, harness };
}

describe("secrets.leaked-keys: true positives", () => {
  it("reports a Supabase service_role JWT as Totaled, with a masked key and an impact frame", async () => {
    const { findings, harness } = await run(
      asset(`var s=\`${SERVICE_ROLE}\`;`, "/assets/admin-X1.js"),
    );
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      severity: "totaled",
      confidence: "confirmed",
      title: "Supabase service_role key is public",
      location: "Supabase service_role key in /assets/admin-X1.js",
    });
    expect(findings[0]?.evidence.events).toMatchObject([
      {
        actor: "anonymous",
        impact: true,
        action: { kind: "step", detail: "/assets/admin-X1.js" },
        result: { note: "eyJhbGc…" },
      },
    ]);
    // The key itself never appears in the finding, the fix or the timeline.
    expect(JSON.stringify(findings)).not.toContain(SERVICE_ROLE);
    expect(JSON.stringify(harness.recorder.events)).not.toContain(SERVICE_ROLE);
    // Agent-first: rotate first, then remove.
    expect(findings[0]?.fix.generic).toMatch(/^Rotate/);
    expect(findings[0]?.fix.changes.map((c) => c.kind)).toEqual(["secret", "env", "file"]);
  });

  it.each([
    ["Supabase secret key", j("sb_", "secret_", "N7UND0UgjKTVK-Uodkm0Hg"), "totaled", "confirmed"],
    ["Stripe live secret key", j("sk_", "live_", "51HxYzAbCdEfGhIjKlMnOp"), "totaled", "confirmed"],
    ["Stripe live secret key", j("rk_", "live_", "51HxYzAbCdEfGhIjKlMnOp"), "totaled", "confirmed"],
    ["Stripe test secret key", j("sk_", "test_", "51HxYzAbCdEfGhIjKlMnOp"), "dent", "confirmed"],
    ["Stripe webhook signing secret", j("whsec_", "a".repeat(32)), "crash", "confirmed"],
    ["Anthropic API key", j("sk-", "ant-", "api03-", "x".repeat(40)), "crash", "confirmed"],
    ["OpenAI API key", j("sk-", "proj-", "x".repeat(40)), "crash", "confirmed"],
    ["OpenAI API key (legacy format)", j("sk-", "A1".repeat(24)), "crash", "likely"],
    ["Resend API key", j("re_", "AbCd1234_", "x".repeat(24)), "crash", "confirmed"],
    ["GitHub token", j("gh", "p_", "a".repeat(36)), "crash", "confirmed"],
    ["AWS access key ID", j("AK", "IA", "ABCDEFGHIJKLMNOP"), "crash", "likely"],
  ])("reports a %s", async (label, secret, severity, confidence) => {
    const { findings } = await run(asset(`const k="${secret}";`));
    expect(findings.map((f) => [f.title, f.severity, f.confidence])).toEqual([
      [`${label} is public`, severity, confidence],
    ]);
  });

  it("finds secrets in inline scripts too", async () => {
    const { findings } = await run(
      asset(`window.cfg={k:"${j("sk_", "live_", "x".repeat(24))}"}`, "/#inline-1"),
    );
    expect(findings[0]?.location).toBe("Stripe live secret key in /#inline-1");
  });

  it("marks an expired service_role JWT as likely", () => {
    const expired = jwt({ iss: "supabase", role: "service_role", exp: 1_600_000_000 });
    const [hit] = findSecrets([asset(expired)], 1_800_000_000);
    expect(hit?.pattern.confidence).toBe("likely");
  });

  it("reports one finding per distinct secret, even if it appears in several chunks", async () => {
    const { findings } = await run(
      asset(SERVICE_ROLE, "/assets/a.js"),
      asset(SERVICE_ROLE, "/assets/b.js"),
    );
    expect(findings).toHaveLength(1);
  });

  it("keeps the finding id stable when the build renames the chunk", async () => {
    const before = await run(asset(SERVICE_ROLE, "/assets/admin-OLD.js"));
    const after = await run(asset(SERVICE_ROLE, "/assets/admin-NEW.js"));
    expect(after.findings[0]?.id).toBe(before.findings[0]?.id);
    const rotated = await run(
      asset(
        jwt({ iss: "supabase-demo", role: "service_role", exp: FUTURE + 1 }),
        "/assets/admin-NEW.js",
      ),
    );
    expect(rotated.findings[0]?.id).not.toBe(before.findings[0]?.id);
  });
});

describe("secrets.leaked-keys: no false positives", () => {
  it.each([
    ["the anon key", `createClient("http://127.0.0.1:56321","${ANON}")`],
    ["a Supabase publishable key", `"${j("sb_", "publishable_", "ACJWlzQHlZjBrEguHvfOxg")}"`],
    ["a Stripe publishable key", `"${j("pk_", "live_", "51HxYzAbCdEfGhIjKlMnOp")}"`],
    [
      "supabase-js prefix checks",
      `if(e.startsWith("sb_secret_"))throw Error("never use sb_secret_ keys in the browser")`,
    ],
    ["a CSS class and a short sk- string", `<div class="sk-button sk-loading">`],
    [
      "a non-Supabase service JWT",
      `"${jwt({ iss: "https://auth.example.test", role: "service_role" })}"`,
    ],
    ["placeholder text", `placeholder:"sk_live_..." ,doc:"set STRIPE_SECRET_KEY"`],
  ])("ignores %s", async (_name, body) => {
    const { findings, harness } = await run(asset(body));
    expect(findings).toEqual([]);
    expect(harness.recorder.events.map((e) => e.label)).toEqual([
      "inspects 1 script file(s) and finds no secrets",
    ]);
  });

  it("sends no requests at all", async () => {
    const { harness } = await run(asset(SERVICE_ROLE));
    expect(harness.sink.entries).toEqual([]);
  });
});
