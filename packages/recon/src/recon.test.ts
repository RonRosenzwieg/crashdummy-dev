import { Timeline } from "@crashdummy/core";
import { createCheckHarness, fakeTransport } from "@crashdummy/core/testing";
import { describe, expect, it } from "vitest";
import { httpRecon } from "./recon.js";
import { ADMIN_JS, ANON, INDEX_HTML, INDEX_JS, LOCAL_API, VENDOR_JS } from "./test-bundles.js";

const APP = "http://127.0.0.1:4101";
const js = (body: string) => ({
  status: 200,
  headers: { "content-type": "text/javascript" },
  body,
});

function site(
  overrides: Record<
    string,
    { status?: number; headers?: Record<string, string>; body?: string }
  > = {},
) {
  return fakeTransport({
    [`GET ${APP}/`]: { status: 200, headers: { "content-type": "text/html" }, body: INDEX_HTML },
    [`GET ${APP}/assets/index-AbC123.js`]: js(INDEX_JS),
    [`GET ${APP}/assets/vendor-Xyz789.js`]: js(VENDOR_JS),
    [`GET ${APP}/assets/admin-Def456.js`]: js(ADMIN_JS),
    ...overrides,
  });
}

describe("httpRecon", () => {
  it("collects the entry, preloaded and lazily imported chunks, and admits the app's Supabase", async () => {
    const transport = site();
    const harness = createCheckHarness({ target: APP, transport, checkId: "recon" });

    const data = await httpRecon().run(harness.reconContext);

    expect(data.assets.map((a) => a.path)).toEqual([
      "/#inline-1",
      "/assets/index-AbC123.js",
      "/assets/vendor-Xyz789.js",
      "/assets/admin-Def456.js",
    ]);
    expect(data.backends).toEqual([{ kind: "supabase", origin: LOCAL_API, publicKey: ANON }]);
    expect(harness.guard.check(`${LOCAL_API}/rest/v1/`)).toBeUndefined();
    expect(data.stack).toMatchObject({
      backends: [
        {
          kind: "supabase",
          origin: LOCAL_API,
          inScope: true,
          publicKeyMasked: "eyJhbGc…",
          foundIn: "/assets/index-AbC123.js",
        },
      ],
      technologies: ["supabase", "vite"],
      hints: { tables: ["profiles", "tasks"], buckets: ["attachments"], rpcs: ["set_pro"] },
    });
    expect(data.html?.status).toBe(200);
  });

  it("never fetches third-party scripts", async () => {
    const transport = site();
    await httpRecon().run(
      createCheckHarness({ target: APP, transport, checkId: "recon" }).reconContext,
    );
    expect(transport.calls.some((c) => c.includes("third-party"))).toBe(false);
  });

  it("keeps the real public key out of the serializable stack", async () => {
    const harness = createCheckHarness({ target: APP, transport: site(), checkId: "recon" });
    const data = await httpRecon().run(harness.reconContext);
    expect(JSON.stringify(data.stack)).not.toContain(ANON);
  });

  it("records a valid replay of what it did", async () => {
    const harness = createCheckHarness({ target: APP, transport: site(), checkId: "recon" });
    await httpRecon().run(harness.reconContext);
    const events = Timeline.parse(harness.recorder.events);
    expect(events.map((e) => e.label)).toEqual([
      "loads the app",
      "collects 3 script files",
      "finds the app's Supabase project",
    ]);
    expect(events[1]?.result.note).toBe("1 third-party script(s) not fetched");
  });

  it("skips SPA-fallback HTML served for a missing chunk", async () => {
    const transport = site({
      [`GET ${APP}/assets/admin-Def456.js`]: {
        status: 200,
        headers: { "content-type": "text/html" },
        body: "<!doctype html>",
      },
    });
    const data = await httpRecon().run(
      createCheckHarness({ target: APP, transport, checkId: "recon" }).reconContext,
    );
    expect(data.assets.map((a) => a.path)).not.toContain("/assets/admin-Def456.js");
  });

  it("accounts for a script that answered 503 instead of passing as if it had none (PR #35 review)", async () => {
    const transport = site({ [`GET ${APP}/assets/admin-Def456.js`]: { status: 503, body: "" } });
    const harness = createCheckHarness({ target: APP, transport, checkId: "recon" });
    const data = await httpRecon().run(harness.reconContext);
    expect(data.inconclusive).toEqual(["503"]);
    expect(data.assets.map((a) => a.path)).not.toContain("/assets/admin-Def456.js");
  });

  it("a 404 or an SPA fallback for a chunk is a real absence, not a gap", async () => {
    const transport = site({ [`GET ${APP}/assets/admin-Def456.js`]: { status: 404, body: "" } });
    const harness = createCheckHarness({ target: APP, transport, checkId: "recon" });
    const data = await httpRecon().run(harness.reconContext);
    expect(data.inconclusive).toBeUndefined();
  });

  it("does not admit a loopback backend found in a public app's bundle", async () => {
    const PUBLIC = "https://taskly.example.test";
    const transport = fakeTransport({
      [`GET ${PUBLIC}/`]: {
        status: 200,
        headers: { "content-type": "text/html" },
        body: `<script type="module" src="/assets/index.js"></script>`,
      },
      [`GET ${PUBLIC}/assets/index.js`]: js(`fa(\`${LOCAL_API}\`,\`${ANON}\`)`),
    });
    const harness = createCheckHarness({ target: PUBLIC, transport, checkId: "recon" });
    const data = await httpRecon().run(harness.reconContext);
    expect(data.backends).toEqual([]);
    expect(data.stack.backends).toMatchObject([{ origin: LOCAL_API, inScope: false }]);
    expect(harness.guard.check(`${LOCAL_API}/rest/v1/`)).toBeDefined();
  });

  it("stops at maxAssets", async () => {
    const data = await httpRecon({ maxAssets: 1 }).run(
      createCheckHarness({ target: APP, transport: site(), checkId: "recon" }).reconContext,
    );
    expect(data.assets.filter((a) => !a.path.startsWith("/#"))).toHaveLength(1);
  });
});
