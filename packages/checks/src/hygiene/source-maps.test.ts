import { Finding } from "@crashdummy/core";
import { createCheckHarness, fakeTransport } from "@crashdummy/core/testing";
import { describe, expect, it } from "vitest";
import { asset, ORIGIN, reconData } from "../test-helpers.js";
import {
  MAX_MAPS_PROBED,
  parseSourceMap,
  SOURCE_MAPS_CHECK_ID,
  sourceMapsCheck,
} from "./source-maps.js";

const SECRET_SOURCE = "const internalNote = 'do-not-ship-this-comment';";
const MAP = JSON.stringify({
  version: 3,
  sources: ["../src/main.ts", "../src/admin.ts"],
  sourcesContent: [SECRET_SOURCE, null],
  mappings: "AAAA",
});
const JS = "export const a=1;\n//# sourceMappingURL=index-AbC.js.map\n";
const MAP_URL = `GET ${ORIGIN}/assets/index-AbC.js.map`;
const FALLBACK = { headers: { "content-type": "text/html" }, body: "<!doctype html><div id=app>" };

async function run(
  assets: ReturnType<typeof asset>[],
  routes: Parameters<typeof fakeTransport>[0] = {},
) {
  const transport = fakeTransport(routes);
  const harness = createCheckHarness({ checkId: SOURCE_MAPS_CHECK_ID, transport });
  const findings = await sourceMapsCheck.run(harness.checkContext(reconData({ assets })));
  for (const f of findings) Finding.parse(f);
  return { findings, harness, transport };
}

describe("parseSourceMap", () => {
  it("returns counts for a v3 map, never its contents", () => {
    expect(parseSourceMap(MAP)).toEqual({ sources: 2, withContent: true });
  });

  it.each([
    ["HTML", "<!doctype html>"],
    ["JSON that isn't a map", '{"version":3}'],
    ["a v2 map", '{"version":2,"sources":[],"mappings":""}'],
    ["not JSON", "AAAA;BBBB"],
    ["null", "null"],
  ])("rejects %s", (_name, body) => {
    expect(parseSourceMap(body)).toBeUndefined();
  });
});

describe("hygiene.source-maps", () => {
  it("reports a confirmed Scratch when a linked map is really served", async () => {
    const { findings, transport } = await run([asset(JS)], {
      [MAP_URL]: { status: 200, headers: { "content-type": "application/json" }, body: MAP },
    });
    expect(transport.calls).toEqual([MAP_URL]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      severity: "scratch",
      confidence: "confirmed",
      location: "source maps of the JavaScript bundle",
    });
    expect(findings[0]?.plainEnglish).toContain("2 source files");
    expect(findings[0]?.evidence.events).toMatchObject([
      {
        impact: true,
        action: { kind: "request", pathTemplate: "/assets/index-AbC.js.map" },
        result: { status: 200, note: expect.stringContaining("contents not stored") as string },
      },
    ]);
  });

  it("never copies the app's source code into the finding", async () => {
    const { findings, harness } = await run([asset(JS)], {
      [MAP_URL]: { status: 200, body: MAP },
    });
    const persisted = JSON.stringify({ findings, events: harness.recorder.events });
    expect(persisted).not.toContain("do-not-ship-this-comment");
    expect(persisted).not.toContain("src/admin.ts");
  });

  it("reports nothing when the map URL hits the SPA fallback", async () => {
    const { findings, harness } = await run([asset(JS)], {
      [MAP_URL]: { status: 200, ...FALLBACK },
    });
    expect(findings).toEqual([]);
    expect(harness.recorder.events).toMatchObject([
      { label: "asks for a source map and gets none", result: { ok: false } },
    ]);
  });

  it("reports nothing when the map is not deployed (404)", async () => {
    expect((await run([asset(JS)])).findings).toEqual([]);
  });

  it("sends no request when the bundle links no maps", async () => {
    const { findings, transport, harness } = await run([asset("export const a=1;")]);
    expect(findings).toEqual([]);
    expect(transport.calls).toEqual([]);
    expect(harness.recorder.events).toMatchObject([
      { label: "finds no source maps in 1 script file(s)" },
    ]);
  });

  it("reports an inline data: map without a request", async () => {
    const inline = `export const a=1;\n//# sourceMappingURL=data:application/json;base64,${Buffer.from(MAP).toString("base64")}\n`;
    const { findings, transport } = await run([asset(inline)]);
    expect(transport.calls).toEqual([]);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.evidence.events).toMatchObject([
      { action: { kind: "step" }, impact: true },
    ]);
  });

  it("never follows a map link to another origin", async () => {
    const foreign = "export const a=1;\n//# sourceMappingURL=https://cdn.example/x.js.map\n";
    const { transport, harness } = await run([asset(foreign)]);
    expect(transport.calls).toEqual([]);
    expect(harness.sink.entries).toEqual([]);
  });

  it(`probes at most ${String(MAX_MAPS_PROBED)} maps, so a big app costs a bounded number of requests`, async () => {
    const assets = Array.from({ length: 6 }, (_, i) =>
      asset(`x;\n//# sourceMappingURL=c${String(i)}.js.map\n`, `/assets/c${String(i)}.js`),
    );
    const routes = Object.fromEntries(
      assets.map((_, i) => [
        `GET ${ORIGIN}/assets/c${String(i)}.js.map`,
        { status: 200, body: MAP },
      ]),
    );
    const { transport, findings } = await run(assets, routes);
    expect(transport.calls).toHaveLength(MAX_MAPS_PROBED);
    expect(findings).toHaveLength(1);
    expect(sourceMapsCheck.maxRequests).toBe(MAX_MAPS_PROBED * 2); // room for one retry each
  });

  it("ignores inline <script> assets, which have no map URL of their own", async () => {
    const { transport } = await run([asset(JS, "/#inline-1")]);
    expect(transport.calls).toEqual([]);
  });
});
