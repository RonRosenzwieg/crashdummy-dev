import { Finding, type Transport } from "@crashdummy/core";
import { createCheckHarness } from "@crashdummy/core/testing";
import { describe, expect, it } from "vitest";
import { reconData } from "../test-helpers.js";
import { CORS_CHECK_ID, corsCheck, PROBE_ORIGIN } from "./cors.js";

type Policy = (origin: string | undefined) => Record<string, string>;
const NONE: Record<string, string> = {};

/** A host whose CORS headers are computed from the request's Origin, like a real server. */
function host(policy: Policy): Transport & { seen: Record<string, string>[] } {
  const seen: Record<string, string>[] = [];
  const transport: Transport = (request) => {
    seen.push(request.headers);
    return Promise.resolve({
      status: 200,
      headers: new Headers({ "content-type": "text/html", ...policy(request.headers.origin) }),
      body: "<!doctype html>",
      truncated: false,
    });
  };
  return Object.assign(transport, { seen });
}

async function run(policy: Policy) {
  const transport = host(policy);
  const harness = createCheckHarness({ checkId: CORS_CHECK_ID, transport });
  const findings = await corsCheck.run(harness.checkContext(reconData()));
  for (const f of findings) Finding.parse(f);
  return { findings, harness, transport };
}

const reflectWithCredentials: Policy = (origin) =>
  origin === undefined
    ? NONE
    : { "access-control-allow-origin": origin, "access-control-allow-credentials": "true" };

describe("hygiene.cors", () => {
  it("reports a Dent (likely) when any origin is reflected with credentials", async () => {
    const { findings, transport } = await run(reflectWithCredentials);
    expect(transport.seen).toEqual([{ origin: PROBE_ORIGIN }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      severity: "dent",
      // Not confirmed: impact depends on cookie auth, which passive mode can't see.
      confidence: "likely",
      location: "CORS on http://127.0.0.1:4101/",
    });
    expect(findings[0]?.evidence.events).toMatchObject([
      {
        actor: "anonymous",
        impact: true,
        action: { kind: "request", method: "GET", pathTemplate: "/" },
        result: { status: 200 },
      },
    ]);
    // The public page is not hashed: there is nothing to prove about its content.
    expect(findings[0]?.evidence.events[0]?.result.responseHash).toBeUndefined();
  });

  it("probes with a reserved .invalid origin that can never belong to anyone", () => {
    expect(new URL(PROBE_ORIGIN).hostname.endsWith(".invalid")).toBe(true);
  });

  it.each<[string, Policy]>([
    ["no CORS headers", () => ({})],
    ["a wildcard without credentials", () => ({ "access-control-allow-origin": "*" })],
    // Browsers refuse credentials with "*", so this is not exploitable.
    [
      "a wildcard with credentials",
      () => ({ "access-control-allow-origin": "*", "access-control-allow-credentials": "true" }),
    ],
    [
      "a fixed allowlist with credentials",
      () => ({
        "access-control-allow-origin": "https://app.example",
        "access-control-allow-credentials": "true",
      }),
    ],
    [
      "a reflected origin without credentials",
      (origin) => (origin === undefined ? NONE : { "access-control-allow-origin": origin }),
    ],
  ])("reports nothing for %s", async (_name, policy) => {
    const { findings, harness } = await run(policy);
    expect(findings).toEqual([]);
    expect(harness.recorder.events).toMatchObject([
      { label: "sends a request from an unknown website and is not trusted" },
    ]);
  });

  it("sends exactly one request, through the scoped client, without following redirects", async () => {
    const { harness } = await run(() => ({}));
    expect(harness.sink.entries.map((e) => [e.outcome, e.method, e.url])).toEqual([
      ["sent", "GET", "http://127.0.0.1:4101/"],
    ]);
    expect(corsCheck.maxRequests).toBe(2); // one retry if the answer can't be judged
  });
});
