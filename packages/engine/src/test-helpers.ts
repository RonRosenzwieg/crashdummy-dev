import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  findingId,
  inputKey,
  WELL_KNOWN_PATH,
  type Check,
  type Finding,
  type Transport,
} from "@crashdummy/core";
import { FakeClock } from "@crashdummy/core/testing";
import { Engine, type EngineOptions } from "./engine.js";

export const APP = "http://127.0.0.1:4101";

/** A fake app whose behaviour tests can change between scans. */
export function fakeSite() {
  const state = {
    token: undefined as string | undefined,
    leaky: true,
    calls: [] as string[],
    hang: false,
    /** When set, /data answers this status (e.g. 503: the route is unreachable). */
    dataStatus: undefined as number | undefined,
  };
  const transport: Transport = (req) => {
    state.calls.push(`${req.method} ${req.url.pathname}`);
    const respond = (status: number, body = "") =>
      Promise.resolve({ status, headers: new Headers(), body, truncated: false });
    if (req.url.origin !== APP) return respond(404);
    if (req.url.pathname === WELL_KNOWN_PATH)
      return state.token ? respond(200, state.token) : respond(404);
    if (req.url.pathname === "/data") {
      if (state.hang) return new Promise(() => undefined);
      if (state.dataStatus !== undefined) return respond(state.dataStatus);
      return respond(
        state.leaky ? 200 : 401,
        state.leaky ? '[{"email":"victim@example.test"}]' : "",
      );
    }
    return respond(200, "<html></html>");
  };
  return { state, transport };
}

/** Reports a Totaled finding when /data answers 200 to an anonymous request. */
export const leakCheck: Check = {
  id: "test.leak",
  title: "Test: data leak",
  modes: ["passive", "full"],
  appliesTo: () => true,
  async run(ctx): Promise<Finding[]> {
    const res = await ctx.http.request({ url: `${APP}/data` });
    const event = ctx.timeline.request("anonymous", res, {
      label: res.status === 200 ? "can read everyone's data" : "is refused",
      impact: res.status === 200,
    });
    // A real refusal is the positive observation of the fix (#36); a 5xx proves nothing.
    if (res.status === 401 || res.status === 403) {
      ctx.verified(findingId("test.leak", "/data"), {
        observed: `signed out: ${String(res.status)}`,
        events: [event],
        inputs: [inputKey("test.leak", "/data")],
      });
    }
    if (res.status !== 200) return [];
    const finding: Finding = {
      id: findingId("test.leak", "/data"),
      checkId: "test.leak",
      severity: "totaled",
      confidence: "confirmed",
      title: "Anyone can read everyone's data",
      plainEnglish: "A stranger can read /data.",
      location: "/data",
      evidence: { events: [event] },
      fix: {
        generic: "Require auth on /data.",
        prompts: { lovable: "Make /data require login." },
        changes: [{ kind: "route", name: "/data" }],
        verify: ["Anonymous GET /data returns 401."],
      },
    };
    ctx.found(finding, [inputKey("test.leak", "/data")]);
    return [finding];
  },
};

export function makeEngine(overrides: Partial<EngineOptions> = {}) {
  const site = fakeSite();
  const cwd = mkdtempSync(join(tmpdir(), "cd-engine-"));
  const engine = new Engine({
    cwd,
    checks: [leakCheck],
    transport: site.transport,
    clock: new FakeClock(),
    ...overrides,
  });
  /** Issues the challenge and publishes it on the fake site, like an owner would. */
  const verify = async () => {
    site.state.token = (await engine.verifyInit({ url: APP })).token;
  };
  return { engine, site, cwd, verify };
}
